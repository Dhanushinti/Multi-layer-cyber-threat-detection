import json
import logging
import re
import time

from app.analysis.model_loader import get_l1, get_l2
from app.analysis.sandbox import extract_features, run_sandbox
from config import Config

log = logging.getLogger("securechat.analyzer")
_URL_RE = re.compile(r'(?:https?://|www\.)[^\s<>"{}|\\^`\[\]]+', re.I)


def extract_urls(text: str) -> list:
    found = _URL_RE.findall(text)
    out = []
    for u in found:
        u = u.rstrip('.,;:!?)\'">')
        if not u.startswith('http'):
            u = 'http://' + u
        out.append(u)
    return list(dict.fromkeys(out))


def _reason_list(l1, l2, feats):
    reasons = []
    if feats:
        redirects = feats.get("redirect_count", feats.get("num_redirects", 0))
        if redirects >= 2:
            reasons.append("Multiple redirects detected")
        if redirects >= Config.MAX_REDIRECTS or feats.get("loop_detected"):
            reasons.append("Redirect loop behavior detected")
        if feats.get("url_length", 0) >= 90:
            reasons.append("Long suspicious URL")
        if feats.get("response_time", 0) >= 2.0:
            reasons.append("High response delay")
        if feats.get("has_suspicious_keywords"):
            reasons.append("Suspicious keywords")
        if feats.get("has_ip_address") or feats.get("ip_address_usage"):
            reasons.append("IP address used in URL")
        if feats.get("final_url_domain_changed"):
            reasons.append("Domain changed after redirects")
        if feats.get("has_login_form") or feats.get("has_password_field"):
            reasons.append("Login credential collection page")
        if feats.get("has_obfuscated_js"):
            reasons.append("Obfuscated script behavior")
        if feats.get("has_suspicious_tld"):
            reasons.append("Suspicious top-level domain")
        if feats.get("has_malware_extension"):
            reasons.append("Executable file extension")
    if l1.get("explanation") and "No known threat patterns detected" not in l1["explanation"]:
        reasons.append("Layer 1 detected suspicious URL structure")
    if l2 and l2.get("label_name", "benign") != "benign":
        reasons.append(f"Behavioral model flagged {l2['label_name']}")

    deduped = []
    seen = set()
    for reason in reasons:
        key = reason.lower()
        if key in seen:
            continue
        seen.add(key)
        deduped.append(reason)
    return deduped


def _explain(l1, l2, feats, verdict):
    reasons = _reason_list(l1, l2, feats)
    if not reasons:
        return "No threat patterns detected" if verdict == "safe" else "Threat indicators present"
    lines = [f"Final Result: {verdict.upper()}", "", "Reason:"]
    lines.extend(f"- {reason}" for reason in reasons)
    return "\n".join(lines)


def _fuse(l1, l2):
    lbl1, c1 = l1["label"], l1["confidence"]
    if l2 is None:
        lbl, c = lbl1, c1
        method = "l1_only"
    elif lbl1 == 0 and c1 >= Config.CONFIDENCE_SKIP_L2:
        lbl, c = 0, c1
        method = "l1_confident_benign"
    else:
        lbl2, c2 = l2["label"], l2["confidence"]
        if lbl1 == lbl2:
            lbl, c = lbl1, min(0.97, c1 * 0.4 + c2 * 0.6)
            method = "both_agree"
        elif lbl2 != 0 and c2 > 0.60:
            lbl, c = lbl2, c2 * 0.65 + c1 * 0.35
            method = "l2_override"
        elif lbl1 != 0 and c1 > 0.72:
            l2_sandbox_ran = l2.get("sandbox_ran", False)
            if lbl2 == 0 and c2 >= 0.80 and l2_sandbox_ran:
                lbl, c = lbl1, min(c1, 0.64)
                method = "l1_threat_l2_benign_cap"
            else:
                lbl, c = lbl1, c1
                method = "l1_override"
        else:
            lbl = lbl1 if lbl1 != 0 else lbl2
            c = min(max(c1, c2) * 0.75, 0.64)
            method = "conservative"
    if lbl == 0:
        verdict = "safe" if c >= 0.65 else "suspicious"
    elif lbl == 1:
        verdict = "suspicious" if c < 0.65 else "malicious"
    else:
        verdict = "malicious"
    return lbl, round(c, 4), verdict, method


def analyze_url(url: str, progress_callback=None) -> dict:
    t0 = time.time()

    def progress(stage, message):
        if progress_callback:
            progress_callback(stage, message)

    log.info("[Pipeline] URL received: %s", url)
    progress("checking", "Checking link...")
    progress("layer1", "Running Layer 1 analysis...")
    log.info("[Layer 1] Transformer analysis started")
    l1 = get_l1().predict(url)
    probs = l1.get("probs") or {}
    log.info(
        "[Layer 1] Prediction probabilities:\nBenign: %.4f\nPhishing: %.4f\nMalware: %.4f",
        probs.get("benign", 0.0),
        probs.get("phishing", 0.0),
        probs.get("malware", 0.0),
    )

    skip_l2 = l1["label"] == 0 and l1["confidence"] >= Config.CONFIDENCE_SKIP_L2
    l2 = sandbox_data = feats = None
    if not skip_l2:
        progress("sandbox", "Running sandbox analysis...")
        log.info("[Layer 2] Activating sandbox")
        sandbox_data = run_sandbox(url)
        progress("features", "Collecting behavioral features...")
        feats = extract_features(url, sandbox_data)
        feats["loop_detected"] = int(bool((sandbox_data or {}).get("loop_detected")))
        log.info("[Layer 2] Behavioral features: %s", {
            "redirect_count": feats.get("redirect_count"),
            "redirect_chain": feats.get("redirect_chain"),
            "response_time": feats.get("response_time"),
            "url_length": feats.get("url_length"),
            "subdomain_count": feats.get("subdomain_count"),
            "protocol_type": feats.get("protocol_type"),
            "ip_address_usage": bool(feats.get("ip_address_usage")),
        })
        l2 = get_l2().predict(feats)
        log.info("[XGBoost] Prediction: %s", (l2.get("label_name") or "unknown").capitalize())
        log.info("Confidence: %.2f", l2.get("confidence", 0.0))
        if sandbox_data and sandbox_data.get("success"):
            l2["sandbox_ran"] = True
    else:
        feats = extract_features(url)

    lbl, conf, verdict, method = _fuse(l1, l2)
    threat_type = {1: "phishing", 2: "malware"}.get(lbl)
    reasons = _reason_list(l1, l2, feats)
    explanation = _explain(l1, l2, feats, verdict)
    progress("done", "Final classification ready")
    log.info("[Pipeline] Final Result: %s (%s, fusion=%s)", verdict.upper(), Config.LABEL_MAP.get(lbl, "unknown"), method)
    for reason in reasons:
        log.info("[Reason] %s", reason)

    return {
        "url": url,
        "l1_label": l1.get("label_name"),
        "l1_conf": l1.get("confidence"),
        "l1_model": l1.get("model"),
        "l2_label": l2.get("label_name") if l2 else None,
        "l2_conf": l2.get("confidence") if l2 else None,
        "l2_model": l2.get("model") if l2 else None,
        "final_label": Config.LABEL_MAP.get(lbl, "unknown"),
        "final_conf": conf,
        "final_verdict": verdict,
        "threat_type": threat_type,
        "explanation": explanation,
        "fusion_method": method,
        "sandbox_json": json.dumps({
            "features": feats,
            "sandbox": sandbox_data,
            "reasons": reasons,
        }) if feats else None,
        "duration_ms": int((time.time() - t0) * 1000),
    }


def analyze_urls_in_text(text: str) -> list:
    return [analyze_url(u) for u in extract_urls(text)]

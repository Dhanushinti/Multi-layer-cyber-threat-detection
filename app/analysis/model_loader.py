"""
Model loading and inference helpers.

Layer 1 uses the locally saved DistilBERT checkpoint.
Layer 2 uses XGBoost when the saved export is compatible; otherwise we fall back
to the built-in behavioral heuristic instead of producing bad predictions.
"""
import logging
import os
import pickle
import re
import warnings

import numpy as np

from config import Config
from app.analysis.tld_helper import extract as tld_ext

log = logging.getLogger("securechat.models")

_SAFE = {
    "google.com", "youtube.com", "github.com", "stackoverflow.com", "wikipedia.org",
    "microsoft.com", "apple.com", "amazon.com", "twitter.com", "x.com", "linkedin.com",
    "reddit.com", "medium.com", "npmjs.com", "pypi.org", "bbc.com", "cnn.com",
    "dropbox.com", "onedrive.live.com", "icloud.com", "zoom.us", "slack.com",
    "notion.so", "trello.com", "atlassian.com", "spotify.com", "netflix.com",
    "twitch.tv", "discord.com", "telegram.org", "mozilla.org", "python.org",
}
_SHORT = {
    "bit.ly", "tinyurl.com", "goo.gl", "ow.ly", "t.co", "buff.ly",
    "adf.ly", "rb.gy", "cutt.ly", "short.io", "tiny.cc", "is.gd", "snip.ly",
}
_BAD_TLD = {"tk", "ml", "ga", "cf", "gq", "xyz", "top", "pw", "cc", "link", "click", "zip", "mov", "loan", "icu", "cyou"}
_BRAND_RE = re.compile(
    r"(paypal|amazon|apple|microsoft|google|facebook|instagram|netflix|ebay|"
    r"bank|chase|wellsfargo|citibank|barclays|hsbc|lloyds|nationwide|"
    r"dhl|fedex|ups|usps|coinbase|binance|metamask|blockchain)",
    re.I,
)
_PHISH_PATTERNS = [
    re.compile(r"https?://\d{1,3}(\.\d{1,3}){3}"),
    re.compile(r"https?://[^@]+@"),
    re.compile(r"https?://(paypal|amazon|apple|microsoft|google|facebook)[^/]*\.(tk|ml|ga|cf|gq|xyz|top|pw|cc|link|click|info|net|org|co|io|biz)", re.I),
    re.compile(r"https?://secure\.[a-z0-9]*?(bank|update|account|verify|signin|login)[^/]*\.(info|biz|net|org|io|co|xyz|top)", re.I),
    re.compile(r"https?://[^/]*?banking[^/]*\.(info|biz|net|org|co)", re.I),
    re.compile(r"https?://[^/]*(banking|bank[-_]|[-_]bank)[^/]*\.(info|net|org|biz)", re.I),
    re.compile(r"https?://[^/]*(verify|validation|authenticate)[-_.]", re.I),
    re.compile(r"https?://[^/]*(login|signin|account)[-_.]update", re.I),
    re.compile(r"https?://[a-z]+-[a-z]+-[a-z]+-[a-z]+\.(com|net|org|info)", re.I),
    re.compile(r"https?://[^/]*(secure|login|signin|verify)[-_.](bank|paypal|amazon|apple|microsoft|account)[^/]*\.", re.I),
]
_MAL_EXT = re.compile(r"\.(exe|bat|cmd|vbs|msi|dll|scr|ps1|reg|hta|jar|apk|iso|img)(\?|#|$)", re.I)

FEATURE_COLS = [
    "url_length", "domain_length", "path_length", "num_dots", "num_hyphens",
    "num_underscores", "num_slashes", "num_question_marks", "num_equals",
    "num_at_signs", "num_ampersands", "num_exclamations", "num_digits", "num_params",
    "has_ip_address", "is_https", "num_subdomains", "has_www",
    "has_suspicious_keywords", "suspicious_keyword_count", "has_malware_extension",
    "is_shortener", "has_hex_encoding", "hex_count", "has_suspicious_tld",
    "has_double_slash", "has_non_standard_port",
    "num_redirects", "response_time_ms", "status_code", "content_length",
    "final_url_changed", "final_url_domain_changed", "has_login_form",
    "has_password_field", "external_scripts_count", "iframe_count",
    "hidden_elements", "has_obfuscated_js",
]
NETWORK_FEATURE_COLS = [
    "dur", "sbytes", "dbytes", "spkts", "dpkts", "rate", "sttl",
    "dttl", "sjit", "djit", "sload", "dload", "ct_srv_src", "is_sm_ips_ports",
]


def _heuristic(url: str):
    lo = url.lower()
    ext = tld_ext(url)
    reg = f"{ext.domain}.{ext.suffix}".lower() if ext.suffix else ext.domain
    if reg in _SAFE:
        if _MAL_EXT.search(lo):
            return 1, 0.62, f"Executable from trusted domain {reg}; verify before downloading"
        return 0, 0.93, f"Known trusted domain: {reg}"
    if _MAL_EXT.search(lo):
        return 2, 0.86, "Executable file extension from untrusted domain"
    for pat in _PHISH_PATTERNS:
        if pat.search(url):
            return 1, 0.82, "Phishing structural pattern detected"
    if (ext.suffix or "").lower() in _BAD_TLD:
        brand = bool(_BRAND_RE.search(lo))
        return 1, (0.80 if brand else 0.70), f"High-risk TLD .{ext.suffix}" + (" with brand impersonation" if brand else "")
    brand_match = _BRAND_RE.search(lo)
    if brand_match:
        brand = brand_match.group(1).lower()
        if re.sub(r"[.\-_]", "", brand) not in re.sub(r"[.\-_]", "", ext.domain.lower()):
            return 1, 0.75, f"Brand impersonation: '{brand}' appears in URL but domain is '{reg}'"
    if reg in _SHORT:
        return 1, 0.45, "URL shortener; destination requires sandbox inspection"
    score = 0.0
    reasons = []
    if len(url) > 200:
        score += 0.12
        reasons.append("very long URL")
    if url.count("-") > 5:
        score += 0.10
        reasons.append("many hyphens")
    if url.count("%") > 6:
        score += 0.12
        reasons.append("heavy encoding")
    if "//" in url[8:]:
        score += 0.10
        reasons.append("double slash in path")
    if url.count("=") > 4:
        score += 0.08
        reasons.append("many parameters")
    if score >= 0.30:
        return 1, 0.50 + score * 0.30, "Suspicious URL structure: " + ", ".join(reasons)
    return 0, (0.76 if len(url) > 80 else 0.83), "No known threat patterns detected"


def _build_distilbert(state_dict: dict):
    import torch.nn as nn
    from transformers import DistilBertConfig, DistilBertModel

    num_labels = state_dict["classifier.weight"].shape[0]
    pre_cls_out = state_dict["pre_classifier.weight"].shape[0]
    hidden_size = state_dict["pre_classifier.weight"].shape[1]
    log.info("[L1] Auto-detected hidden=%s pre_cls_out=%s num_labels=%s", hidden_size, pre_cls_out, num_labels)

    class DistilBertCustomHead(nn.Module):
        def __init__(self):
            super().__init__()
            cfg = DistilBertConfig()
            self.distilbert = DistilBertModel(cfg)
            self.pre_classifier = nn.Linear(hidden_size, pre_cls_out)
            self.classifier = nn.Linear(pre_cls_out, num_labels)
            self.dropout = nn.Dropout(0.3)

        def forward(self, input_ids=None, attention_mask=None, **kwargs):
            out = self.distilbert(input_ids=input_ids, attention_mask=attention_mask)
            hidden = out.last_hidden_state[:, 0]
            hidden = self.pre_classifier(hidden)
            hidden = nn.functional.relu(hidden)
            hidden = self.dropout(hidden)
            logits = self.classifier(hidden)
            from transformers.modeling_outputs import SequenceClassifierOutput
            return SequenceClassifierOutput(logits=logits)

    model = DistilBertCustomHead()
    missing, _ = model.load_state_dict(state_dict, strict=False)
    truly_missing = [key for key in missing if not key.startswith("distilbert.")]
    if truly_missing:
        log.warning("[L1] Missing non-backbone keys: %s", truly_missing)
    return model


def _normalize_binary_label(raw_label: int, features: dict):
    if raw_label == 0:
        return 0, "benign"
    if features.get("has_malware_extension") or features.get("has_obfuscated_js"):
        return 2, "malware"
    return 1, "phishing"


def _network_adapter_row(features: dict) -> dict:
    dur = max(float(features.get("response_time_ms", 0.0)) / 1000.0, 0.001)
    content_length = float(features.get("content_length", 0.0))
    request_size = float(
        features.get("url_length", 0.0)
        + features.get("domain_length", 0.0)
        + features.get("path_length", 0.0)
        + 128.0
    )
    redirects = float(features.get("num_redirects", 0.0))
    ext_scripts = float(features.get("external_scripts_count", 0.0))
    iframes = float(features.get("iframe_count", 0.0))

    total_bytes = max(request_size + content_length, 1.0)
    return {
        "dur": dur,
        "sbytes": request_size,
        "dbytes": content_length,
        "spkts": max(1.0, redirects + 1.0),
        "dpkts": max(1.0, iframes + ext_scripts + 1.0),
        "rate": total_bytes / dur,
        "sttl": 64.0 if not features.get("has_non_standard_port", 0) else 32.0,
        "dttl": 64.0 if float(features.get("status_code", 0.0)) < 400 else 32.0,
        "sjit": float(features.get("hidden_elements", 0.0)),
        "djit": float(features.get("num_params", 0.0) + features.get("num_subdomains", 0.0)),
        "sload": request_size / dur,
        "dload": max(content_length, 1.0) / dur,
        "ct_srv_src": max(1.0, redirects + ext_scripts + 1.0),
        "is_sm_ips_ports": float(
            bool(features.get("has_ip_address", 0) or features.get("has_non_standard_port", 0))
        ),
    }


class Layer1:
    def __init__(self):
        self.model = None
        self.tokenizer = None
        self.mode = "heuristic"
        self._load()

    def _load(self):
        transformer_dir = Config.TRANSFORMER_DIR
        model_path = os.path.join(transformer_dir, "distilbert_best.pt")
        tokenizer_path = os.path.join(transformer_dir, "tokenizer.json")
        if not os.path.exists(model_path):
            log.warning("[L1] checkpoint missing at %s; using heuristic", model_path)
            return
        if not os.path.exists(tokenizer_path):
            log.warning("[L1] tokenizer missing at %s; using heuristic", tokenizer_path)
            return

        try:
            import torch
            from transformers import PreTrainedTokenizerFast

            self.tokenizer = PreTrainedTokenizerFast(tokenizer_file=tokenizer_path)
            ckpt = torch.load(model_path, map_location="cpu", weights_only=False)

            state = ckpt
            if isinstance(ckpt, dict):
                for key in ("model_state_dict", "state_dict", "model"):
                    if key in ckpt:
                        state = ckpt[key]
                        break

            if isinstance(state, dict) and any(key.startswith("distilbert.") or key.startswith("pre_classifier") or key.startswith("classifier") for key in state.keys()):
                self.model = _build_distilbert(state)
            elif hasattr(ckpt, "state_dict"):
                self.model = ckpt
            else:
                raise ValueError(f"Unsupported checkpoint format: {type(ckpt)}")

            self.model.eval()
            self.mode = "distilbert"
            log.info("[L1] DistilBERT ready")
        except Exception as ex:
            log.exception("[L1] load failed: %s", ex)
            self.model = None
            self.tokenizer = None
            self.mode = "heuristic"

    def predict(self, url: str) -> dict:
        heuristic_label, heuristic_conf, heuristic_expl = _heuristic(url)
        if self.mode != "distilbert" or self.model is None or self.tokenizer is None:
            return {"label": heuristic_label, "label_name": Config.LABEL_MAP[heuristic_label], "confidence": heuristic_conf, "model": "heuristic", "explanation": heuristic_expl}
        try:
            import torch

            inp = self.tokenizer(url, return_tensors="pt", truncation=True, max_length=128, padding=False)
            with torch.no_grad():
                out = self.model(**inp)
                probs = torch.softmax(out.logits, dim=-1).squeeze().tolist()
            if isinstance(probs, float):
                probs = [probs, 0.0, 0.0]
            while len(probs) < 3:
                probs.append(0.0)
            lbl = int(np.argmax(probs))
            conf = float(probs[lbl])
            label_name = Config.LABEL_MAP.get(lbl, "unknown")
            if heuristic_label == 0 and heuristic_conf >= 0.9 and lbl != 0:
                return {
                    "label": heuristic_label,
                    "label_name": Config.LABEL_MAP[heuristic_label],
                    "confidence": heuristic_conf,
                    "model": "heuristic_override",
                    "explanation": heuristic_expl,
                    "probs": {"benign": probs[0], "phishing": probs[1], "malware": probs[2]},
                }
            return {
                "label": lbl,
                "label_name": label_name,
                "confidence": round(conf, 4),
                "model": "distilbert",
                "explanation": f"DistilBERT -> {label_name} ({conf:.0%})",
                "probs": {"benign": probs[0], "phishing": probs[1], "malware": probs[2]},
            }
        except Exception as ex:
            log.exception("[L1] inference error: %s", ex)
            return {"label": heuristic_label, "label_name": Config.LABEL_MAP[heuristic_label], "confidence": heuristic_conf, "model": "heuristic_fallback", "explanation": heuristic_expl}


class Layer2:
    def __init__(self):
        self.model = None
        self.pre = None
        self.feature_cols = list(FEATURE_COLS)
        self.compatible = True
        self.adapter = "behavioral"
        self.mode = "heuristic"
        self._load()

    def _load(self):
        xp = Config.XGB_MODEL_PATH
        pp = Config.PREPROCESSOR_PATH
        if not os.path.exists(xp):
            log.warning("[L2] model missing at %s; using heuristic", xp)
            return
        try:
            import xgboost as xgb

            self.model = xgb.XGBClassifier()
            self.model.load_model(xp)
            log.info("[L2] XGBoost model loaded")
        except Exception as ex:
            log.exception("[L2] load failed: %s", ex)
            self.model = None
            return

        if os.path.exists(pp):
            try:
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore")
                    with open(pp, "rb") as f:
                        pre = pickle.load(f)
                if isinstance(pre, dict):
                    self.feature_cols = list(pre.get("feature_names") or self.feature_cols)
                    self.pre = pre.get("imputer")
                else:
                    self.pre = pre
                log.info("[L2] preprocessor loaded with %s features", len(self.feature_cols))
            except Exception as ex:
                log.warning("[L2] preprocessor load failed (%s); using raw features", ex)
                self.pre = None

        if self.feature_cols == NETWORK_FEATURE_COLS:
            self.adapter = "network_behavior_adapter"
            log.info("[L2] using network behavior adapter for 14-feature schema")
        else:
            overlap = len(set(self.feature_cols) & set(FEATURE_COLS))
            if overlap < max(5, len(self.feature_cols) // 2):
                self.compatible = False
                self.mode = "heuristic"
                log.warning("[L2] incompatible model feature schema detected; using heuristic instead")
                return

        self.mode = "xgboost"

    def predict(self, features: dict) -> dict:
        if self.mode != "xgboost" or self.model is None or not self.compatible:
            return self._heuristic(features)
        try:
            import pandas as pd

            if self.adapter == "network_behavior_adapter":
                row = _network_adapter_row(features)
            else:
                row = {key: float(features.get(key, 0.0)) for key in self.feature_cols}
            X = pd.DataFrame([row], columns=self.feature_cols)
            Xi = X.values
            if self.pre is not None:
                try:
                    with warnings.catch_warnings():
                        warnings.simplefilter("ignore")
                        Xi = self.pre.transform(X)
                except Exception as ex:
                    log.warning("[L2] preprocessor transform failed (%s); using raw features", ex)
                    Xi = X.values

            probs = np.asarray(self.model.predict_proba(Xi)[0], dtype=float)
            raw_label = int(np.argmax(probs))
            confidence = float(probs[raw_label])

            if len(probs) == 2:
                label, label_name = _normalize_binary_label(raw_label, features)
                benign_p = float(probs[0])
                phishing_p = float(probs[1]) if label_name == "phishing" else 0.0
                malware_p = float(probs[1]) if label_name == "malware" else 0.0
            else:
                while len(probs) < 3:
                    probs = np.append(probs, 0.0)
                label = raw_label
                label_name = Config.LABEL_MAP.get(label, "unknown")
                benign_p = float(probs[0])
                phishing_p = float(probs[1])
                malware_p = float(probs[2])

            return {
                "label": label,
                "label_name": label_name,
                "confidence": round(confidence, 4),
                "model": "xgboost",
                "probs": {"benign": benign_p, "phishing": phishing_p, "malware": malware_p},
            }
        except Exception as ex:
            log.exception("[L2] inference error: %s", ex)
            return self._heuristic(features)

    def _heuristic(self, features: dict) -> dict:
        score = 0.0
        flags = []
        if features.get("num_redirects", 0) > 5:
            score += 0.40
            flags.append(f"{features['num_redirects']} redirects")
        elif features.get("num_redirects", 0) > 2:
            score += 0.20
            flags.append("multiple redirects")
        if features.get("final_url_domain_changed", 0):
            score += 0.30
            flags.append("domain changed on redirect")
        if features.get("has_login_form", 0) and features.get("external_scripts_count", 0) > 2:
            score += 0.30
            flags.append("login form + external scripts")
        if features.get("has_password_field", 0):
            score += 0.15
            flags.append("password field")
        if features.get("has_obfuscated_js", 0):
            score += 0.28
            flags.append("obfuscated JS")
        if features.get("has_ip_address", 0):
            score += 0.30
            flags.append("IP-based URL")
        if features.get("has_suspicious_tld", 0):
            score += 0.20
            flags.append("suspicious TLD")
        if features.get("iframe_count", 0) > 3:
            score += 0.18
            flags.append(f"{features['iframe_count']} iframes")
        if features.get("hidden_elements", 0) > 5:
            score += 0.15
            flags.append("hidden elements")
        if features.get("has_malware_extension", 0):
            score += 0.35
            flags.append("executable extension")

        score = min(score, 0.97)
        if score > 0.5:
            label = 2 if (features.get("has_malware_extension") or features.get("has_obfuscated_js")) else 1
            confidence = round(0.50 + score * 0.40, 4)
        else:
            label = 0
            confidence = round(max(0.50, 0.92 - score * 0.70), 4)

        probs = [(1 - confidence) / 2] * 3
        probs[label] = confidence
        return {
            "label": label,
            "label_name": Config.LABEL_MAP[label],
            "confidence": confidence,
            "model": "heuristic",
            "explanation": ("Behavioral: " + ", ".join(flags)) if flags else "No behavioral threats detected",
            "probs": {"benign": probs[0], "phishing": probs[1], "malware": probs[2]},
        }


_L1 = None
_L2 = None


def get_l1():
    global _L1
    if _L1 is None:
        _L1 = Layer1()
    return _L1


def get_l2():
    global _L2
    if _L2 is None:
        _L2 = Layer2()
    return _L2

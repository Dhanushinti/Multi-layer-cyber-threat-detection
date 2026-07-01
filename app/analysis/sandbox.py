import ipaddress
import logging
import re
import time
from urllib.parse import urljoin, urlparse

import requests
from app.analysis.tld_helper import extract as _tld_extract
from config import Config

_S = requests.Session()
_S.max_redirects = Config.MAX_REDIRECTS
log = logging.getLogger("securechat.sandbox")

_SUSP_KW = ['login','verify','account','secure','update','confirm','banking','paypal',
             'amazon','microsoft','apple','google','facebook','password','credential',
             'billing','invoice','urgent','suspended','validate','authenticate','free',
             'prize','winner','click','download','signin','ebay','netflix','verify']
_MAL_EXT  = ['.exe','.bat','.cmd','.vbs','.js','.msi','.dll','.scr','.ps1','.reg','.hta','.jar','.apk']
_SHORT    = {'bit.ly','tinyurl.com','goo.gl','ow.ly','t.co','buff.ly','adf.ly','rb.gy','cutt.ly','short.io'}
_BAD_TLD  = {'tk','ml','ga','cf','gq','xyz','top','pw','cc','link','click','zip','mov'}


def _host_is_ip(hostname: str) -> bool:
    if not hostname:
        return False
    try:
        ipaddress.ip_address(hostname)
        return True
    except ValueError:
        return False


def _subdomain_count(url: str) -> int:
    ext = _tld_extract(url)
    return len([part for part in (ext.subdomain or "").split(".") if part])


def _protocol_type(url: str) -> str:
    scheme = (urlparse(url).scheme or "http").lower()
    return scheme if scheme in {"http", "https"} else "other"


def _redirect_visual(chain: list) -> str:
    if not chain:
        return "(no redirects)"
    labels = []
    for step in chain:
        parsed = urlparse(step)
        label = parsed.path.strip("/") or parsed.netloc or step
        labels.append(label)
    return "\n ↓\n".join(labels)

def extract_features(url: str, resp=None) -> dict:
    parsed = urlparse(url)
    ext    = _tld_extract(url)
    lo     = url.lower()
    f = {}
    f['url_length']              = len(url)
    f['domain_length']           = len(parsed.netloc)
    f['path_length']             = len(parsed.path)
    f['num_dots']                = url.count('.')
    f['num_hyphens']             = url.count('-')
    f['num_underscores']         = url.count('_')
    f['num_slashes']             = url.count('/')
    f['num_question_marks']      = url.count('?')
    f['num_equals']              = url.count('=')
    f['num_at_signs']            = url.count('@')
    f['num_ampersands']          = url.count('&')
    f['num_exclamations']        = url.count('!')
    f['num_digits']              = sum(c.isdigit() for c in url)
    f['num_params']              = len(parsed.query.split('&')) if parsed.query else 0
    f['has_ip_address']          = int(bool(re.match(r'^(\d{1,3}\.){3}\d{1,3}$', parsed.hostname or '')))
    f['is_https']                = int(parsed.scheme == 'https')
    sub_parts                    = [s for s in (ext.subdomain or '').split('.') if s]
    f['num_subdomains']          = len(sub_parts)
    f['has_www']                 = int('www' in sub_parts)
    f['has_suspicious_keywords'] = int(any(k in lo for k in _SUSP_KW))
    f['suspicious_keyword_count']= sum(1 for k in _SUSP_KW if k in lo)
    f['has_malware_extension']   = int(any(lo.endswith(e) for e in _MAL_EXT))
    dom = f"{ext.domain}.{ext.suffix}".lower() if ext.suffix else ext.domain
    f['is_shortener']            = int(dom in _SHORT)
    f['has_hex_encoding']        = int('%' in url)
    f['hex_count']               = url.count('%')
    f['has_suspicious_tld']      = int((ext.suffix or '').lower() in _BAD_TLD)
    f['has_double_slash']        = int('//' in parsed.path)
    f['has_non_standard_port']   = int(parsed.port is not None and parsed.port not in (80,443,8080,8443))
    f['protocol_type']           = _protocol_type(url)
    f['subdomain_count']         = _subdomain_count(url)
    f['ip_address_usage']        = int(_host_is_ip(parsed.hostname or ""))
    f['ip_address']              = bool(f['ip_address_usage'])
    # Behavioral defaults
    for k in ['num_redirects','response_time_ms','status_code','content_length',
              'final_url_changed','final_url_domain_changed','has_login_form',
              'has_password_field','external_scripts_count','iframe_count',
              'hidden_elements','has_obfuscated_js']:
        f[k] = 0
    f['redirect_count'] = 0
    f['redirect_chain'] = []
    f['response_time'] = 0.0
    if resp:
        f['num_redirects']            = resp.get('redirects', 0)
        f['redirect_count']           = resp.get('redirects', 0)
        f['redirect_chain']           = resp.get('chain', [])
        f['response_time_ms']         = resp.get('time_ms', 0)
        f['response_time']            = round(resp.get('time_ms', 0) / 1000.0, 3)
        f['status_code']              = resp.get('status', 0)
        f['content_length']           = resp.get('content_len', 0)
        f['final_url_changed']        = int(resp.get('url_changed', False))
        f['final_url_domain_changed'] = int(resp.get('domain_changed', False))
        f['has_login_form']           = int(resp.get('login_form', False))
        f['has_password_field']       = int(resp.get('password_field', False))
        f['external_scripts_count']   = resp.get('ext_scripts', 0)
        f['iframe_count']             = resp.get('iframes', 0)
        f['hidden_elements']          = resp.get('hidden', 0)
        f['has_obfuscated_js']        = int(resp.get('obf_js', False))
        f['protocol_type']            = resp.get('protocol_type', f['protocol_type'])
        f['subdomain_count']          = resp.get('subdomain_count', f['subdomain_count'])
        f['ip_address_usage']         = int(resp.get('ip_address_usage', f['ip_address_usage']))
        f['ip_address']               = bool(f['ip_address_usage'])
    return f

def run_sandbox(url: str) -> dict:
    r = {'success':False,'redirects':0,'time_ms':0,'status':0,'content_len':0,
         'final_url':url,'url_changed':False,'domain_changed':False,
         'login_form':False,'password_field':False,'ext_scripts':0,
         'iframes':0,'hidden':0,'obf_js':False,'chain':[],'error':None,
         'response_time':0.0,'protocol_type':_protocol_type(url),
         'subdomain_count':_subdomain_count(url),
         'ip_address_usage':int(_host_is_ip(urlparse(url).hostname or "")),
         'redirect_visual':'(no redirects)','loop_detected':False}
    hdrs = {'User-Agent':'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36',
            'Accept':'text/html,application/xhtml+xml,*/*'}
    try:
        log.info("[Sandbox] Starting analysis")
        log.info("[Sandbox] Requesting URL...")
        t0 = time.time()
        current_url = url
        chain = [url]
        seen = {url}
        resp = None
        exhausted_redirect_limit = True
        for _ in range(Config.MAX_REDIRECTS + 1):
            resp = _S.get(
                current_url,
                headers=hdrs,
                timeout=Config.SANDBOX_TIMEOUT,
                allow_redirects=False,
                verify=False,
            )
            if 300 <= resp.status_code < 400 and resp.headers.get("Location"):
                next_url = urljoin(current_url, resp.headers["Location"])
                log.info("[Sandbox] Redirect detected -> %s", urlparse(next_url).path or next_url)
                if next_url in seen:
                    r["loop_detected"] = True
                    chain.append(next_url)
                    r["error"] = "redirect_loop"
                    break
                seen.add(next_url)
                chain.append(next_url)
                current_url = next_url
                continue
            exhausted_redirect_limit = False
            break
        if exhausted_redirect_limit and resp is not None and 300 <= resp.status_code < 400:
            r["error"] = "too_many_redirects"

        r['time_ms'] = int((time.time()-t0)*1000)
        r['response_time'] = round(r['time_ms'] / 1000.0, 3)
        r['status'] = resp.status_code if resp is not None else 0
        r['final_url'] = current_url if resp is None else resp.url
        r['url_changed'] = r['final_url'] != url
        r['success'] = resp is not None
        r['redirects'] = max(0, len(chain) - 1)
        r['chain'] = chain
        r['redirect_visual'] = _redirect_visual(chain)
        log.info("[Sandbox] Final page reached")
        log.info("[Sandbox] Redirect count: %s", r["redirects"])
        log.info("[Sandbox] Response time: %.1f seconds", r["response_time"])
        if r["redirects"]:
            log.info("[Sandbox] Redirect chain:\n%s", r["redirect_visual"])
        od = _tld_extract(url).registered_domain
        fd = _tld_extract(r['final_url']).registered_domain
        r['domain_changed'] = od != fd
        ct = resp.headers.get('Content-Type','') if resp is not None else ''
        if 'text/html' in ct:
            html = resp.text[:150_000]
            r['content_len']    = len(html)
            r['login_form']     = bool(re.search(r'<form', html,re.I) and re.search(r"type=['\"]password['\"]",html,re.I))
            r['password_field'] = bool(re.search(r"type=['\"]password['\"]",html,re.I))
            scripts             = re.findall(r"<script[^>]+src=['\"]([^'\"]+)['\"]",html,re.I)
            orig_host           = urlparse(url).netloc
            r['ext_scripts']    = sum(1 for s in scripts if urlparse(s).netloc and urlparse(s).netloc!=orig_host)
            r['iframes']        = len(re.findall(r'<iframe',html,re.I))
            r['hidden']         = len(re.findall(r'display\s*:\s*none|visibility\s*:\s*hidden',html,re.I))
            r['obf_js']         = bool(re.search(r'eval\s*\(|unescape\s*\(|atob\s*\(',html))
        r['protocol_type'] = _protocol_type(r['final_url'])
        r['subdomain_count'] = _subdomain_count(r['final_url'])
        r['ip_address_usage'] = int(_host_is_ip(urlparse(r['final_url']).hostname or ""))
    except requests.exceptions.TooManyRedirects:
        r['error']='too_many_redirects'; r['redirects']=Config.MAX_REDIRECTS+1
    except requests.exceptions.Timeout:
        r['error']='timeout'
    except Exception as e:
        r['error']=str(e)[:80]
    return r

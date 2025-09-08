# scripts/crypto.py
import base64, json, time
from typing import Any, Dict, List
import requests

def _b64url_decode(seg: str):
    seg += "=" * (-len(seg) % 4)
    return base64.urlsafe_b64decode(seg.encode("utf-8"))

def _decode_jwt_parts(token: str):
    parts = token.split(".")
    header = {}
    payload = {}
    try:
        header = json.loads(_b64url_decode(parts[0]).decode("utf-8"))
    except Exception:
        header = {}
    try:
        payload = json.loads(_b64url_decode(parts[1]).decode("utf-8"))
    except Exception:
        payload = {}
    return header, payload

def _parse_set_cookie_headers(raw_headers: Dict[str,str]) -> List[Dict[str,Any]]:
    cookies = []
    sc = raw_headers.get("set-cookie")
    if not sc:
        # requests lowercases headers keys; there may be multiple Set-Cookie values.
        # try raw
        sc_all = raw_headers.get("Set-Cookie")
        sc = sc_all
    if not sc:
        return cookies
    # if multiple cookies, split on comma? tricky; we'll return raw string as simple parse
    parts = sc if isinstance(sc, list) else [sc]
    for p in parts:
        # crude parse: split on ';'
        segs = p.split(";")
        nameval = segs[0].strip()
        k,v = (nameval.split("=",1) + [None])[:2]
        attrs = [s.strip() for s in segs[1:]]
        cookies.append({"name":k, "value":v, "attrs": attrs})
    return cookies

def check(base_url: str, email: str, password: str) -> Dict[str,Any]:
    out = {"module":"crypto", "base_url":base_url, "issues":[], "details":{}}
    try:
        uses_tls = base_url.lower().startswith("https://")
        out["details"]["uses_https"] = uses_tls
        # homepage headers
        r = requests.get(base_url, timeout=10)
        headers = {k.lower(): v for k,v in r.headers.items()}
        out["details"]["homepage_headers"] = headers
        if "strict-transport-security" not in headers:
            out["issues"].append("Missing HSTS header")

        if not uses_tls:
            out["issues"].insert(0, "No TLS: using HTTP instead of HTTPS")

        # login to inspect token & cookies
        r2 = requests.post(base_url.rstrip("/") + "/rest/user/login", json={"email":email, "password":password}, timeout=10)
        out["details"]["login_status"] = r2.status_code
        try:
            j = r2.json()
        except Exception:
            j = {}
        token = (j.get("authentication") or {}).get("token")
        out["details"]["login_response_sample"] = j if isinstance(j, dict) and len(str(j))<1000 else {"note":"login json truncated"}
        out["details"]["set_cookie_raw"] = r2.headers.get("set-cookie")
        out["details"]["cookies_parsed"] = _parse_set_cookie_headers(r2.headers)

        if token:
            header, payload = _decode_jwt_parts(token)
            out["details"]["jwt_header"] = header
            out["details"]["jwt_payload"] = payload
            now = int(time.time())
            if header.get("alg", "").lower() == "none":
                out["issues"].append("JWT alg=none (token forgery possible)")
            if "exp" not in payload:
                out["issues"].append("JWT missing expiration (exp) claim")
            else:
                out["details"]["jwt_expires_in"] = payload.get("exp") - now
        else:
            out["issues"].append("No authentication.token found in login response")

        out["details"]["verdict"] = "CRYPTO FAILURES DETECTED" if out["issues"] else "No obvious crypto failures detected"
        return out
    except Exception as e:
        out["error"] = str(e)
        return out

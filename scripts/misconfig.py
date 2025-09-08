# scripts/misconfig.py
import requests
from typing import Any, Dict, List

COMMON_PATHS = ["/robots.txt","/.git/HEAD","/.env","/ftp","/public","/uploads","/config.json","/swagger","/api-docs"]
SEC_HEADERS = ["content-security-policy","x-frame-options","x-content-type-options","referrer-policy","permissions-policy","strict-transport-security"]

def _probe_path(base_url: str, path: str):
    url = base_url.rstrip("/") + path
    try:
        r = requests.get(url, timeout=10, allow_redirects=True)
        snippet = r.text[:800] if r.text else ""
        return {"path": path, "status": r.status_code, "length": len(r.content or b""), "snippet": snippet}
    except Exception as e:
        return {"path": path, "error": str(e)}

def check(base_url: str) -> Dict[str,Any]:
    out = {"module":"misconfig", "base_url": base_url, "missing_headers": [], "discovered": [], "issues": []}
    try:
        r = requests.get(base_url, timeout=10)
        headers = {k.lower():v for k,v in r.headers.items()}
        out["headers"] = headers
        missing = [h for h in SEC_HEADERS if h not in headers]
        out["missing_headers"] = missing
        if missing:
            out["issues"].append("Missing security headers: " + ", ".join(missing))

        discovered = []
        for p in COMMON_PATHS:
            res = _probe_path(base_url, p)
            discovered.append(res)
            if res.get("status") == 200:
                out["issues"].append(f"Exposed path: {p}")
            if isinstance(res.get("snippet"), str) and ("index of /" in res.get("snippet").lower() or "<title>index of" in res.get("snippet").lower()):
                out["issues"].append(f"Directory listing suspected at {p}")
        out["discovered"] = discovered
        out["verdict"] = "SECURITY MISCONFIGURATIONS DETECTED" if out["issues"] else "No obvious misconfigurations detected"
        return out
    except Exception as e:
        out["error"] = str(e)
        return out

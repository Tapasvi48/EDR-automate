"""Outside lookups through a network that re-signs HTTPS (Zscaler and the like), without copying its root CA.

When the setting `outside_tls_insecure` is "1" (default; env EASM_OUTSIDE_TLS_INSECURE=0/1 overrides), every
`requests` call that does not choose `verify` itself skips certificate verification: RDAP / whois, RIPEstat,
Shodan InternetDB, crt.sh, the reputation feeds, the OSINT sources and the connector tests. A call that passes
`verify` explicitly (Nessus, the central console sync with its own CA) keeps its own choice.

What this gives up: a network in the middle could feed false lookup data, and a keyed source's API key travels over a
connection whose certificate nobody checked. Putting the proxy's root CA in easm/certs keeps verification on; switch
this off then. The scan target is never contacted through this: it covers lookups to outside services only.
"""
import os
import threading
import time

_STATE = {"at": 0.0, "on": True, "installed": False}
_LOCK = threading.Lock()


def enabled():
    env = os.environ.get("EASM_OUTSIDE_TLS_INSECURE")
    if env is not None and env.strip() != "":
        return env.strip() not in ("0", "false", "no", "off")
    if time.time() - _STATE["at"] > 30:
        try:
            from . import db
            _STATE["on"] = (db.get_settings().get("outside_tls_insecure") or "1") == "1"
        except Exception:  # noqa: BLE001 - no database yet (import time): keep the default
            pass
        _STATE["at"] = time.time()
    return _STATE["on"]


def install():
    """Patch requests once so calls without an explicit `verify` follow the setting."""
    with _LOCK:
        if _STATE["installed"]:
            return
        try:
            import requests
            import urllib3
        except ImportError:
            return
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
        orig = requests.sessions.Session.request

        def request(self, method, url, *a, **kw):
            if "verify" not in kw and enabled():
                kw["verify"] = False
            return orig(self, method, url, *a, **kw)

        requests.sessions.Session.request = request
        _STATE["installed"] = True

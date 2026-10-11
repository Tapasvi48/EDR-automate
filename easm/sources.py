"""EASM sources — passive internet databases, tool detection, and external scanner integrations.

Three jobs, all fail-soft (a missing tool / bad key / unreachable server returns an error string or [] and the scan
carries on):

1. **Passive internet databases** — nothing is ever sent to the target; only the IP or host name is sent to a public
   database, so results come back in milliseconds:
     Shodan InternetDB  https://internetdb.shodan.io/{ip}   keyless (default)
     Shodan API         api.shodan.io                        needs an API key
     Censys             search.censys.io API v2              needs API id/secret
     crt.sh             certificate transparency             keyless, host targets only
   Open ports / CVEs found here are seeded into the results *before* any packet hits the target.

2. **Tool detection** — which engines are installed (nmap, naabu, masscan, httpx, nuclei, amass, subfinder,
   theHarvester, recon-ng, Sn1per, testssl.sh, sslscan, nikto, WhatWeb) plus a short version banner. Shown on the
   Settings page as the integrations grid.

3. **Integrations**
   * Sn1per (github.com/1N3/Sn1per) — opt-in automated reconnaissance. Only the safe modes are allowed
     (passive / stealth / discovery / normal); autopilot/killer/DoS modes are never used.
   * Nessus — REST API (default https://<nessus>:8834). Works with **Nessus Community / Essentials** today and with
     **Professional / Expert** when a licence is added: same API, key or user auth, templates + policies, launch,
     poll, import. The feed/edition is reported so you can see which one you are on.
"""
import glob
import hashlib
import os
import re
import shutil
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

from . import db

# ------------------------------------------------------------------ tool catalogue
TOOLS = [
    {"key": "nmap", "label": "nmap", "bins": ["nmap"], "cat": "discovery", "what": "Port scan, service/version, safe scripts", "wired": "Active phase"},
    {"key": "naabu", "label": "naabu", "bins": ["naabu"], "cat": "discovery", "what": "Very fast port discovery (ProjectDiscovery)", "wired": "Fast phase"},
    {"key": "masscan", "label": "masscan", "bins": ["masscan"], "cat": "discovery", "what": "Large-range fast port scan (needs root)", "wired": "Fast phase"},
    {"key": "nuclei", "label": "nuclei", "bins": ["nuclei"], "cat": "active", "what": "Template web-vuln scan (non-intrusive only)", "wired": "Active phase"},
    {"key": "httpx", "label": "httpx", "bins": ["httpx"], "cat": "web", "what": "Web probe, tech and header fingerprinting", "must_match": "current version", "wired": "Web apps"},
    {"key": "amass", "label": "OWASP Amass", "bins": ["amass"], "cat": "recon", "what": "Passive subdomain enumeration (OWASP)", "wired": "Domain targets"},
    {"key": "subfinder", "label": "subfinder", "bins": ["subfinder"], "cat": "recon", "what": "Passive subdomain discovery", "wired": "Domain targets"},
    {"key": "theharvester", "label": "theHarvester", "bins": ["theHarvester", "theharvester"], "cat": "recon", "what": "OSINT harvest: mail, domains, hosts"},
    {"key": "recon-ng", "label": "recon-ng", "bins": ["recon-ng"], "cat": "recon", "what": "Recon framework"},
    {"key": "sn1per", "label": "Sn1per", "bins": ["sn1per"], "cat": "recon", "what": "Automated reconnaissance — github.com/1N3/Sn1per"},
    {"key": "testssl", "label": "testssl.sh", "bins": ["testssl.sh", "testssl"], "cat": "web", "what": "Deep TLS/cipher check", "wired": ""},
    {"key": "sslscan", "label": "sslscan", "bins": ["sslscan"], "cat": "web", "what": "Protocol and cipher audit, Heartbleed", "wired": "TLS grade"},
    {"key": "nikto", "label": "nikto", "bins": ["nikto"], "cat": "active", "what": "Web-server misconfiguration (thorough profile)", "wired": "Thorough profile"},
    {"key": "tlsx", "label": "tlsx", "bins": ["tlsx"], "cat": "web", "what": "Certificate and TLS-version grabber", "wired": "TLS grade"},
    {"key": "dnsx", "label": "dnsx", "bins": ["dnsx"], "cat": "recon", "what": "Fast DNS resolution", "must_match": "current version", "wired": "Domain targets"},
    {"key": "asnmap", "label": "asnmap", "bins": ["asnmap"], "cat": "recon", "what": "Map an ASN to its network ranges", "wired": ""},
    {"key": "katana", "label": "katana", "bins": ["katana"], "cat": "web", "what": "Web crawler and endpoint discovery", "wired": ""},
    {"key": "whatweb", "label": "WhatWeb", "bins": ["whatweb"], "cat": "web", "what": "Web technology fingerprinting"},
]
_TOOL_CACHE = {"at": 0, "data": None}
_TOOL_LOCK = threading.Lock()


_BIN_DIRS = ["/opt/homebrew/bin", "/usr/local/bin", os.path.expanduser("~/go/bin"), os.path.expanduser("~/.local/bin"), "/usr/bin"]


def _is_ver(l):
    """A line that states a version: 'Foo version 1.2', 'Current Version: v1.2.3', 'Nikto 2.6.1', or a bare 'v5.1.1'."""
    if not l or l[0] in "-[" or "usage" in l.lower():
        return False
    return bool(re.search(r"(?i)\bversion\b\W{0,3}v?\d+\.\d+", l) or re.fullmatch(r"v?\d+(\.\d+)+", l)
                or re.match(r"^[A-Za-z][\w.]{1,20}\s+v?\d+\.\d+(\.\d+)*\b", l))


def _version_banner(path):
    """The line of `<tool> -version` / `--version` that actually states a version (some tools print ASCII art or help first)."""
    token = ""
    for flag in ("-version", "--version", "-V", "-v", "-Version"):
        try:
            p = subprocess.run([path, flag], capture_output=True, text=True, timeout=8)
        except (OSError, subprocess.SubprocessError):
            return ""
        raw = re.sub(r"\x1b?\[[0-9;]*m", "", (p.stdout or "") + "\n" + (p.stderr or ""))
        lines = [re.sub(r"^\[?(INF|WRN|ERR)\]?\s*", "", l.strip().strip("* ")) for l in raw.splitlines() if l.strip()]
        hit = next((l for l in lines if _is_ver(l)), "")
        if hit:
            return hit[:90]
        m = re.search(r"\bv\d+\.\d+\.\d+\b", raw)  # banner art with the version tacked on (tlsx)
        token = token or (m.group(0) if m else "")
    return token


def _candidates(bins):
    seen, out = set(), []
    for b in bins:
        for d in _BIN_DIRS:  # Homebrew / Go first, so a same-named Python script earlier on PATH cannot shadow the real tool
            c = os.path.join(d, b)
            if c not in seen and os.path.isfile(c) and os.access(c, os.X_OK):
                seen.add(c)
                out.append(c)
        w = shutil.which(b)
        if w and w not in seen:
            seen.add(w)
            out.append(w)
    return out


def _resolve(t):
    """(path, version) of the first candidate that really is this tool, else ('', '')."""
    for path in _candidates(t["bins"]):
        ver = _version_banner(path)
        if t.get("must_match") and t["must_match"] not in ver.lower():
            continue  # e.g. the Python httpx CLI, not ProjectDiscovery's
        return path, ver
    return "", ""


def tool_status(force=False):
    """{key: {label, cat, what, wired, found, path, version}} for the integrations grid. Cached for 10 minutes."""
    with _TOOL_LOCK:
        if not force and _TOOL_CACHE["data"] and time.time() - _TOOL_CACHE["at"] < 600:
            return _TOOL_CACHE["data"]
        out = {}
        for t in TOOLS:
            path, ver = _resolve(t)
            out[t["key"]] = {"label": t["label"], "cat": t["cat"], "what": t["what"], "wired": t.get("wired", ""),
                             "found": bool(path), "path": path, "version": ver}
        _TOOL_CACHE.update(at=time.time(), data=out)
        return out


def tool_exe(key):
    """Absolute path of an installed engine, or None."""
    t = tool_status().get(key) or {}
    return t.get("path") or None


def have(tool):
    return shutil.which(tool) is not None


# ------------------------------------------------------------------ HTTP helpers (one keep-alive session per thread)
_tls = threading.local()


def _session():
    if getattr(_tls, "s", None) is None:
        import requests
        _tls.s = requests.Session()
        _tls.s.headers["User-Agent"] = "EASM-attack-surface"
    return _tls.s


def _get(url, timeout=12, headers=None, auth=None, retries=3):
    """GET JSON with small retries. Returns (data, error)."""
    last = ""
    for attempt in range(retries):
        try:
            r = _session().get(url, timeout=timeout, headers=headers or {}, auth=auth)
        except Exception as e:  # noqa: BLE001
            last = str(e)[:200]
            time.sleep(0.8 * (attempt + 1))
            continue
        if r.status_code == 404:
            return {}, None
        if r.status_code == 429:
            last = "rate limited"
            time.sleep(2 ** attempt)
            continue
        if r.status_code >= 400:
            return None, f"HTTP {r.status_code}: {r.text[:160]}"
        try:
            return r.json(), None
        except ValueError:
            return None, "non-JSON response"
    return None, last or "request failed"


# ------------------------------------------------------------------ passive internet databases
def internetdb(ip):
    """Shodan InternetDB — keyless. Returns ({ports, vulns, cpes, hostnames, tags}, err). {} means 'not seen'."""
    data, err = _get(f"https://internetdb.shodan.io/{ip}", retries=4)
    if err:
        return None, err
    return data or {}, None


def shodan_host(ip, key):
    """Shodan host API — needs a key. Returns a merged record (ports with product/version, CVEs, hostnames)."""
    data, err = _get(f"https://api.shodan.io/shodan/host/{ip}?key={key}", timeout=15, retries=2)
    if err or data is None:
        return None, err or "no data"
    ports, seen = [], set()
    for item in data.get("data") or []:
        p = item.get("port")
        if not p or (p, item.get("transport", "tcp")) in seen:
            continue
        seen.add((p, item.get("transport", "tcp")))
        ports.append({"port": int(p), "proto": item.get("transport") or "tcp",
                      "service": (item.get("_shodan") or {}).get("module", ""),
                      "product": item.get("product") or "", "version": item.get("version") or "", "source": "shodan"})
    for p in data.get("ports") or []:
        if (int(p), "tcp") not in seen:
            ports.append({"port": int(p), "proto": "tcp", "service": "", "product": "", "version": "", "source": "shodan"})
            seen.add((int(p), "tcp"))
    return {"ports": ports, "vulns": list(data.get("vulnerabilities") or []),
            "hostnames": list(data.get("hostnames") or [])[:1]}, None


def censys_host(ip, cid, secret):
    """Censys Search API v2 (host lookup) — needs API id/secret."""
    data, err = _get(f"https://search.censys.io/api/v2/hosts/{ip}", timeout=15, retries=2, auth=(cid, secret))
    if err or data is None:
        return None, err or "no data"
    res = data.get("result") or {}
    ports = []
    for svc in res.get("services") or []:
        p = svc.get("port")
        if not p:
            continue
        sw = svc.get("software") or []
        ports.append({"port": int(p), "proto": svc.get("transport_protocol") or "tcp",
                      "service": svc.get("service_name") or "",
                      "product": (sw[0].get("product") if sw and isinstance(sw[0], dict) else "") or "",
                      "version": "", "source": "censys"})
    return {"ports": ports, "vulns": [], "hostnames": [res.get("name")] if res.get("name") else []}, None


def crtsh_names(host, limit=5):
    """crt.sh certificate-transparency names for a domain (keyless). Returns sorted names."""
    data, err = _get(f"https://crt.sh/?q=%25.{host}&output=json", timeout=20, retries=2)
    if err or not isinstance(data, list):
        return []
    names = set()
    for row in data:
        for n in str(row.get("name_value") or "").splitlines():
            n = n.strip().lower().lstrip("*.")
            if n.endswith(host.lower()) and re.fullmatch(r"[a-z0-9.-]+\.[a-z]{2,}", n):
                names.add(n)
    return sorted(names)[:limit]


def _demo_passive(ip):
    """Deterministic sample answers for demo mode (offline, documentation ranges)."""
    h = int(hashlib.md5(ip.encode()).hexdigest(), 16)
    if h % 4 == 0:
        return {"ports": [], "vulns": [], "hostnames": [], "source": "passive"}
    pool = [22, 25, 53, 80, 443, 3389, 8080, 8443, 6379, 161]
    picks = sorted({pool[(h >> (k * 4)) % len(pool)] for k in range(1 + h % 4)})
    ports = [{"port": p, "proto": "tcp", "service": "", "product": "", "version": "", "source": "passive"} for p in picks]
    cves = ["CVE-2023-48795", "CVE-2021-44228", "CVE-2024-6387", "CVE-2019-0708"]
    vulns = [{"port": 0, "vuln_id": c, "name": c, "severity": "unknown", "cvss": 0, "source": "passive",
              "category": "Known CVE (passive intel)", "kev": 0, "epss": 0, "remediation": "",
              "info": {"found_by": "passive internet DB"}}
             for c in sorted({cves[(h >> (k * 3)) % len(cves)] for k in range((h >> 9) % 3)})]
    return {"ports": ports, "vulns": vulns, "hostnames": [], "source": "passive"}


def passive_lookup(ip, s, sources=None):
    """One passive lookup across the enabled internet databases. Returns a scanner-style record:
    {"ports": [...], "vulns": [...], "hostnames": [...], "errors": {...}}. Never touches the target."""
    if os.environ.get("EASM_DEMO"):
        return _demo_passive(ip)
    want = set(sources if sources is not None else
               [x.strip() for x in (s.get("passive_sources") or "internetdb").split(",") if x.strip()])
    out = {"ports": [], "vulns": [], "hostnames": [], "source": "passive", "errors": {}}
    seen_ports, seen_cves = set(), set()

    def add_ports(plist):
        for p in plist or []:
            key = (p.get("port"), p.get("proto", "tcp"))
            if p.get("port") and key not in seen_ports:
                seen_ports.add(key)
                p.setdefault("source", "passive")
                out["ports"].append(p)

    def add_cves(cves, port=0, via=""):
        for c in cves or []:
            c = str(c).upper()
            if not re.fullmatch(r"CVE-\d{4}-\d{4,7}", c) or c in seen_cves:
                continue
            seen_cves.add(c)
            out["vulns"].append({"port": port, "vuln_id": c, "name": c, "severity": "unknown", "cvss": 0,
                                 "source": via or "passive", "category": "Known CVE (passive intel)",
                                 "kev": 0, "epss": 0, "remediation": "",
                                 "info": {"found_by": "passive internet DB", "port": port}})

    if "internetdb" in want:
        data, err = internetdb(ip)
        if err:
            out["errors"]["internetdb"] = err
        elif data:
            add_ports([{"port": int(p), "proto": "tcp", "service": "", "product": "", "version": "", "source": "passive"}
                       for p in data.get("ports") or []])
            add_cves(data.get("vulns"), via="passive")
            out["hostnames"] = list(data.get("hostnames") or [])[:2]
    if "shodan" in want and s.get("shodan_key"):
        data, err = shodan_host(ip, s["shodan_key"])
        if err:
            out["errors"]["shodan"] = err
        elif data:
            add_ports(data.get("ports"))
            add_cves(data.get("vulns"), via="shodan")
            out["hostnames"] = out["hostnames"] or list(data.get("hostnames") or [])[:2]
    if "censys" in want and s.get("censys_id") and s.get("censys_secret"):
        data, err = censys_host(ip, s["censys_id"], s["censys_secret"])
        if err:
            out["errors"]["censys"] = err
        elif data:
            add_ports(data.get("ports"))
            out["hostnames"] = out["hostnames"] or list(data.get("hostnames") or [])[:2]
    return out


def passive_many(ips, s, sources=None, workers=5):
    """Yield (ip, record) for a batch of IPs as lookups finish (InternetDB rate-limits bursts, so keep workers low)."""
    ips = list(ips)
    if not ips:
        return
    with ThreadPoolExecutor(max_workers=min(workers, max(1, len(ips)))) as ex:
        futs = {ex.submit(passive_lookup, ip, s, sources): ip for ip in ips}
        for f in as_completed(futs):
            ip = futs[f]
            try:
                rec = f.result()
            except Exception as e:  # noqa: BLE001
                rec = {"ports": [], "vulns": [], "hostnames": [], "errors": {"passive": str(e)[:200]}}
            yield ip, rec


# ------------------------------------------------------------------ Nessus (Community / Professional REST API)
_COOKIE = {"url": "", "token": "", "at": 0}


def _raw(base, path, s, method="GET", body=None, headers=None, timeout=20):
    """One Nessus REST call. Returns (json, err)."""
    if not base:
        return None, "Nessus URL not set"
    import requests
    import urllib3
    verify = s.get("nessus_verify") == "1"
    if not verify:
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    hdrs = {"Accept": "application/json", "Content-Type": "application/json"}
    hdrs.update(headers or {})
    try:
        r = requests.request(method, base + path, headers=hdrs, json=body, timeout=timeout, verify=verify)
    except Exception as e:  # noqa: BLE001
        return None, str(e)[:200]
    if r.status_code == 401:
        return None, "unauthorized — check the access/secret key or user/password"
    if r.status_code == 403:
        return None, "forbidden — this licence may not allow that operation"
    if r.status_code >= 400:
        return None, f"HTTP {r.status_code}: {r.text[:180]}"
    if not r.text:
        return {}, None
    try:
        return r.json(), None
    except ValueError:
        return {"raw": r.text[:200]}, None


def _nessus_headers(s):
    """API-key auth (X-ApiKeys) or cookie login (POST /session). Returns (headers, err)."""
    if s.get("nessus_access_key") and s.get("nessus_secret_key"):
        return {"X-ApiKeys": f"accessKey={s['nessus_access_key']}, secretKey={s['nessus_secret_key']}"}, None
    if s.get("nessus_user"):
        url = (s.get("nessus_url") or "").rstrip("/")
        if _COOKIE["url"] == url and _COOKIE["token"] and time.time() - _COOKIE["at"] < 3600:
            return {"X-Cookie": f"token={_COOKIE['token']}"}, None
        data, err = _raw(url, "/session", s, body={"username": s["nessus_user"], "password": s.get("nessus_pass") or ""})
        if err:
            return None, err
        tok = (data or {}).get("token")
        if not tok:
            return None, "login returned no token"
        _COOKIE.update(url=url, token=tok, at=time.time())
        return {"X-Cookie": f"token={tok}"}, None
    return None, "no API keys or user name configured"


def _nessus_call(s, path, method="GET", body=None, timeout=20):
    base = (s.get("nessus_url") or "").rstrip("/")
    hdrs, err = _nessus_headers(s)
    if err:
        return None, err
    return _raw(base, path, s, method=method, body=body, headers=hdrs, timeout=timeout)


def nessus_status(s, timeout=8):
    """Connectivity + which licence/edition you are on. Never raises."""
    if s.get("nessus_enabled") != "1":
        return {"configured": bool(s.get("nessus_url")), "enabled": False, "ok": False, "error": "disabled in Settings"}
    base = (s.get("nessus_url") or "").rstrip("/")
    props, err = _nessus_call(s, "/server/properties", timeout=timeout)
    if err:
        return {"enabled": True, "ok": False, "error": err, "url": base}
    server = (props or {}).get("server") or {}
    st, _ = _nessus_call(s, "/server/status", timeout=timeout)
    status = ((st or {}).get("status") or "").lower()
    # feed / licence name is what distinguishes Community (Essentials) from Professional / Expert
    feed = ""
    fd, ferr = _nessus_call(s, "/feed", timeout=timeout)
    if not ferr and isinstance(fd, dict):
        f = fd.get("feed") or fd
        feed = str(f.get("name") or f.get("type") or "")
    edition = str(server.get("edition") or feed or "").strip()
    low = edition.lower()
    if "professional" in low or "expert" in low:
        lic = "professional"
    elif "essential" in low or "community" in low:
        lic = "community"
    elif edition:
        lic = "enterprise"
    else:
        lic = "unknown"
    pols, _ = _nessus_call(s, "/policies", timeout=timeout)
    tmpls, _ = _nessus_call(s, "/scan-templates", timeout=timeout)
    policies = [{"id": p.get("id"), "name": p.get("name"), "kind": "policy"} for p in (pols or {}).get("policies") or []]
    templates = [{"id": t.get("uuid") or t.get("id"), "name": t.get("name") or t.get("title") or "template",
                  "kind": "template"} for t in (tmpls or {}).get("templates") or []]
    return {"enabled": True, "ok": True, "url": base, "version": server.get("version") or "",
            "uuid": server.get("uuid") or "", "status": status or "unknown", "feed": feed or "",
            "licence": lic, "auth": "api-key" if s.get("nessus_access_key") else "login",
            "policies": policies, "templates": templates, "error": ""}


_SEV_BY_NUM = {0: "info", 1: "low", 2: "medium", 3: "high", 4: "critical"}
_SEV_BY_STR = {"info": "info", "low": "low", "medium": "medium", "high": "high", "critical": "critical"}


def _nessus_sev(v):
    if isinstance(v, str):
        return _SEV_BY_STR.get(v.lower(), "unknown")
    try:
        return _SEV_BY_NUM.get(int(v), "unknown")
    except (TypeError, ValueError):
        return "unknown"


def nessus_run(s, ips, phase=lambda m: None, timeout=1800):
    """Launch a Nessus scan for `ips` and import the results. Returns ({ip: {ports, vulns}}, err).
    Works on Community (template policies) and Professional (your own policies) — same REST flow."""
    ips = [i for i in ips if i][:2048]
    if not ips:
        return {}, "no IPs"
    st = nessus_status(s, timeout=10)
    if not st.get("ok"):
        return {}, st.get("error") or "Nessus unreachable"
    chosen = s.get("nessus_policy") or ""
    uuid, policy_id = "", None
    for p in st.get("templates") or []:
        if chosen and chosen in (str(p["id"]), p["name"]):
            uuid = str(p["id"])
    for p in st.get("policies") or []:
        if chosen and chosen in (str(p["id"]), p["name"]):
            policy_id, uuid = p["id"], str(p["id"])
    if not uuid:
        tmpl = next((t for t in st.get("templates") or [] if "basic" in str(t["name"]).lower()), None)
        uuid = str((tmpl or (st.get("templates") or [{"id": ""}])[0])["id"])
    settings = {"name": f"EASM {db.iso()[:19]} ({len(ips)} hosts)", "text_targets": ",".join(ips), "launch": "ON_DEMAND"}
    if policy_id:
        settings["policy_id"] = policy_id
    created, err = _nessus_call(s, "/scans", method="POST", body={"uuid": uuid, "settings": settings}, timeout=60)
    if err:
        return {}, f"create scan: {err}"
    scan_id = (created or {}).get("scan") or (created or {}).get("id")
    if not scan_id:
        return {}, "Nessus returned no scan id"
    _, err = _nessus_call(s, f"/scans/{scan_id}/launch", method="POST", body={}, timeout=30)
    if err:
        return {}, f"launch: {err}"
    deadline, last = time.time() + timeout, ""
    while time.time() < deadline:
        data, err = _nessus_call(s, f"/scans/{scan_id}", timeout=30)
        if err:
            return {}, f"poll: {err}"
        stt = (((data or {}).get("info") or {}).get("status") or "").lower()
        if stt != last:
            phase(f"nessus: {stt or 'working'}")
            last = stt
        if stt in ("completed", "imported", "canceled"):
            break
        time.sleep(6)
    else:
        return {}, "Nessus scan timed out"
    data, err = _nessus_call(s, f"/scans/{scan_id}", timeout=60)
    if err:
        return {}, f"results: {err}"
    out = {}
    for h in (data or {}).get("hosts") or []:
        ip = h.get("host") or ""
        rec = out.setdefault(ip, {"ports": set(), "vulns": []})
        for v in h.get("vulnerabilities") or []:
            try:
                port = int(v.get("port") or 0)
            except (TypeError, ValueError):
                port = 0
            if port:
                rec["ports"].add((port, (v.get("protocol") or "tcp").lower()))
            cves = v.get("cve") or []
            vid = (cves[0].upper() if cves else f"nessus-{v.get('plugin_id')}")
            try:
                cvss = float(v.get("cvss3") or v.get("cvss") or 0)
            except (TypeError, ValueError):
                cvss = 0
            rec["vulns"].append({"port": port, "vuln_id": vid, "name": v.get("plugin_name") or vid,
                                 "severity": _nessus_sev(v.get("severity")), "cvss": cvss, "source": "nessus",
                                 "category": v.get("plugin_family") or "Nessus", "kev": 0, "epss": 0,
                                 "remediation": "", "info": {"plugin_id": v.get("plugin_id"), "engine": "nessus",
                                                             "cves": cves[:5]}})
    return out, ""


# ------------------------------------------------------------------ Sn1per (github.com/1N3/Sn1per)
SAFE_SNIFFER_MODES = ("passive", "stealth", "discovery", "normal")  # never autopilot / killer / DoS


def sn1per_path(s):
    cand = (s.get("sn1per_path") or "sn1per").strip() or "sn1per"
    if os.path.isabs(cand) and os.path.isfile(cand):
        return cand
    return shutil.which(cand)


def sn1per_run(s, target, phase=lambda m: None, timeout=1500):
    """Run Sn1per in a safe mode against one target value. Returns ({ports, vulns}, err). Parsing is best-effort:
    Sn1per writes human-readable output, so we extract CVE ids and tcp ports from stdout and its report files."""
    path = sn1per_path(s)
    if not path:
        return {}, "Sn1per not found (set its path in Settings)"
    mode = s.get("sn1per_mode") or "stealth"
    if mode not in SAFE_SNIFFER_MODES:
        mode = "stealth"
    phase(f"sn1per {mode} on {target}")
    try:
        proc = subprocess.run([path, "-t", target, "-m", mode], capture_output=True, text=True, timeout=timeout)
        text = (proc.stdout or "") + "\n" + (proc.stderr or "")
    except subprocess.TimeoutExpired:
        return {}, "Sn1per timed out"
    except OSError as e:
        return {}, str(e)[:200]
    for f in glob.glob(os.path.expanduser(f"~/.sn1per/reports/{target}/*.txt")) + \
             glob.glob(f"/usr/share/sn1per/reports/{target}/*.txt"):
        try:
            with open(f, errors="ignore") as fh:
                text += "\n" + fh.read()[:400000]
        except OSError:
            pass
    cves = sorted({c.upper() for c in re.findall(r"CVE-\d{4}-\d{4,7}", text, re.I)})
    ports = sorted({int(p) for p in re.findall(r"\b(\d{1,5})/tcp\b", text)} |
                   {int(p) for p in re.findall(r"PORT\s+(\d{1,5})\b", text, re.I)})
    rec = {"ports": [{"port": p, "proto": "tcp", "service": "", "product": "", "version": "", "source": "sn1per"}
                     for p in ports if 0 < p < 65536],
           "vulns": [{"port": 0, "vuln_id": c, "name": c, "severity": "unknown", "cvss": 0, "source": "sn1per",
                      "category": "Known CVE (recon)", "kev": 0, "epss": 0, "remediation": "",
                      "info": {"found_by": "Sn1per"}} for c in cves],
           "hostnames": [], "source": "sn1per"}
    return rec, ""


# ------------------------------------------------------------------ asset context from the main console (read-only)
def console_open(path):
    """Open the main console DB read-only, or None. Also returns which context tables exist."""
    import sqlite3
    if not path or not os.path.exists(path):
        return None, set()
    try:
        c = sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=5)
        c.row_factory = sqlite3.Row
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        return c, names
    except sqlite3.Error:
        return None, set()


def _ctx_toggles(s):
    return {"inventory": s.get("ctx_inventory", "1") == "1", "matrix": s.get("ctx_matrix", "1") == "1",
            "detections": s.get("ctx_detections", "1") == "1"}


def context_summary(s=None, path=""):
    """Counts for the Settings page: what the console context currently pulls (inventory, matrix, detections, …)."""
    s = s or db.get_settings()
    p = path or s.get("console_db") or os.environ.get("EASM_CONSOLE_DB", "")
    c, tables = console_open(p)
    if c is None:
        return {"connected": False, "file": p, "tables": [], "counts": {}, "toggles": _ctx_toggles(s)}
    out = {"connected": True, "file": p, "tables": sorted(tables), "counts": {}, "toggles": _ctx_toggles(s)}
    queries = [
        ("assets", "asset_registry", "SELECT COUNT(*) n, SUM(COALESCE(exposed,0)) exposed, SUM(COALESCE(in_inventory,0)) in_inv FROM asset_registry"),
        ("detections", "detections", "SELECT COUNT(*) n FROM detections"),
        ("matrix_rules", "comm_rules", "SELECT COUNT(*) n, SUM(COALESCE(inbound_internet,0)) inbound FROM comm_rules"),
        ("spotlight", "spotlight_vulns", "SELECT COUNT(*) n FROM spotlight_vulns"),
        ("inventory_rows", "inventory_current", "SELECT COUNT(*) n FROM inventory_current"),
        ("hosts", "hosts", "SELECT COUNT(*) n FROM hosts"),
        ("passive_results", "passive_results", "SELECT COUNT(*) n FROM passive_results"),
    ]
    for key, table, sql in queries:
        if table in tables:
            try:
                out["counts"][key] = {k: v for k, v in dict(c.execute(sql).fetchone()).items()}
            except Exception:  # noqa: BLE001
                pass
    c.close()
    return out

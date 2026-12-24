"""Match open ports' service versions (nmap -sV product/version/CPE) to known CVEs in Python, so CVE findings show
even when nmap's own vulners NSE script cannot reach vulners.com.

Per distinct versioned CPE: Vulners' keyless software endpoint (the one vulners.nse uses), then NVD API 2.0.
All HTTP goes through sources._get (proxy, retries, certificate setting); results are cached for 7 days."""
import os
import re
import threading
import time
from collections.abc import Mapping
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import quote, unquote

from easm import sources

CACHE_NS = "cvematch"
CACHE_TTL = 7 * 86400
VULNERS_URL = "https://vulners.com/api/v3/burp/software/?software={sw}&version={ver}&type=cpe"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0?virtualMatchString={cpe}&resultsPerPage=200"
NVD_GAP_NOKEY = 6.0          # NVD allows ~5 requests / 30 s without a key

_tl = threading.local()


class _ThreadErrors(Mapping):
    """cpe -> short reason of the calling thread's latest match_ports call, read by the caller for scan notes.

    match_ports runs on many verify threads of a scan at once. A single module-wide dict was cleared by one host's
    call while another host's lookups wrote to it and its caller iterated it ("dictionary changed size during
    iteration"), which failed that host's verify and threw its nmap result away; errors also landed on the wrong
    host's notes. Each call now fills its own dict, published per thread."""

    def _d(self):
        return getattr(_tl, "errors", None) or {}

    def __getitem__(self, k):
        return self._d()[k]

    def __iter__(self):
        return iter(dict(self._d()))

    def __len__(self):
        return len(self._d())

    def __repr__(self):
        return repr(dict(self._d()))


last_errors = _ThreadErrors()
_nvd_lock = threading.Lock()
_nvd_last = [0.0]

# product (lowercase substring of nmap's product) -> vendor:product, for ports where nmap gave no CPE
_KNOWN = [
    ("openssh", "openbsd:openssh"), ("apache httpd", "apache:http_server"), ("nginx", "nginx:nginx"),
    ("microsoft iis", "microsoft:internet_information_services"), ("vsftpd", "beasts:vsftpd"),
    ("proftpd", "proftpd:proftpd"), ("exim", "exim:exim"), ("postfix", "postfix:postfix"),
    ("mysql", "oracle:mysql"), ("postgresql", "postgresql:postgresql"), ("redis", "redis:redis"),
]
_VER_RE = re.compile(r"\d[\w.\-]*")


def _clean_version(v):
    """'6.6.1p1 Ubuntu 2ubuntu2.13' -> '6.6.1p1'."""
    m = _VER_RE.search(str(v or ""))
    return m.group(0).lower() if m else ""


def _fields(cpe):
    """CPE (2.2 or 2.3) -> [part, vendor, product, version, ...] lowercased, 2.2 %-escapes decoded."""
    c = str(cpe or "").strip().lower()
    if c.startswith("cpe:2.3:"):
        return [f.replace("\\", "") for f in re.split(r"(?<!\\):", c[8:])]
    if c.startswith("cpe:/"):
        return [unquote(f) for f in c[5:].split(":")]
    return []


def cpe_version(cpe):
    f = _fields(cpe)
    v = f[3] if len(f) > 3 else ""
    return "" if v in ("", "*", "-") else v


def to_cpe23(cpe):
    """cpe:/a:vendor:product:version[:...] -> cpe:2.3:a:vendor:product:version:*:*:*:*:*:*:* (simple escaping)."""
    f = _fields(cpe)[:11]
    if not f:
        return ""
    def esc(x):
        if x in ("", "*"):
            return "*"
        if x == "-":
            return "-"
        return "".join(ch if ch.isalnum() or ch in "._-" else "\\" + ch for ch in x)
    f = [esc(x) for x in f] + ["*"] * (11 - len(f))
    return "cpe:2.3:" + ":".join(f)


def to_cpe22(cpe):
    f = [x for x in _fields(cpe)[:7]]
    while f and f[-1] in ("", "*", "-"):
        f.pop()
    return "cpe:/" + ":".join(quote(x, safe="._-~") for x in f) if f else ""


def cpes_of(port):
    """Versioned CPE strings for a port: nmap's own, else built from product+version for common products."""
    raw = port.get("cpe") or []
    raw = [raw] if isinstance(raw, str) else list(raw)
    ver = _clean_version(port.get("version"))
    out = [c for c in raw if c and cpe_version(c)]
    if not out and ver:
        # nmap gave an application CPE without a version: append the -sV version
        out = [to_cpe22(c) + ":" + ver for c in raw if _fields(c)[:1] == ["a"] and len(_fields(c)) >= 3]
    if not out and ver:
        prod = str(port.get("product") or "").lower()
        for key, vp in _KNOWN:
            if key in prod:
                out = [f"cpe:/a:{vp}:{ver}"]
                break
    return list(dict.fromkeys(out))


def _score(x):
    try:
        return float(x.get("score") if isinstance(x, dict) else x)
    except (TypeError, ValueError):
        return None


def _vulners(cpe):
    url = VULNERS_URL.format(sw=quote(to_cpe22(cpe), safe=""), ver=quote(cpe_version(cpe), safe=""))
    data, err = sources._get(url, timeout=15, retries=2)
    if err or not isinstance(data, dict) or str(data.get("result", "")).upper() != "OK":
        return None, err or "vulners: no result"
    cves = []
    for hit in (data.get("data") or {}).get("search") or []:
        src = hit.get("_source") or {}
        if str(src.get("type", "")).lower() == "cve" and str(src.get("id", "")).upper().startswith("CVE-"):
            cves.append([src["id"].upper(), _score(src.get("cvss"))])
    return {"by": "vulners", "cves": cves}, None


def _nvd(cpe, s, deadline):
    key = str(s.get("nvd_api_key") or "").strip()
    headers = {"apiKey": key} if key else None
    url = NVD_URL.format(cpe=quote(to_cpe23(cpe), safe=":*"))
    from easm import outside
    why = outside.blocked(outside.host_of(url))
    if why:   # NVD is backing off after a failed connection: no request, and no 6 s spacing spent on it
        return None, why
    if key:
        data, err = sources._get(url, timeout=15, headers=headers, retries=2)
    else:
        with _nvd_lock:   # serialized and spaced without a key
            why = outside.blocked(outside.host_of(url))
            if why:       # it failed for the caller this one queued behind
                return None, why
            wait = _nvd_last[0] + NVD_GAP_NOKEY - time.monotonic()
            if time.monotonic() + max(wait, 0) > deadline:
                return None, "time budget"
            if wait > 0:
                time.sleep(wait)
            data, err = sources._get(url, timeout=15, headers=headers, retries=2)
            if not outside.blocked(outside.host_of(url)):
                _nvd_last[0] = time.monotonic()   # only a request NVD actually received counts against its rate
    if err or not isinstance(data, dict):
        return None, err or "nvd: bad response"
    cves = []
    for v in data.get("vulnerabilities") or []:
        cve = v.get("cve") or {}
        best = None
        for m in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            for e in (cve.get("metrics") or {}).get(m) or []:
                sc = _score((e.get("cvssData") or {}).get("baseScore"))
                best = sc if best is None or (sc is not None and sc > best) else best
            if best is not None:
                break
        if cve.get("id"):
            cves.append([cve["id"].upper(), best])
    return {"by": "nvd", "cves": cves}, None


def _lookup(cpe, s, deadline, errors=None):
    """(data, err) for one CPE: vulners first, NVD as fallback. Errors are not cached by cached_call."""
    errors = {} if errors is None else errors
    if time.monotonic() > deadline:   # stop starting new lookups once the budget is spent
        errors[cpe] = "time budget"
        return None, "time budget"
    def load():
        data, err = _vulners(cpe)
        if data is not None:
            return data, None
        data, err2 = _nvd(cpe, s, deadline)
        return (data, None) if data is not None else (None, f"vulners: {err}; nvd: {err2}"[:200])
    res = sources.cached_call(CACHE_NS, to_cpe23(cpe), CACHE_TTL, load)
    data, err = (list(res) + [None, None])[:2] if isinstance(res, (list, tuple)) else (None, "cache: bad value")
    if err:
        errors[cpe] = str(err)[:200]
    return data, err


def _severity(c):
    if c is None:
        return "unknown"
    return "critical" if c >= 9 else "high" if c >= 7 else "medium" if c >= 4 else "low" if c > 0 else "unknown"


def match_ports(ports, s, max_cpes=40, errors=None, status=None):
    """CVE findings, one per (port, CVE), for every port whose service version maps to a CPE. `errors` (a dict)
    receives {cpe: reason} for this call's failed lookups: the module's `last_errors` is shared by every thread, and
    the scan verifies up to verify_workers hosts at once, so one host's call used to clear or report another's."""
    s = s or {}
    errors = {} if errors is None else errors   # this call's own (see _ThreadErrors); lookups write to it from threads
    _tl.errors = errors
    min_cvss = float(s.get("vulners_min_cvss") or 4)
    cap = int(s.get("cve_match_max_per_port") or 25)
    deadline = time.monotonic() + float(s.get("cve_match_budget") or 120)
    per_port = [(p, cpes_of(p)) for p in ports or []]
    distinct = list(dict.fromkeys(c for _, cs in per_port for c in cs))[:max_cpes]
    results = {}
    if distinct:
        with ThreadPoolExecutor(max_workers=min(4, len(distinct))) as ex:
            futs = {c: ex.submit(_lookup, c, s, deadline, errors) for c in distinct}
            for c, f in futs.items():
                try:
                    results[c] = f.result()[0]
                except Exception as e:  # noqa: BLE001
                    errors[c] = f"error: {e}"[:200]
    if status is not None:
        # vulners answered none of this host's versions (NVD stood in, or both failed): nmap's vulners NSE script, which
        # asks the same service, found nothing either — so its silence on this host proves nothing
        by = [d.get("by") for d in results.values() if isinstance(d, dict)]
        status["vulners_failed"] = bool(distinct) and "vulners" not in by
    found = {}   # port -> {cve: finding}
    for p, cs in per_port:
        for c in cs:
            data = results.get(c)
            if not isinstance(data, dict):
                continue
            prod = p.get("product") or " ".join(_fields(c)[1:3]).replace("_", " ")
            ver = str(p.get("version") or "").strip() or cpe_version(c)
            bucket = found.setdefault(p.get("port"), {})
            for cve, cvss in data.get("cves") or []:
                if cvss is not None and cvss < min_cvss:
                    continue
                old = bucket.get(cve)
                if old and (old["cvss"] or 0) >= (cvss or 0):
                    continue
                bucket[cve] = {
                    "port": p.get("port"), "vuln_id": cve, "name": f"{prod} {ver}: {cve}",
                    "severity": _severity(cvss), "cvss": cvss, "source": "cve-match",
                    "category": "Known CVE (version match)", "kev": 0, "epss": 0,
                    "remediation": f"Upgrade {prod} past {ver} (vendor fix for {cve}).",
                    "info": {"cpe": to_cpe23(c), "matched_by": data.get("by"), "version_match": True},
                }
    out = []
    for bucket in found.values():
        out += sorted(bucket.values(), key=lambda f: (-(f["cvss"] if f["cvss"] is not None else -1), f["vuln_id"]))[:cap]
    _kev_epss(out, s, errors)
    return out


def _kev_epss(found, s, errors=None):
    """CISA KEV flag and FIRST EPSS on every matched CVE (they used to be stored as kev 0 / epss 0, so a known
    exploited CVE ranked like any other). A KEV CVE is at least high. Skipped offline and when switched off."""
    if not found or str(s.get("cve_match_kev_epss", "1")) != "1" \
            or os.environ.get("EASM_OFFLINE", "0").strip().lower() in ("1", "true", "yes"):
        return
    try:
        enr = sources.kev_epss([f["vuln_id"] for f in found], s)
    except Exception as e:  # noqa: BLE001 - enrichment is a bonus; the finding stands without it
        (errors if errors is not None else {})["kev/epss"] = f"kev/epss: {e}"[:200]
        return
    for f in found:
        e = enr.get(f["vuln_id"]) or {}
        f["kev"] = 1 if e.get("kev") else 0
        f["epss"] = float(e.get("epss") or 0)
        if f["kev"]:
            f["info"]["kev"] = True
            if f["severity"] in ("low", "medium", "unknown"):
                f["severity"] = "high"   # exploited in the wild: whatever the base score says

"""Remediation Hub, the vulnerability funnel, remediation plans and the console's read-side risk configuration.

GET  /api/easm/remed/hub                     KPIs, emergent threats and the solutions list (filters, sort, paging, csv)
GET  /api/easm/remed/solutions/{sid}          one solution: summary, steps, findings, impacted assets with proof (paged, csv)
GET  /api/easm/remed/summary                  Vulnerabilities header: overall score, counts, funnel, tab counts
GET  /api/easm/remed/unified                  deduplicated findings (one per address + finding id); prioritized=1 for the
                                              prioritized ones; filters, sort, paging
GET  /api/easm/remed/plans                    remediation plans with progress and risk reduction
GET  /api/easm/remed/plans/{id}               one plan with its items
POST /api/easm/remed/plans                    create a plan (admin): name, owner, due_at, note, items / vuln_ids / solution
POST /api/easm/remed/plans/{id}               change a plan (admin): fields, add / remove items
DELETE /api/easm/remed/plans/{id}             delete a plan (admin)
GET  /api/easm/remed/config                   risk-score weights and thresholds, with a worked example and a preview
GET  /api/easm/remed/config/preview           what the counts would be with other weights (nothing is saved)
POST /api/easm/remed/config                   save weights (admin); {"reset": true} restores the defaults

A *solution* is one remediation action that fixes many findings at once. Findings and the exposures the console
derives from its inventory (ui_risks.build) are grouped by:
  * the product an "Upgrade X to Y" fix names (several CVEs on OpenSSH become one "Upgrade OpenSSH to 9.8p1"),
    or, for a CVE without fix text, the product the scan saw on the affected ports;
  * the exposure type: a finding about an exposed service (Redis without authentication, SNMP public, Telnet) joins
    the "Close Redis to the internet" exposure; certificate and header findings join their exposure checks;
  * otherwise the remediation text itself.
Owner and status of a solution are kept in the existing remediation table (key "sol-<sid>") through the existing
POST /api/easm/remediation/{sig}.

Risk score (read side only; the scanner's own priority column is not touched):
    impact      = CVSS / 10 (no CVSS: from the severity)
    likelihood  = EPSS
    threat      = w_impact x impact + (1 - w_impact) x likelihood, raised to the KEV floor for a KEV-listed CVE
    context     = the exposure multiplier when the finding sits on a remote-access / database / file-sharing service
                  (the risky-service catalogue in ui_risks), else 1; capped at x1.5
    score       = min(1, threat x context); prioritized when score >= the prioritization threshold.
Plans and solutions get a priority level from how far their risk reduction lies from the mean (standard deviations)."""
import csv
import hashlib
import io
import json
import math
import re
import statistics
import threading
import time
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Body, HTTPException, Request
from fastapi.responses import Response

from . import db, ui_active, ui_risks

router = APIRouter()

SEV_RANK = ui_risks.SEV_RANK
SEV_ORDER = ui_risks.SEV_ORDER
SEV_CVSS = {"critical": 9.5, "high": 7.5, "medium": 5.0, "low": 3.0, "info": 0.0}
_ACTIVE = "status IN ('open','in-progress')"
_NOT_TELCO = "vuln_id NOT LIKE 'telco-exposure-%'"
CFG_KEY = "remed_risk_config"
CFG_DEFAULTS = {"w_impact": 60, "kev_on": True, "kev_floor": 90, "exposure": 120, "threshold": 60,
                "sd_critical": 1.5, "sd_high": 0.5, "sd_medium": -0.5}
CFG_BOUNDS = {"w_impact": (0, 100), "kev_floor": (0, 100), "exposure": (100, 150), "threshold": (0, 100),
              "sd_critical": (-3.0, 3.0), "sd_high": (-3.0, 3.0), "sd_medium": (-3.0, 3.0)}
PLAN_STATUS = ("open", "in-progress", "done")
_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_SOURCE_LABEL = {"nmap-vulners": "Nmap vulners", "nmap": "Nmap", "nuclei": "Nuclei", "zap": "OWASP ZAP", "whatweb": "WhatWeb",
                 "sslscan": "sslscan", "testssl": "testssl.sh", "openvas": "OpenVAS", "nessus": "Nessus", "nikto": "Nikto",
                 "masscan": "masscan", "bbot": "BBOT", "import": "Import", "manual": "Manual", "httpx": "httpx",
                 "tlsx": "tlsx", "cvematch": "CVE match", "banner": "Banner match"}


# ------------------------------------------------------------------ configuration
def _num(v, default, lo, hi, kind=float):
    try:
        x = kind(float(str(v).strip()))
    except (TypeError, ValueError):
        return default
    if isinstance(x, float) and (math.isnan(x) or math.isinf(x)):
        return default
    return max(lo, min(hi, x))


def _bool(v, default):
    if isinstance(v, bool):
        return v
    s = str(v if v is not None else "").strip().lower()
    if s in ("1", "true", "yes", "on"):
        return True
    if s in ("0", "false", "no", "off"):
        return False
    return default


def clean_config(raw):
    """Bounded, typed config from any dict (unknown keys dropped, bad values fall back to the defaults)."""
    raw = raw if isinstance(raw, dict) else {}
    out = {}
    for k, d in CFG_DEFAULTS.items():
        if k == "kev_on":
            out[k] = _bool(raw.get(k), d)
        elif k.startswith("sd_"):
            lo, hi = CFG_BOUNDS[k]
            out[k] = round(_num(raw.get(k), d, lo, hi, float), 2)
        else:
            lo, hi = CFG_BOUNDS[k]
            out[k] = int(_num(raw.get(k), d, lo, hi, float))
    return out


def get_config():
    try:
        raw = json.loads(db.get_settings().get(CFG_KEY) or "{}")
    except (TypeError, ValueError):
        raw = {}
    return clean_config(raw)


def thresholds_ordered(cfg):
    return cfg["sd_critical"] >= cfg["sd_high"] >= cfg["sd_medium"]


def score(cvss, epss, kev, severity, exposed, cfg):
    """(score 0..1, parts) for one finding; parts explain the number on the configuration page."""
    sev = ui_risks._sev(severity)
    c = cvss if isinstance(cvss, (int, float)) and cvss > 0 else SEV_CVSS[sev]
    impact = max(0.0, min(1.0, float(c) / 10.0))
    like = max(0.0, min(1.0, float(epss or 0)))
    wi = cfg["w_impact"] / 100.0
    threat = wi * impact + (1 - wi) * like
    kev_raised = False
    if cfg["kev_on"] and kev and threat < cfg["kev_floor"] / 100.0:
        threat, kev_raised = cfg["kev_floor"] / 100.0, True
    ctx = min(1.5, cfg["exposure"] / 100.0) if exposed else 1.0
    s = max(0.0, min(1.0, threat * ctx))
    return s, {"impact": round(impact, 3), "likelihood": round(like, 3), "threat": round(threat, 3), "kev_raised": kev_raised,
               "context": round(ctx, 2), "score": round(s, 3), "prioritized": s >= cfg["threshold"] / 100.0}


def sd_level(value, mean, sd, cfg):
    if sd <= 0:
        return "medium" if value > 0 else "low"
    z = (value - mean) / sd
    if z >= cfg["sd_critical"]:
        return "critical"
    if z >= cfg["sd_high"]:
        return "high"
    if z >= cfg["sd_medium"]:
        return "medium"
    return "low"


def _levels(values, cfg):
    vals = [v for v in values if v > 0]
    if len(vals) < 2:
        return lambda v: "medium" if v > 0 else "low"
    mean, sd = statistics.fmean(vals), statistics.pstdev(vals)
    return lambda v: sd_level(v, mean, sd, cfg)


# ------------------------------------------------------------------ solution grouping
_SVC_WORDS = {s[0]: tuple({s[0]} | {n for n in s[4] if len(n) > 3}) for s in ui_risks.SERVICES}
_SVC_WORDS["rdp"] = ("rdp", "remote desktop", "ms-wbt")
_SVC_WORDS["smb"] = ("smb", "netbios", "microsoft-ds")
_UPGRADE_RE = re.compile(r"^\s*(?:upgrade|update|patch)\s+(?:the\s+)?(.+?)\s+(?:to|on)\s+(?:version\s+|release\s+)?"
                         r"v?(\d[\w.\-~+]*?)(?=[\s,;/)]|\.\s|\.?$)", re.I)
_PRODUCT_ALIASES = {"apache httpd": "Apache httpd", "openssh": "OpenSSH", "openssl": "OpenSSL", "log4j": "Log4j",
                    "nginx": "nginx", "the web server / reverse proxy": "Web server / reverse proxy"}
EXPOSURE_TITLES = {
    "cert:expired": "Renew expired TLS certificates", "cert:expiring": "Renew TLS certificates that expire within 30 days",
    "cert:self_signed": "Replace self-signed certificates with trusted ones",
    "cert:weak_signature": "Reissue certificates signed with SHA-1 or MD5",
    "cert:weak_key": "Reissue certificates with 2048-bit or stronger keys",
    "tls:weak_protocol": "Disable SSLv3, TLS 1.0 and TLS 1.1", "tls:grade_f": "Fix TLS configurations graded F",
    "web:headers": "Add the missing HTTP security headers", "web:panel": "Restrict internet-facing login and admin panels",
    "web:cleartext_login": "Serve login pages over HTTPS only", "web:cleartext": "Redirect cleartext HTTP to HTTPS",
    "web:default_page": "Replace default web server pages", "web:dir_listing": "Disable directory listings",
    "dns:takeover": "Remove dangling DNS records (confirmed takeover)",
    "dns:takeover_potential": "Verify or remove CNAMEs to takeover-prone services",
}
TYPE_LABEL = {"network": "Network", "web": "Web"}


def _norm_product(p):
    p = re.sub(r"\s+", " ", str(p or "").strip()).strip(" .")
    return p


def upgrade_target(text):
    """(product key, product display, version) from an 'Upgrade X to Y' fix, else None."""
    m = _UPGRADE_RE.match(str(text or ""))
    if not m:
        return None
    prod = _norm_product(m.group(1))
    prod = re.sub(r"\s+(?:in|on)\s+the\s+.*$", "", prod, flags=re.I)   # "Log4j ... in the Jetty application"
    if not prod or len(prod) > 48:
        return None
    disp = _PRODUCT_ALIASES.get(prod.lower(), prod)
    return disp.lower(), disp, m.group(2).rstrip(".")


def _vkey(v):
    return [int(x) if x.isdigit() else x for x in re.split(r"[.\-~+_p]", str(v or "")) if x != ""]


def max_version(vs):
    best = None
    for v in vs:
        if not v:
            continue
        try:
            if best is None or _vkey(v) > _vkey(best):
                best = v
        except TypeError:
            best = best or v
    return best


def finding_service(vid, name):
    """Risky-service slug a non-CVE finding is about (REDIS-NOAUTH -> redis), else ''."""
    v, n = str(vid or "").lower(), str(name or "").lower()
    if v.startswith("cve-"):
        return ""
    for slug, words in _SVC_WORDS.items():
        for w in words:
            if re.search(r"(?<![a-z])" + re.escape(w) + r"(?![a-z])", v.replace("-", " ").replace("_", " ")) or \
                    re.search(r"(?<![a-z])" + re.escape(w) + r"(?![a-z])", n):
                return slug
    return ""


def finding_solution_key(vid, name, category, remediation, generic, product=""):
    """Solution key of one finding type (see the module docstring)."""
    v = str(vid or "").upper()
    if not v.startswith("CVE-"):
        slug = finding_service(vid, name)
        if slug:
            return "svc:" + slug
        if category == "certificate":
            if "EXPIR" in v:
                return "cert:expired"
            if "SELF" in v:
                return "cert:self_signed"
        if category == "web" and ("HEADER" in v or "MISSING" in v or "header" in str(name).lower()):
            return "web:headers"
    if remediation and not generic:
        up = upgrade_target(remediation)
        if up:
            return "up:" + up[0]
        return "fix:" + hashlib.sha1(re.sub(r"\W+", " ", remediation.lower()).strip().encode()).hexdigest()[:12]
    if v.startswith("CVE-") and product:
        return "up:" + _norm_product(product).lower()
    return "f:" + str(vid)


def exposure_solution_key(key):
    return "web:headers" if key.startswith("web:hdr:") else key


def _first_clause(text, n=96):
    t = re.split(r";\s|\.\s", str(text or "").strip(), maxsplit=1)[0].strip().rstrip(".")
    if len(t) > 70:
        t = re.sub(r"\s*\([^)]*\)", "", t).strip()
    if len(t) > 80:
        t = re.split(r",\s+or\s+|;\s+|,\s+and\s+", t, maxsplit=1)[0].strip()
    return t if len(t) <= n else t[: n - 1].rstrip() + "…"


def _svc_label(slug):
    name = ui_risks.SVC_BY_SLUG[slug][1]
    return re.sub(r"\s+(?:exposed|reachable from the internet)$", "", name)


def solution_title(skey, members, versions, product_disp):
    if skey.startswith("svc:") and skey[4:] in ui_risks.SVC_BY_SLUG:
        return f"Close {_svc_label(skey[4:])} to the internet"
    if skey.startswith("up:"):
        v = max_version(versions)
        return f"Upgrade {product_disp} to {v} or later" if v else f"Upgrade {product_disp} to a patched release"
    if skey in EXPOSURE_TITLES:
        return EXPOSURE_TITLES[skey]
    m = members[0]
    if skey.startswith("fix:"):
        return _first_clause(m["remediation"])
    return f"Remediate {m['name']}"


def solution_type(members, item_ports):
    """web when every member is a web / DNS check or a finding a web engine reported on a web port, else network."""
    web_ports = {80, 443, 8080, 8443, 8000, 8008, 8888, 3000, 5000, 9443}
    webby = 0
    for m in members:
        if m["category"] in ("web", "dns") or m.get("_web_engine"):
            webby += 1
    if webby == len(members):
        return "web"
    if item_ports and all(p in web_ports for p in item_ports) and all(m["category"] in ("web", "vulnerability", "misconfiguration") for m in members):
        return "web"
    return "network"


# ------------------------------------------------------------------ snapshot (all items, cached briefly)
_CACHE = {}
_LOCK = threading.Lock()
_TTL = 20.0


def _fingerprint(c):
    parts = [db.DB_PATH]
    for sql in ("SELECT COUNT(*), MAX(last_seen), TOTAL(id * (status='open')), TOTAL(id * (status='in-progress')) FROM vulns",
                "SELECT COUNT(*), MAX(last_seen), TOTAL(state='open') FROM ports",
                "SELECT COUNT(*), MAX(last_seen) FROM web",
                "SELECT COUNT(*), MAX(last_seen), GROUP_CONCAT(state) FROM takeovers",
                "SELECT COUNT(*), MAX(updated_at) FROM remediation",
                "SELECT COUNT(*), MAX(started_at), MAX(finished_at) FROM scans"):
        try:
            parts.append(tuple(c.execute(sql).fetchone()))
        except Exception:   # noqa: BLE001 - a missing optional table only weakens the cache key
            parts.append(None)
    parts.append(db.get_settings().get(CFG_KEY))
    parts.append(ui_active.current())   # the hub lists the request's findings mode (easm/ui_active.py)
    return hashlib.sha1(repr(parts).encode()).hexdigest()


def snapshot(force=False):
    c = db.get_conn()
    fp = _fingerprint(c)
    with _LOCK:
        hit = _CACHE.get("snap:" + ui_active.current())
        if not force and hit and hit[0] == fp and time.monotonic() - hit[1] < _TTL:
            return hit[2]
    snap = _build(c)
    with _LOCK:
        _CACHE["snap:" + ui_active.current()] = (fp, time.monotonic(), snap)
    return snap


def _risky_endpoints(c):
    case, kprm = ui_risks._svc_case()
    out = {}
    for r in c.execute(f"SELECT k, ip, port, service, product, version, first_seen, last_seen FROM (SELECT {case} k, p.* FROM ports p "
                       f"WHERE p.state='open') WHERE k IS NOT NULL", kprm):
        out[(r["ip"], r["port"])] = dict(r)
    return out


def _uni_having():
    """A unified finding (one per address + finding id) is active when any of its rows is (easm/ui_active.py); the
    request's mode keeps the active ones, the passive ones (no active row) or all of them."""
    m = ui_active.current()
    if m == "all":
        return ""
    return f"HAVING MAX(CASE WHEN {ui_active.active_sql('v')} THEN 1 ELSE 0 END)={1 if m == 'active' else 0}"


def uni_modes():
    """{active, passive, all} unified (address + finding id) unresolved findings, whatever the request's mode."""
    r = db.one(f"""SELECT COUNT(*) total, SUM(a) active FROM (
                       SELECT MAX(CASE WHEN {ui_active.active_sql('v')} THEN 1 ELSE 0 END) a FROM vulns v
                       WHERE {_ACTIVE.replace('status', 'v.status')} AND COALESCE(v.vuln_id,'')<>'' AND v.{_NOT_TELCO}
                       GROUP BY v.ip, v.vuln_id)""") or {}
    tot, act = int(r.get("total") or 0), int(r.get("active") or 0)
    return {"active": act, "passive": tot - act, "all": tot}


def _build(c):
    cfg = get_config()
    now = datetime.now(timezone.utc)
    thr = ui_risks._thresholds(c)
    thr_ip = ui_risks._thr_ip(c, thr)
    risks, _since, _t = ui_risks.build()
    rmeta = {x["key"]: x for x in risks}
    risky = _risky_endpoints(c)
    products = {(r[0], r[1]): (r[2] or "", r[3] or "") for r in c.execute(
        "SELECT ip, port, product, version FROM ports WHERE COALESCE(product,'')<>''")}

    # ---- unified findings: one per (ip, vuln_id)
    uni = []
    for r in c.execute(f"""SELECT v.ip, v.vuln_id, MAX(v.name) name,
               MAX(CASE LOWER(v.severity) WHEN 'critical' THEN 5 WHEN 'high' THEN 4 WHEN 'medium' THEN 3 WHEN 'low' THEN 2 ELSE 1 END) sev,
               MAX(v.cvss) cvss, MAX(v.epss) epss, MAX(COALESCE(v.kev,0)) kev, GROUP_CONCAT(DISTINCT v.source) sources,
               GROUP_CONCAT(DISTINCT v.port) ports, COUNT(*) n, MIN(v.first_seen) first_seen, MAX(v.last_seen) last_seen,
               MAX(v.status='in-progress') prog, MAX(NULLIF(TRIM(v.remediation),'')) remediation, MAX(v.confidence) confidence,
               MAX(v.confidence_why) why, MAX(v.info) info, MIN(v.id) id, h.hostname, h.target_id
        FROM vulns v LEFT JOIN hosts h ON h.ip=v.ip
        WHERE {_ACTIVE.replace('status', 'v.status')} AND COALESCE(v.vuln_id,'')<>'' AND v.{_NOT_TELCO}
        GROUP BY v.ip, v.vuln_id {_uni_having()}"""):
        ports = sorted({int(p) for p in str(r["ports"] or "").split(",") if p.strip().lstrip("-").isdigit()})
        sev = SEV_ORDER[5 - (r["sev"] or 1)]
        exp = next((risky[(r["ip"], p)] for p in ports if (r["ip"], p) in risky), None)
        s, _parts = score(r["cvss"], r["epss"], r["kev"], sev, bool(exp), cfg)
        srcs = sorted({t.strip().lower() for t in re.split(r"[+,]", str(r["sources"] or "")) if t.strip()})
        prod = ""
        for p in ports:
            if (r["ip"], p) in products:
                prod = " ".join(x for x in products[(r["ip"], p)] if x)
                break
        uni.append({"ip": r["ip"], "hostname": r["hostname"] or "", "target_id": r["target_id"], "vuln_id": r["vuln_id"],
                    "name": r["name"] or r["vuln_id"], "severity": sev, "cvss": r["cvss"], "epss": r["epss"], "kev": int(r["kev"] or 0),
                    "sources": srcs, "fmode": ui_active.classify("+".join(srcs)), "ports": ports, "rows": r["n"], "first_seen": r["first_seen"], "last_seen": r["last_seen"],
                    "status": "in-progress" if r["prog"] else "open", "score": s, "prioritized": s >= cfg["threshold"] / 100.0,
                    "exposed": (ui_risks.SVC_BY_SLUG[exp["k"]][1] if exp else ""), "product": prod,
                    "proof": r["why"] or r["info"] or "", "confidence": r["confidence"] or "", "id": r["id"],
                    "new": bool(thr_ip.get(r["ip"]) and (r["first_seen"] or "") >= thr_ip.get(r["ip"]))})

    # ---- raw rows per source engine (the funnel's left side)
    raw_by_source = {}
    raw_rows = 0
    for src, n in c.execute(f"SELECT COALESCE(source,''), COUNT(*) FROM vulns WHERE {_ACTIVE} AND COALESCE(vuln_id,'')<>'' AND {_NOT_TELCO} AND {ui_active.pred()} GROUP BY 1"):
        raw_rows += n
        toks = [t.strip().lower() for t in re.split(r"[+,]", src) if t.strip()] or ["unknown"]
        for t in toks:
            raw_by_source[t] = raw_by_source.get(t, 0) + n

    # ---- solution items
    items = []   # {skey, key, ip, host, port, score, first_seen, proof, detail}
    meta_sol = {}   # skey -> {"versions": set, "product": str}
    by_vid = {}
    for u in uni:
        by_vid.setdefault(u["vuln_id"], []).append(u)
    for vid, us in by_vid.items():
        m = rmeta.get("f:" + vid)
        if not m:
            continue
        prod_counts = {}
        for u in us:
            if u["product"]:
                pn = re.sub(r"\s+[\d][\w.\-~+]*$", "", u["product"]).strip()
                prod_counts[pn] = prod_counts.get(pn, 0) + 1
        prod = max(prod_counts, key=prod_counts.get) if prod_counts else ""
        m["_web_engine"] = all(s in ("zap", "whatweb", "nikto", "httpx", "nuclei") for u in us for s in u["sources"]) and \
            m["category"] in ("web", "misconfiguration")
        sk = finding_solution_key(vid, m["name"], m["category"], m["remediation"], m["remediation_generic"], prod)
        ms = meta_sol.setdefault(sk, {"versions": set(), "product": prod, "members": []})
        if sk.startswith("up:"):
            up = upgrade_target(m["remediation"]) if not m["remediation_generic"] else None
            if up:
                ms["product"] = up[1]
                ms["versions"].add(up[2])
            elif not ms["product"]:
                ms["product"] = prod
        ms["members"].append(m["key"])
        for u in us:
            for p in (u["ports"] or [None]):
                items.append({"skey": sk, "key": m["key"], "ip": u["ip"], "host": u["hostname"], "port": p, "score": u["score"],
                              "first_seen": u["first_seen"], "last_seen": u["last_seen"], "vuln_id": vid, "kev": u["kev"],
                              "proof": u["proof"] or (f"Reported by {', '.join(u['sources'])}" if u["sources"] else ""),
                              "detail": u["product"], "target_id": u["target_id"]})
    # exposures from the inventory
    for (ip, port), r in risky.items():
        key = "svc:" + r["k"]
        m = rmeta.get(key)
        if not m:
            continue
        s, _p = score(None, 0, 0, m["severity"], True, cfg)
        meta_sol.setdefault(key, {"versions": set(), "product": "", "members": []})
        items.append({"skey": key, "key": key, "ip": ip, "host": "", "port": port, "score": s, "first_seen": r["first_seen"],
                      "last_seen": r["last_seen"], "vuln_id": "", "kev": 0,
                      "proof": f"{r['service'] or 'service'} answers on {port}/tcp" + (f" ({r['product']} {r['version'] or ''})".rstrip() if r["product"] else ""),
                      "detail": " ".join(x for x in (r["product"] or "", r["version"] or "") if x), "target_id": None})
    for k, ct, _n in ui_risks._cert_items(None, thr_ip):
        m = rmeta.get(k)
        if not m:
            continue
        s, _p = score(None, 0, 0, m["severity"], False, cfg)
        detail = f"{ct['cn']} · {ct['issuer']}"
        if ct["days"] is not None and k in ("cert:expired", "cert:expiring"):
            detail += f" · {'expired ' + str(-ct['days']) + ' d ago' if ct['days'] < 0 else str(ct['days']) + ' d left'}"
        elif k == "tls:weak_protocol":
            detail += " · " + ", ".join(ct["weak_protocols"])
        items.append({"skey": k, "key": k, "ip": ct["ip"], "host": ct.get("hostname") or "", "port": ct["port"], "score": s,
                      "first_seen": ct.get("first"), "last_seen": ct.get("last"), "vuln_id": "", "kev": 0, "proof": detail,
                      "detail": detail, "target_id": None})
    for r in ui_risks._web_rows(None):
        for k in ui_risks._web_keys(r):
            m = rmeta.get(k)
            if not m:
                continue
            s, _p = score(None, 0, 0, m["severity"], False, cfg)
            sk = exposure_solution_key(k)
            items.append({"skey": sk, "key": k, "ip": r["ip"], "host": "", "port": r["port"], "score": s,
                          "first_seen": r.get("first_seen"), "last_seen": r.get("last_seen"), "vuln_id": "", "kev": 0,
                          "proof": f"{r.get('url') or ''} → HTTP {r.get('status') or '?'}" + (f" · {m['name']}" if k.startswith("web:hdr:") else ""),
                          "detail": r.get("server") or "", "target_id": None})
    for r in ui_risks._takeover_rows(None):
        if r["state"] not in ("open", "acknowledged"):
            continue
        k = ui_risks._takeover_key(r)
        m = rmeta.get(k)
        if not m:
            continue
        s, _p = score(None, 0, 0, m["severity"], False, cfg)
        items.append({"skey": k, "key": k, "ip": "", "host": r["host"], "port": None, "score": s, "first_seen": r.get("first_seen"),
                      "last_seen": r.get("last_seen"), "vuln_id": "", "kev": 0, "proof": f"CNAME {r['cname']} · {r['service']}",
                      "detail": r["service"] or "", "target_id": r.get("target_id")})

    # host names / seeds for the item rows
    hn = {r[0]: (r[1] or "", r[2]) for r in c.execute("SELECT ip, hostname, target_id FROM hosts")}
    for it in items:
        if it["ip"] and it["ip"] in hn:
            it["host"] = it["host"] or hn[it["ip"]][0]
            it["target_id"] = it["target_id"] if it["target_id"] is not None else hn[it["ip"]][1]

    # ---- aggregate solutions
    stored = {r["sig"]: r for r in db.rows("SELECT sig, owner, status, due_at, note FROM remediation WHERE sig LIKE 'sol-%'")}
    sols = {}
    for it in items:
        s = sols.get(it["skey"])
        if s is None:
            s = sols[it["skey"]] = {"skey": it["skey"], "_members": set(), "_assets": set(), "_svc": set(), "_ports": set(),
                                    "_cves": set(), "_items": [], "risk": 0.0, "first_seen": None, "last_seen": None, "_new": set()}
        s["_members"].add(it["key"])
        s["_assets"].add(it["ip"] or it["host"])
        if it["port"] is not None:
            s["_svc"].add((it["ip"], it["port"]))
            s["_ports"].add(it["port"])
        if it["vuln_id"].upper().startswith("CVE-"):
            s["_cves"].add(it["vuln_id"].upper())
        s["_items"].append(it)
        if it["first_seen"] and (s["first_seen"] is None or it["first_seen"] < s["first_seen"]):
            s["first_seen"] = it["first_seen"]
        if it["last_seen"] and (s["last_seen"] is None or it["last_seen"] > s["last_seen"]):
            s["last_seen"] = it["last_seen"]
        st = thr_ip.get(it["ip"])
        if st and (it["first_seen"] or "") >= st:
            s["_new"].add((it["ip"] or it["host"], it["port"], it["key"]))
    out = []
    for sk, s in sols.items():
        members = [rmeta[k] for k in sorted(s["_members"], key=lambda k: (-SEV_RANK[rmeta[k]["severity"]], k))]
        # one finding counted once per address (several ports of one host are one unified finding)
        uniq = {(it["ip"] or it["host"], it["key"]): it["score"] for it in s["_items"]}
        risk = sum(uniq.values()) * 10
        ms = meta_sol.get(sk, {"versions": set(), "product": ""})
        title = solution_title(sk, members, ms["versions"], ms.get("product") or "")
        sid = hashlib.sha1(sk.encode()).hexdigest()[:12]
        hub = stored.get("sol-" + sid) or {}
        sev = members[0]["severity"]
        epss = [m["epss"] for m in members if m.get("epss") is not None]
        cvss = [m["cvss"] for m in members if m.get("cvss") is not None]
        steps = []
        for m in members:
            f = (m.get("remediation") or "").strip()
            if f and f not in steps:
                steps.append(f)
        out.append({"sid": sid, "skey": sk, "title": title, "type": solution_type(members, s["_ports"]),
                    "severity": sev, "risk": int(round(risk)), "assets": len(s["_assets"]), "services": len(s["_svc"]),
                    "cves": len(s["_cves"]), "cve_ids": sorted(s["_cves"]), "findings": len(uniq),
                    "members": [m["key"] for m in members], "kev": sum(1 for m in members if m.get("kev")),
                    "epss": max(epss) if epss else None, "cvss": max(cvss) if cvss else None,
                    "new": len(s["_new"]), "first_seen": s["first_seen"], "last_seen": s["last_seen"],
                    "owner": hub.get("owner") or "", "status": hub.get("status") or "open", "due_at": hub.get("due_at") or "",
                    "note": hub.get("note") or "", "steps": steps, "_items": s["_items"]})
    lvl = _levels([o["risk"] for o in out], cfg)
    for o in out:
        o["priority"] = lvl(o["risk"])
    out.sort(key=lambda o: (-o["risk"], -o["assets"], o["title"].lower()))
    return {"cfg": cfg, "uni": uni, "raw_by_source": raw_by_source, "raw_rows": raw_rows, "solutions": out,
            "sol_by_sid": {o["sid"]: o for o in out}, "rmeta": rmeta, "thr_ip": thr_ip, "since": max(thr.values()) if thr else None,
            "built_at": now}


# ------------------------------------------------------------------ helpers
def _int(v, default, lo, hi):
    return ui_risks._int(v, default, lo, hi)


def _lst(v):
    return [x.strip().lower() for x in str(v or "").split("|") if x.strip()]


def _pub_solution(o):
    return {k: v for k, v in o.items() if not k.startswith("_") and k not in ("steps",)}


def _csv(name, cols, rows):
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow([label for _k, label in cols])
    for r in rows:
        w.writerow([ui_risks._cell(r.get(k)) for k, _l in cols])
    return Response("\ufeff" + buf.getvalue(), media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="{name}"'})


def _parse(ts):
    try:
        return datetime.strptime(str(ts)[:19].replace(" ", "T"), "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)
    except (TypeError, ValueError):
        return None


def _trend(snap):
    """Risk added (items first seen in the last 30 days) against risk removed (findings fixed in the last 30 days)."""
    cfg = snap["cfg"]
    cut = (datetime.now(timezone.utc) - timedelta(days=30)).strftime("%Y-%m-%dT%H:%M:%SZ")
    added = 0.0
    seen = set()
    for o in snap["solutions"]:
        for it in o["_items"]:
            k = (it["ip"] or it["host"], it["key"])
            if k in seen:
                continue
            seen.add(k)
            if (it["first_seen"] or "") >= cut:
                added += it["score"] * 10
    removed = 0.0
    for r in db.rows(f"""SELECT ip, vuln_id, MAX(severity) severity, MAX(cvss) cvss, MAX(epss) epss, MAX(COALESCE(kev,0)) kev
                         FROM vulns WHERE status='fixed' AND last_seen>=? AND {_NOT_TELCO} AND {ui_active.pred()} GROUP BY ip, vuln_id""", (cut,)):
        removed += score(r["cvss"], r["epss"], r["kev"], r["severity"], False, cfg)[0] * 10
    total = sum(o["risk"] for o in snap["solutions"])
    base = max(1.0, total - added + removed)
    return {"added": int(round(added)), "removed": int(round(removed)), "pct": round((added - removed) / base * 100, 1)}


def _emergent(snap, limit=2):
    """Open KEV or critical findings first seen in their seed's latest finished scan."""
    acc = {}
    for u in snap["uni"]:
        if not u["new"] or not (u["kev"] or u["severity"] == "critical"):
            continue
        a = acc.setdefault(u["vuln_id"], {"vuln_id": u["vuln_id"], "name": u["name"], "kev": 0, "severity": u["severity"],
                                          "assets": set(), "first_seen": u["first_seen"], "epss": u["epss"], "cvss": u["cvss"]})
        a["kev"] = max(a["kev"], u["kev"])
        a["assets"].add(u["ip"])
        if (u["first_seen"] or "") > (a["first_seen"] or ""):
            a["first_seen"] = u["first_seen"]
    sid_of = {}
    for o in snap["solutions"]:
        for k in o["members"]:
            sid_of.setdefault(k, o["sid"])
    out = []
    for a in sorted(acc.values(), key=lambda a: (-a["kev"], -len(a["assets"]), a["vuln_id"])):
        m = snap["rmeta"].get("f:" + a["vuln_id"], {})
        out.append({**a, "assets": len(a["assets"]), "sid": sid_of.get("f:" + a["vuln_id"], ""),
                    "description": m.get("description") or "", "remediation": m.get("remediation") or ""})
    return out[:limit], len(out)


def _kpis(snap):
    sols = snap["solutions"]
    net = [o for o in sols if o["type"] == "network"]
    web = [o for o in sols if o["type"] == "web"]

    def agg(lst):
        assets, svc = set(), set()
        for o in lst:
            for it in o["_items"]:
                assets.add(it["ip"] or it["host"])
                if it["port"] is not None:
                    svc.add((it["ip"], it["port"]))
        return {"risk": sum(o["risk"] for o in lst), "solutions": len(lst), "assets": len(assets), "services": len(svc)}
    allk = agg(sols)
    return {"total": {**allk, "trend": _trend(snap)}, "network": agg(net), "web": agg(web)}


# ------------------------------------------------------------------ Remediation Hub
_SOL_SORT = {"risk": lambda o: (o["risk"], o["assets"]), "assets": lambda o: (o["assets"], o["risk"]),
             "services": lambda o: (o["services"], o["risk"]), "cves": lambda o: (o["cves"], o["risk"]),
             "findings": lambda o: (o["findings"], o["risk"]), "title": lambda o: o["title"].lower(),
             "severity": lambda o: (SEV_RANK[o["severity"]], o["risk"]), "new": lambda o: (o["new"], o["risk"])}
_SOL_CSV = [("title", "Solution"), ("type", "Type"), ("severity", "Severity"), ("priority", "Priority"), ("risk", "Risk score"),
            ("assets", "Assets"), ("services", "Services"), ("cves", "CVEs"), ("findings", "Findings"), ("kev", "KEV findings"),
            ("cve_ids", "CVE ids"), ("owner", "Owner"), ("status", "Status"), ("due_at", "Due"), ("first_seen", "First seen")]


def filter_solutions(sols, p):
    t = str(p.get("type") or "").lower()
    if t in ("network", "web"):
        sols = [o for o in sols if o["type"] == t]
    sev = _lst(p.get("severity"))
    if sev:
        sols = [o for o in sols if o["severity"] in sev]
    pri = _lst(p.get("priority"))
    if pri:
        sols = [o for o in sols if o["priority"] in pri]
    if str(p.get("kev") or "") in ("1", "true"):
        sols = [o for o in sols if o["kev"]]
    if str(p.get("new") or "") in ("1", "true"):
        sols = [o for o in sols if o["new"]]
    st = _lst(p.get("status"))
    if st:
        sols = [o for o in sols if o["status"] in st]
    own = str(p.get("owner") or "").strip()
    if own:
        sols = [o for o in sols if (o["owner"] or "—") == own]
    q = str(p.get("q") or "").strip().lower()
    if q:
        sols = [o for o in sols if all(w in " ".join([o["title"], " ".join(o["cve_ids"]), " ".join(o["members"]), o["owner"]]).lower()
                                       for w in q.split())]
    return sols


@router.get("/api/easm/remed/hub")
def hub(request: Request):
    """Remediation Hub. Filters: type (network|web), severity, priority, kev=1, new=1, status, owner, q. Sort: risk
    [default] | assets | services | cves | findings | title | severity | new, dir. page / size (<= 500); format=csv."""
    t0 = time.perf_counter()
    p = dict(request.query_params)
    snap = snapshot()
    rows = filter_solutions(snap["solutions"], p)
    sort = p.get("sort") if p.get("sort") in _SOL_SORT else "risk"
    d = "asc" if p.get("dir") == "asc" or (sort == "title" and p.get("dir") != "desc") else "desc"
    rows = sorted(rows, key=_SOL_SORT[sort], reverse=(d == "desc"))
    if p.get("format") == "csv":
        return _csv("remediation-solutions.csv", _SOL_CSV, rows)
    size = _int(p.get("size"), 50, 1, 500)
    pages = max(1, -(-len(rows) // size))
    page = _int(p.get("page"), 1, 1, pages)
    emergent, n_emergent = _emergent(snap)
    sols = snap["solutions"]
    return {"rows": [_pub_solution(o) for o in rows[(page - 1) * size: page * size]], "total": len(rows), "all": len(sols),
            "page": page, "size": size, "sort": sort, "dir": d, "kpis": _kpis(snap), "emergent": emergent,
            "emergent_total": n_emergent, "since": snap["since"], "modes": uni_modes(), "mode": ui_active.current(),
            "owners": sorted({o["owner"] for o in sols if o["owner"]}),
            "types": {"network": sum(1 for o in sols if o["type"] == "network"), "web": sum(1 for o in sols if o["type"] == "web")},
            "took_ms": round((time.perf_counter() - t0) * 1000, 1)}


_ASSET_CSV = [("asset", "Asset"), ("hostname", "Host name"), ("port", "Port"), ("target", "Seed"), ("findings", "Findings"),
              ("detail", "Product / detail"), ("proof", "Proof"), ("score", "Risk"), ("first_seen", "First seen"), ("last_seen", "Last seen")]


def _solution_assets(o, snap, p):
    labels = {r["id"]: r["label"] for r in db.rows("SELECT id, label FROM targets")}
    acc = {}
    for it in o["_items"]:
        k = (it["ip"] or it["host"], it["port"])
        a = acc.get(k)
        if a is None:
            a = acc[k] = {"asset": it["ip"] or it["host"], "ip": it["ip"], "hostname": it["host"], "port": it["port"],
                          "target_id": it["target_id"], "target": labels.get(it["target_id"], ""), "_keys": [], "proof": [],
                          "detail": it["detail"] or "", "score": 0.0, "first_seen": it["first_seen"], "last_seen": it["last_seen"],
                          "kev": 0}
        name = snap["rmeta"].get(it["key"], {}).get("vuln_id") or snap["rmeta"].get(it["key"], {}).get("name") or it["key"]
        if name not in a["_keys"]:
            a["_keys"].append(name)
        if it["proof"] and it["proof"] not in a["proof"]:
            a["proof"].append(it["proof"])
        a["score"] = max(a["score"], it["score"])
        a["kev"] = max(a["kev"], it["kev"])
        if it["first_seen"] and (not a["first_seen"] or it["first_seen"] < a["first_seen"]):
            a["first_seen"] = it["first_seen"]
        if it["last_seen"] and (not a["last_seen"] or it["last_seen"] > a["last_seen"]):
            a["last_seen"] = it["last_seen"]
    rows = []
    for a in acc.values():
        keys = a.pop("_keys")
        a["findings"] = keys
        a["proof"] = " · ".join(a["proof"][:3])
        a["score"] = int(round(a["score"] * 100))
        rows.append(a)
    q = str(p.get("q") or "").strip().lower()
    if q:
        rows = [r for r in rows if q in " ".join(str(r.get(k) or "") for k in ("asset", "hostname", "port", "target", "detail", "proof")).lower()
                or any(q in str(f).lower() for f in r["findings"])]
    sort = p.get("sort") or "score"
    desc = p.get("dir") != "asc"
    if sort == "asset":
        rows.sort(key=lambda r: (ui_risks._ip_key(r["ip"] or r["asset"]), r["port"] or 0), reverse=not desc if p.get("dir") else False)
    elif sort in ("port", "first_seen", "last_seen", "target"):
        rows.sort(key=lambda r: (r.get(sort) is None, r.get(sort) or ""), reverse=desc)
    else:
        rows.sort(key=lambda r: (-r["score"], ui_risks._ip_key(r["ip"] or r["asset"]), r["port"] or 0))
    return rows


@router.get("/api/easm/remed/solutions/{sid}")
def solution(sid: str, request: Request):
    """One solution: summary and steps, its finding types, and its impacted assets with the proof the scan recorded.
    Assets: q, sort (score [default] | asset | port | first_seen | last_seen | target), dir, page, size (<= 500);
    format=csv downloads every impacted asset."""
    p = dict(request.query_params)
    snap = snapshot()
    o = snap["sol_by_sid"].get(sid)
    if not o:
        raise HTTPException(404, "No such solution")
    assets = _solution_assets(o, snap, p)
    if p.get("format") == "csv":
        safe = re.sub(r"[^A-Za-z0-9._-]+", "_", o["title"])[:60]
        return _csv(f"solution_{safe}_assets.csv", _ASSET_CSV, assets)
    size = _int(p.get("size"), 25, 1, 500)
    pages = max(1, -(-len(assets) // size))
    page = _int(p.get("page"), 1, 1, pages)
    members = []
    for k in o["members"]:
        m = snap["rmeta"].get(k, {})
        members.append({"key": k, "name": m.get("name") or k, "vuln_id": m.get("vuln_id") or "", "severity": m.get("severity"),
                        "category": m.get("category"), "category_label": m.get("category_label"), "kind": m.get("kind"),
                        "cvss": m.get("cvss"), "epss": m.get("epss"), "kev": m.get("kev") or 0, "affected": m.get("affected") or 0,
                        "endpoints": m.get("endpoints") or 0, "new": m.get("new") or 0, "description": m.get("description") or "",
                        "remediation": m.get("remediation") or "", "sla_due": m.get("sla_due"), "overdue": m.get("overdue")})
    kinds = {m["kind"] for m in members}
    n_cve = o["cves"]
    n_other = sum(1 for m in members if not str(m["vuln_id"]).upper().startswith("CVE-"))
    parts = [f"{o['title']} to resolve " + ", ".join(x for x in (
        f"{n_cve} CVE{'s' if n_cve != 1 else ''}" if n_cve else "",
        f"{n_other} {'other ' if n_cve else ''}finding type{'s' if n_other != 1 else ''}" if n_other else "") if x) +
        f" on {o['assets']} asset{'s' if o['assets'] != 1 else ''} ({o['services']} service{'s' if o['services'] != 1 else ''})."]
    if o["kev"]:
        parts.append(f"{o['kev']} of them {'is' if o['kev'] == 1 else 'are'} on the CISA Known Exploited Vulnerabilities list.")
    if o["cvss"] is not None or o["epss"] is not None:
        bits = []
        if o["cvss"]:
            bits.append(f"highest CVSS {o['cvss']:.1f}")
        if o["epss"]:
            bits.append(f"highest EPSS {o['epss'] * 100:.1f}%")
        if bits:
            t = " and ".join(bits)
            parts.append(t[:1].upper() + t[1:] + ".")
    if o["new"]:
        parts.append(f"{o['new']} affected endpoint{'s were' if o['new'] != 1 else ' was'} first seen in the latest scan.")
    if "exposure" in kinds and "finding" not in kinds:
        parts.append("Derived from the inventory (open ports, certificates, web services, DNS); it clears when the next scan no longer sees it.")
    overdue = [m for m in members if m.get("overdue")]
    sla = min((m["sla_due"] for m in members if m.get("sla_due")), default=None)
    pub = _pub_solution(o)
    return {**pub, "summary": " ".join(parts), "steps": o["steps"], "why": [m["description"] for m in members if m["description"]][:3],
            "members_detail": members, "sla_due": sla, "overdue": bool(overdue),
            "assets_page": {"rows": assets[(page - 1) * size: page * size], "total": len(assets), "page": page, "size": size}}


# ------------------------------------------------------------------ Vulnerabilities: summary, funnel, unified lists
def _plans_index():
    idx = {}
    for r in db.rows("SELECT i.ip, i.vuln_id, p.id, p.name FROM remed_plan_items i JOIN remed_plans p ON p.id=i.plan_id WHERE p.status<>'done'"):
        idx.setdefault((r["ip"], r["vuln_id"]), (r["id"], r["name"]))
    return idx


def overall_score(uni):
    if not uni:
        return 0.0
    s = sorted(u["score"] for u in uni)
    p90 = s[min(len(s) - 1, int(len(s) * 0.9))]
    return round((0.5 * p90 + 0.5 * statistics.fmean(s)) * 10, 1)


@router.get("/api/easm/remed/summary")
def summary(request: Request):
    """Header of the Vulnerabilities page: overall risk score (0-10: half the 90th-percentile score, half the mean),
    unresolved (unified) findings, critical ones (prioritized / without a plan), active plans, the funnel
    total → per source engine → unified → prioritized → remediation plans, and the tab counts."""
    t0 = time.perf_counter()
    snap = snapshot()
    uni = snap["uni"]
    plans = _plans_index()
    pri = [u for u in uni if u["prioritized"]]
    crit = [u for u in uni if u["severity"] == "critical"]
    active_plans = db.one("SELECT COUNT(*) n FROM remed_plans WHERE status<>'done'")["n"]
    planned = sum(1 for u in pri if (u["ip"], u["vuln_id"]) in plans)
    sources = sorted(({"source": k, "label": _SOURCE_LABEL.get(k, k), "count": v} for k, v in snap["raw_by_source"].items()),
                     key=lambda x: -x["count"])
    return {"overall_score": overall_score(uni), "unresolved": len(uni),
            "critical": {"total": len(crit), "prioritized": sum(1 for u in crit if u["prioritized"]),
                         "without_plan": sum(1 for u in crit if u["prioritized"] and (u["ip"], u["vuln_id"]) not in plans)},
            "active_plans": active_plans, "kev": sum(1 for u in uni if u["kev"]),
            "funnel": {"sources": sources, "total": sum(s["count"] for s in sources), "rows": snap["raw_rows"], "unified": len(uni),
                       "prioritized": len(pri), "plans": active_plans, "planned": planned},
            "tabs": {"vulnerabilities": snap["raw_rows"], "unified": len(uni), "prioritized": len(pri), "plans": active_plans},
            "threshold": snap["cfg"]["threshold"], "config": snap["cfg"],
            "modes": uni_modes(), "row_modes": ui_active.counts("status IN ('open','in-progress')"), "mode": ui_active.current(),
            "took_ms": round((time.perf_counter() - t0) * 1000, 1)}


_UNI_SORT = {"score": lambda u: (u["score"], u["kev"], u["epss"] or 0, u["cvss"] or 0), "cvss": lambda u: (u["cvss"] or -1, u["score"]),
             "epss": lambda u: (u["epss"] or -1, u["score"]), "severity": lambda u: (SEV_RANK[u["severity"]], u["score"]),
             "asset": lambda u: ui_risks._ip_key(u["ip"]), "cve": lambda u: u["vuln_id"], "name": lambda u: u["name"].lower(),
             "first_seen": lambda u: u["first_seen"] or "", "kev": lambda u: (u["kev"], u["score"])}


def _uni_out(u, plans, now):
    pl = plans.get((u["ip"], u["vuln_id"]))
    fs = _parse(u["first_seen"])
    return {"ip": u["ip"], "hostname": u["hostname"], "vuln_id": u["vuln_id"], "name": u["name"], "severity": u["severity"],
            "cvss": u["cvss"], "epss": u["epss"], "kev": u["kev"], "sources": u["sources"], "ports": u["ports"], "rows": u["rows"],
            "score": int(round(u["score"] * 100)), "prioritized": u["prioritized"], "exposed": u["exposed"], "status": u["status"],
            "first_seen": u["first_seen"], "last_seen": u["last_seen"], "age_days": (now - fs).days if fs else None,
            "plan_id": pl[0] if pl else None, "plan": pl[1] if pl else "", "id": u["id"], "new": u["new"], "fmode": u.get("fmode")}


@router.get("/api/easm/remed/unified")
def unified(request: Request):
    """Deduplicated findings. prioritized=1 keeps the prioritized ones; filters severity, kev=1, source (engine),
    plan (none | any | <id>), q; sort score [default] | cvss | epss | severity | asset | cve | name | first_seen | kev, dir;
    page, size (<= 500)."""
    t0 = time.perf_counter()
    p = dict(request.query_params)
    snap = snapshot()
    plans = _plans_index()
    rows = snap["uni"]
    if str(p.get("prioritized") or "") in ("1", "true"):
        rows = [u for u in rows if u["prioritized"]]
    sev = _lst(p.get("severity"))
    if sev:
        rows = [u for u in rows if u["severity"] in sev]
    if str(p.get("kev") or "") in ("1", "true"):
        rows = [u for u in rows if u["kev"]]
    src = _lst(p.get("source"))
    if src:
        rows = [u for u in rows if set(u["sources"]) & set(src)]
    pl = str(p.get("plan") or "").strip().lower()
    if pl == "none":
        rows = [u for u in rows if (u["ip"], u["vuln_id"]) not in plans]
    elif pl == "any":
        rows = [u for u in rows if (u["ip"], u["vuln_id"]) in plans]
    elif pl.isdigit():
        rows = [u for u in rows if plans.get((u["ip"], u["vuln_id"]), (None,))[0] == int(pl)]
    q = str(p.get("q") or "").strip().lower()
    if q:
        rows = [u for u in rows if all(w in " ".join([u["ip"], u["hostname"], u["vuln_id"], u["name"], u["exposed"],
                                                     " ".join(str(x) for x in u["ports"])]).lower() for w in q.split())]
    sort = p.get("sort") if p.get("sort") in _UNI_SORT else "score"
    d = "asc" if p.get("dir") == "asc" else "desc"
    rows = sorted(rows, key=_UNI_SORT[sort], reverse=(d == "desc"))
    size = _int(p.get("size"), 50, 1, 500)
    pages = max(1, -(-len(rows) // size))
    page = _int(p.get("page"), 1, 1, pages)
    now = datetime.now(timezone.utc)
    if str(p.get("keys") or "") == "1":   # every matching (ip, vuln_id) for "add all to a plan"
        return {"items": [{"ip": u["ip"], "vuln_id": u["vuln_id"]} for u in rows[:20000]], "total": len(rows)}
    srcs = sorted({s for u in snap["uni"] for s in u["sources"]})
    return {"rows": [_uni_out(u, plans, now) for u in rows[(page - 1) * size: page * size]], "total": len(rows), "page": page,
            "size": size, "sort": sort, "dir": d, "sources": [{"source": s, "label": _SOURCE_LABEL.get(s, s)} for s in srcs],
            "threshold": snap["cfg"]["threshold"], "modes": uni_modes(), "mode": ui_active.current(),
            "took_ms": round((time.perf_counter() - t0) * 1000, 1)}


# ------------------------------------------------------------------ remediation plans
def _plan_rows(plan_ids=None):
    snap = snapshot()
    cfg = snap["cfg"]
    active = {(u["ip"], u["vuln_id"]): u for u in snap["uni"]}
    # every plan is loaded (a priority level is relative to the other plans); plan_ids only filters the answer
    plans = db.rows("SELECT * FROM remed_plans ORDER BY id")
    if not plans:
        return [], snap, active
    ids = [p["id"] for p in plans]
    items = {}
    for r in db.rows(f"SELECT plan_id, ip, vuln_id FROM remed_plan_items WHERE plan_id IN ({','.join('?' * len(ids))})", ids):
        items.setdefault(r["plan_id"], []).append((r["ip"], r["vuln_id"]))
    out = []
    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    for p in plans:
        its = items.get(p["id"], [])
        live = [active[k] for k in its if k in active]
        cves = {u["vuln_id"].upper() for u in live if u["vuln_id"].upper().startswith("CVE-")}
        out.append({**p, "items": len(its), "open": len(live), "resolved": len(its) - len(live),
                    "progress": round((len(its) - len(live)) / len(its) * 100) if its else 0,
                    "risk_reduction": int(round(sum(u["score"] for u in live) * 10)),
                    "assets": len({u["ip"] for u in live}), "cves": len(cves), "cve_ids": sorted(cves)[:50],
                    "kev": len({u["vuln_id"] for u in live if u["kev"]}),
                    "highest_cvss": max((u["cvss"] for u in live if u["cvss"] is not None), default=None),
                    "highest_epss": max((u["epss"] for u in live if u["epss"] is not None), default=None),
                    "severity": max((u["severity"] for u in live), key=lambda s: SEV_RANK[s], default="info"),
                    "overdue": bool(p["due_at"] and p["status"] != "done" and p["due_at"] < today and live)})
    lvl = _levels([o["risk_reduction"] for o in out if o["status"] != "done"], cfg)
    for o in out:
        o["priority"] = lvl(o["risk_reduction"]) if o["open"] else "low"
    if plan_ids is not None:
        want = set(plan_ids)
        out = [o for o in out if o["id"] in want]
    return out, snap, active


@router.get("/api/easm/remed/plans")
def plans(request: Request):
    """Remediation plans with item counts, progress (items no longer open), risk reduction and a priority level.
    Filters: status (open|in-progress|done|active [default: all]), q; sort risk [default] | due | name | created."""
    p = dict(request.query_params)
    rows, snap, _a = _plan_rows()
    st = str(p.get("status") or "").lower()
    if st == "active":
        rows = [r for r in rows if r["status"] != "done"]
    elif st in PLAN_STATUS:
        rows = [r for r in rows if r["status"] == st]
    pri = _lst(p.get("priority"))
    if pri:
        rows = [r for r in rows if r["priority"] in pri]
    q = str(p.get("q") or "").strip().lower()
    if q:
        rows = [r for r in rows if q in " ".join([r["name"], r["owner"] or "", r["note"] or "", " ".join(r["cve_ids"])]).lower()]
    sort = p.get("sort") or "risk"
    if sort == "due":
        rows.sort(key=lambda r: (not r["due_at"], r["due_at"] or ""))
    elif sort == "name":
        rows.sort(key=lambda r: r["name"].lower())
    elif sort == "created":
        rows.sort(key=lambda r: r["created_at"] or "", reverse=True)
    else:
        rows.sort(key=lambda r: (r["status"] == "done", -r["risk_reduction"], r["id"]))
    return {"rows": rows, "total": len(rows), "owners": sorted({r["owner"] for r in rows if r["owner"]}),
            "thresholds_ordered": thresholds_ordered(snap["cfg"])}


@router.get("/api/easm/remed/plans/{pid}")
def plan(pid: int, request: Request):
    p = dict(request.query_params)
    rows, snap, active = _plan_rows([pid])
    if not rows:
        raise HTTPException(404, "No such plan")
    pl = rows[0]
    now = datetime.now(timezone.utc)
    its = db.rows("SELECT ip, vuln_id, added_at FROM remed_plan_items WHERE plan_id=? ORDER BY ip, vuln_id", (pid,))
    hn = {r["ip"]: r["hostname"] or "" for r in db.rows(
        "SELECT ip, hostname FROM hosts WHERE ip IN (SELECT ip FROM remed_plan_items WHERE plan_id=?)", (pid,))}
    names = {r["vuln_id"]: r["name"] for r in db.rows(
        "SELECT vuln_id, MAX(name) name FROM vulns WHERE vuln_id IN (SELECT vuln_id FROM remed_plan_items WHERE plan_id=?) GROUP BY vuln_id", (pid,))}
    out = []
    for r in its:
        u = active.get((r["ip"], r["vuln_id"]))
        if u:
            x = _uni_out(u, {}, now)
            x["state"] = "open"
        else:
            x = {"ip": r["ip"], "hostname": hn.get(r["ip"], ""), "vuln_id": r["vuln_id"], "name": names.get(r["vuln_id"], r["vuln_id"]),
                 "severity": None, "score": 0, "state": "resolved"}
        x["added_at"] = r["added_at"]
        out.append(x)
    out.sort(key=lambda x: (x["state"] != "open", -(x.get("score") or 0), ui_risks._ip_key(x["ip"])))
    tab = str(p.get("tab") or "")
    cves = {}
    for x in out:
        if x["state"] == "open":
            c = cves.setdefault(x["vuln_id"], {"vuln_id": x["vuln_id"], "name": x["name"], "severity": x["severity"], "cvss": x.get("cvss"),
                                               "epss": x.get("epss"), "kev": x.get("kev"), "assets": 0})
            c["assets"] += 1
    size = _int(p.get("size"), 200, 1, 2000)
    return {**pl, "item_rows": out[:size], "item_total": len(out),
            "cve_rows": sorted(cves.values(), key=lambda c: (-SEV_RANK.get(c["severity"] or "info", 1), -c["assets"])),
            "tab": tab,
            "summary": _plan_summary(pl)}


def _plan_summary(pl):
    if not pl["items"]:
        return "This plan has no findings yet. Select findings on the Unified or Prioritized tab and add them to the plan."
    bits = [f"This plan groups {pl['items']} finding{'s' if pl['items'] != 1 else ''} on {pl['assets']} asset{'s' if pl['assets'] != 1 else ''}"]
    if pl["cves"]:
        bits[0] += f", covering {pl['cves']} CVE{'s' if pl['cves'] != 1 else ''}"
    bits[0] += "."
    if pl["kev"]:
        bits.append(f"{pl['kev']} {'is' if pl['kev'] == 1 else 'are'} on the CISA Known Exploited Vulnerabilities list.")
    if pl["highest_cvss"]:
        bits.append(f"Highest CVSS {pl['highest_cvss']:.1f}" + (f", highest EPSS {pl['highest_epss'] * 100:.1f}%." if pl["highest_epss"] else "."))
    bits.append(f"{pl['resolved']} of {pl['items']} resolved so far ({pl['progress']}%); fixing the rest removes {pl['risk_reduction']} risk points.")
    if pl["due_at"]:
        bits.append(f"Due {pl['due_at']}" + (" — overdue." if pl["overdue"] else "."))
    return " ".join(bits)


def _clean_text(v, n, field):
    s = str(v if v is not None else "").strip()
    if len(s) > n:
        raise HTTPException(400, f"{field} is too long (at most {n} characters)")
    return s


def _clean_due(v):
    s = str(v or "").strip()[:10]
    if s and not _DATE_RE.match(s):
        raise HTTPException(400, "due_at must be a date (YYYY-MM-DD)")
    if s:
        try:
            datetime.strptime(s, "%Y-%m-%d")
        except ValueError:
            raise HTTPException(400, "due_at must be a valid date") from None
    return s


def _resolve_items(data, snap=None):
    """Plan items from items [{ip, vuln_id}], vuln_ids (finding row ids) and / or solution (sid)."""
    out = []
    for it in (data.get("items") or [])[:20000]:
        if isinstance(it, dict) and it.get("ip") and it.get("vuln_id"):
            out.append((str(it["ip"])[:64], str(it["vuln_id"])[:200]))
    ids = [int(x) for x in (data.get("vuln_ids") or [])[:20000] if str(x).isdigit()]
    for i in range(0, len(ids), 900):
        part = ids[i:i + 900]
        out += [(r["ip"], r["vuln_id"]) for r in db.rows(f"SELECT ip, vuln_id FROM vulns WHERE id IN ({','.join('?' * len(part))})", part)]
    sid = str(data.get("solution") or "").strip()
    if sid:
        snap = snap or snapshot()
        o = snap["sol_by_sid"].get(sid)
        if not o:
            raise HTTPException(404, "No such solution")
        out += [(it["ip"], it["vuln_id"]) for it in o["_items"] if it["vuln_id"] and it["ip"]]
    seen, uniq = set(), []
    for k in out:
        if k not in seen:
            seen.add(k)
            uniq.append(k)
    return uniq


def _actor(request):
    who = getattr(request.state, "principal", None)
    if isinstance(who, dict):
        return str(who.get("username") or "")[:120]
    return ""


@router.post("/api/easm/remed/plans")
def create_plan(request: Request, data: dict = Body(default={})):
    name = _clean_text(data.get("name"), 160, "name")
    if not name:
        raise HTTPException(400, "name is required")
    owner = _clean_text(data.get("owner"), 120, "owner")
    note = _clean_text(data.get("note"), 2000, "note")
    due = _clean_due(data.get("due_at"))
    sid = str(data.get("solution") or "").strip()[:32]
    items = _resolve_items(data)
    now = db.iso()
    c = db.get_conn()
    cur = c.execute("INSERT INTO remed_plans(name, owner, due_at, status, note, solution, created_at, created_by, updated_at) VALUES (?,?,?,?,?,?,?,?,?)",
                    (name, owner, due, "open", note, sid, now, _actor(request), now))
    pid = cur.lastrowid
    c.executemany("INSERT OR IGNORE INTO remed_plan_items(plan_id, ip, vuln_id, added_at) VALUES (?,?,?,?)",
                  [(pid, ip, vid, now) for ip, vid in items])
    c.commit()
    return {"ok": True, "id": pid, "items": len(items)}


@router.post("/api/easm/remed/plans/{pid}")
def update_plan(pid: int, data: dict = Body(default={})):
    c = db.get_conn()
    if not c.execute("SELECT 1 FROM remed_plans WHERE id=?", (pid,)).fetchone():
        raise HTTPException(404, "No such plan")
    sets, prm = [], []
    if "name" in data:
        n = _clean_text(data.get("name"), 160, "name")
        if not n:
            raise HTTPException(400, "name is required")
        sets.append("name=?")
        prm.append(n)
    if "owner" in data:
        sets.append("owner=?")
        prm.append(_clean_text(data.get("owner"), 120, "owner"))
    if "note" in data:
        sets.append("note=?")
        prm.append(_clean_text(data.get("note"), 2000, "note"))
    if "due_at" in data:
        sets.append("due_at=?")
        prm.append(_clean_due(data.get("due_at")))
    if "status" in data:
        st = str(data.get("status") or "")
        if st not in PLAN_STATUS:
            raise HTTPException(400, f"status must be one of {', '.join(PLAN_STATUS)}")
        sets.append("status=?")
        prm.append(st)
    now = db.iso()
    sets.append("updated_at=?")
    prm.append(now)
    c.execute(f"UPDATE remed_plans SET {', '.join(sets)} WHERE id=?", prm + [pid])
    add = _resolve_items({k: data.get("add" + ("" if k == "items" else "_" + k)) for k in ("items", "vuln_ids", "solution")}) \
        if any(data.get(k) for k in ("add", "add_vuln_ids", "add_solution")) else []
    if add:
        c.executemany("INSERT OR IGNORE INTO remed_plan_items(plan_id, ip, vuln_id, added_at) VALUES (?,?,?,?)",
                      [(pid, ip, vid, now) for ip, vid in add])
    rem = _resolve_items({"items": data.get("remove") or []}) if data.get("remove") else []
    if rem:
        c.executemany("DELETE FROM remed_plan_items WHERE plan_id=? AND ip=? AND vuln_id=?", [(pid, ip, vid) for ip, vid in rem])
    c.commit()
    return {"ok": True, "added": len(add), "removed": len(rem)}


@router.delete("/api/easm/remed/plans/{pid}")
def delete_plan(pid: int):
    c = db.get_conn()
    n = c.execute("DELETE FROM remed_plans WHERE id=?", (pid,)).rowcount
    if not n:
        raise HTTPException(404, "No such plan")
    c.execute("DELETE FROM remed_plan_items WHERE plan_id=?", (pid,))
    c.commit()
    return {"ok": True}


# ------------------------------------------------------------------ risk configuration
_EXAMPLE = {"cvss": 9.8, "epss": 0.97, "kev": 1, "severity": "critical", "exposed": True}


def _preview(cfg, snap):
    uni = snap["uni"]
    n = 0
    for u in uni:
        s, _p = score(u["cvss"], u["epss"], u["kev"], u["severity"], bool(u["exposed"]), cfg)
        n += s >= cfg["threshold"] / 100.0
    return {"unified": len(uni), "prioritized": n, "current": sum(1 for u in uni if u["prioritized"])}


def _histogram(cfg, snap):
    bins = [0] * 20
    for u in snap["uni"]:
        s, _p = score(u["cvss"], u["epss"], u["kev"], u["severity"], bool(u["exposed"]), cfg)
        bins[min(19, int(s * 20))] += 1
    return bins


@router.get("/api/easm/remed/config")
def config():
    snap = snapshot()
    cfg = snap["cfg"]
    _s, parts = score(_EXAMPLE["cvss"], _EXAMPLE["epss"], _EXAMPLE["kev"], _EXAMPLE["severity"], _EXAMPLE["exposed"], cfg)
    return {"config": cfg, "defaults": CFG_DEFAULTS, "bounds": CFG_BOUNDS, "example": {**_EXAMPLE, **parts},
            "preview": _preview(cfg, snap), "histogram": _histogram(cfg, snap), "ordered": thresholds_ordered(cfg)}


@router.get("/api/easm/remed/config/preview")
def config_preview(request: Request):
    p = dict(request.query_params)
    snap = snapshot()
    cfg = clean_config({**snap["cfg"], **p})
    _s, parts = score(_EXAMPLE["cvss"], _EXAMPLE["epss"], _EXAMPLE["kev"], _EXAMPLE["severity"], _EXAMPLE["exposed"], cfg)
    return {"config": cfg, "example": {**_EXAMPLE, **parts}, "preview": _preview(cfg, snap), "histogram": _histogram(cfg, snap),
            "ordered": thresholds_ordered(cfg)}


@router.post("/api/easm/remed/config")
def save_config(data: dict = Body(default={})):
    if data.get("reset"):
        cfg = dict(CFG_DEFAULTS)
    else:
        cfg = clean_config({**get_config(), **{k: v for k, v in data.items() if k in CFG_DEFAULTS}})
    if not thresholds_ordered(cfg):
        raise HTTPException(400, "Plan thresholds must be ordered: critical ≥ high ≥ medium")
    db.set_settings({CFG_KEY: json.dumps(cfg)})
    with _LOCK:
        _CACHE.clear()
    return {"ok": True, "config": cfg}

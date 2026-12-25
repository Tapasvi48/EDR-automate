"""Risk prioritisation: one 0-100 priority per finding, and per-host / per-seed rollups.

Formula (every weight and factor is a setting; integers, read as percent):

    severity  = CVSS x 10                       (no CVSS: critical 95, high 75, medium 50, low 25, info 0, unknown 20)
    threat    = 100 when the CVE is on CISA KEV, else max(EPSS x 100, 60 when a public exploit exists or the finding
                is trivially usable — a service that answers without authentication, an exposed .git / Docker API)
    exposure  = the port's exposure weight (scanner.port_risk: RDP 90, SMB 95, a database 75, a web port 25 ...);
                50 for a host-level finding with no port
    raw       = (prio_w_cvss x severity + prio_w_threat x threat + prio_w_exposure x exposure) / (sum of the 3 weights)
    priority  = raw x confidence factor x criticality factor x surface factor, clamped to 0..100,
                and never below prio_kev_floor for a KEV CVE that is confirmed or likely

    confidence factor   confirmed prio_conf_confirmed (100), likely prio_conf_likely (85), possible prio_conf_possible (50)
    criticality factor  high prio_crit_high (125), normal prio_crit_normal (100), low prio_crit_low (70) — the asset's
                        own criticality, else its seed's (targets.criticality / hosts.criticality)
    surface factor      an internal seed prio_internal_factor (80); an external one 100

Bands: critical >= 80, high >= 60, medium >= 35, low > 0, none 0.

Rollups: a host's priority is its worst open finding plus 2 per further finding at "high" or above (capped at +10);
a seed's is the same over its hosts' findings. Both also count findings per band. Pure except `refresh` / `rollup`."""
import json

DEFAULTS = {
    "prio_w_cvss": "55", "prio_w_threat": "30", "prio_w_exposure": "15",
    "prio_conf_confirmed": "100", "prio_conf_likely": "85", "prio_conf_possible": "50",
    "prio_crit_high": "125", "prio_crit_normal": "100", "prio_crit_low": "70",
    "prio_internal_factor": "80", "prio_kev_floor": "70",
}
NUM_SETTINGS = {k: (0, 200) for k in DEFAULTS}
NUM_SETTINGS["prio_kev_floor"] = (0, 100)
CRITICALITY = ("low", "normal", "high")
_SEV_PTS = {"critical": 95, "high": 75, "medium": 50, "low": 25, "info": 0, "unknown": 20}
# trivially usable without any exploit code: the service hands over data or control on its own
_TRIVIAL_IDS = {"exposed-docker-api", "http-git-exposed", "x11-open-access", "vnc-no-auth", "redis-unauthenticated",
                "mongodb-unauthenticated", "memcached-unauthenticated", "couchdb-unauthenticated", "snmp-public-community",
                "ftp-anonymous-login", "nfs-exports-listed", "rsync-modules-listed"}


def _num(s, k):
    try:
        return float((s or {}).get(k, DEFAULTS[k]))
    except (TypeError, ValueError):
        return float(DEFAULTS[k])


def _f(x):
    try:
        return float(x or 0)
    except (TypeError, ValueError):
        return 0.0


def _info(v):
    raw = v.get("info")
    if isinstance(raw, dict):
        return raw
    try:
        out = json.loads(raw) if raw else {}
    except (TypeError, ValueError):
        return {}
    return out if isinstance(out, dict) else {}


def exploit_available(v):
    """A public exploit is known (an imported scanner's exploit flag) or none is needed."""
    info = _info(v)
    if info.get("exploit_public") or info.get("exploit") or info.get("exploit_available") or info.get("metasploit"):
        return True
    return str(v.get("vuln_id") or "") in _TRIVIAL_IDS or str(v.get("category") or "") == "Unauthenticated service"


def band(score):
    s = int(score or 0)
    return "critical" if s >= 80 else "high" if s >= 60 else "medium" if s >= 35 else "low" if s > 0 else "none"


def criticality_of(host_crit, seed_crit):
    """The asset's own criticality when set, else its seed's, else normal."""
    for c in (host_crit, seed_crit):
        c = str(c or "").strip().lower()
        if c in CRITICALITY:
            return c
    return "normal"


def score(v, exposure=None, criticality="normal", surface="external", s=None, explain=False):
    """0-100 priority for one finding (see the module docstring). `v` needs severity, cvss, kev, epss, confidence and
    optionally info / vuln_id / category / port. `exposure`: the port's weight (0-100); None = 50 (unknown).
    explain=True returns (score, parts) where parts lists every input and factor.
    A CVE claimed only from a product version (nmap vulners / the CVE matcher, retired: easm/vulnview.py) scores 0:
    a version alone is not a finding, so it never outranks something we measured."""
    from .evidence import VERSION_ONLY, tokens
    toks = tokens(v.get("source"))
    if toks and all(t in VERSION_ONLY for t in toks):
        return (0, {"version_only": True, "confidence": "possible"}) if explain else 0
    sev = str(v.get("severity") or "unknown").lower()
    cvss = _f(v.get("cvss"))
    severity = min(100.0, cvss * 10) if cvss > 0 else float(_SEV_PTS.get(sev, 20))
    kev = bool(v.get("kev"))
    epss = max(0.0, min(1.0, _f(v.get("epss"))))
    exploit = exploit_available(v)
    threat = 100.0 if kev else max(epss * 100, 60.0 if exploit else 0.0)
    expo = 50.0 if exposure is None else max(0.0, min(100.0, _f(exposure)))
    wc, wt, we = _num(s, "prio_w_cvss"), _num(s, "prio_w_threat"), _num(s, "prio_w_exposure")
    wsum = (wc + wt + we) or 1.0
    raw = (wc * severity + wt * threat + we * expo) / wsum
    conf = str(v.get("confidence") or "possible").lower()
    cf = _num(s, {"confirmed": "prio_conf_confirmed", "likely": "prio_conf_likely"}.get(conf, "prio_conf_possible")) / 100
    crit = criticality if criticality in CRITICALITY else "normal"
    kf = _num(s, f"prio_crit_{crit}") / 100
    sf = _num(s, "prio_internal_factor") / 100 if str(surface or "external") == "internal" else 1.0
    out = raw * cf * kf * sf
    floor = _num(s, "prio_kev_floor")
    if kev and conf in ("confirmed", "likely"):
        out = max(out, floor)
    out = int(round(max(0.0, min(100.0, out))))
    if not explain:
        return out
    return out, {"severity": round(severity), "threat": round(threat), "exposure": round(expo), "raw": round(raw, 1),
                 "kev": kev, "epss": round(epss, 4), "exploit": exploit, "confidence": conf, "confidence_factor": cf,
                 "criticality": crit, "criticality_factor": kf, "surface": surface or "external", "surface_factor": sf,
                 "weights": {"cvss": wc, "threat": wt, "exposure": we}, "kev_floor": floor if kev else None}


def rollup(scores):
    """{priority, critical, high, medium, low, findings} over a list of finding priorities."""
    sc = sorted((int(x or 0) for x in scores), reverse=True)
    bands = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for x in sc:
        b = band(x)
        if b in bands:
            bands[b] += 1
    worst = sc[0] if sc else 0
    extra = min(10, 2 * sum(1 for x in sc[1:] if x >= 60))
    top = min(100, worst + (extra if worst >= 35 else 0))
    return {"priority": top, "band": band(top), "findings": len(sc), **bands}


# ------------------------------------------------------------------ stored scores
def _context(ips=None):
    """{ip: (port risks {port: risk}, criticality, surface)} for the hosts in `ips` (or all)."""
    from . import db
    where, prm = "", []
    if ips is not None:
        ips = sorted({str(x) for x in ips if x})
        if not ips:
            return {}
    out = {}
    chunks = [ips[i:i + 500] for i in range(0, len(ips), 500)] if ips is not None else [None]
    for ch in chunks:
        if ch is not None:
            where, prm = f" WHERE h.ip IN ({','.join('?' * len(ch))})", ch
        for h in db.rows("SELECT h.ip, h.criticality hc, t.criticality tc, t.surface FROM hosts h "
                         f"LEFT JOIN targets t ON t.id=h.target_id{where}", prm):
            out[h["ip"]] = [{}, criticality_of(h["hc"], h["tc"]), h["surface"] or "external"]
        pw = f" AND ip IN ({','.join('?' * len(ch))})" if ch is not None else ""
        for p in db.rows(f"SELECT ip, port, risk FROM ports WHERE state='open'{pw}", ch or []):
            if p["ip"] in out:
                out[p["ip"]][0][p["port"]] = max(out[p["ip"]][0].get(p["port"], 0), p["risk"] or 0)
    return out


def enabled(s=None):
    """Finding priority scoring is OFF unless the setting vuln_priority_enabled is 1. The owner (Dec 24) keeps
    vulnerability prioritisation in their VulnManagement product; this scorer stays for a later link."""
    if s is None:
        from . import db
        s = db.get_settings()
    return str(s.get("vuln_priority_enabled") or "0") == "1"


def refresh(ips=None, commit=True, s=None):
    """Recompute and store vulns.priority for the findings of `ips` (or every host). -> rows changed."""
    from . import db
    s = s or db.get_settings()
    if not enabled(s):
        return 0          # off by default (owner, Dec 24): prioritisation lives in VulnManagement, not here
    ctx = _context(ips)
    c = db.get_conn()
    n = 0
    targets = sorted({str(x) for x in ips if x}) if ips is not None else [r["ip"] for r in db.rows("SELECT DISTINCT ip FROM vulns")]
    for ip in targets:
        risks, crit, surf = ctx.get(ip, [{}, "normal", "external"])
        for r in db.rows("SELECT id, port, vuln_id, severity, cvss, kev, epss, info, category, confidence, priority "
                         "FROM vulns WHERE ip=?", (ip,)):
            exp = risks.get(r["port"]) if r["port"] else None
            if r["port"] and exp is None:
                from .scanner import port_risk   # a finding on a port no longer stored open: the port's class
                exp = port_risk(r["port"])
            new = score(r, exp, crit, surf, s)
            if new != r["priority"]:
                c.execute("UPDATE vulns SET priority=? WHERE id=?", (new, r["id"]))
                n += 1
    if commit:
        c.commit()
    return n


def host_rollups(ips=None, include_possible=False):
    """{ip: rollup} over each host's open findings: the active ones (easm/vulnview.py), or every open one with
    include_possible=True."""
    from . import db, vulnview
    w = vulnview.sql("all" if include_possible else "active", alias="")
    by = {}
    for r in db.rows(f"SELECT ip, priority FROM vulns WHERE {w}"):
        if ips is None or r["ip"] in ips:
            by.setdefault(r["ip"], []).append(r["priority"] or 0)
    return {ip: rollup(v) for ip, v in by.items()}


def seed_rollups(include_possible=False):
    """[{target_id, label, value, criticality, hosts, ...rollup}] best-first, one per seed (by the hosts it owns)."""
    from . import db, vulnview
    w = vulnview.sql("all" if include_possible else "active", alias="v")
    by, hosts = {}, {}
    for r in db.rows(f"SELECT h.target_id tid, v.ip, v.priority FROM vulns v JOIN hosts h ON h.ip=v.ip WHERE {w}"):
        by.setdefault(r["tid"], []).append(r["priority"] or 0)
        hosts.setdefault(r["tid"], set()).add(r["ip"])
    out = []
    for t in db.rows("SELECT id, label, value, COALESCE(criticality,'normal') criticality FROM targets"):
        ru = rollup(by.get(t["id"], []))
        out.append({"target_id": t["id"], "label": t["label"], "value": t["value"], "criticality": t["criticality"],
                    "hosts": len(hosts.get(t["id"], ())), **ru})
    out.sort(key=lambda x: (-x["priority"], -x["critical"], -x["high"], x["target_id"]))
    return out

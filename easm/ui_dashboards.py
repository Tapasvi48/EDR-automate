"""Dashboards API: the insight tabs of the Dashboards page (Summary, Vulnerabilities, Risky services, Applications,
Certificates & domains, Changes), one read-only call per tab.

Every number on a tab is counted with the SAME filter the list behind its "View all" link uses (the explorer's
host_where / service_where / finding_where, the certificate loader of the Certificates page, the panel / header rules
of the Web exposure page), so a widget never says 708 while its list shows 928. A scope filter (seed `target`, `asn`,
`country`; several values joined with |) narrows every widget, and the page carries it into every link.

Read-only. Endpoints:
    GET /api/easm/dashboards/tabs/{tab}     tab = summary | vulns | risky | apps | certs | changes
All aggregation is in SQL over the whole inventory (no per-row lookups); a tab answers in a few tens of milliseconds on
2,000 hosts / 6,000 ports.
"""
import re
import time
from datetime import timedelta

from fastapi import APIRouter, HTTPException, Request

from . import db, evidence, vulnview
from .ui_explorer import NOT_TELCO, SEV_RANK, Where, _host_filters, _multi, finding_where, host_where, service_where

router = APIRouter()

RISKY_MIN = 80          # a "risky" service: the same threshold as #qservices?risky=1 and the asset lists
TABS = ("summary", "vulns", "risky", "apps", "certs", "changes")
SEVS = ("critical", "high", "medium", "low", "info")
_SEV_CASE = "CASE WHEN v.severity IN ('critical','high','medium','low') THEN v.severity ELSE 'info' END"

# Exposed services that should rarely face the internet, by the ports the Network Services list filters on.
RISKY_GROUPS = [
    ("rdp", "Remote Desktop (RDP)", [3389]),
    ("smb", "SMB / NetBIOS", [445, 139, 137]),
    ("telnet", "Telnet", [23, 2323]),
    ("ftp", "FTP / TFTP", [21, 69]),
    ("vnc", "VNC", [5900, 5901, 5902, 5800]),
    ("snmp", "SNMP", [161, 162]),
    ("db", "Databases (SQL / NoSQL)", [3306, 1433, 1434, 5432, 1521, 27017, 27018, 5984, 9042, 7474, 50000]),
    ("redis", "Redis / Memcached", [6379, 11211]),
    ("elastic", "Elasticsearch / Kibana", [9200, 9300, 5601]),
    ("ldap", "LDAP", [389, 636, 3268]),
    ("mgmt", "Docker / Kubernetes / IPMI", [2375, 2376, 2379, 6443, 10250, 623]),
    ("pptp", "PPTP VPN", [1723]),
    ("other", "NFS / rsync / X11 / MQTT / Modbus", [2049, 873, 6000, 1883, 502]),
    ("ssh", "SSH", [22]),
]
# where each common service is expected to listen; a service seen elsewhere is "on an unusual port"
DEFAULT_PORTS = {
    "ssh": {22}, "telnet": {23}, "ftp": {21}, "smtp": {25, 465, 587}, "domain": {53}, "dns": {53},
    "http": {80, 8080, 8000, 8008, 8888, 81, 591}, "https": {443, 8443}, "http-proxy": {8080, 3128},
    "ms-wbt-server": {3389}, "rdp": {3389}, "mysql": {3306}, "postgresql": {5432}, "ms-sql-s": {1433},
    "redis": {6379}, "mongodb": {27017}, "snmp": {161}, "microsoft-ds": {445}, "netbios-ssn": {139},
    "vnc": {5900, 5901}, "ldap": {389}, "imap": {143, 993}, "pop3": {110, 995}, "bgp": {179},
}
# well-known ports; anything else open on the surface is listed as an uncommon port
COMMON_PORTS = {7, 21, 22, 23, 25, 53, 67, 69, 80, 81, 88, 110, 111, 119, 123, 135, 137, 138, 139, 143, 161, 162, 179,
                389, 443, 445, 465, 500, 514, 515, 587, 623, 636, 873, 990, 993, 995, 1080, 1194, 1433, 1521, 1701,
                1723, 1883, 2049, 2082, 2083, 2375, 2376, 3128, 3306, 3389, 4443, 4500, 5000, 5060, 5061, 5432, 5601,
                5900, 5985, 5986, 6379, 6443, 8000, 8008, 8080, 8081, 8443, 8888, 9000, 9090, 9200, 9300, 9443,
                10250, 11211, 27017}
_CHANGE_FAMILIES = [
    ("hosts_new", "New hosts", ("new_host", "host_back_up", "host_up")),
    ("hosts_down", "Hosts gone", ("host_down",)),
    ("ports_new", "New ports", ("new_port", "port_open")),
    ("ports_closed", "Closed ports", ("port_closed", "closed_port")),
    ("services_changed", "Service changes", ("service_change",)),
    ("findings_new", "New findings", ("new_vuln", "vuln_reopened", "vuln_confirmed")),
    ("findings_fixed", "Fixed findings", ("vuln_fixed",)),
    ("certs", "Certificate changes", ()),
    ("other", "Other changes", ()),
]


def change_family(kind):
    k = str(kind or "").lower()
    for key, _label, kinds in _CHANGE_FAMILIES:
        if k in kinds:
            return key
    if k.startswith("cert") or "tls" in k:
        return "certs"
    if "subdomain" in k or "takeover" in k:
        return "other"
    return "other"


# ------------------------------------------------------------------ scope
def scope_params(p):
    """The scope filter as explorer parameters: seed ids, AS numbers, country codes (| separated)."""
    out = {}
    tg = [x for x in _multi(p, "target") if x.isdigit()]
    if tg:
        out["target"] = "|".join(tg)
    asn = [x.upper() for x in _multi(p, "asn") if re.fullmatch(r"(?i)as\d{1,10}", x)]
    if asn:
        out["asn"] = "|".join(asn)
    cc = [x.upper() for x in _multi(p, "country") if re.fullmatch(r"[A-Za-z]{2}", x)]
    if cc:
        out["country"] = "|".join(cc)
    return out


def _ip_scope(sc, col):
    """SQL + params limiting an ip column to the hosts in scope ("1=1" when the scope is empty)."""
    if not sc:
        return "1=1", []
    w = Where()
    _host_filters(w, sc, "host")
    s, prm = w.sql()
    return f"{col} IN (SELECT h.ip FROM hosts h WHERE {s})", prm


def _scope_ips(sc):
    """Addresses in scope (for loaders that take an IP list), or None for the whole surface."""
    if not sc:
        return None
    s, prm = _ip_scope(sc, "ip")
    return [r["ip"] for r in db.rows(f"SELECT ip FROM hosts WHERE {s}", prm)]


def _seed_counts(where, prm):
    """Hosts per seed under `where` (a hosts-table condition on alias h), counted by the one seed rule every list uses
    (db.seed_match_sql: scanned under it, inside its range, or a name under its domain), so a bar equals the
    #qips?target= list it opens. Grouping by hosts.target_id used to show a domain seed with 17 hosts while its list,
    and the Overview's By seed card, held 689. A host can belong to several seeds; hosts under none count as "No seed"."""
    seeds = db.rows("SELECT id, COALESCE(NULLIF(label,''), value) label, value FROM targets ORDER BY id")
    out = []
    for t in seeds:
        ms, mp = db.seed_match_sql([t], "h")
        out.append({"id": t["id"], "label": t["label"], "value": t["value"],
                    "n": _n(f"SELECT COUNT(*) FROM hosts h WHERE {where} AND {ms}", list(prm) + mp)})
    if seeds:
        ms, mp = db.seed_match_sql(seeds, "h")
        none = _n(f"SELECT COUNT(*) FROM hosts h WHERE {where} AND NOT ({ms})", list(prm) + mp)
    else:
        none = _n(f"SELECT COUNT(*) FROM hosts h WHERE {where}", list(prm))
    if none:
        out.append({"id": None, "label": "No seed", "value": "", "n": none})
    out.sort(key=lambda x: (-x["n"], x["id"] is None, x["id"] or 0))
    return out


def _options():
    """Choices for the scope filter bar, with host counts."""
    seeds = [x for x in _seed_counts("h.up=1", []) if x["id"] is not None]
    asns = db.rows("""SELECT asn value, MAX(asn_holder) label, COUNT(*) n FROM hosts WHERE up=1 AND COALESCE(asn,'')<>''
                      GROUP BY asn ORDER BY n DESC, asn LIMIT 60""")
    ccs = db.rows("""SELECT UPPER(country) value, COUNT(*) n FROM hosts WHERE up=1 AND COALESCE(country,'')<>''
                     GROUP BY UPPER(country) ORDER BY n DESC LIMIT 60""")
    return {"seeds": seeds, "asns": asns, "countries": ccs}


def _n(sql, prm=()):
    r = db.get_conn().execute(sql, prm).fetchone()
    return (r[0] or 0) if r else 0


def _weeks(n_weeks):
    """Monday-start week buckets covering the last n weeks: [(label, start_iso, end_iso)]."""
    today = db.now().replace(hour=0, minute=0, second=0, microsecond=0)
    start = today - timedelta(days=today.weekday()) - timedelta(weeks=n_weeks - 1)
    out = []
    for i in range(n_weeks):
        a = start + timedelta(weeks=i)
        b = a + timedelta(weeks=1)
        out.append((a.strftime("%b %d").replace(" 0", " "), db.iso(a), db.iso(b)))
    return out


def _week_index(weeks, iso_col):
    """SQL CASE mapping an ISO timestamp column to its week bucket index (NULL outside the window)."""
    parts = " ".join(f"WHEN {iso_col}>=? AND {iso_col}<? THEN {i}" for i in range(len(weeks)))
    return f"CASE {parts} END", [x for _, a, b in weeks for x in (a, b)]


def _cumulative_daily(sql_from_where, prm, col, days=30):
    """Running total per day of rows whose `col` (ISO text) falls before each day's end (last `days` days)."""
    base = db.now().replace(hour=0, minute=0, second=0, microsecond=0) - timedelta(days=days - 1)
    before = _n(f"SELECT COUNT(*) {sql_from_where} AND {col}<?", prm + [db.iso(base)])
    per = {r["d"]: r["n"] for r in db.rows(f"SELECT substr({col},1,10) d, COUNT(*) n {sql_from_where} AND {col}>=? GROUP BY d",
                                           prm + [db.iso(base)])}
    labels, values, run = [], [], before
    for i in range(days):
        d = base + timedelta(days=i)
        run += per.get(d.strftime("%Y-%m-%d"), 0)
        labels.append(d.strftime("%b %d").replace(" 0", " "))
        values.append(run)
    return {"labels": labels, "values": values}


# ------------------------------------------------------------------ Summary
def _open_findings(sc, kind):
    """The dashboard's open findings: open + in-progress, not retired / fixed / risk-accepted, not a telecom roll-up row
    (vulnview.open_sql), of the evidence kind — the one definition vulnview.totals counts, so a tile's number and the
    "N active · M total" beside it read the same rows. finding_where's own default (status 'open' alone) left the
    in-progress findings out of the tiles while the totals counted them."""
    fw, st = finding_where(dict(sc, vuln_evidence=kind, status="all"))
    fw.add("status", vulnview.open_sql("v"))
    return fw, st


def tab_summary(sc, kind="active"):
    hs, hp = host_where(sc).sql()
    ss, sp = service_where(sc).sql()
    svc_from = "FROM ports p LEFT JOIN hosts h ON h.ip=p.ip"
    fw, _st = _open_findings(sc, kind)
    fs, fp = fw.sql()
    f_from = "FROM vulns v LEFT JOIN hosts h ON h.ip=v.ip"
    ws, wp = _ip_scope(sc, "w.ip")
    sev = {k: 0 for k in SEVS}
    kev = 0
    for r in db.rows(f"SELECT {_SEV_CASE} s, COUNT(*) n, SUM(v.kev=1) k {f_from} WHERE {fs} GROUP BY 1", fp):
        sev[r["s"]] += r["n"]
        kev += r["k"] or 0
    risk_bands = db.one(f"""SELECT SUM(p.risk>=90) critical, SUM(p.risk>={RISKY_MIN} AND p.risk<90) high,
                              SUM(p.risk>=40 AND p.risk<{RISKY_MIN}) medium, SUM(COALESCE(p.risk,0)<40) low
                              {svc_from} WHERE {ss}""", sp)
    month_ago = db.iso(db.now() - timedelta(days=30))
    _vs, _vp = _ip_scope(sc, "v.ip")
    _vt = vulnview.totals(_vs, _vp)
    kpis = {
        "external_ips": _n(f"SELECT COUNT(*) FROM hosts h WHERE {hs}", hp),
        "new_ips_30d": _n(f"SELECT COUNT(*) FROM hosts h WHERE {hs} AND h.first_seen>=?", hp + [month_ago]),
        "services": _n(f"SELECT COUNT(*) {svc_from} WHERE {ss}", sp),
        "new_services": _n(f"SELECT COUNT(*) {svc_from} WHERE {ss} AND p.baselined=0", sp),
        "risky_services": (risk_bands["critical"] or 0) + (risk_bands["high"] or 0),
        "web_services": _n(f"SELECT COUNT(*) FROM web w WHERE {ws}", wp),
        "open_findings": sum(sev.values()),
        "open_findings_active": _vt["active"], "open_findings_all": _vt["all"],
        "critical_high": sev["critical"] + sev["high"],
        "kev": kev,
    }
    certs, _groups, _ic = _certs(sc)
    kpis["certificates"] = len(certs)
    kpis["certs_expiring"] = sum(1 for c in certs if c["bucket"] in ("expired", "d7", "d30"))
    dom = _domains(sc, certs)
    kpis["domains"] = len(dom["registered"])
    kpis["hostnames"] = dom["hostnames"]

    by_seed = [x for x in _seed_counts(hs, hp) if x["n"]][:12]
    by_asn = db.rows(f"""SELECT h.asn asn, MAX(h.asn_holder) holder, COUNT(*) n FROM hosts h WHERE {hs} AND COALESCE(h.asn,'')<>''
                         GROUP BY h.asn ORDER BY n DESC, h.asn LIMIT 10""", hp)
    by_country = db.rows(f"""SELECT UPPER(h.country) country, COUNT(*) n FROM hosts h WHERE {hs} AND COALESCE(h.country,'')<>''
                             GROUP BY UPPER(h.country) ORDER BY n DESC LIMIT 10""", hp)
    no_asn = _n(f"SELECT COUNT(*) FROM hosts h WHERE {hs} AND COALESCE(h.asn,'')=''", hp)
    by_type = [
        {"key": "ips", "label": "IP addresses", "n": kpis["external_ips"]},
        {"key": "services", "label": "Network services", "n": kpis["services"]},
        {"key": "web", "label": "Web services", "n": kpis["web_services"]},
        {"key": "certs", "label": "Certificates", "n": kpis["certificates"]},
        {"key": "hostnames", "label": "Host names", "n": kpis["hostnames"]},
        {"key": "domains", "label": "Domains", "n": kpis["domains"]},
    ]
    # new findings per week by severity (every status, so a finding fixed since still counts in the week it appeared)
    weeks = _weeks(12)
    fa, fap = finding_where(dict(sc, status="open|in-progress|fixed|accepted", vuln_evidence=kind))[0].sql()
    wi, wip = _week_index(weeks, "v.first_seen")
    series = {k: [0] * len(weeks) for k in SEVS}
    for r in db.rows(f"SELECT {wi} w, {_SEV_CASE} s, COUNT(*) n {f_from} WHERE {fa} AND v.first_seen>=? GROUP BY 1, 2",
                     wip + fap + [weeks[0][1]]):
        if r["w"] is not None:
            series[r["s"]][r["w"]] += r["n"]
    top_hosts = db.rows(f"""SELECT h.ip, h.hostname, h.risk, h.asn, h.country,
                              (SELECT COUNT(*) FROM ports p WHERE p.ip=h.ip AND p.state='open') ports,
                              (SELECT COUNT(*) FROM vulns v WHERE v.ip=h.ip AND {vulnview.sql(kind, 'v')}) findings,
                              (SELECT COUNT(*) FROM vulns v WHERE v.ip=h.ip AND v.severity='critical' AND {vulnview.sql(kind, 'v')}) critical
                            FROM hosts h WHERE {hs} ORDER BY h.risk DESC, critical DESC, findings DESC, h.ip_num LIMIT 8""", hp)
    return {
        "kpis": kpis,
        "assets_by_type": by_type,
        "assets_by_seed": by_seed,
        "assets_by_asn": by_asn, "no_asn": no_asn,
        "assets_by_country": by_country,
        "services_by_risk": [{"key": k, "n": risk_bands[k] or 0} for k in ("critical", "high", "medium", "low")],
        "findings_by_severity": [{"key": k, "n": sev[k]} for k in SEVS],
        "findings_weekly": {"labels": [w[0] for w in weeks], "series": series},
        "services_trend": _cumulative_daily(f"{svc_from} WHERE {ss}", sp, "p.first_seen"),
        "top_hosts": top_hosts,
    }


# ------------------------------------------------------------------ Vulnerabilities
def _engine(token):
    """The engine name the Vulnerabilities "source" filter matches: the token without a transport suffix
    ("nmap-udp" -> "nmap"), but "nmap-vulners" stays itself (evidence.source_clause matches whole tokens)."""
    return re.sub(r"-(udp|tcp)$", "", token)


def tab_vulns(sc, kind="active"):
    fw, _st = _open_findings(sc, kind)
    fs, fp = fw.sql()
    f_from = "FROM vulns v LEFT JOIN hosts h ON h.ip=v.ip"
    tot = db.one(f"""SELECT COUNT(*) n, COUNT(DISTINCT v.ip) hosts, SUM(v.kev=1) kev,
                       SUM(COALESCE(v.kev,0)=0 AND COALESCE(v.epss,0)>=0.5) likely,
                       COUNT(DISTINCT CASE WHEN v.vuln_id LIKE 'CVE-%' THEN v.vuln_id END) cves,
                       AVG(julianday('now') - julianday(v.first_seen)) age
                     {f_from} WHERE {fs}""", fp)
    sev = {k: {"n": 0, "kev": 0} for k in SEVS}
    for r in db.rows(f"SELECT {_SEV_CASE} s, COUNT(*) n, SUM(v.kev=1) k {f_from} WHERE {fs} GROUP BY 1", fp):
        sev[r["s"]]["n"] += r["n"]
        sev[r["s"]]["kev"] += r["k"] or 0
    epss = db.one(f"""SELECT SUM(v.kev=1) kev,
                        SUM(COALESCE(v.kev,0)=0 AND v.epss>=0.5) e50,
                        SUM(COALESCE(v.kev,0)=0 AND v.epss>=0.1 AND v.epss<0.5) e10,
                        SUM(COALESCE(v.kev,0)=0 AND v.epss>=0.01 AND v.epss<0.1) e1,
                        SUM(COALESCE(v.kev,0)=0 AND v.epss<0.01) e0,
                        SUM(COALESCE(v.kev,0)=0 AND v.epss IS NULL) none {f_from} WHERE {fs}""", fp)
    bands = [("kev", "Known exploited (KEV)"), ("e50", "EPSS ≥ 50%"), ("e10", "EPSS 10–50%"), ("e1", "EPSS 1–10%"),
             ("e0", "EPSS < 1%"), ("none", "No EPSS score")]
    top_cves = db.rows(f"""SELECT v.vuln_id id, MAX(v.name) name, COUNT(DISTINCT v.ip) hosts, COUNT(*) n, MAX(v.cvss) cvss,
                             MAX(v.kev) kev, MAX(v.epss) epss, MAX({SEV_RANK.format(c='v.severity')}) worst
                           {f_from} WHERE {fs} AND v.vuln_id LIKE 'CVE-%' GROUP BY v.vuln_id
                           ORDER BY hosts DESC, cvss DESC, v.vuln_id LIMIT 10""", fp)
    top_checks = db.rows(f"""SELECT v.vuln_id id, MAX(v.name) name, COUNT(DISTINCT v.ip) hosts, COUNT(*) n,
                               MAX({SEV_RANK.format(c='v.severity')}) worst
                             {f_from} WHERE {fs} AND v.vuln_id NOT LIKE 'CVE-%' GROUP BY v.vuln_id
                             ORDER BY worst DESC, hosts DESC, v.vuln_id LIMIT 8""", fp)
    rank = {5: "critical", 4: "high", 3: "medium", 2: "low", 1: "info"}
    for r in top_cves + top_checks:
        r["severity"] = rank.get(r.pop("worst", 1), "info")
    oldest = db.rows(f"""SELECT v.id, v.ip, v.port, v.vuln_id, v.name, v.severity, v.cvss, v.kev, v.first_seen,
                           CAST(julianday('now') - julianday(v.first_seen) AS INTEGER) age_days, h.hostname
                         {f_from} WHERE {fs} AND v.severity IN ('critical','high') AND v.first_seen IS NOT NULL
                         ORDER BY v.first_seen ASC, {SEV_RANK.format(c='v.severity')} DESC, v.id LIMIT 8""", fp)
    age_edges = [("d7", "≤ 7 days", 0, 7), ("d30", "8–30 days", 7, 30), ("d90", "31–90 days", 30, 90),
                 ("d180", "91–180 days", 90, 180), ("older", "> 180 days", 180, 100000)]
    age = {k: {s: 0 for s in SEVS} for k, *_ in age_edges}
    case = " ".join(f"WHEN julianday('now') - julianday(v.first_seen) <= {hi} THEN '{k}'" for k, _l, _lo, hi in age_edges)
    for r in db.rows(f"SELECT CASE {case} ELSE 'older' END b, {_SEV_CASE} s, COUNT(*) n {f_from} WHERE {fs} GROUP BY 1, 2", fp):
        age[r["b"]][r["s"]] += r["n"]
    by_source = {}
    for r in db.rows(f"SELECT v.source s, COUNT(*) n {f_from} WHERE {fs} GROUP BY v.source", fp):
        toks = {_engine(t) for t in evidence.tokens(r["s"])} or {"unknown"}
        for t in toks:
            by_source[t] = by_source.get(t, 0) + r["n"]
    by_category = db.rows(f"""SELECT COALESCE(NULLIF(v.category,''),'uncategorised') category, COUNT(*) n {f_from} WHERE {fs}
                              GROUP BY 1 ORDER BY n DESC LIMIT 10""", fp)
    top_hosts = db.rows(f"""SELECT v.ip, MAX(h.hostname) hostname, COUNT(*) n, SUM(v.severity='critical') critical,
                              SUM(v.severity='high') high, SUM(v.kev=1) kev {f_from} WHERE {fs}
                            GROUP BY v.ip ORDER BY critical DESC, high DESC, n DESC LIMIT 8""", fp)
    # opened vs fixed per week (fixed = last seen while still open, the scan that stopped finding it)
    weeks = _weeks(12)
    fa, fap = finding_where(dict(sc, status="open|in-progress|fixed|accepted", vuln_evidence=kind))[0].sql()
    wi, wip = _week_index(weeks, "v.first_seen")
    opened = [0] * len(weeks)
    for r in db.rows(f"SELECT {wi} w, COUNT(*) n {f_from} WHERE {fa} AND v.first_seen>=? GROUP BY 1", wip + fap + [weeks[0][1]]):
        if r["w"] is not None:
            opened[r["w"]] += r["n"]
    wi2, wip2 = _week_index(weeks, "v.last_seen")
    fixed = [0] * len(weeks)
    for r in db.rows(f"SELECT {wi2} w, COUNT(*) n {f_from} WHERE {fa} AND v.status='fixed' AND v.last_seen>=? GROUP BY 1",
                     wip2 + fap + [weeks[0][1]]):
        if r["w"] is not None:
            fixed[r["w"]] += r["n"]
    vt = vulnview.totals(_ip_scope(sc, "v.ip")[0], _ip_scope(sc, "v.ip")[1])
    return {
        "totals": vt,
        "kpis": {"open": tot["n"] or 0, "open_active": vt["active"], "open_all": vt["all"], "hosts": tot["hosts"] or 0, "kev": tot["kev"] or 0, "likely": tot["likely"] or 0,
                 "cves": tot["cves"] or 0, "critical": sev["critical"]["n"], "high": sev["high"]["n"],
                 "mean_age_days": round(tot["age"]) if tot["age"] is not None else None},
        "by_severity": [{"key": k, "n": sev[k]["n"], "kev": sev[k]["kev"]} for k in SEVS],
        "exploitability": [{"key": k, "label": lab, "n": epss[k] or 0} for k, lab in bands],
        "top_cves": top_cves,
        "top_checks": top_checks,
        "oldest": oldest,
        "age": [{"key": k, "label": lab, "by_sev": age[k], "n": sum(age[k].values())} for k, lab, _lo, _hi in age_edges],
        "by_source": [{"source": k, "n": n} for k, n in sorted(by_source.items(), key=lambda kv: (-kv[1], kv[0]))],
        "by_category": by_category,
        "top_hosts": top_hosts,
        "weekly": {"labels": [w[0] for w in weeks], "opened": opened, "fixed": fixed},
    }


# ------------------------------------------------------------------ Risky services
def tab_risky(sc):
    ss, sp = service_where(sc).sql()
    svc_from = "FROM ports p LEFT JOIN hosts h ON h.ip=p.ip"
    per_port = {r["port"]: r for r in db.rows(f"""SELECT p.port, COUNT(*) n, COUNT(DISTINCT p.ip) hosts,
                                                 MAX(COALESCE(NULLIF(p.service,''),'')) service
                                                 {svc_from} WHERE {ss} GROUP BY p.port""", sp)}
    groups = []
    for key, label, ports in RISKY_GROUPS:
        present = [per_port[x] for x in ports if x in per_port]
        n = sum(r["n"] for r in present)
        hosts = 0
        if present:
            qs = ",".join("?" * len(present))
            hosts = _n(f"SELECT COUNT(DISTINCT p.ip) {svc_from} WHERE {ss} AND p.port IN ({qs})", sp + [r["port"] for r in present])
        groups.append({"key": key, "label": label, "ports": ports, "n": n, "hosts": hosts,
                       "by_port": [{"port": r["port"], "n": r["n"]} for r in sorted(present, key=lambda r: -r["n"])]})
    risky = db.one(f"""SELECT COUNT(*) n, COUNT(DISTINCT p.ip) hosts, SUM(p.port<>22) non_ssh {svc_from}
                       WHERE {ss} AND p.risk>={RISKY_MIN}""", sp)
    by_port = db.rows(f"""SELECT p.port, COUNT(*) n, MAX(COALESCE(NULLIF(p.service,''),'')) service {svc_from}
                          WHERE {ss} AND p.risk>={RISKY_MIN} GROUP BY p.port ORDER BY n DESC, p.port LIMIT 10""", sp)
    top_ports = db.rows(f"""SELECT p.port, LOWER(MAX(COALESCE(p.proto,'tcp'))) proto, COUNT(*) n, COUNT(DISTINCT p.ip) hosts,
                              MAX(COALESCE(NULLIF(p.service,''),'')) service, MAX(p.risk) risk {svc_from} WHERE {ss}
                            GROUP BY p.port ORDER BY n DESC, p.port LIMIT 15""", sp)
    uncommon = [dict(r) for r in sorted(per_port.values(), key=lambda r: (-r["n"], r["port"])) if r["port"] not in COMMON_PORTS][:12]
    unusual = []
    for r in db.rows(f"""SELECT LOWER(p.service) service, p.port, COUNT(*) n, COUNT(DISTINCT p.ip) hosts {svc_from}
                         WHERE {ss} AND COALESCE(p.service,'')<>'' GROUP BY LOWER(p.service), p.port""", sp):
        exp = DEFAULT_PORTS.get(r["service"])
        if exp and r["port"] not in exp:
            unusual.append(dict(r, expected=sorted(exp)))
    unusual.sort(key=lambda r: (-r["n"], r["service"], r["port"]))
    by_asn = db.rows(f"""SELECT h.asn asn, MAX(h.asn_holder) holder, COUNT(*) n {svc_from} WHERE {ss} AND p.risk>={RISKY_MIN}
                         AND COALESCE(h.asn,'')<>'' GROUP BY h.asn ORDER BY n DESC LIMIT 8""", sp)
    top_hosts = db.rows(f"""SELECT p.ip, MAX(h.hostname) hostname, COUNT(*) n, GROUP_CONCAT(p.port) ports, MAX(p.risk) risk
                            {svc_from} WHERE {ss} AND p.risk>={RISKY_MIN} GROUP BY p.ip ORDER BY n DESC, risk DESC, p.ip LIMIT 8""", sp)
    for r in top_hosts:
        r["ports"] = sorted({int(x) for x in str(r["ports"] or "").split(",") if x.strip().isdigit()})[:8]
    return {
        "kpis": {"risky": risky["n"] or 0, "risky_hosts": risky["hosts"] or 0, "non_ssh": risky["non_ssh"] or 0,
                 "services": sum(r["n"] for r in per_port.values()), "distinct_ports": len(per_port),
                 "uncommon": sum(r["n"] for r in per_port.values() if r["port"] not in COMMON_PORTS),
                 "unusual": sum(r["n"] for r in unusual), "risk_min": RISKY_MIN},
        "groups": groups,
        "risky_by_port": by_port,
        "top_ports": top_ports,
        "uncommon_ports": uncommon,
        "unusual": unusual[:12],
        "risky_by_asn": by_asn,
        "top_hosts": top_hosts,
        "trend": _cumulative_daily(f"{svc_from} WHERE {ss} AND p.risk>={RISKY_MIN}", sp, "p.first_seen"),
    }


# ------------------------------------------------------------------ Applications / Web
def tab_apps(sc):
    from .ui_certweb import PANEL_RE, _HEADER_NAMES, _jarr, _tech_name
    ws, wp = _ip_scope(sc, "web.ip")
    conn = db.get_conn()
    one = lambda sql, prm=(): conn.execute(sql, prm).fetchone()   # noqa: E731
    t = one(f"""SELECT COUNT(*), COUNT(DISTINCT ip), SUM(scheme='https'), SUM(scheme='http' AND status BETWEEN 200 AND 299),
                       SUM(status BETWEEN 200 AND 399), SUM(COALESCE(cdn,'')<>'' OR COALESCE(waf,'')<>''),
                       SUM(UPPER(TRIM(COALESCE(tls_grade,'')))='F'), SUM(login_form=1)
                FROM web WHERE {ws}""", wp)
    total, hosts, https, cleartext, _answered, fronted, grade_f, login_forms = [x or 0 for x in t]
    # technologies with versions, from the fingerprint list ("jQuery 3.5.1" = jQuery at 3.5.1)
    tech = {}
    for r in conn.execute(f"""SELECT TRIM(j.value) v, COUNT(DISTINCT web.ip || ':' || web.port) n FROM web,
                              json_each({_jarr('web.tech')}) j WHERE {ws} AND j.type='text' GROUP BY v""", wp):
        raw = str(r[0] or "")
        name = _tech_name(raw)
        if not name or len(name) > 80:
            continue
        ver = raw[len(name):].strip(" :/v") if raw.lower().startswith(name.lower()) else ""
        rec = tech.setdefault(name.lower(), {"name": name, "n": 0, "versions": {}})
        rec["n"] += r[1]
        if ver:
            rec["versions"][ver] = rec["versions"].get(ver, 0) + r[1]
    techs = sorted(tech.values(), key=lambda x: (-x["n"], x["name"].lower()))[:14]
    for x in techs:
        x["versions"] = [{"v": k, "n": n} for k, n in sorted(x["versions"].items(), key=lambda kv: (-kv[1], kv[0]))[:6]]
    # software and versions on every open service (nmap product / version): outdated builds stand out here
    ss, sp = service_where(sc).sql()
    soft = {}
    for r in db.rows(f"""SELECT p.product, COALESCE(NULLIF(p.version,''),'') version, COUNT(*) n,
                           SUM(EXISTS (SELECT 1 FROM web w2 WHERE w2.ip=p.ip AND w2.port=p.port)) web
                         FROM ports p LEFT JOIN hosts h ON h.ip=p.ip WHERE {ss} AND COALESCE(p.product,'')<>''
                         GROUP BY p.product, 2""", sp):
        rec = soft.setdefault(r["product"], {"product": r["product"], "n": 0, "web": 0, "versions": []})
        rec["n"] += r["n"]
        rec["web"] += r["web"] or 0
        if r["version"]:
            rec["versions"].append({"v": r["version"], "n": r["n"]})
    software = sorted(soft.values(), key=lambda x: (-x["n"], x["product"].lower()))[:14]
    for x in software:
        x["versions"] = sorted(x["versions"], key=lambda v: (-v["n"], v["v"]))[:5]
    servers = {}
    for r in conn.execute(f"SELECT TRIM(server) s, COUNT(*) n FROM web WHERE {ws} AND COALESCE(TRIM(server),'')<>'' GROUP BY s", wp):
        head = r[0].split("/", 1)[0].strip()
        name = _tech_name(head) or head
        rec = servers.setdefault(name.lower(), {"name": name, "n": 0})
        rec["n"] += r[1]
    top_servers = sorted(servers.values(), key=lambda x: (-x["n"], x["name"].lower()))[:10]
    panels, panel_n = [], 0
    for r in conn.execute(f"""SELECT TRIM(title) t, COUNT(*) n, COUNT(DISTINCT ip) h FROM web WHERE {ws} AND COALESCE(TRIM(title),'')<>''
                              GROUP BY t ORDER BY n DESC""", wp):
        if PANEL_RE.search(r[0]):
            panel_n += r[1]
            if len(panels) < 8:
                panels.append({"title": r[0], "n": r[1], "hosts": r[2]})
    # HSTS only means something over HTTPS: it is counted on HTTPS services alone (the list link adds scheme=https),
    # every other header over every web service
    hdr = {}
    for r in conn.execute(f"""SELECT LOWER(TRIM(j.value)) h, COUNT(DISTINCT web.ip || ':' || web.port) n FROM web,
                              json_each({_jarr('web.missing_headers')}) j WHERE {ws}
                              AND (LOWER(TRIM(j.value))<>'strict-transport-security' OR web.scheme='https') GROUP BY h""", wp):
        if r[0]:
            hdr[r[0]] = hdr.get(r[0], 0) + r[1]
    missing = [{"key": k, "header": _HEADER_NAMES.get(k, k.title()), "n": n,
                "of": https if k == "strict-transport-security" else total}
               for k, n in sorted(hdr.items(), key=lambda kv: (-kv[1], kv[0]))]
    grades = [{"grade": r[0], "n": r[1]} for r in conn.execute(
        f"SELECT UPPER(TRIM(tls_grade)) g, COUNT(*) FROM web WHERE {ws} AND COALESCE(TRIM(tls_grade),'')<>'' GROUP BY g ORDER BY g", wp)]
    status = {}
    for r in conn.execute(f"SELECT status, COUNT(*) FROM web WHERE {ws} GROUP BY status", wp):
        try:
            k = f"{int(r[0]) // 100}xx" if 100 <= int(r[0]) < 600 else "none"
        except (TypeError, ValueError):
            k = "none"
        status[k] = status.get(k, 0) + r[1]
    providers = db.rows(f"""SELECT h.asn asn, MAX(h.asn_holder) holder, COUNT(*) n FROM web LEFT JOIN hosts h ON h.ip=web.ip
                            WHERE {ws} AND COALESCE(h.asn,'')<>'' GROUP BY h.asn ORDER BY n DESC LIMIT 8""", wp)
    return {
        "kpis": {"web": total, "hosts": hosts, "https": https, "cleartext": cleartext, "panels": panel_n,
                 "login_forms": login_forms, "grade_f": grade_f, "fronted": fronted,
                 "missing_csp": hdr.get("content-security-policy", 0), "missing_hsts": hdr.get("strict-transport-security", 0)},
        "technologies": techs, "software": software, "servers": top_servers, "panels": panels,
        "missing_headers": missing, "tls_grades": grades,
        "status_classes": [{"key": k, "n": n} for k, n in sorted(status.items())], "providers": providers,
    }


# ------------------------------------------------------------------ Certificates & domains
def _certs(sc):
    from .ui_certweb import _load_certs
    ips = _scope_ips(sc)
    if ips is not None and not ips:
        return [], {}, 0
    return _load_certs(ips)


def _domains(sc, certs):
    """Registered domains with their host names: seeds (domain / host), discovered sub-domains, host names of the
    addresses in scope, and the names on their certificates."""
    from .attribution import registrable
    names = {}

    def add(name, kind):
        n = str(name or "").strip().lower().rstrip(".")
        if n.startswith("*."):
            n = n[2:]
        if not n or not re.fullmatch(r"[a-z0-9_.-]+\.[a-z]{2,}", n):
            return
        reg = registrable(n)
        if reg:
            names.setdefault(n, set()).add(kind)

    tg = [int(x) for x in sc.get("target", "").split("|") if x.isdigit()] if sc else []
    if not sc:
        for r in db.rows("SELECT value FROM targets WHERE kind IN ('domain','host')"):
            add(str(r["value"]).split("/")[0], "seed")
        for r in db.rows("SELECT host FROM subdomains"):
            add(r["host"], "subdomain")
    elif tg and set(sc) == {"target"}:
        qs = ",".join("?" * len(tg))
        for r in db.rows(f"SELECT value FROM targets WHERE kind IN ('domain','host') AND id IN ({qs})", tg):
            add(str(r["value"]).split("/")[0], "seed")
        for r in db.rows(f"SELECT host FROM subdomains WHERE target_id IN ({qs})", tg):
            add(r["host"], "subdomain")
    hs, hp = host_where(sc).sql()
    host_ns = {}
    for r in db.rows(f"SELECT LOWER(h.hostname) hn, COUNT(*) n FROM hosts h WHERE {hs} AND COALESCE(h.hostname,'')<>'' GROUP BY 1", hp):
        add(r["hn"], "host")
        host_ns[r["hn"]] = r["n"]
    for c in certs:
        for nm in [c.get("cn")] + list(c.get("sans") or []):
            add(nm, "cert")
    reg = {}
    for n, kinds in names.items():
        d = registrable(n)
        rec = reg.setdefault(d, {"domain": d, "names": 0, "hosts": 0, "seed": False, "cert_names": 0, "subdomains": 0})
        rec["names"] += 1
        rec["hosts"] += host_ns.get(n, 0)
        rec["seed"] = rec["seed"] or "seed" in kinds
        rec["cert_names"] += 1 if "cert" in kinds else 0
        rec["subdomains"] += 1 if "subdomain" in kinds else 0
    regs = sorted(reg.values(), key=lambda r: (-r["names"], r["domain"]))
    return {"registered": regs, "hostnames": len(names), "host_names": sum(1 for k in names.values() if "host" in k),
            "below_registered": sum(1 for n in names if n != registrable(n)),
            "subdomains_discovered": sum(1 for k in names.values() if "subdomain" in k)}


def summary_counts():
    """Certificate and domain totals for the legacy /api/easm/dashboards summary (the Overview's tiles): the same
    certificate set as the Certificates page and the same domain model as the Certificates & domains tab."""
    certs = _certs({})[0]
    dom = _domains({}, certs)
    return {"certs": len(certs), "domains": len(dom["registered"]), "subdomains": dom["below_registered"]}


def tab_certs(sc):
    from .ui_certweb import _summary
    certs, groups, intercepted = _certs(sc)
    s = _summary(certs, groups, intercepted)
    soon = sorted((c for c in certs if c["days"] is not None and c["days"] >= 0), key=lambda c: (c["days"], c["key"]))[:8]
    dom = _domains(sc, certs)
    protos = {}
    keys = {}
    for c in certs:
        for p in set(c.get("protocols") or []):
            protos[p] = protos.get(p, 0) + 1
        k = str(c.get("ksize") or "").strip()
        if k and k != "—":
            keys[k] = keys.get(k, 0) + 1
    return {
        "kpis": {"certs": s["total"], "expired": s["buckets"].get("expired", 0),
                 "expiring_30": s["buckets"].get("d7", 0) + s["buckets"].get("d30", 0),
                 "self_signed": s["self_signed"], "wildcard": s["wildcard"], "weak": s["weak"],
                 "shared": s["shared_certs"], "intercepted": s["intercepted"],
                 "domains": len(dom["registered"]), "hostnames": dom["hostnames"],
                 "subdomains": dom["subdomains_discovered"], "host_names": dom["host_names"]},
        "buckets": [{"key": k, "label": s["bucket_labels"].get(k, k), "n": n} for k, n in s["buckets"].items()],
        "issuers": s["issuers"][:10], "issuer_total": len(s["issuers"]),
        "grades": [{"grade": k, "n": n} for k, n in s["grades"].items()],
        "key_sizes": [{"key": k, "n": n} for k, n in sorted(keys.items(), key=lambda kv: -kv[1])[:6]],
        "protocols": [{"key": k, "n": n} for k, n in sorted(protos.items(), key=lambda kv: -kv[1])[:6]],
        "soonest": [{"name": c["name"], "cn": c["cn"], "ip": c["ip"], "port": c["port"], "key": c["key"], "issuer": c["issuer"],
                     "days": c["days"], "bucket": c["bucket"], "self_signed": c["self_signed"]} for c in soon],
        "shared": s["shared"][:6],
        "domains": dom["registered"][:12], "domain_total": len(dom["registered"]),
    }


# ------------------------------------------------------------------ Changes (logbook)
def tab_changes(sc):
    cs, cp = _ip_scope(sc, "c.ip")
    fam_labels = {k: lab for k, lab, _ in _CHANGE_FAMILIES}
    scans = db.rows("""SELECT id, kind, status, profile, started_at, finished_at, ips_total, ips_up, ports_found, vulns_found, vulns_found_all,
                         target_id FROM scans ORDER BY COALESCE(started_at,'') DESC, id DESC LIMIT 12""")
    sids = [s["id"] for s in scans]
    per = {}
    if sids:
        qs = ",".join("?" * len(sids))
        for r in db.rows(f"SELECT c.scan_id sid, c.kind, COUNT(*) n FROM changes c WHERE {cs} AND c.scan_id IN ({qs}) GROUP BY 1, 2", cp + sids):
            f = change_family(r["kind"])
            per.setdefault(r["sid"], {}).setdefault(f, 0)
            per[r["sid"]][f] += r["n"]
    labels = {r["id"]: r["label"] for r in db.rows("SELECT id, COALESCE(NULLIF(label,''), value) label FROM targets")}
    for s in scans:
        s["changes"] = per.get(s["id"], {})
        s["total_changes"] = sum(s["changes"].values())
        s["seed"] = labels.get(s.get("target_id"))
        try:
            from datetime import datetime
            a = datetime.fromisoformat(str(s["started_at"]).replace("Z", "+00:00"))
            b = datetime.fromisoformat(str(s["finished_at"]).replace("Z", "+00:00")) if s.get("finished_at") else None
            s["duration_s"] = int((b - a).total_seconds()) if b else None
        except (TypeError, ValueError):
            s["duration_s"] = None
    latest = next((s for s in scans if s["status"] in ("ok", "done", "finished", "completed") and s.get("finished_at")), None)
    totals, seen = {}, {}
    for r in db.rows(f"SELECT c.kind, COUNT(*) n FROM changes c WHERE {cs} GROUP BY c.kind", cp):
        f = change_family(r["kind"])
        totals[f] = totals.get(f, 0) + r["n"]
        seen.setdefault(f, set()).add(str(r["kind"] or ""))
    days = 30
    base = db.now().replace(hour=0, minute=0, second=0, microsecond=0) - timedelta(days=days - 1)
    daily = {k: [0] * days for k, _l, _x in _CHANGE_FAMILIES}
    dlabels = [(base + timedelta(days=i)).strftime("%b %d").replace(" 0", " ") for i in range(days)]
    for r in db.rows(f"""SELECT CAST(julianday(substr(c.at,1,10)) - julianday(?) AS INTEGER) d, c.kind, COUNT(*) n
                         FROM changes c WHERE {cs} AND c.at>=? GROUP BY 1, 2""", [base.strftime("%Y-%m-%d")] + cp + [db.iso(base)]):
        if r["d"] is not None and 0 <= r["d"] < days:
            daily[change_family(r["kind"])][r["d"]] += r["n"]
    recent = db.rows(f"""SELECT c.id, c.at, c.ip, c.port, c.kind, c.severity, c.detail, c.scan_id, c.acknowledged, h.hostname
                         FROM changes c LEFT JOIN hosts h ON h.ip=c.ip WHERE {cs} ORDER BY c.at DESC, c.id DESC LIMIT 14""", cp)
    for r in recent:
        r["family"] = change_family(r["kind"])
    open_n = _n(f"SELECT COUNT(*) FROM changes c WHERE {cs} AND COALESCE(c.acknowledged,0)=0", cp)
    top_hosts = db.rows(f"""SELECT c.ip, MAX(h.hostname) hostname, COUNT(*) n FROM changes c LEFT JOIN hosts h ON h.ip=c.ip
                            WHERE {cs} AND c.at>=? GROUP BY c.ip ORDER BY n DESC, c.ip LIMIT 8""", cp + [db.iso(base)])
    return {
        # the change kinds behind each family, so a family's number opens #changes?kind=… holding exactly those rows
        "families": [{"key": k, "label": lab, "kinds": sorted(set(kinds) | seen.get(k, set()))} for k, lab, kinds in _CHANGE_FAMILIES],
        "latest": {"scan": latest["id"], "started_at": latest["started_at"], "finished_at": latest["finished_at"],
                   "changes": latest["changes"], "total": latest["total_changes"]} if latest else None,
        "kpis": {"total": sum(totals.values()), "open": open_n, **{k: totals.get(k, 0) for k in fam_labels}},
        "scans": list(reversed(scans)),
        "daily": {"labels": dlabels, "series": daily},
        "recent": recent,
        "top_hosts": top_hosts,
    }


_TAB_FN = {"summary": tab_summary, "vulns": tab_vulns, "risky": tab_risky, "apps": tab_apps, "certs": tab_certs,
           "changes": tab_changes}


@router.get("/api/easm/dashboards/tabs/{tab}")
def dashboard_tab(tab: str, request: Request):
    """One dashboard tab. Query: target, asn, country (| for several) narrow every widget to those hosts; evidence
    (active — the default — | passive | all, easm/vulnview.py) chooses which findings the Summary and Vulnerabilities
    tabs count."""
    if tab not in _TAB_FN:
        raise HTTPException(404, f"unknown dashboard tab — one of {', '.join(TABS)}")
    t0 = time.perf_counter()
    sc = scope_params(dict(request.query_params))
    kind = vulnview.kind(dict(request.query_params))
    out = _TAB_FN[tab](sc, kind) if tab in ("summary", "vulns") else _TAB_FN[tab](sc)
    out.update({"tab": tab, "scope": sc, "evidence_kind": kind, "options": _options(), "generated_at": db.iso(),
                "last_scan": db.one("SELECT id, status, started_at, finished_at FROM scans ORDER BY COALESCE(started_at,'') DESC, id DESC LIMIT 1"),
                "took_ms": round((time.perf_counter() - t0) * 1000, 1)})
    return out

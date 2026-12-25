"""Overview (landing page) insights API: everything the Overview adds on top of /api/easm/overview, in one call.

GET /api/easm/overview/insights — read-only, aggregated in SQL (plus one pass over the certificates, shared with the
Certificates page so both count the same rows). It answers in a few tens of milliseconds on thousands of hosts.

  insights   top observations on the surface, grouped by severity, each with the rows it covers, the distinct hosts
             it touches and the deep link (#route?filter) of the list page that shows exactly those rows:
             known-exploited CVEs, critical findings, expired / expiring / self-signed certificates, deprecated TLS,
             risky exposed services (remote desktop, Telnet, databases, in-memory stores, file sharing, SNMP),
             login / admin panels, cleartext HTTP, and services no engine is recorded for.
  trend      the surface as it stood when each of the last scans ended: live hosts, open ports, open findings.
             Rebuilt from first_seen / last_seen, so a port that is closed now still counts at the scans that saw it
             open; the last point equals today's totals. Each point also carries what that scan itself recorded.
  since      changes written by each seed's latest ended scan, grouped (new hosts, new / closed ports, new / fixed
             findings, certificate changes), with the scan ids so the Changes page can show exactly those rows.
  inventory  asset counts by type (IP addresses, services, web apps, certificates, domains, sub-domains, identities)
             and the on-premises / cloud split over every live host.
  seeds      per seed: live hosts, open services, open findings (critical, high, KEV), last scan.

Every finding number counts the ?evidence= kind of easm/vulnview.py: active (default) | passive | all; the trend's
`now`, each seed and the response carry findings_active / findings_all beside it.
"""
from fastapi import APIRouter, Request

from . import db, ui_certweb, ui_exposure, vulnview

router = APIRouter()

_NOT_TELCO = "vuln_id NOT LIKE 'telco-exposure-%'"
_SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

# exposed services that should rarely face the internet: (key, severity, title, detail, ports)
RISKY_SERVICES = [
    ("svc-remote", "high", "Remote desktop exposed", "RDP or VNC reachable from the internet", (3389, 5900, 5901)),
    ("svc-telnet", "high", "Telnet exposed", "Cleartext remote login on port 23", (23, 2323)),
    ("svc-db", "high", "Databases exposed", "MySQL, PostgreSQL, MSSQL, Oracle, MongoDB, Elasticsearch, CouchDB",
     (3306, 5432, 1433, 1521, 27017, 27018, 9200, 9300, 5984, 9042)),
    ("svc-cache", "high", "In-memory stores exposed", "Redis or Memcached reachable from the internet", (6379, 11211)),
    ("svc-files", "medium", "File sharing exposed", "SMB, NetBIOS, FTP or NFS", (445, 139, 21, 2049)),
    ("svc-mgmt", "medium", "Legacy management protocols", "SNMP or PPTP reachable from the internet", (161, 1723)),
]

# hosting providers whose address space counts as cloud in the on-premises / cloud split (org or ASN holder)
_CLOUD_WORDS = ("amazon", "aws", "google", "azure", "microsoft", "cloudflare", "oracle", "alibaba", "digitalocean",
                "hetzner", "ibm", "akamai", "fastly", "linode", "ovh", "vultr", "tencent")
_PRIV_LOCAL = {"root", "admin", "administrator", "postmaster", "webmaster", "hostmaster", "abuse", "sysadmin", "devops",
               "security"}


def _int(v):
    return int(v or 0)


def _q(route, **kw):
    """#route?k=v deep link; values with | are kept as-is (the list pages split them)."""
    qs = "&".join(f"{k}={v}" for k, v in kw.items() if v not in (None, ""))
    return f"#{route}" + (f"?{qs}" if qs else "")


def _insights(c, kind="active"):
    out = []
    vk = vulnview.sql(kind, "")

    def add(key, sev, title, detail, count, assets, href, noun):
        if count:
            out.append({"key": key, "severity": sev, "title": title, "detail": detail, "count": _int(count),
                        "assets": _int(assets), "noun": noun, "href": href})

    # findings of the kind (the Vulnerabilities page with the same evidence= counts the same rows)
    k = c.execute(f"""SELECT COUNT(*), COUNT(DISTINCT ip), COUNT(DISTINCT vuln_id) FROM vulns
                      WHERE {vk} AND kev=1""").fetchone()
    add("kev", "critical", "Known-exploited vulnerabilities",
        f"{_int(k[2])} CVE{'s' if _int(k[2]) != 1 else ''} on the CISA KEV list — remediate first", k[0], k[1],
        _q("vulns", kev=1, evidence=kind), "finding")
    cr = c.execute(f"""SELECT COUNT(*), COUNT(DISTINCT ip) FROM vulns
                       WHERE {vk} AND severity='critical'""").fetchone()
    add("critical", "critical", "Critical findings", "Open findings rated critical", cr[0], cr[1],
        _q("vulns", severity="critical", evidence=kind), "finding")

    # certificates: the Certificates page's own loader, so the counts match its tiles and filters
    certs, _groups, _icpt = ui_certweb._load_certs()
    exp = [x for x in certs if x["bucket"] == "expired"]
    soon = [x for x in certs if x["bucket"] in ("d7", "d30")]
    weak = [x for x in certs if x["weak"]]
    selfs = [x for x in certs if x["self_signed"]]
    hosts = lambda xs: len({x["ip"] for x in xs})   # noqa: E731
    add("cert-expired", "high", "Expired certificates", "Browsers and clients reject these endpoints", len(exp), hosts(exp),
        _q("certificates", bucket="expired"), "certificate")

    # risky services: one grouped pass over the open ports of every listed port number
    allports = sorted({p for *_x, ports in RISKY_SERVICES for p in ports})
    per = {r[0]: (r[1], r[2]) for r in c.execute(
        f"""SELECT port, COUNT(*), COUNT(DISTINCT ip) FROM ports WHERE state='open' AND port IN ({','.join('?' * len(allports))})
            GROUP BY port""", allports)}
    ip_rows = {}
    if per:
        for ip, port in c.execute(f"SELECT ip, port FROM ports WHERE state='open' AND port IN ({','.join('?' * len(allports))})",
                                  allports):
            ip_rows.setdefault(port, set()).add(ip)
    for key, sev, title, detail, ports in RISKY_SERVICES:
        n = sum(per.get(p, (0, 0))[0] for p in ports)
        h = len(set().union(*[ip_rows.get(p, set()) for p in ports])) if n else 0
        present = [p for p in ports if per.get(p)]
        add(key, sev, title, detail, n, h, _q("qservices", port="|".join(str(p) for p in present)), "service")

    add("cert-weak", "medium", "Deprecated TLS protocols", "TLS 1.0 / 1.1 or SSL still offered", len(weak), hosts(weak),
        _q("certificates", weak=1), "certificate")
    add("cert-soon", "medium", "Certificates expiring within 30 days", "Renew before they lapse", len(soon), hosts(soon),
        _q("certificates", bucket="soon"), "certificate")

    # web: login / admin panels (same title pattern as Web exposure) and cleartext HTTP answering 2xx
    pn, ph_ = 0, set()
    for title, n, ips in c.execute("""SELECT TRIM(title), COUNT(*), GROUP_CONCAT(DISTINCT ip) FROM web
                                      WHERE COALESCE(TRIM(title),'')<>'' GROUP BY TRIM(title)"""):
        if ui_certweb.PANEL_RE.search(title):
            pn += n
            ph_.update(str(ips or "").split(","))
    add("web-panels", "medium", "Login and admin panels", "Sign-in or administration pages reachable from the internet",
        pn, len(ph_ - {""}), _q("webexposure", panel=1), "web app")
    ct = c.execute("SELECT COUNT(*), COUNT(DISTINCT ip) FROM web WHERE scheme='http' AND status BETWEEN 200 AND 299").fetchone()
    add("web-cleartext", "low", "Cleartext HTTP", "Pages served over http:// without a redirect to HTTPS", ct[0], ct[1],
        _q("webexposure", cleartext=1), "web app")
    add("cert-self", "low", "Self-signed certificates", "Not issued by a public certificate authority", len(selfs), hosts(selfs),
        _q("certificates", self_signed=1), "certificate")
    # most severe first; known-exploited always leads, then the observations that touch the most hosts
    out.sort(key=lambda r: (_SEV_ORDER.get(r["severity"], 9), r["key"] != "kev", -r["assets"], -r["count"]))
    return out, {"total": len(certs), "expired": len(exp), "soon": len(soon)}


def _trend(c, limit=12, kind="active"):
    hist = f"status<>'{vulnview.RETIRED}' AND {vulnview.evidence_sql(kind, '')}"   # the kind, at any past time
    pts = [dict(r) for r in c.execute(
        f"""SELECT s.id, s.finished_at, s.started_at, s.status, s.scope, s.ips_up, s.ports_found, s.vulns_found, s.vulns_found_all, s.changes,
                   t.label target_label FROM scans s LEFT JOIN targets t ON t.id=s.target_id
            WHERE {ui_exposure._ended('s.')} ORDER BY s.finished_at DESC, s.id DESC LIMIT ?""", (limit,))]
    pts.reverse()
    for p in pts:
        t = p["finished_at"]
        p["hosts"] = c.execute("SELECT COUNT(*) FROM hosts WHERE first_seen<=? AND (up=1 OR last_seen>=?)", (t, t)).fetchone()[0]
        p["ports"] = c.execute("""SELECT COUNT(*) FROM ports WHERE first_seen<=? AND
                                  (state='open' OR (state NOT IN ('claimed','unverified') AND last_seen>=?))""", (t, t)).fetchone()[0]
        p["findings"] = c.execute(f"""SELECT COUNT(*) FROM vulns WHERE {_NOT_TELCO} AND {hist} AND first_seen<=? AND
                                     (status IN ('open','in-progress') OR last_seen>=?)""", (t, t)).fetchone()[0]
    now = {"hosts": c.execute("SELECT COUNT(*) FROM hosts WHERE up=1").fetchone()[0],
           "ports": c.execute("SELECT COUNT(*) FROM ports WHERE state='open'").fetchone()[0],
           "findings": c.execute(f"SELECT COUNT(*) FROM vulns WHERE {vulnview.sql(kind, '')}").fetchone()[0]}
    vt = vulnview.totals()
    now.update(findings_active=vt["active"], findings_all=vt["all"])
    return {"points": pts, "now": now}


def _since(c):
    ids = ui_exposure._latest_scans(c, None)
    groups = {k: {"n": 0, "kinds": list(v)} for k, v in ui_exposure._CHANGE_GROUPS.items()}
    out = {"scan_ids": ids, "total": 0, "groups": groups, "last_scan": None, "previous_finished_at": None}
    if not ids:
        return out
    qm = ",".join("?" * len(ids))
    known = {k: g for g, ks in ui_exposure._CHANGE_GROUPS.items() for k in ks}
    for kind, n in c.execute(f"SELECT kind, COUNT(*) FROM changes WHERE scan_id IN ({qm}) GROUP BY kind", ids):
        g = known.get(kind)
        if g:
            groups[g]["n"] += n
        out["total"] += n
    r = c.execute(f"""SELECT s.id, s.status, s.started_at, s.finished_at, s.scope, t.label target_label FROM scans s
                      LEFT JOIN targets t ON t.id=s.target_id WHERE s.id IN ({qm})
                      ORDER BY s.finished_at DESC, s.id DESC LIMIT 1""", ids).fetchone()
    out["last_scan"] = dict(r) if r else None
    out["previous_finished_at"] = c.execute(
        f"SELECT MAX(finished_at) FROM scans WHERE {ui_exposure._ENDED} AND id NOT IN ({qm})", ids).fetchone()[0]
    return out


def _inventory(c, certs_total):
    cloud_sql = " OR ".join(["LOWER(COALESCE(org,'') || ' ' || COALESCE(asn_holder,'')) LIKE ?"] * len(_CLOUD_WORDS))
    h = c.execute(f"SELECT COUNT(*), SUM(CASE WHEN {cloud_sql} THEN 1 ELSE 0 END) FROM hosts WHERE up=1",
                  [f"%{w}%" for w in _CLOUD_WORDS]).fetchone()
    names = {str(r[0]).lower() for r in c.execute(
        "SELECT value FROM identities UNION SELECT account FROM leaked_creds") if r[0]}
    priv = sum(1 for n in names if n.split("@")[0] in _PRIV_LOCAL)
    one = lambda sql: _int(c.execute(sql).fetchone()[0])   # noqa: E731
    return {
        "hosts": _int(h[0]), "cloud": _int(h[1]), "on_prem": _int(h[0]) - _int(h[1]),
        "services": one("SELECT COUNT(*) FROM ports WHERE state='open'"),
        "web": one("SELECT COUNT(*) FROM web"),
        "certificates": certs_total,
        "domains": one("SELECT COUNT(DISTINCT value) FROM targets WHERE kind IN ('domain','host')"),
        "subdomains": one("SELECT COUNT(*) FROM subdomains"),
        # every DNS name the Domains list holds (sub-domains, live hosts' names, domain seeds, merged by name) — the
        # number on the Overview's Domains card; domains + subdomains above missed the hosts' own names (62 vs 702)
        "dns_names": _dns_names(c),
        "identities": len(names), "privileged_identities": priv,
        "seeds": one("SELECT COUNT(*) FROM targets WHERE enabled=1"),
    }


def _dns_names(c):
    from .ui_tables import _union   # the Domains list's own row source, so the two numbers cannot drift apart
    u, prm = _union(["domain"], [], False)
    return _int(c.execute(f"SELECT COUNT(*) FROM {u} a", prm).fetchone()[0])


def _seeds(c, kind="active"):
    """Per-seed hosts / services / findings for the Overview's "By seed" card. A host belongs to a seed the same way
    every list counts it (db.seed_match_sql: last scanned under it, inside its range, or a name under its domain), so
    the number here equals the list it links to (#qips?target=, #qservices?target=, #vulns?target=). It used to count
    target_id alone, so a domain seed showed 17 hosts while its list held 662."""
    seeds = [dict(r) for r in c.execute("""SELECT id, label, kind, value, enabled, last_scan_at, COALESCE(NULLIF(surface,''),'external') surface
                                           FROM targets ORDER BY id""")]
    vkv = vulnview.sql(kind, "v")
    for s in seeds:
        ms, mp = db.seed_match_sql([s], "h")
        hosts = _int(c.execute(f"SELECT COUNT(*) FROM hosts h WHERE h.up=1 AND {ms}", mp).fetchone()[0])
        svc = _int(c.execute(f"SELECT COUNT(*) FROM ports p JOIN hosts h ON h.ip=p.ip WHERE p.state='open' AND {ms}", mp).fetchone()[0])
        r = c.execute(f"""SELECT SUM(CASE WHEN {vkv} THEN 1 ELSE 0 END),
                                 SUM(CASE WHEN {vkv} AND v.severity='critical' THEN 1 ELSE 0 END),
                                 SUM(CASE WHEN {vkv} AND v.severity='high' THEN 1 ELSE 0 END),
                                 SUM(CASE WHEN {vkv} AND v.kev=1 THEN 1 ELSE 0 END),
                                 {vulnview.count_cols('v', 'findings')}
                          FROM vulns v JOIN hosts h ON h.ip=v.ip WHERE {vulnview.open_sql('v')} AND {ms}""", mp).fetchone()
        tot, crit, high, kev, f_act, _f_pas, f_all = (tuple(r) if r else (0,) * 7)
        s.update(hosts=hosts, services=svc, findings=_int(tot), critical=_int(crit),
                 high=_int(high), kev=_int(kev), findings_active=_int(f_act), findings_all=_int(f_all))
    seeds.sort(key=lambda s: (-s["critical"], -s["findings"], -s["hosts"], s["id"]))
    return seeds


def build(kind="active"):
    c = db.get_conn()
    insights, certs = _insights(c, kind)
    vt = vulnview.totals()
    return {
        "generated_at": db.iso(),
        "evidence_kind": kind, "findings_active": vt["active"], "findings_all": vt["all"],
        "insights": insights,
        "certs": certs,
        "trend": _trend(c, kind=kind),
        "since": _since(c),
        "inventory": _inventory(c, certs["total"]),
        "seeds": _seeds(c, kind),
    }


@router.get("/api/easm/overview/insights")
def overview_insights(request: Request):
    return build(vulnview.kind(dict(request.query_params)))


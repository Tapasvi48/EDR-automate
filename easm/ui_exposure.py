"""Exposure dashboard API: "how exposed are we right now, and what changed in the last scan?" in one call.

GET /api/easm/exposure[?target_id=N] — read-only, aggregated in SQL (no per-host loops) so it answers in a few
milliseconds on thousands of hosts. Counting rules match the Overview and the Vulnerabilities page:
  * live hosts            hosts.up = 1
  * open ports            ports.state = 'open'
  * open findings         the ?evidence= kind of easm/vulnview.py: active (the default: open / in-progress, measured
                          by our engines or confirmed / likely) | passive | all; telco-exposure roll-up rows left out.
                          findings.total_active / findings.total_all are always given
  * certificates          ports.tls JSON on open ports; days left are worked out from `expires` against today when
                          the scanner stored it, otherwise the `days_left` it measured at scan time
  * since last scan       the changes rows written by each seed's latest finished scan (a running scan's changes
                          are not counted until it finishes)
With target_id, every figure is limited to the hosts whose target_id is that seed.
"""
from fastapi import APIRouter, HTTPException, Request

from . import db, vulnview

router = APIRouter()

_NOT_TELCO = "vuln_id NOT LIKE 'telco-exposure-%'"
_SEV_RANK = "CASE severity WHEN 'critical' THEN 5 WHEN 'high' THEN 4 WHEN 'medium' THEN 3 WHEN 'low' THEN 2 ELSE 1 END"
# scanner.py writes closed_port / cert_expiring; older consoles, remote scanners and the demo seeder use the other names
_CHANGE_GROUPS = {
    "new_hosts": ("new_host", "host_back_up"),
    "hosts_down": ("host_down",),
    "new_ports": ("new_port", "port_open"),
    "closed_ports": ("closed_port", "port_closed"),
    "new_findings": ("new_vuln", "vuln_reopened"),
    "fixed_findings": ("vuln_fixed",),
    "cert_changes": ("cert_change", "cert_expiring"),
    "service_changes": ("service_change",),
}
# scans that have ended (whatever the outcome) — a running or queued scan's changes are still being written
def _ended(a=""):
    return f"{a}finished_at IS NOT NULL AND COALESCE({a}status,'') NOT IN ('running','queued','pending')"


_ENDED = _ended()


def _int(v):
    return int(v or 0)


def _latest_scans(c, target_id):
    """Ids of the latest ended scan of each seed (or of the one seed). A seed whose scans were run under another seed's
    scan row (targets.last_scan_id) counts that row too."""
    if target_id is None:
        ids = {r[0] for r in c.execute(f"SELECT MAX(id) FROM scans WHERE {_ENDED} GROUP BY COALESCE(target_id, -1)")}
        ids |= {r[0] for r in c.execute(f"""SELECT t.last_scan_id FROM targets t JOIN scans s ON s.id=t.last_scan_id
                                             WHERE {_ended('s.')}""")}
    else:
        r = c.execute(f"SELECT MAX(id) FROM scans WHERE target_id=? AND {_ENDED}", (target_id,)).fetchone()
        ids = {r[0]} if r and r[0] else set()
        r = c.execute(f"""SELECT t.last_scan_id FROM targets t JOIN scans s ON s.id=t.last_scan_id
                          WHERE t.id=? AND {_ended('s.')}""", (target_id,)).fetchone()
        if r and r[0]:
            ids = {max(ids | {r[0]})}
    return sorted(i for i in ids if i)


def build(target_id=None, kind="active"):
    c = db.get_conn()
    vk = vulnview.sql(kind, "")       # open findings of the kind, on an unaliased vulns
    vkv = vulnview.sql(kind, "v")
    tid = target_id
    # host scope: every figure joins to the seed's hosts through one indexed sub-select
    # a seed's hosts: the same rule as every list (db.seed_match_sql: scanned under it, inside its range, or a name /
    # sub-domain address under its domain); target_id alone missed the hosts a domain seed names (17 of 689)
    hs, hp, ms, mp = "", (), "1", []
    if tid is not None:
        # the seed's hosts: those it found first and every host in its range / under its domain (db.seed_host_sql), as
        # the seed list and its asset list count them; target_id alone left a /26's hosts another seed found first out
        msql, mprm = db.seed_host_sql(tid, "sh")
        hs, hp = f" AND ip IN (SELECT sh.ip FROM hosts sh WHERE {msql})", tuple(mprm)

    hosts = c.execute(f"SELECT COUNT(*) FROM hosts WHERE up=1{hs}", hp).fetchone()[0]
    p = c.execute(f"""SELECT COUNT(*) n, COUNT(DISTINCT NULLIF(service,'')) svc, SUM(risk>=80) risky
                      FROM ports WHERE state='open'{hs}""", hp).fetchone()
    web = c.execute(f"SELECT COUNT(*) FROM web WHERE 1=1{hs}", hp).fetchone()[0]
    v = c.execute(f"""SELECT COUNT(*) total, SUM(severity='critical') critical, SUM(severity='high') high,
                             SUM(severity='medium') medium, SUM(severity='low') low,
                             SUM(severity NOT IN ('critical','high','medium','low') OR severity IS NULL) info,
                             SUM(kev=1) kev, SUM(kev=1 AND severity IN ('critical','high')) kev_ch,
                             COUNT(DISTINCT ip) hosts
                      FROM vulns WHERE {vk}{hs}""", hp).fetchone()
    vt = vulnview.totals("1=1" + hs.replace(" AND ip IN", " AND v.ip IN"), hp)

    # certificate expiry, worked out against today from the stored expiry date (days_left is a scan-time snapshot).
    # Same population and rounding as the Certificates page (ui_certweb): open TLS ports plus web rows that carry TLS
    # for a port without it, and days compared as a real number — CAST(... AS INTEGER) truncated -0.4 days to 0 and
    # kept a certificate that expired this morning in "< 7 days".
    hs_w = hs.replace(" AND ip IN", " AND w.ip IN") if tid is not None else ""
    tls_ok = "tls IS NOT NULL AND tls NOT IN ('', '{}', 'null') AND json_valid(tls)"
    cert = c.execute(f"""WITH src AS (
            SELECT tls FROM ports WHERE state='open' AND {tls_ok}{hs}
            UNION ALL
            SELECT w.tls FROM web w WHERE {tls_ok.replace('tls', 'w.tls')}{hs_w}
              AND NOT EXISTS (SELECT 1 FROM ports p WHERE p.ip=w.ip AND p.port=w.port AND p.state='open'
                              AND p.tls IS NOT NULL AND p.tls NOT IN ('', '{{}}', 'null'))),
        t AS (
            SELECT CASE WHEN julianday(COALESCE(json_extract(tls,'$.expires'), json_extract(tls,'$.not_valid_after'),
                                                json_extract(tls,'$.not_after'))) IS NOT NULL
                        THEN julianday(COALESCE(json_extract(tls,'$.expires'), json_extract(tls,'$.not_valid_after'),
                                                json_extract(tls,'$.not_after'))) - julianday('now')
                        ELSE json_extract(tls,'$.days_left') END d
            FROM src
            WHERE json_extract(tls,'$.intercepted') IS NULL
              AND COALESCE(json_extract(tls,'$.subject'), json_extract(tls,'$.issuer'), json_extract(tls,'$.expires'),
                           json_extract(tls,'$.not_valid_after'), json_extract(tls,'$.not_after'),
                           json_extract(tls,'$.serial'), json_extract(tls,'$.days_left')) IS NOT NULL)
        SELECT COUNT(*) total, SUM(d < 0) expired, SUM(d >= 0 AND d < 7) d7, SUM(d >= 7 AND d < 30) d30,
               SUM(d >= 30 AND d < 90) d90, SUM(d >= 90) later, SUM(d IS NULL) unknown FROM t""", hp + hp).fetchone()

    # since last scan
    scan_ids = _latest_scans(c, tid)
    since = {k: 0 for k in _CHANGE_GROUPS}
    since.update({"other": 0, "total": 0, "recent": [], "scan_ids": scan_ids,
                  "kinds": {g: list(ks) for g, ks in _CHANGE_GROUPS.items()}})   # each tile links to its own changes
    last_scan = None
    if scan_ids:
        qm = ",".join("?" * len(scan_ids))
        cw, cp = f"c.scan_id IN ({qm})", list(scan_ids)
        if tid is not None:
            # a scan row may cover several seeds: keep the changes on this seed's hosts (or made by its own scan) —
            # db.seed_change_sql, the same rule #changes?target=N filters by, so each tile equals its list's total
            sq, sp = db.seed_change_sql(tid, "c")
            cw += " AND " + sq
            cp += sp
        known = {k: g for g, ks in _CHANGE_GROUPS.items() for k in ks}
        for kind, n in c.execute(f"SELECT c.kind, COUNT(*) FROM changes c LEFT JOIN scans s ON s.id=c.scan_id WHERE {cw} GROUP BY c.kind", cp):
            since[known.get(kind, "other")] += n
            since["total"] += n
        since["recent"] = [dict(r) for r in c.execute(
            f"""SELECT c.id, c.at, c.ip, c.port, c.kind, c.severity, c.detail FROM changes c LEFT JOIN scans s ON s.id=c.scan_id
                WHERE {cw} ORDER BY CASE c.severity WHEN 'critical' THEN 5 WHEN 'high' THEN 4 WHEN 'medium' THEN 3
                WHEN 'low' THEN 2 ELSE 1 END DESC, c.id DESC LIMIT 8""", cp)]
        r = c.execute(f"""SELECT s.id, s.target_id, s.status, s.started_at, s.finished_at, s.kind, s.ips_up, s.ports_found,
                                 t.label target_label FROM scans s LEFT JOIN targets t ON t.id=s.target_id
                          WHERE s.id IN ({qm}) ORDER BY s.finished_at DESC, s.id DESC LIMIT 1""", scan_ids).fetchone()
        last_scan = dict(r) if r else None
        prev = c.execute(f"""SELECT MAX(finished_at) FROM scans WHERE {_ENDED} AND id NOT IN ({qm})
                             {'AND target_id=?' if tid is not None else ''}""",
                         scan_ids + ([tid] if tid is not None else [])).fetchone()[0]
        since["previous_finished_at"] = prev

    services = [dict(r) for r in c.execute(f"""SELECT port, proto, COALESCE(NULLIF(service,''),'unknown') service,
                    COUNT(*) n, COUNT(DISTINCT ip) hosts, MAX(risk) risk
                FROM ports WHERE state='open'{hs}
                GROUP BY port, proto, COALESCE(NULLIF(service,''),'unknown')
                ORDER BY MAX(risk) >= 80 DESC, MAX(risk) >= 60 DESC, COUNT(*) DESC, port LIMIT 12""", hp)]

    # riskiest hosts with their worst open finding: one correlated lookup per row, ten rows, indexed on (ip, status, severity)
    risky_hosts = [dict(r) for r in c.execute(f"""SELECT h.ip, h.hostname, h.risk, h.open_ports, h.target_id, t.label target_label,
                (SELECT COUNT(*) FROM vulns v WHERE v.ip=h.ip AND {vkv}) findings,
                (SELECT v.id || char(31) || COALESCE(v.vuln_id,'') || char(31) || COALESCE(v.name,'') || char(31)
                        || COALESCE(v.severity,'') || char(31) || COALESCE(v.kev,0) || char(31) || COALESCE(v.port,'')
                   FROM vulns v WHERE v.ip=h.ip AND {vkv}
                   ORDER BY CASE v.severity WHEN 'critical' THEN 5 WHEN 'high' THEN 4 WHEN 'medium' THEN 3 WHEN 'low' THEN 2 ELSE 1 END DESC,
                            v.kev DESC, COALESCE(v.cvss,0) DESC LIMIT 1) worst
            FROM hosts h LEFT JOIN targets t ON t.id=h.target_id
            WHERE h.up=1{hs.replace(' AND ip IN', ' AND h.ip IN')}
            ORDER BY h.risk DESC, h.open_ports DESC, h.ip_num LIMIT 10""", hp)]
    for h in risky_hosts:
        w = h.pop("worst")
        if w:
            vid, vuln_id, name, sev, kev, port = (w.split("\x1f") + [""] * 6)[:6]
            h["worst"] = {"id": _int(vid), "vuln_id": vuln_id, "name": name, "severity": sev, "kev": kev == "1",
                          "port": _int(port) if port else None}
        else:
            h["worst"] = None

    # per seed: three grouped scans of hosts / ports / vulns, joined in Python by target id
    seeds = [dict(r) for r in c.execute("""SELECT t.id, t.label, t.kind, t.value, t.enabled, t.last_scan_at, t.last_scan_id,
                (SELECT MAX(s.id) FROM scans s WHERE s.target_id=t.id) own_scan FROM targets t ORDER BY t.id""")]
    # per seed with the lists' own membership rule (db.seed_match_sql), so each number equals #qips?target=N
    hc, pc, vc = {}, {}, {}
    for sd in seeds:
        sm, sp = db.seed_match_sql([sd], "h")
        hc[sd["id"]] = c.execute(f"SELECT COUNT(*) FROM hosts h WHERE h.up=1 AND {sm}", sp).fetchone()[0]
        pc[sd["id"]] = c.execute(f"SELECT COUNT(*) FROM ports p JOIN hosts h ON h.ip=p.ip WHERE p.state='open' AND {sm}", sp).fetchone()[0]
        vc[sd["id"]] = tuple(c.execute(f"""SELECT SUM(v.severity='critical'), SUM(v.severity='high'), SUM(v.kev=1)
                               FROM vulns v JOIN hosts h ON h.ip=v.ip WHERE {vkv} AND {sm}""", sp).fetchone())
    scan_ref = {s["id"]: max(x for x in (s["last_scan_id"], s["own_scan"], 0) if x is not None) for s in seeds}
    srows = {}
    if any(scan_ref.values()):
        ids = sorted({i for i in scan_ref.values() if i})
        srows = {r["id"]: dict(r) for r in c.execute(
            f"SELECT id, status, started_at, finished_at FROM scans WHERE id IN ({','.join('?' * len(ids))})", ids)}
    for s in seeds:
        s.pop("own_scan", None)
        crit, high, kev = vc.get(s["id"], (0, 0, 0))
        s.update(hosts=_int(hc.get(s["id"])), ports=_int(pc.get(s["id"])), critical=_int(crit), high=_int(high), kev=_int(kev))
        sc = srows.get(scan_ref[s["id"]])
        s["last_scan"] = sc
        if sc and not s.get("last_scan_at"):
            s["last_scan_at"] = sc.get("finished_at") or sc.get("started_at")

    running = c.execute("SELECT COUNT(*) FROM scans WHERE status IN ('running','queued')").fetchone()[0]
    return {
        "generated_at": db.iso(),
        "target_id": tid,
        "totals": {"hosts": hosts, "open_ports": _int(p["n"]), "services": _int(p["svc"]), "risky_ports": _int(p["risky"]),
                   "web": web},
        "findings": {"total": _int(v["total"]), "critical": _int(v["critical"]), "high": _int(v["high"]),
                     "medium": _int(v["medium"]), "low": _int(v["low"]), "info": _int(v["info"]), "kev": _int(v["kev"]),
                     "kev_critical_high": _int(v["kev_ch"]), "hosts": _int(v["hosts"]), "kind": kind,
                     "total_active": vt["active"], "total_all": vt["all"], "total_passive": vt["passive"]},
        "evidence_kind": kind,
        "certs": {k: _int(cert[k]) for k in ("total", "expired", "d7", "d30", "d90", "later", "unknown")},
        "since": since,
        "last_scan": last_scan,
        "services": services,
        "risky_hosts": risky_hosts,
        "seeds": seeds,
        "scans_running": running,
        "empty": not hosts and not seeds and not scan_ids,
    }


@router.get("/api/easm/exposure")
def exposure(request: Request):
    raw = request.query_params.get("target_id", "").strip()
    tid = None
    if raw:
        try:
            tid = int(raw)
        except ValueError:
            raise HTTPException(400, "target_id must be a number")
        if not db.one("SELECT 1 FROM targets WHERE id=?", (tid,)):
            raise HTTPException(404, "No such seed")
    return build(tid, vulnview.kind(dict(request.query_params)))

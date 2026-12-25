"""Operator reports: the change digest, the executive summary, filtered exports and the certificate inventory.

Digest            what changed in a window (last 24 h, last 7 days, since a date, or since each seed's latest scan):
                  new hosts, hosts gone offline / back, new open ports, closed ports, service / version changes,
                  certificates replaced / renewed, new technologies, attribution changes, new / fixed / re-opened findings
                  (with their confidence and priority), new CVEs and the KEV ones among them, and certificates that expire within
                  N days. JSON, CSV or a self-contained HTML page. `digest_enabled` sends it through the alert channels
                  the owner configured (notify.dispatch: webhook / Teams / Splunk) every `digest_hours`.
Executive summary one printable HTML page (no external assets) for one seed or for everything.
Exports           hosts, ports, findings and certificates as CSV or JSON, with filters. Cells that a spreadsheet would
                  run as a formula (=, +, -, @ first) are prefixed with ' so a hostile page title cannot run in Excel.
Certificates      every TLS certificate the scans read (ports.tls), with the days left recomputed now rather than at
                  scan time, and an alert (kind cert_expiring) once per certificate when it is within alert_cert_days
                  of expiry (`cert_alert_enabled`). Many certificates at once go out as one summary notification.

Nothing here sends packets or calls an outside service: it reads the database and hands notifications to notify.py.
"""
import csv
import html
import io
import json
import math
import os
import threading
from datetime import datetime, timedelta, timezone

from . import db, evidence, notify, vulnview, workflow

SCHEMA = """
CREATE TABLE IF NOT EXISTS ops_state (key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS cert_alerted (
  ip TEXT, port INTEGER, expires TEXT, alert_id INTEGER, alerted_at TEXT, PRIMARY KEY (ip, port, expires));
"""

SETTINGS = {
    "digest_enabled": "0",          # send the change digest through the configured alert channels
    "digest_hours": "24",           # how often, and the window it covers (24 = daily, 168 = weekly)
    "digest_skip_empty": "1",       # do not send a digest in which nothing changed
    "cert_alert_enabled": "1",      # raise an alert once per certificate that expires within alert_cert_days
}
NUM_SETTINGS = {"digest_hours": (1, 24 * 31), "digest_skip_empty": (0, 1)}
for _k, _v in SETTINGS.items():
    db.DEFAULT_SETTINGS.setdefault(_k, _v)

SEV_ORDER = ("critical", "high", "medium", "low", "info", "unknown")
SEV_RANK = {s: i for i, s in enumerate(reversed(SEV_ORDER))}
_ready = set()


def ensure():
    if db.DB_PATH in _ready:
        return
    db.get_conn().executescript(SCHEMA)
    workflow.ensure()
    _ready.add(db.DB_PATH)


def _state(key, default=""):
    r = db.one("SELECT value FROM ops_state WHERE key=?", (key,))
    return r["value"] if r else default


def _set_state(key, value):
    db.get_conn().execute("INSERT INTO ops_state(key, value) VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                          (key, str(value)))


def _int(v, default, lo, hi):
    try:
        return max(lo, min(hi, int(str(v).strip())))
    except (TypeError, ValueError):
        return default


# ------------------------------------------------------------------ seed scope
def seed_filter(tid):
    """(sql, params, target) restricting an `{ip}` column to one seed's assets: hosts the seed scanned, addresses
    inside its range, or names under its domain. Raises LookupError for an unknown seed."""
    t = db.one("SELECT id, label, value, kind FROM targets WHERE id=?", (int(tid),))
    if not t:
        raise LookupError("No such seed")
    conds, prm = ["target_id=?"], [t["id"]]
    kind, d, _ = db.parse_scope(t["value"])
    if kind == "cidr" and d.version == 4:
        conds.append("ip_num BETWEEN ? AND ?")
        prm += [int(d.network_address), int(d.broadcast_address)]
    elif kind == "range" and d[0].version == 4:
        conds.append("ip_num BETWEEN ? AND ?")
        prm += [int(d[0]), int(d[1])]
    elif kind == "ip" and db.ip_to_num(d[0]) is not None:
        conds.append("ip=?")
        prm.append(d[0])
    elif kind == "host":
        conds.append("(lower(hostname)=? OR lower(hostname) LIKE ?)")
        prm += [t["value"].lower(), "%." + t["value"].lower()]
    return "{ip} IN (SELECT ip FROM hosts WHERE " + " OR ".join(conds) + ")", prm, t


def _scope(seed):
    if seed in (None, "", 0, "0"):
        return None, [], None
    return seed_filter(seed)


def _apply(sql, col):
    return sql.replace("{ip}", col) if sql else ""


# ------------------------------------------------------------------ certificates
def parse_time(v):
    if not v:
        return None
    s = str(v).strip()
    try:
        d = datetime.fromisoformat(s.replace("Z", "+00:00"))
        return d if d.tzinfo else d.replace(tzinfo=timezone.utc)
    except ValueError:
        pass
    for fmt in ("%b %d %H:%M:%S %Y %Z", "%b %d %H:%M:%S %Y", "%Y-%m-%d %H:%M:%S", "%Y-%m-%d"):
        try:
            return datetime.strptime(" ".join(s.split()), fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def _cert_status(days, alert_days):
    if days is None:
        return "unknown"
    if days < 0:
        return "expired"
    if days <= alert_days:
        return "expiring"
    if days <= 90:
        return "soon"
    return "ok"


def cert_rows(seed=None, s=None):
    """Every TLS endpoint with a certificate, days left computed now. Proxy-intercepted reads are left out: they
    describe the inspecting proxy, not the target."""
    s = s or db.get_settings()
    alert_days = _int(s.get("alert_cert_days"), 30, 0, 3650)
    sql, prm, _ = _scope(seed)
    now = db.now()
    out = []
    for r in db.rows(f"""SELECT p.ip, p.port, p.service, p.tls, p.last_seen, h.hostname, h.owner, h.lob
                         FROM ports p LEFT JOIN hosts h ON h.ip=p.ip
                         WHERE p.state='open' AND COALESCE(p.tls,'') NOT IN ('', 'null', '{{}}')
                         {('AND ' + _apply(sql, 'p.ip')) if sql else ''}""", prm):
        try:
            t = json.loads(r["tls"]) or {}
        except (TypeError, ValueError):
            continue
        if not isinstance(t, dict) or t.get("intercepted"):
            continue
        exp_raw = t.get("expires") or t.get("not_after") or t.get("notAfter") or ""
        exp = parse_time(exp_raw)
        if exp is None and t.get("days_left") is None and not (t.get("subject") or t.get("issuer")):
            continue   # no certificate facts at all
        days = (exp - now).days if exp else (t.get("days_left") if isinstance(t.get("days_left"), int) else None)
        out.append({"ip": r["ip"], "port": r["port"], "hostname": r["hostname"] or "", "service": r["service"] or "",
                    "subject": str(t.get("subject") or "")[:300], "issuer": str(t.get("issuer") or "")[:300],
                    "sans": ", ".join(t.get("sans") or [])[:2000] if isinstance(t.get("sans"), list) else "",
                    "expires": db.iso(exp) if exp else str(exp_raw or ""), "days_left": days,
                    "status": _cert_status(days, alert_days), "self_signed": bool(t.get("self_signed")),
                    "grade": t.get("grade") or "", "protocols": ", ".join(t.get("protocols") or []) if isinstance(t.get("protocols"), list) else "",
                    "key": t.get("key") or "", "sig_algo": t.get("sig_algo") or "", "owner": r["owner"] or "",
                    "lob": r["lob"] or "", "last_seen": r["last_seen"] or ""})
    out.sort(key=lambda x: (x["days_left"] is None, x["days_left"] if x["days_left"] is not None else 0, x["ip"], x["port"]))
    return out


def cert_inventory(p, s=None):
    """Filtered certificate list + counts. p: seed, status (expired|expiring|soon|ok|unknown, | list), within_days,
    q (ip / host / subject / issuer text), self_signed=1."""
    s = s or db.get_settings()
    rows = cert_rows(p.get("seed"), s)
    counts = {k: 0 for k in ("expired", "expiring", "soon", "ok", "unknown")}
    for r in rows:
        counts[r["status"]] += 1
    sts = [x for x in str(p.get("status") or "").lower().split("|") if x]
    if sts:
        rows = [r for r in rows if r["status"] in sts]
    if str(p.get("within_days") or "").lstrip("-").isdigit():
        n = int(p["within_days"])
        rows = [r for r in rows if r["days_left"] is not None and r["days_left"] <= n]
    if p.get("q"):
        q = str(p["q"]).lower()
        rows = [r for r in rows if q in " ".join(str(r[k]) for k in ("ip", "hostname", "subject", "issuer", "sans")).lower()]
    if str(p.get("self_signed") or "") == "1":
        rows = [r for r in rows if r["self_signed"]]
    distinct = len({(r["subject"], r["issuer"], r["expires"]) for r in rows})
    return {"rows": rows, "total": len(rows), "distinct": distinct, "counts": counts,
            "alert_days": _int(s.get("alert_cert_days"), 30, 0, 3650)}


def _record_delivery(alert_id, delivered, s):
    for channel, _, _ in notify.CHANNELS:
        state = notify.channel_state(s, channel)
        ok, message = delivered.get(channel, (False, ""))
        status = "sent" if ok else ("failed" if state == "ready" else state)
        detail = message or {"ready": "Delivery failed", "off": "Switched off on the Connectors page",
                             "not_configured": "Not configured"}[state]
        db.get_conn().execute("INSERT OR REPLACE INTO alert_delivery(alert_id, channel, status, detail, updated_at) VALUES (?,?,?,?,?)",
                              (alert_id, channel, status, detail[:400], db.iso()))


def cert_alert_tick(s=None, individual_max=5):
    """Raise a cert_expiring alert once per certificate (ip, port, expiry date) within alert_cert_days. Up to
    `individual_max` new ones are each notified; more than that are stored as alerts and notified as one summary, so
    switching this on over a large estate cannot flood a channel. A renewed certificate has a new expiry date and is
    watched afresh. Returns {"raised": n, "notified": "individual"|"summary"|"none"}."""
    ensure()
    s = s or db.get_settings()
    if s.get("cert_alert_enabled", "1") != "1":
        return {"raised": 0, "notified": "none", "detail": "cert_alert_enabled is off"}
    alert_days = _int(s.get("alert_cert_days"), 30, 0, 3650)
    due = [r for r in cert_rows(None, s) if r["days_left"] is not None and r["days_left"] <= alert_days and r["expires"]]
    new = [r for r in due if not db.one("SELECT 1 FROM cert_alerted WHERE ip=? AND port=? AND expires=?",
                                        (r["ip"], r["port"], r["expires"]))]
    if not new:
        return {"raised": 0, "notified": "none"}
    c = db.get_conn()
    batch = len(new) > individual_max
    ids = []
    for r in new:
        sev = "high" if r["days_left"] < 0 or r["days_left"] <= 7 else "medium"
        name = r["hostname"] or r["subject"] or r["ip"]
        when = "expired" if r["days_left"] < 0 else f"expires in {r['days_left']} day{'s' if r['days_left'] != 1 else ''}"
        title = f"TLS certificate {when} on {r['ip']}:{r['port']}"
        detail = f"{name}: certificate {when} ({r['expires'][:10]}); issuer {r['issuer'] or 'unknown'}"
        at = db.iso()
        aid = c.execute("INSERT INTO alerts(at, kind, severity, ip, port, title, detail, status, change_id) VALUES (?,?,?,?,?,?,?, 'open', NULL)",
                        (at, "cert_expiring", sev, r["ip"], r["port"], title, detail, )).lastrowid
        c.execute("INSERT OR IGNORE INTO cert_alerted(ip, port, expires, alert_id, alerted_at) VALUES (?,?,?,?,?)",
                  (r["ip"], r["port"], r["expires"], aid, at))
        ids.append(aid)
        if not batch:
            try:
                delivered = notify.dispatch("cert_expiring", sev, r["ip"], r["port"], title, detail, at)
            except Exception:  # noqa: BLE001 — a bad channel never blocks the tick
                delivered = {}
            _record_delivery(aid, delivered, s)
    if batch:
        expired = sum(1 for r in new if r["days_left"] < 0)
        lines = [f"{r['ip']}:{r['port']} {r['hostname'] or r['subject']} — "
                 f"{'expired' if r['days_left'] < 0 else str(r['days_left']) + ' d'} ({r['expires'][:10]})" for r in new[:25]]
        if len(new) > 25:
            lines.append(f"... and {len(new) - 25} more (Certificates page / reports export)")
        try:
            delivered = notify.dispatch("cert_expiring", "high" if expired else "medium", "certificates", None,
                                        f"{len(new)} TLS certificates expire within {alert_days} days ({expired} already expired)",
                                        "\n".join(lines), db.iso())
        except Exception:  # noqa: BLE001
            delivered = {}
        for aid in ids:
            _record_delivery(aid, delivered, s)
    c.commit()
    return {"raised": len(new), "notified": "summary" if batch else "individual"}


# ------------------------------------------------------------------ digest
def _window(period=None, hours=None, since=None, seed_sql=None, seed_prm=()):
    """(since_iso, label) for the digest window."""
    if since:
        d = parse_time(since)
        if not d:
            raise ValueError("since must be an ISO date or date-time")
        return db.iso(d), f"since {db.iso(d)[:16].replace('T', ' ')} UTC"
    if hours:
        h = _int(hours, 24, 1, 24 * 366)
        return db.iso(db.now() - timedelta(hours=h)), f"last {h // 24} days" if h % 24 == 0 and h > 24 else f"last {h} hours"
    period = (period or "daily").lower()
    if period == "weekly":
        return db.iso(db.now() - timedelta(days=7)), "last 7 days"
    if period in ("last-scan", "last_scan", "lastscan"):
        # the start of the latest finished scan of every seed in scope; the earliest of those opens the window.
        # A batch scan counts for each seed it lists (grouping by scans.target_id put every batch in one NULL group,
        # so a seed scanned only in batches fell back to its last scan of its own, however old)
        w = "s.status IN ('ok','done','error','partial') AND s.finished_at IS NOT NULL"
        cover = db.SCAN_SEEDS_SQL.format(where=w)
        if seed_sql:
            r = db.one(f"""WITH cover(id, tid) AS ({cover})
                           SELECT started_at since FROM scans WHERE id=(SELECT MAX(id) FROM cover WHERE tid=? OR tid IS NULL)""",
                       (seed_prm[0],))
        else:
            r = db.one(f"""WITH cover(id, tid) AS ({cover})
                           SELECT MIN(started_at) since FROM scans WHERE id IN (SELECT MAX(id) FROM cover GROUP BY tid)""")
        since_iso = (r or {}).get("since") or db.iso(db.now() - timedelta(hours=24))
        return since_iso, "since the latest scan"
    if period != "daily":
        raise ValueError("period must be daily, weekly or last-scan")
    return db.iso(db.now() - timedelta(hours=24)), "last 24 hours"


def digest(period=None, hours=None, since=None, seed=None, cert_days=None, limit=500, s=None, kind="active"):
    """The change digest. `kind` (active — the default — | passive | all, easm/vulnview.py) chooses which new findings
    are listed and counted; summary.new_findings_active / new_findings_all are always given."""
    ensure()
    s = s or db.get_settings()
    sql, prm, target = _scope(seed)
    since_iso, label = _window(period, hours, since, sql, prm)
    limit = _int(limit, 500, 1, 100000)
    cert_days = _int(cert_days if cert_days not in (None, "") else s.get("alert_cert_days"), 30, 0, 3650)

    def scoped(col):
        return (" AND " + _apply(sql, col)) if sql else ""

    def changes(kinds):
        q = f"""SELECT c.id, c.at, c.ip, c.port, c.kind, c.severity, c.detail, c.scan_id, h.hostname FROM changes c
                LEFT JOIN hosts h ON h.ip=c.ip WHERE c.at>=? AND c.kind IN ({','.join('?' * len(kinds))}){scoped('c.ip')}
                ORDER BY c.id DESC"""
        return db.rows(q, [since_iso, *kinds, *prm])

    new_hosts = db.rows(f"""SELECT ip, hostname, os_guess, open_ports, risk, first_seen, owner FROM hosts
                            WHERE up=1 AND first_seen>=?{scoped('ip')} ORDER BY risk DESC, ip_num""", [since_iso, *prm])
    known = {h["ip"] for h in new_hosts}
    for ch in changes(["new_host"]):     # a host seen before as a passive claim can be "new" by its change row
        if ch["ip"] not in known:
            h = db.one("SELECT ip, hostname, os_guess, open_ports, risk, first_seen, owner FROM hosts WHERE ip=?", (ch["ip"],))
            if h:
                new_hosts.append(h)
                known.add(ch["ip"])
    hosts_down = changes(["host_down"])
    hosts_back = changes(["host_back_up"])
    new_ports = db.rows(f"""SELECT p.ip, p.port, p.proto, p.service, p.product, p.version, p.risk, p.first_seen, p.source,
                                   h.hostname FROM ports p LEFT JOIN hosts h ON h.ip=p.ip
                            WHERE p.state='open' AND (p.first_seen>=? OR EXISTS (SELECT 1 FROM changes c WHERE c.ip=p.ip
                                  AND c.port=p.port AND c.kind='new_port' AND c.at>=?)){scoped('p.ip')}
                            ORDER BY p.risk DESC, p.ip, p.port""", [since_iso, since_iso, *prm])
    closed_ports = changes(["closed_port"])
    service_changes = changes(["service_change"])
    cert_changes = changes(["cert_changed", "cert_renewed"])
    new_tech = changes(["new_tech"])
    attribution_changes = changes(["attribution_changed"])
    vsql = f"""SELECT v.id, v.ip, v.port, v.vuln_id, v.name, v.severity, v.cvss, v.epss, v.kev, v.source, v.status,
                      v.category, v.first_seen, v.confidence, v.confidence_why, COALESCE(v.priority,0) priority, h.hostname
               FROM vulns v LEFT JOIN hosts h ON h.ip=v.ip
               WHERE v.vuln_id NOT LIKE 'telco-exposure-%' AND v.status NOT IN ('fixed','retired')
                 AND NOT EXISTS (SELECT 1 FROM finding_workflow w WHERE w.vid=v.id AND v.status='accepted'
                                 AND w.resolution='false_positive')
                 AND (v.first_seen>=? OR EXISTS (SELECT 1 FROM changes c WHERE c.ip=v.ip AND COALESCE(c.port,-1)=COALESCE(v.port,-1)
                      AND c.kind IN ('new_vuln','vuln_confirmed') AND c.at>=?
                      AND (c.detail LIKE v.vuln_id || ':%' OR c.detail LIKE v.vuln_id || ' confirmed by %')))
                 {scoped('v.ip')}
               ORDER BY CASE lower(v.severity) WHEN 'critical' THEN 5 WHEN 'high' THEN 4 WHEN 'medium' THEN 3 WHEN 'low' THEN 2 ELSE 1 END DESC,
                        v.kev DESC, COALESCE(v.cvss,0) DESC"""
    all_new = db.rows(vsql, [since_iso, since_iso, *prm])
    for f in all_new:
        f["evidence"] = evidence.classify(f.get("source"))
        f["confidence"] = f.get("confidence") or "possible"
        f["vuln_kind"] = vulnview.row_kind(f)
    new_findings = all_new if kind == "all" else [f for f in all_new if f["vuln_kind"] == kind]
    # highest priority first within the list (the order above is severity; priority adds KEV / EPSS / exposure /
    # confidence / criticality) -- only while vuln_priority_enabled is on; otherwise the list stays in severity order
    # and carries no priority (owner, Dec 24: prioritisation lives in VulnManagement)
    from . import priority
    if priority.enabled():
        new_findings.sort(key=lambda f: -(f.get("priority") or 0))
    else:
        for f in all_new:
            f.pop("priority", None)
    fixed = changes(["vuln_fixed"])
    fixed_manual = db.rows(f"""SELECT l.at, v.ip, v.port, v.vuln_id, v.name, v.severity, l.actor FROM finding_workflow_log l
                               JOIN vulns v ON v.id=l.vid WHERE l.field='status' AND l.new='fixed' AND l.at>=?{scoped('v.ip')}
                               ORDER BY l.id DESC""", [since_iso, *prm])
    reopened = changes(["vuln_reopened", "risk_acceptance_expired"])
    new_cves = [f for f in new_findings if str(f["vuln_id"]).upper().startswith("CVE-")]
    new_kev = [f for f in new_findings if f.get("kev")]
    certs = [r for r in cert_rows(seed, s) if r["days_left"] is not None and r["days_left"] <= cert_days]
    # a batch scan has no target_id: it is listed under its scope label, and for a seed when it lists that seed
    scans = db.rows(f"""SELECT s.id, s.target_id, COALESCE(t.label, s.scope) label, t.value, s.status, s.started_at,
                               s.finished_at, s.ips_up, s.ports_found, s.vulns_found, s.vulns_found_all FROM scans s LEFT JOIN targets t ON t.id=s.target_id
                        WHERE s.started_at>=? {('AND ' + db.SCAN_COVERS_SEED) if target else ''} ORDER BY s.id DESC""",
                     [since_iso] + ([target["id"], target["id"]] if target else []))
    # counted = active: measured by our engines, or confirmed / likely by the confidence model (easm/vulnview.py)
    confirmed = [f for f in all_new if f["vuln_kind"] == "active"]
    sev_counts = {k: 0 for k in SEV_ORDER[:5]}
    for f in confirmed:
        k = (f.get("severity") or "info").lower()
        sev_counts[k if k in sev_counts else "info"] += 1
    summary = {
        "new_hosts": len(new_hosts), "hosts_down": len(hosts_down), "hosts_back": len(hosts_back),
        "new_ports": len(new_ports), "closed_ports": len(closed_ports), "service_changes": len(service_changes),
        "cert_changes": len(cert_changes), "new_tech": len(new_tech), "attribution_changes": len(attribution_changes),
        "new_findings": len(new_findings), "new_findings_confirmed": len(confirmed), "new_by_severity": sev_counts,
        "new_findings_active": len(confirmed), "new_findings_all": len(all_new), "evidence_kind": kind,
        "fixed_findings": len(fixed) + len(fixed_manual), "reopened_findings": len(reopened),
        "new_cves": len(new_cves), "new_kev": len(new_kev),
        "certs_expired": sum(1 for r in certs if r["days_left"] < 0),
        "certs_expiring": sum(1 for r in certs if r["days_left"] >= 0), "scans": len(scans),
        "scans_failed": sum(1 for x in scans if (x["status"] or "").lower() in ("error", "failed")),
    }
    summary["total_changes"] = sum(summary[k] for k in ("new_hosts", "hosts_down", "hosts_back", "new_ports", "closed_ports",
                                                         "service_changes", "cert_changes", "new_tech", "attribution_changes",
                                                         "new_findings", "fixed_findings", "reopened_findings"))
    cut = lambda xs: xs[:limit]  # noqa: E731
    return {"generated": db.iso(), "since": since_iso, "until": db.iso(), "window": label,
            "seed": target, "cert_days": cert_days, "summary": summary,
            "new_hosts": cut(new_hosts), "hosts_down": cut(hosts_down), "hosts_back": cut(hosts_back),
            "new_ports": cut(new_ports), "closed_ports": cut(closed_ports), "service_changes": cut(service_changes),
            "cert_changes": cut(cert_changes), "new_tech": cut(new_tech), "attribution_changes": cut(attribution_changes),
            "new_findings": cut(new_findings), "new_cves": cut(new_cves), "new_kev": cut(new_kev),
            "fixed_findings": cut([{"at": x["at"], "ip": x["ip"], "port": x["port"], "detail": x["detail"], "by": "scan"} for x in fixed]
                                  + [{"at": x["at"], "ip": x["ip"], "port": x["port"], "by": x["actor"],
                                      "detail": f"{x['vuln_id']} marked fixed: {x['name'] or x['vuln_id']}"} for x in fixed_manual]),
            "reopened_findings": cut(reopened), "certificates": cut(certs), "scans": cut(scans), "limit": limit}


def digest_text(d):
    sm = d["summary"]
    sev = ", ".join(f"{n} {k}" for k, n in sm["new_by_severity"].items() if n) or "none confirmed"
    scope = f"seed {d['seed']['label']} ({d['seed']['value']})" if d.get("seed") else "all seeds"
    lines = [f"Window: {d['window']} — {scope}. Scans: {sm['scans']} ({sm['scans_failed']} failed).",
             f"Hosts: {sm['new_hosts']} new, {sm['hosts_down']} offline, {sm['hosts_back']} back online.",
             f"Ports: {sm['new_ports']} newly open, {sm['closed_ports']} closed, {sm['service_changes']} service / version changes.",
             f"Certificates changed / renewed: {sm['cert_changes']}. New technologies: {sm['new_tech']}. "
             f"Attribution changes: {sm['attribution_changes']}.",
             f"Findings: {sm['new_findings']} new ({sev}), {sm['fixed_findings']} fixed, {sm['reopened_findings']} re-opened.",
             f"CVEs: {sm['new_cves']} new, {sm['new_kev']} on the CISA KEV list.",
             f"Certificates: {sm['certs_expired']} expired, {sm['certs_expiring']} expire within {d['cert_days']} days."]
    if d["new_kev"]:
        lines.append("KEV: " + "; ".join(f"{f['vuln_id']} on {f['ip']}:{f['port']}" for f in d["new_kev"][:10]))
    top = [f for f in d["new_findings"] if (f.get("severity") or "").lower() in ("critical", "high")][:10]
    if top:
        lines.append("Top new: " + "; ".join(f"{f['vuln_id']} ({f['severity']}) on {f['ip']}:{f['port']}" for f in top))
    risky = [p for p in d["new_ports"] if (p.get("risk") or 0) >= 75][:10]
    if risky:
        lines.append("Risky new ports: " + "; ".join(f"{p['ip']}:{p['port']} {p['service'] or ''}".strip() for p in risky))
    return "\n".join(lines)


_FORMULA = ("=", "+", "-", "@", "\t", "\r")


def safe_cell(v):
    """A CSV cell a spreadsheet will not execute: text starting with = + - @ (or a tab / CR) gets a leading '.
    Numbers stay numbers."""
    if isinstance(v, (int, float)) or v is None:
        return "" if v is None else v
    if isinstance(v, (list, dict)):
        v = json.dumps(v, default=str)
    v = str(v)
    return "'" + v if v.startswith(_FORMULA) else v


def to_csv(rows, cols):
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(cols)
    for r in rows:
        w.writerow([safe_cell(r.get(c)) for c in cols])
    return buf.getvalue()


def digest_csv(d):
    """One flat table: section, at, ip, port, host, severity, item, detail."""
    out = []
    add = lambda sec, at, ip, port, host, sev, item, det: out.append(  # noqa: E731
        {"section": sec, "at": at or "", "ip": ip or "", "port": port if port is not None else "", "host": host or "",
         "severity": sev or "", "item": item or "", "detail": det or ""})
    for h in d["new_hosts"]:
        add("new_host", h["first_seen"], h["ip"], None, h.get("hostname"), "", h.get("os_guess"), f"{h.get('open_ports') or 0} open ports, risk {h.get('risk') or 0}")
    for sec in ("hosts_down", "hosts_back", "closed_ports", "service_changes", "cert_changes", "new_tech",
                "attribution_changes", "reopened_findings"):
        for c in d.get(sec) or []:
            add(sec, c["at"], c["ip"], c.get("port"), c.get("hostname"), c.get("severity"), c.get("kind"), c.get("detail"))
    for p in d["new_ports"]:
        add("new_port", p["first_seen"], p["ip"], p["port"], p.get("hostname"), "", f"{p['port']}/{p['proto']} {p.get('service') or ''}".strip(),
            " ".join(x for x in (p.get("product"), p.get("version")) if x) + f" (risk {p.get('risk') or 0})")
    for f in d["new_findings"]:
        add("new_finding" + ("_kev" if f.get("kev") else ""), f["first_seen"], f["ip"], f["port"], f.get("hostname"), f["severity"],
            f["vuln_id"], f"{f['name']} [cvss {f.get('cvss') or 0}, {f['evidence']}, {f.get('confidence') or 'possible'}"
                          + (f", priority {f.get('priority') or 0}" if "priority" in f else "") + "]")
    for f in d["fixed_findings"]:
        add("fixed_finding", f["at"], f["ip"], f["port"], "", "", f.get("by"), f["detail"])
    for c in d["certificates"]:
        add("certificate", c["expires"], c["ip"], c["port"], c["hostname"], "high" if c["days_left"] < 0 else "medium",
            c["subject"], f"{'expired' if c['days_left'] < 0 else str(c['days_left']) + ' days left'}; issuer {c['issuer']}")
    return to_csv(out, ["section", "at", "ip", "port", "host", "severity", "item", "detail"])


# ------------------------------------------------------------------ HTML (self-contained, printable)
_CSS = """
*{box-sizing:border-box}body{font:13px/1.45 -apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;color:#1d2430;margin:0;background:#f5f6f8}
main{max-width:1050px;margin:0 auto;padding:28px 32px;background:#fff}
h1{font-size:22px;margin:0 0 4px}h2{font-size:15px;margin:26px 0 8px;padding-bottom:4px;border-bottom:1px solid #e3e6ea}
.muted{color:#6b7280}.kpis{display:grid;grid-template-columns:repeat(auto-fill,minmax(150px,1fr));gap:10px;margin:14px 0}
.kpi{border:1px solid #e3e6ea;border-radius:8px;padding:10px 12px}.kpi b{display:block;font-size:20px}.kpi span{color:#6b7280;font-size:12px}
table{width:100%;border-collapse:collapse;font-size:12px;margin-top:6px}th,td{text-align:left;padding:5px 6px;border-bottom:1px solid #eef0f3;vertical-align:top}
th{background:#f7f8fa;font-weight:600}td.n{text-align:right;font-variant-numeric:tabular-nums}
.sev{display:inline-block;border-radius:4px;padding:0 6px;font-size:11px;font-weight:600;color:#fff}
.critical{background:#b3261e}.high{background:#d1702a}.medium{background:#c99a1e}.low{background:#2f6fb0}.info,.unknown{background:#5a6273}
.kev{background:#7a1f9c}.ok{color:#1e7f4f}.bad{color:#b3261e}.empty{color:#6b7280;font-style:italic;padding:6px 0}
@media print{body{background:#fff}main{padding:0;max-width:none}h2{break-after:avoid}tr{break-inside:avoid}.noprint{display:none}}
"""


def _e(v):
    return html.escape("" if v is None else str(v), quote=True)


def _sev(s):
    s = (s or "unknown").lower()
    s = s if s in SEV_ORDER else "unknown"
    return f'<span class="sev {s}">{_e(s)}</span>'


def _table(cols, rows, empty="Nothing in this window."):
    if not rows:
        return f'<div class="empty">{_e(empty)}</div>'
    head = "".join(f"<th>{_e(c)}</th>" for c, _ in cols)
    body = "".join("<tr>" + "".join(f"<td>{fn(r)}</td>" for _, fn in cols) + "</tr>" for r in rows)
    return f"<table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>"


def _page(title, sub, body):
    return (f"<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
            f"<title>{_e(title)}</title><style>{_CSS}</style></head><body><main><h1>{_e(title)}</h1>"
            f"<div class=\"muted\">{sub}</div>{body}</main></body></html>")


def _kpis(items):
    return '<div class="kpis">' + "".join(f'<div class="kpi"><b>{_e(v)}</b><span>{_e(k)}</span></div>' for k, v in items) + "</div>"


def digest_html(d):
    sm = d["summary"]
    scope = f"Seed {_e(d['seed']['label'])} ({_e(d['seed']['value'])})" if d.get("seed") else "All seeds"
    sub = f"{scope} · {_e(d['window'])} · from {_e(d['since'])} to {_e(d['until'])} UTC"
    ipport = lambda r: _e(f"{r['ip']}{':' + str(r['port']) if r.get('port') not in (None, '') else ''}")  # noqa: E731
    body = _kpis([("new hosts", sm["new_hosts"]), ("hosts offline", sm["hosts_down"]), ("new open ports", sm["new_ports"]),
                  ("closed ports", sm["closed_ports"]), ("new findings", sm["new_findings"]), ("fixed findings", sm["fixed_findings"]),
                  ("new KEV", sm["new_kev"]), (f"certs ≤ {d['cert_days']} d", sm["certs_expiring"] + sm["certs_expired"])])
    body += "<h2>New findings on the CISA KEV list</h2>" + _table(
        [("Asset", ipport), ("CVE", lambda f: _e(f["vuln_id"])), ("Name", lambda f: _e(f["name"])), ("CVSS", lambda f: _e(f.get("cvss") or ""))],
        d["new_kev"], "No new known-exploited vulnerability.")
    body += "<h2>New findings</h2>" + _table(
        [("Severity", lambda f: _sev(f["severity"]) + (' <span class="sev kev">KEV</span>' if f.get("kev") else "")),
         ("Asset", ipport), ("Host", lambda f: _e(f.get("hostname") or "")), ("Finding", lambda f: _e(f["vuln_id"])),
         ("Name", lambda f: _e(f["name"])), ("Confidence", lambda f: _e(f.get("confidence") or ""))]
        + ([("Priority", lambda f: _e(f.get("priority") or 0))] if any("priority" in f for f in d["new_findings"]) else [])
        + [("First seen", lambda f: _e(f["first_seen"]))],
        d["new_findings"])
    body += "<h2>Fixed and re-opened findings</h2>" + _table(
        [("When", lambda c: _e(c["at"])), ("Asset", ipport), ("What", lambda c: _e(c["detail"]))],
        d["fixed_findings"] + d["reopened_findings"])
    body += "<h2>New hosts</h2>" + _table(
        [("IP", lambda h: _e(h["ip"])), ("Host name", lambda h: _e(h.get("hostname"))), ("OS", lambda h: _e(h.get("os_guess"))),
         ("Open ports", lambda h: _e(h.get("open_ports"))), ("Risk", lambda h: _e(h.get("risk"))), ("First seen", lambda h: _e(h["first_seen"]))],
        d["new_hosts"])
    body += "<h2>Hosts offline / back online</h2>" + _table(
        [("When", lambda c: _e(c["at"])), ("IP", lambda c: _e(c["ip"])), ("What", lambda c: _e(c["detail"]))],
        d["hosts_down"] + d["hosts_back"])
    body += "<h2>New open ports</h2>" + _table(
        [("Asset", ipport), ("Service", lambda p: _e(p.get("service"))),
         ("Product", lambda p: _e(" ".join(x for x in (p.get("product"), p.get("version")) if x))),
         ("Risk", lambda p: _e(p.get("risk"))), ("First seen", lambda p: _e(p["first_seen"]))], d["new_ports"])
    body += "<h2>Closed ports and service / version changes</h2>" + _table(
        [("When", lambda c: _e(c["at"])), ("Asset", ipport), ("What", lambda c: _e(c["detail"]))],
        d["closed_ports"] + d["service_changes"])
    body += "<h2>Certificates replaced or renewed, new technologies, attribution changes</h2>" + _table(
        [("When", lambda c: _e(c["at"])), ("Asset", ipport), ("Kind", lambda c: _e(str(c["kind"]).replace("_", " "))),
         ("What", lambda c: _e(c["detail"]))],
        d.get("cert_changes", []) + d.get("new_tech", []) + d.get("attribution_changes", []), "None in this window.")
    body += f"<h2>Certificates expired or expiring within {d['cert_days']} days</h2>" + _table(
        [("Asset", ipport), ("Host", lambda c: _e(c["hostname"])), ("Subject", lambda c: _e(c["subject"])),
         ("Issuer", lambda c: _e(c["issuer"])), ("Expires", lambda c: _e(c["expires"][:10])),
         ("Days left", lambda c: f'<span class="{"bad" if c["days_left"] < 0 else ""}">{_e(c["days_left"])}</span>')],
        d["certificates"], "No certificate expires in this window.")
    body += "<h2>Scans in this window</h2>" + _table(
        [("Scan", lambda x: _e(x["id"])), ("Seed", lambda x: _e(x.get("label") or x.get("value") or "all seeds")),
         ("Status", lambda x: _e(x["status"])), ("Started", lambda x: _e(x["started_at"])), ("Finished", lambda x: _e(x["finished_at"])),
         ("Live hosts", lambda x: _e(x["ips_up"])), ("Ports", lambda x: _e(x["ports_found"])), ("Findings", lambda x: _e(x["vulns_found"]))],
        d["scans"])
    if any(len(d[k]) >= d["limit"] for k in ("new_findings", "new_ports", "new_hosts")):
        body += f'<p class="muted">Lists are cut at {d["limit"]} rows; the CSV export of this digest holds the same cut. Use the exports for everything.</p>'
    return _page("Attack-surface change digest", sub, body)


# ------------------------------------------------------------------ executive summary
def executive(seed=None, days=30, s=None, kind="active"):
    """Executive summary. Finding numbers count `kind` (active — the default — | passive | all, easm/vulnview.py);
    kpi.open_findings_active / open_findings_all are always given."""
    ensure()
    s = s or db.get_settings()
    sql, prm, target = _scope(seed)
    days = _int(days, 30, 1, 365)
    since = db.iso(db.now() - timedelta(days=days))
    sc = (lambda col: (" AND " + _apply(sql, col)) if sql else "")
    vk = vulnview.sql(kind, "v")      # open findings of the kind
    one = lambda q, p=(): (db.get_conn().execute(q, p).fetchone() or [0])[0] or 0  # noqa: E731
    sev = {r["sev"]: r["n"] for r in db.rows(f"""SELECT lower(v.severity) sev, COUNT(*) n FROM vulns v WHERE {vk}{sc('v.ip')} GROUP BY 1""", prm)}
    vt = vulnview.totals("1=1" + sc("v.ip"), prm)
    kpi = {
        "seeds": 1 if target else one("SELECT COUNT(*) FROM targets WHERE enabled=1"),
        "hosts_up": one(f"SELECT COUNT(*) FROM hosts WHERE up=1{sc('ip')}", prm),
        "open_ports": one(f"SELECT COUNT(*) FROM ports p WHERE p.state='open'{sc('p.ip')}", prm),
        "web_services": one(f"SELECT COUNT(*) FROM web w WHERE 1=1{sc('w.ip')}", prm),
        "open_findings": sum(sev.values()), "by_severity": {k: sev.get(k, 0) for k in SEV_ORDER[:5]},
        "open_findings_active": vt["active"], "open_findings_all": vt["all"], "evidence_kind": kind,
        "kev_open": one(f"""SELECT COUNT(*) FROM vulns v WHERE {vk} AND v.kev=1{sc('v.ip')}""", prm),
        "risky_services": one(f"SELECT COUNT(*) FROM ports p WHERE p.state='open' AND p.risk>=75{sc('p.ip')}", prm),
        "new_findings": one(f"""SELECT COUNT(*) FROM vulns v WHERE v.first_seen>=? AND v.vuln_id NOT LIKE 'telco-exposure-%'
                                AND v.status<>'{vulnview.RETIRED}' AND {vulnview.evidence_sql(kind, 'v')}{sc('v.ip')}""", [since, *prm]),
        "fixed_findings": one(f"SELECT COUNT(*) FROM changes c WHERE c.kind='vuln_fixed' AND c.at>=?{sc('c.ip')}", [since, *prm]),
    }
    raw = kpi["by_severity"]["critical"] * 8 + kpi["by_severity"]["high"] * 3 + kpi["kev_open"] * 6 + kpi["risky_services"] * 1.5
    kpi["risk_score"] = int(round(100 * (1 - math.exp(-raw / 160)))) if raw else 0
    kpi["grade"] = "A" if kpi["risk_score"] < 15 else "B" if kpi["risk_score"] < 35 else "C" if kpi["risk_score"] < 55 else "D" if kpi["risk_score"] < 75 else "F"
    sla = workflow.sla_summary(sql, prm, kind=kind)
    certs = cert_rows(seed, s)
    alert_days = _int(s.get("alert_cert_days"), 30, 0, 3650)
    kpi.update({"certs_total": len(certs), "certs_expired": sum(1 for c in certs if c["status"] == "expired"),
                "certs_expiring": sum(1 for c in certs if c["status"] == "expiring"),
                "overdue_findings": sla["overdue"], "within_sla_pct": sla["within_sla_pct"]})
    top_findings = db.rows(f"""SELECT v.vuln_id, MAX(v.name) name, MAX(lower(v.severity)) severity_any, MAX(COALESCE(v.cvss,0)) cvss,
                                      MAX(v.kev) kev, MAX(COALESCE(v.epss,0)) epss, COUNT(DISTINCT v.ip) hosts,
                                      MAX(COALESCE(v.remediation,'')) remediation,
                                      MAX(CASE lower(v.severity) WHEN 'critical' THEN 5 WHEN 'high' THEN 4 WHEN 'medium' THEN 3 WHEN 'low' THEN 2 ELSE 1 END) rank
                               FROM vulns v WHERE {vk}{sc('v.ip')}
                               GROUP BY v.vuln_id ORDER BY rank DESC, kev DESC, cvss DESC, hosts DESC LIMIT 15""", prm)
    names = {5: "critical", 4: "high", 3: "medium", 2: "low", 1: "info"}
    for f in top_findings:
        f["severity"] = names.get(f.pop("rank"), "info")
        f.pop("severity_any", None)
    top_hosts = db.rows(f"""SELECT h.ip, h.hostname, h.risk, h.open_ports, h.owner, h.asn_holder,
                                   (SELECT COUNT(*) FROM vulns v WHERE v.ip=h.ip AND {vk}) findings
                            FROM hosts h WHERE h.up=1{sc('h.ip')} ORDER BY h.risk DESC, findings DESC LIMIT 10""", prm)
    services = db.rows(f"""SELECT p.ip, p.port, p.proto, p.service, p.product, p.version, p.risk FROM ports p
                           WHERE p.state='open' AND p.risk>=75{sc('p.ip')} ORDER BY p.risk DESC, p.ip LIMIT 15""", prm)
    changes = {r["kind"]: r["n"] for r in db.rows(f"""SELECT kind, COUNT(*) n FROM changes c WHERE c.at>=?{sc('c.ip')}
                                                    GROUP BY kind ORDER BY n DESC""", [since, *prm])}
    expiring = [c for c in certs if c["days_left"] is not None and c["days_left"] <= alert_days][:15]
    return {"generated": db.iso(), "seed": target, "days": days, "since": since, "kpi": kpi, "sla": sla, "evidence_kind": kind,
            "top_findings": top_findings, "top_hosts": top_hosts, "risky_services": services, "changes": changes,
            "certificates": expiring, "cert_alert_days": alert_days}


def executive_html(x):
    k = x["kpi"]
    scope = f"Seed {_e(x['seed']['label'])} ({_e(x['seed']['value'])})" if x.get("seed") else "Whole external attack surface"
    sub = f"{scope} · generated {_e(x['generated'])} UTC · changes over the last {x['days']} days"
    sev = k["by_severity"]
    body = _kpis([("risk grade", f"{k['grade']} ({k['risk_score']}/100)"), ("live hosts", k["hosts_up"]), ("open ports", k["open_ports"]),
                  ("web services", k["web_services"]), ("open confirmed findings", k["open_findings"]),
                  ("critical / high", f"{sev['critical']} / {sev['high']}"), ("known exploited (KEV)", k["kev_open"]),
                  ("overdue vs SLA", k["overdue_findings"]), ("within SLA", f"{k['within_sla_pct']}%"),
                  ("certs expired / expiring", f"{k['certs_expired']} / {k['certs_expiring']}"),
                  (f"new findings ({x['days']} d)", k["new_findings"]), (f"fixed ({x['days']} d)", k["fixed_findings"])])
    body += "<h2>What needs action first</h2>" + _table(
        [("Severity", lambda f: _sev(f["severity"]) + (' <span class="sev kev">KEV</span>' if f.get("kev") else "")),
         ("Finding", lambda f: _e(f["vuln_id"])), ("Name", lambda f: _e(f["name"])), ("Hosts", lambda f: _e(f["hosts"])),
         ("CVSS", lambda f: _e(f["cvss"] or "")), ("Fix", lambda f: _e((f["remediation"] or "")[:220]))],
        x["top_findings"], "No open confirmed finding.")
    body += "<h2>Riskiest assets</h2>" + _table(
        [("IP", lambda h: _e(h["ip"])), ("Host name", lambda h: _e(h.get("hostname"))), ("Owner", lambda h: _e(h.get("owner"))),
         ("Network", lambda h: _e(h.get("asn_holder"))), ("Open ports", lambda h: _e(h["open_ports"])),
         ("Findings", lambda h: _e(h["findings"])), ("Risk", lambda h: _e(h["risk"]))], x["top_hosts"], "No live host.")
    body += "<h2>High-risk exposed services</h2>" + _table(
        [("Asset", lambda p: _e(f"{p['ip']}:{p['port']}/{p['proto']}")), ("Service", lambda p: _e(p.get("service"))),
         ("Product", lambda p: _e(" ".join(x for x in (p.get("product"), p.get("version")) if x))), ("Risk", lambda p: _e(p["risk"]))],
        x["risky_services"], "No high-risk service exposed.")
    body += "<h2>Remediation against SLA</h2>" + _table(
        [("Severity", lambda b: _sev(b["severity"])), ("SLA (days)", lambda b: _e(b["sla_days"] or "none")),
         ("Open", lambda b: _e(b["open"])), ("Overdue", lambda b: f'<span class="{"bad" if b["overdue"] else "ok"}">{_e(b["overdue"])}</span>'),
         ("Due in 7 days", lambda b: _e(b["due_7d"])), ("Oldest (days)", lambda b: _e(b["oldest_days"]))],
        [b for b in x["sla"]["by_severity"] if b["open"]], "No open finding.")
    body += f"<h2>Certificates expired or expiring within {x['cert_alert_days']} days</h2>" + _table(
        [("Asset", lambda c: _e(f"{c['ip']}:{c['port']}")), ("Subject", lambda c: _e(c["subject"])),
         ("Expires", lambda c: _e(c["expires"][:10])), ("Days left", lambda c: _e(c["days_left"]))],
        x["certificates"], "None.")
    body += f"<h2>Changes in the last {x['days']} days</h2>" + _table(
        [("Change", lambda r: _e(r[0].replace("_", " "))), ("Count", lambda r: _e(r[1]))], list(x["changes"].items()), "No change recorded.")
    body += ('<p class="muted">Counts include only findings an active engine measured; passive internet-database claims are '
             'listed in the console but kept out of these figures.</p>')
    return _page("External attack surface — executive summary", sub, body)


# ------------------------------------------------------------------ exports
EXPORT_COLS = {
    "hosts": ["ip", "hostname", "os_guess", "open_ports", "risk", "asn", "asn_holder", "org", "country", "owner", "lob",
              "tags", "cdn", "attribution", "first_seen", "last_seen"],
    "ports": ["ip", "port", "proto", "state", "service", "product", "version", "risk", "hostname", "source", "evidence",
              "tls_expires", "tls_grade", "first_seen", "last_seen"],
    "findings": ["id", "ip", "port", "hostname", "vuln_id", "name", "severity", "cvss", "epss", "kev", "category",
                 "evidence", "workflow_status", "assignee", "due_at", "overdue", "days_open", "note", "remediation",
                 "first_seen", "last_seen"],
    "certificates": ["ip", "port", "hostname", "subject", "issuer", "sans", "expires", "days_left", "status",
                     "self_signed", "grade", "protocols", "key", "sig_algo", "owner", "lob", "last_seen"],
}
EXPORT_MAX = 200000


def export_rows(kind, p):
    """(rows, columns) for an export kind with the request's filters. Raises ValueError / LookupError."""
    ensure()
    if kind not in EXPORT_COLS:
        raise LookupError("Unknown export kind")
    sql, prm, _ = _scope(p.get("seed"))
    limit = _int(p.get("limit"), EXPORT_MAX, 1, EXPORT_MAX)
    if kind == "certificates":
        return cert_inventory(p)["rows"][:limit], EXPORT_COLS[kind]
    if kind == "findings":
        rows, _ = workflow.query(p, sql, prm, limit=limit)
        for r in rows:
            r["evidence"] = evidence.classify(r.get("source"))
        return rows, EXPORT_COLS[kind]
    w, a = [], []
    if sql:
        w.append(_apply(sql, "h.ip" if kind == "hosts" else "p.ip"))
        a += prm
    if kind == "hosts":
        if str(p.get("include_down") or "") != "1":
            w.append("h.up=1")
        for key, col in (("owner", "h.owner"), ("country", "h.country"), ("lob", "h.lob")):
            if p.get(key):
                w.append(f"{col}=?")
                a.append(str(p[key]))
        if p.get("asn"):
            w.append("(h.asn=? OR h.asn=?)")
            a += [str(p["asn"]).upper().removeprefix("AS"), "AS" + str(p["asn"]).upper().removeprefix("AS")]
        if p.get("tag"):
            w.append("(','||COALESCE(h.tags,'')||',') LIKE ?")
            a.append(f"%,{p['tag']},%")
        if p.get("min_risk") not in (None, ""):
            w.append("h.risk>=?")
            a.append(_int(p["min_risk"], 0, 0, 100))
        if p.get("q"):
            w.append("(h.ip LIKE ? OR h.hostname LIKE ?)")
            a += [f"%{p['q']}%"] * 2
        if str(p.get("since_days") or "").isdigit():
            w.append("h.first_seen>=?")
            a.append(db.iso(db.now() - timedelta(days=int(p["since_days"]))))
        q = f"""SELECT h.* FROM hosts h {('WHERE ' + ' AND '.join(w)) if w else ''} ORDER BY h.risk DESC, h.ip_num LIMIT ?"""
        rows = db.rows(q, a + [limit])
        for r in rows:
            r.pop("whois", None)
        return rows, EXPORT_COLS[kind]
    # ports
    state = str(p.get("state") or "open").lower()
    if state != "all":
        sts = [x for x in state.split("|") if x in ("open", "claimed", "closed", "unverified", "filtered")]
        if not sts:
            raise ValueError("state must be open, claimed, closed, unverified, filtered or all")
        w.append(f"p.state IN ({','.join('?' * len(sts))})")
        a += sts
    if p.get("port"):
        try:
            ports = [int(x) for x in str(p["port"]).replace(" ", "").split(",") if x]
        except ValueError:
            raise ValueError("port must be a number or a comma list")
        w.append(f"p.port IN ({','.join('?' * len(ports))})")
        a += ports
    if p.get("service"):
        w.append("lower(COALESCE(p.service,'')) LIKE ?")
        a.append(f"%{str(p['service']).lower()}%")
    if p.get("min_risk") not in (None, ""):
        w.append("p.risk>=?")
        a.append(_int(p["min_risk"], 0, 0, 100))
    if p.get("q"):
        w.append("(p.ip LIKE ? OR h.hostname LIKE ? OR p.product LIKE ?)")
        a += [f"%{p['q']}%"] * 3
    if str(p.get("since_days") or "").isdigit():
        w.append("p.first_seen>=?")
        a.append(db.iso(db.now() - timedelta(days=int(p["since_days"]))))
    kind_ev = str(p.get("evidence") or "").lower()
    if kind_ev in ("active", "passive", "unverified"):
        eq, ep = evidence.clause("p.source", kind_ev)
        w.append(eq)
        a += ep
    q = f"""SELECT p.*, h.hostname FROM ports p LEFT JOIN hosts h ON h.ip=p.ip {('WHERE ' + ' AND '.join(w)) if w else ''}
            ORDER BY p.risk DESC, p.ip, p.port LIMIT ?"""
    rows = db.rows(q, a + [limit])
    for r in rows:
        r["evidence"] = evidence.classify(r.get("source"))
        try:
            t = json.loads(r.get("tls") or "null") or {}
        except (TypeError, ValueError):
            t = {}
        r["tls_expires"] = (t.get("expires") or "") if isinstance(t, dict) else ""
        r["tls_grade"] = (t.get("grade") or "") if isinstance(t, dict) else ""
    return rows, EXPORT_COLS[kind]


# ------------------------------------------------------------------ delivery + scheduler
def send_digest(s=None, period=None, hours=None, seed=None, force=False):
    """Send the digest through the configured alert channels. Returns (ok, detail)."""
    s = s or db.get_settings()
    if not notify.channels(s):
        off = [n for n, _, _ in notify.CHANNELS if notify.channel_state(s, n) == "off"]
        if off:
            return False, "Configured but switched off on the Connectors page: " + ", ".join(off)
        return False, "No delivery channel configured — set a webhook, Teams or Splunk HEC on the Connectors page"
    if hours is None and period is None:
        hours = _int(s.get("digest_hours"), 24, 1, 24 * 31)
    d = digest(period=period, hours=hours, seed=seed, s=s)
    sm = d["summary"]
    if not force and s.get("digest_skip_empty", "1") == "1" and not sm["total_changes"] and not (sm["certs_expired"] + sm["certs_expiring"]):
        return True, "Nothing changed in the window; digest not sent (digest_skip_empty)"
    news = d["new_findings"]
    sev = "critical" if d["new_kev"] else max((str(f.get("severity") or "info").lower() for f in news if f["evidence"] == "active"),
                                              key=lambda x: SEV_RANK.get(x, 0), default="info")
    res = notify.dispatch("digest", sev if sev in SEV_ORDER else "info", "digest", None,
                          f"EASM change digest — {d['window']}", digest_text(d))
    ok = any(v[0] for v in res.values())
    return ok, "; ".join(f"{k}: {'delivered' if v[0] else v[1]}" for k, v in res.items())


def tick(s=None, now=None):
    """One pass of the operator jobs: risk acceptances that ended, certificate expiry alerts (hourly), the digest
    (every digest_hours when digest_enabled). Returns what ran."""
    ensure()
    s = s or db.get_settings()
    now = now or db.now()
    ran = {}
    last_hourly = _state("last_hourly")
    if not last_hourly or last_hourly <= db.iso(now - timedelta(hours=1)):
        _set_state("last_hourly", db.iso(now))
        try:
            ran["acceptances_reopened"] = len(workflow.expire_acceptances(now))
        except Exception as e:  # noqa: BLE001
            ran["acceptances_reopened"] = f"error: {e}"
        try:
            ran["cert_alerts"] = cert_alert_tick(s)
        except Exception as e:  # noqa: BLE001
            ran["cert_alerts"] = f"error: {e}"
    if s.get("digest_enabled") == "1":
        hours = _int(s.get("digest_hours"), 24, 1, 24 * 31)
        last = _state("last_digest")
        if not last or last <= db.iso(now - timedelta(hours=hours)):
            _set_state("last_digest", db.iso(now))
            try:
                ok, detail = send_digest(s, hours=hours)
            except Exception as e:  # noqa: BLE001
                ok, detail = False, f"{type(e).__name__}: {str(e)[:200]}"
            _set_state("last_digest_result", json.dumps({"at": db.iso(now), "ok": ok, "detail": detail}))
            ran["digest"] = {"ok": ok, "detail": detail}
    return ran


_sched = {"thread": None, "stop": threading.Event()}


def _loop():
    while not _sched["stop"].wait(60):
        try:
            tick()
        except Exception:  # noqa: BLE001 — a report job must never take the app down
            pass


def start_scheduler():
    if os.environ.get("EASM_OPS_SCHEDULER", "1") == "0":
        return
    if _sched["thread"] and _sched["thread"].is_alive():
        return
    _sched["stop"].clear()
    _sched["thread"] = threading.Thread(target=_loop, name="easm-ops", daemon=True)
    _sched["thread"].start()


def status(s=None):
    ensure()
    s = s or db.get_settings()
    try:
        last = json.loads(_state("last_digest_result") or "null")
    except ValueError:
        last = None
    return {"digest": {"enabled": s.get("digest_enabled") == "1", "every_hours": _int(s.get("digest_hours"), 24, 1, 24 * 31),
                       "skip_empty": s.get("digest_skip_empty", "1") == "1", "channels": notify.channels(s),
                       "last": last},
            "cert_alerts": {"enabled": s.get("cert_alert_enabled", "1") == "1", "days": _int(s.get("alert_cert_days"), 30, 0, 3650),
                            "alerted": (db.one("SELECT COUNT(*) n FROM cert_alerted") or {}).get("n", 0)},
            "sla_days": workflow.sla_days(s)}

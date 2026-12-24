"""Finding workflow: who owns a finding, when it is due, and why it was closed.

A finding (one `vulns` row) moves through five states:

  open            found and not yet handled
  in-progress     someone is working on it
  accepted_risk   the owner accepts the risk (optionally until `accept_until`; then it re-opens by itself)
  false_positive  not a real issue on this asset
  fixed           remediated (the scanner also sets this when a finding stops being detected, and re-opens it when it
                  comes back)

The scanner already preserves `vulns.status` 'accepted' and 'in-progress' across scans (it never re-opens or closes
them), so both accepted_risk and false_positive are stored there as 'accepted', and the distinction lives in this
module's own table. That keeps the scan pipeline untouched: a false positive is never re-opened by the next scan.

Per finding this module keeps the assignee, a note, an explicit due date and the risk-acceptance end date
(`finding_workflow`, keyed by vulns.id). A finding with no explicit due date is due `sla_days_<severity>` days after
it was first seen. Settings (registered below, editable on the Settings API): sla_days_critical / high / medium / low /
info (0 = no SLA for that severity).
"""
from datetime import datetime, timedelta, timezone

from . import db, evidence, vulnview

SCHEMA = """
CREATE TABLE IF NOT EXISTS finding_workflow (
  vid INTEGER PRIMARY KEY, resolution TEXT DEFAULT '', assignee TEXT DEFAULT '', due_at TEXT DEFAULT '',
  note TEXT DEFAULT '', accept_until TEXT DEFAULT '', updated_at TEXT, updated_by TEXT);
CREATE INDEX IF NOT EXISTS ix_finding_workflow_assignee ON finding_workflow(assignee);
CREATE TABLE IF NOT EXISTS finding_workflow_log (
  id INTEGER PRIMARY KEY AUTOINCREMENT, vid INTEGER, at TEXT, actor TEXT, field TEXT, old TEXT, new TEXT);
CREATE INDEX IF NOT EXISTS ix_finding_workflow_log_vid ON finding_workflow_log(vid, id);
"""

STATUSES = ("open", "in-progress", "accepted_risk", "false_positive", "fixed")
SEVERITIES = ("critical", "high", "medium", "low", "info")
# settings this module reads; registered into db.DEFAULT_SETTINGS so the Settings API accepts and returns them
SETTINGS = {"sla_days_critical": "7", "sla_days_high": "14", "sla_days_medium": "30", "sla_days_low": "90",
            "sla_days_info": "0"}
NUM_SETTINGS = {k: (0, 3650) for k in SETTINGS}
for _k, _v in SETTINGS.items():
    db.DEFAULT_SETTINGS.setdefault(_k, _v)

_ready = set()


def ensure():
    if db.DB_PATH in _ready:
        return
    db.get_conn().executescript(SCHEMA)
    _ready.add(db.DB_PATH)


def sla_days(s=None):
    s = s or db.get_settings()
    out = {}
    for sev in SEVERITIES:
        try:
            out[sev] = max(0, int(s.get(f"sla_days_{sev}") or 0))
        except (TypeError, ValueError):
            out[sev] = int(SETTINGS[f"sla_days_{sev}"])
    return out


def _parse(t):
    if not t:
        return None
    try:
        d = datetime.fromisoformat(str(t).strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


def norm_date(v, field):
    """A date or date-time from the API -> ISO 'YYYY-MM-DDTHH:MM:SSZ' (a bare date is end of that day, UTC).
    Empty clears. Raises ValueError with a readable message."""
    v = str(v or "").strip()
    if not v:
        return ""
    if len(v) == 10:
        v += "T23:59:59Z"
    d = _parse(v)
    if not d:
        raise ValueError(f"{field} must be a date (YYYY-MM-DD) or an ISO date-time")
    return db.iso(d.astimezone(timezone.utc))


def status_of(vuln_status, resolution):
    """The workflow status shown for a vulns.status + stored resolution."""
    st = (vuln_status or "open").lower()
    if st == "accepted":
        return resolution if resolution in ("accepted_risk", "false_positive") else "accepted_risk"
    if st == "retired":   # a version-only CVE the console no longer treats as a finding (easm/vulnview.py)
        return "retired"
    return st if st in STATUSES else "open"


def decorate(rows, s=None, now=None):
    """Add workflow fields to vulns rows (dicts with id, status, severity, first_seen): workflow_status, assignee,
    note, due_at (explicit or by SLA), due_source, overdue, days_open, accept_until."""
    ensure()
    days = sla_days(s)
    now = now or db.now()
    ids = [r["id"] for r in rows if r.get("id") is not None]
    wf = {}
    for i in range(0, len(ids), 500):
        ch = ids[i:i + 500]
        for w in db.rows(f"SELECT * FROM finding_workflow WHERE vid IN ({','.join('?' * len(ch))})", ch):
            wf[w["vid"]] = w
    for r in rows:
        w = wf.get(r.get("id")) or {}
        st = status_of(r.get("status"), w.get("resolution"))
        first = _parse(r.get("first_seen"))
        sev = (r.get("severity") or "info").lower()
        due, src = w.get("due_at") or "", "explicit" if w.get("due_at") else ""
        if not due and first and days.get(sev if sev in days else "info", 0) > 0:
            due, src = db.iso(first + timedelta(days=days[sev if sev in days else "info"])), "sla"
        r.update({"workflow_status": st, "assignee": w.get("assignee") or "", "note": w.get("note") or "",
                  "due_at": due, "due_source": src, "accept_until": w.get("accept_until") or "",
                  "overdue": bool(due and st in ("open", "in-progress") and db.iso(now) > due),
                  "days_open": (now - first).days if first else None})
    return rows


def _log(c, vid, actor, field, old, new):
    if (old or "") != (new or ""):
        c.execute("INSERT INTO finding_workflow_log(vid, at, actor, field, old, new) VALUES (?,?,?,?,?,?)",
                  (vid, db.iso(), actor, field, str(old or "")[:500], str(new or "")[:500]))


def update(ids, data, actor="api"):
    """Apply status / assignee / note / due_at / accept_until to findings. Returns the number of findings changed.
    Raises ValueError on bad input, LookupError when no id exists."""
    ensure()
    ids = [int(i) for i in ids]
    st = None
    if "status" in data and data["status"] not in (None, ""):
        st = str(data["status"]).strip().lower().replace(" ", "_")
        st = {"accepted": "accepted_risk", "risk_accepted": "accepted_risk", "false-positive": "false_positive",
              "fp": "false_positive", "in_progress": "in-progress"}.get(st, st)
        if st not in STATUSES:
            raise ValueError(f"status must be one of {', '.join(STATUSES)}")
    fields = {}
    if "assignee" in data:
        fields["assignee"] = str(data.get("assignee") or "").strip()[:120]
    if "note" in data:
        fields["note"] = str(data.get("note") or "").strip()[:4000]
    if "due_at" in data:
        fields["due_at"] = norm_date(data.get("due_at"), "due_at")
    if "accept_until" in data:
        fields["accept_until"] = norm_date(data.get("accept_until"), "accept_until")
    if st and st != "accepted_risk" and "accept_until" not in data:
        fields["accept_until"] = ""      # an acceptance end date means nothing once the finding is not accepted
    if st is None and not fields:
        raise ValueError("nothing to change: give status, assignee, note, due_at or accept_until")
    c = db.get_conn()
    existing = {r["id"]: r for r in db.rows(f"SELECT id, status FROM vulns WHERE id IN ({','.join('?' * len(ids))})", ids)} if ids else {}
    if not existing:
        raise LookupError("No such finding")
    now = db.iso()
    for vid, row in existing.items():
        old = db.one("SELECT * FROM finding_workflow WHERE vid=?", (vid,)) or {}
        new = {k: old.get(k) or "" for k in ("resolution", "assignee", "due_at", "note", "accept_until")}
        new.update(fields)
        if st:
            old_st = status_of(row["status"], old.get("resolution"))
            vstat = {"accepted_risk": "accepted", "false_positive": "accepted"}.get(st, st)
            new["resolution"] = st if st in ("accepted_risk", "false_positive") else ""
            c.execute("UPDATE vulns SET status=?, miss_count=0 WHERE id=?", (vstat, vid))
            _log(c, vid, actor, "status", old_st, st)
        for k in ("assignee", "due_at", "note", "accept_until"):
            if k in fields:
                _log(c, vid, actor, k, old.get(k), fields[k])
        c.execute("""INSERT INTO finding_workflow(vid, resolution, assignee, due_at, note, accept_until, updated_at, updated_by)
                     VALUES (?,?,?,?,?,?,?,?) ON CONFLICT(vid) DO UPDATE SET resolution=excluded.resolution,
                     assignee=excluded.assignee, due_at=excluded.due_at, note=excluded.note,
                     accept_until=excluded.accept_until, updated_at=excluded.updated_at, updated_by=excluded.updated_by""",
                  (vid, new["resolution"], new["assignee"], new["due_at"], new["note"], new["accept_until"], now, actor))
        if "note" in fields and fields["note"]:
            # keep the finding's own remark column (shown by the Vulnerabilities page) in step with the note
            c.execute("UPDATE vulns SET remark=? WHERE id=?", (fields["note"][:2000], vid))
    if st:
        _rescore(existing)
    c.commit()
    return len(existing)


def _rescore(vids):
    """Host risk counts open / in-progress findings only, so a status change re-scores the findings' hosts."""
    from . import findings
    ids = [int(i) for i in vids]
    ips = set()
    for i in range(0, len(ids), 500):
        ch = ids[i:i + 500]
        ips |= {r["ip"] for r in db.rows(f"SELECT DISTINCT ip FROM vulns WHERE id IN ({','.join('?' * len(ch))})", ch)}
    findings.rescore_hosts(ips)


def expire_acceptances(now=None):
    """Risk acceptances whose accept_until has passed go back to open, with a change row so the digest shows it.
    False positives have no end date and never re-open here. Returns the finding ids re-opened."""
    ensure()
    now_iso = db.iso(now or db.now())
    rows = db.rows("""SELECT w.vid, v.ip, v.port, v.vuln_id, v.name, v.severity FROM finding_workflow w
                      JOIN vulns v ON v.id=w.vid
                      WHERE w.resolution='accepted_risk' AND COALESCE(w.accept_until,'')<>'' AND w.accept_until<=?
                        AND v.status='accepted'""", (now_iso,))
    c = db.get_conn()
    for r in rows:
        c.execute("UPDATE vulns SET status='open', miss_count=0 WHERE id=?", (r["vid"],))
        c.execute("UPDATE finding_workflow SET resolution='', accept_until='', updated_at=?, updated_by='sla' WHERE vid=?",
                  (now_iso, r["vid"]))
        _log(c, r["vid"], "sla", "status", "accepted_risk", "open")
        c.execute("INSERT INTO changes(at, ip, port, kind, severity, detail, scan_id) VALUES (?,?,?,?,?,?,NULL)",
                  (now_iso, r["ip"], r["port"], "risk_acceptance_expired", r["severity"] or "info",
                   f"{r['vuln_id']}: risk acceptance ended, finding re-opened: {r['name'] or r['vuln_id']}"))
    if rows:
        _rescore([r["vid"] for r in rows])
    c.commit()
    return [r["vid"] for r in rows]


# ------------------------------------------------------------------ queries
_SEV_ORDER = "CASE v.severity WHEN 'critical' THEN 5 WHEN 'high' THEN 4 WHEN 'medium' THEN 3 WHEN 'low' THEN 2 ELSE 1 END"


def _status_sql(statuses):
    """SQL on (v, w) for a list of workflow statuses."""
    parts, prm = [], []
    for st in statuses:
        if st == "accepted_risk":
            parts.append("(v.status='accepted' AND COALESCE(w.resolution,'')<>'false_positive')")
        elif st == "false_positive":
            parts.append("(v.status='accepted' AND w.resolution='false_positive')")
        elif st == "retired":   # version-only CVEs (vulnview.retire_version_only), listed only when asked for
            parts.append("v.status='retired'")
        else:
            parts.append("v.status=?")
            prm.append(st)
    return "(" + " OR ".join(parts) + ")", prm


def query(p, seed_sql=None, seed_prm=(), limit=None):
    """Findings with their workflow fields. p: status (| list, default open|in-progress, 'all'), severity (| list),
    assignee ('-' = unassigned), overdue=1, kev=1, cve=only, min_cvss, evidence (active — the default — | passive |
    all | unverified; easm/vulnview.py), ip, q, since_days.
    Returns (rows, total) where rows are decorated and, when overdue=1, filtered in Python (due dates may come from
    the SLA, which SQL does not know)."""
    ensure()
    w, prm = ["v.vuln_id NOT LIKE 'telco-exposure-%'"], []
    raw = str(p.get("status") or "open|in-progress").strip().lower()
    if raw != "all":
        sts = [x.replace(" ", "_") for x in raw.split("|") if x]
        sts = [{"accepted": "accepted_risk"}.get(x, x) for x in sts]
        bad = [x for x in sts if x not in STATUSES and x != "retired"]
        if bad:
            raise ValueError(f"status must be one of {', '.join(STATUSES)} (or all)")
        if sts:
            sq, sp = _status_sql(sts)
            w.append(sq)
            prm += sp
    sevs = [x for x in str(p.get("severity") or "").lower().split("|") if x]
    if sevs:
        w.append(f"lower(v.severity) IN ({','.join('?' * len(sevs))})")
        prm += sevs
    if p.get("assignee") not in (None, ""):
        if p["assignee"] == "-":
            w.append("COALESCE(w.assignee,'')=''")
        else:
            w.append("w.assignee=?")
            prm.append(str(p["assignee"]))
    if str(p.get("kev") or "") == "1":
        w.append("v.kev=1")
    if p.get("cve") == "only":
        w.append("v.vuln_id LIKE 'CVE-%'")
    if p.get("min_cvss") not in (None, ""):
        try:
            w.append("COALESCE(v.cvss,0)>=?")
            prm.append(float(p["min_cvss"]))
        except (TypeError, ValueError):
            raise ValueError("min_cvss must be a number")
    if str(p.get("evidence") or "").lower() == "unverified":
        eq, ep = evidence.clause("v.source", "unverified")
        w.append(eq)
        prm += ep
    else:
        w.append(vulnview.evidence_sql(vulnview.kind(p), "v"))
    if p.get("ip"):
        w.append("v.ip=?")
        prm.append(str(p["ip"]))
    if p.get("q"):
        w.append("(v.ip LIKE ? OR v.vuln_id LIKE ? OR v.name LIKE ?)")
        prm += [f"%{p['q']}%"] * 3
    if str(p.get("since_days") or "").isdigit():
        w.append("v.first_seen>=?")
        prm.append(db.iso(db.now() - timedelta(days=int(p["since_days"]))))
    if seed_sql:
        w.append(seed_sql.replace("{ip}", "v.ip"))
        prm += list(seed_prm)
    sql = f"""SELECT v.id, v.ip, v.port, v.vuln_id, v.name, v.severity, v.cvss, v.epss, v.kev, v.category, v.source,
                     v.status, v.remediation, v.first_seen, v.last_seen, h.hostname
              FROM vulns v LEFT JOIN finding_workflow w ON w.vid=v.id LEFT JOIN hosts h ON h.ip=v.ip
              WHERE {' AND '.join(w)} ORDER BY {_SEV_ORDER} DESC, COALESCE(v.cvss,0) DESC, v.first_seen ASC"""
    if str(p.get("overdue") or "") == "1":
        rows = [r for r in decorate(db.rows(sql, prm)) if r["overdue"]]
        total = len(rows)
        return (rows[:limit] if limit else rows), total
    total = db.get_conn().execute(f"SELECT COUNT(*) FROM ({sql})", prm).fetchone()[0]
    rows = db.rows(sql + (" LIMIT ?" if limit else ""), prm + ([limit] if limit else []))
    return decorate(rows), total


def sla_summary(seed_sql=None, seed_prm=(), kind="active"):
    """Per severity: open (open + in-progress), overdue, due within 7 days, oldest age. Per assignee: open, overdue.
    Over the active findings by default (kind: active | passive | all, easm/vulnview.py); `open_all` / `open_active`
    give both totals whatever the kind."""
    rows, _ = query({"status": "open|in-progress", "evidence": kind}, seed_sql, seed_prm)
    days = sla_days()
    soon = db.iso(db.now() + timedelta(days=7))
    now_iso = db.iso()
    by_sev = {s: {"severity": s, "sla_days": days[s], "open": 0, "overdue": 0, "due_7d": 0, "oldest_days": 0}
              for s in SEVERITIES}
    by_owner = {}
    for r in rows:
        sev = (r.get("severity") or "info").lower()
        b = by_sev.get(sev) or by_sev["info"]
        b["open"] += 1
        b["overdue"] += int(r["overdue"])
        b["due_7d"] += int(bool(r["due_at"]) and not r["overdue"] and now_iso <= r["due_at"] <= soon)
        b["oldest_days"] = max(b["oldest_days"], r.get("days_open") or 0)
        o = by_owner.setdefault(r["assignee"] or "", {"assignee": r["assignee"] or "", "open": 0, "overdue": 0})
        o["open"] += 1
        o["overdue"] += int(r["overdue"])
    st_counts = {}
    for r in db.rows(f"""SELECT v.status, w.resolution, COUNT(*) n FROM vulns v LEFT JOIN finding_workflow w ON w.vid=v.id
                         WHERE v.vuln_id NOT LIKE 'telco-exposure-%' {('AND ' + seed_sql.replace('{ip}', 'v.ip')) if seed_sql else ''}
                         GROUP BY v.status, w.resolution""", list(seed_prm)):
        k = status_of(r["status"], r["resolution"])
        st_counts[k] = st_counts.get(k, 0) + r["n"]
    total_open = sum(b["open"] for b in by_sev.values())
    total_over = sum(b["overdue"] for b in by_sev.values())
    tot = vulnview.totals(seed_sql.replace("{ip}", "v.ip") if seed_sql else "1=1", list(seed_prm))
    return {"evidence_kind": vulnview.kind({"evidence": kind}), "open_active": tot["active"], "open_all": tot["all"],
            "open_passive": tot["passive"],"by_severity": list(by_sev.values()), "by_assignee": sorted(by_owner.values(), key=lambda x: (-x["overdue"], -x["open"])),
            "statuses": {s: st_counts.get(s, 0) for s in STATUSES + ("retired",)}, "open": total_open, "overdue": total_over,
            "within_sla_pct": round(100 * (total_open - total_over) / total_open, 1) if total_open else 100.0,
            "sla_days": days}


def history(vid):
    ensure()
    return db.rows("SELECT at, actor, field, old, new FROM finding_workflow_log WHERE vid=? ORDER BY id", (vid,))

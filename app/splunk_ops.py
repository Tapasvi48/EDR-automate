"""SOC operations on top of the Splunk sync: detection use cases and their change feed, notable-lifecycle metrics
(MTTD / MTTR), analyst roster + live status, the SOAR integration (status feed + one-shot auto-allocation), and the
editable SPL for each sync step.

What is and isn't real:
  * MTTR is measured: closed_at - created_at over notables that reached Closed / Resolved in the window.
  * MTTD (detection latency) is not exposed by the ES `notable` macro, so it is NULL in real mode and the UI shows "–".
    Sample-data mode simulates it so the tiles render.
  * Use cases come from the saved-searches REST endpoint; the field names are ES-specific and editable in Sync → Queries.
Everything is server-side paged and indexed, and the SOAR endpoints authenticate with a generated key (settings
`soar_api_key`) so they work whether or not the console itself sits behind Basic auth."""
import secrets
import threading
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Body, Header, HTTPException, Request

from . import config, db
from . import splunk_sync as ss

router = APIRouter()
ISO = "%Y-%m-%dT%H:%M:%SZ"
# serialises SOAR auto-allocations so two incidents arriving together can never be handed the same analyst (the read of
# current load and the write that consumes a slot happen under one lock). The app runs a single worker process.
_ALLOC_LOCK = threading.Lock()
STATUSES = ("available", "busy", "break", "offline")
OPEN_SQL = "LOWER(COALESCE(status,'new')) NOT IN ('closed','resolved')"


def now():
    return datetime.now(timezone.utc)


def iso(d):
    return d.strftime(ISO)


def _days(p, default=30, cap=180):
    try:
        return max(1, min(cap, int(p.get("days") or default)))
    except (TypeError, ValueError):
        return default


def _secs(v):
    try:
        a, b = datetime.strptime(v[0], ISO), datetime.strptime(v[1], ISO)
        return (b - a).total_seconds()
    except (TypeError, ValueError, IndexError):
        return None


# ------------------------------------------------------------------ SOC operations summary (MTTD / MTTR / workload)
@router.get("/api/splunk/socops")
def socops(request: Request):
    """Headline SOC metrics over the window: use-case counts, detection volume & lifecycle (MTTD / MTTR), and the
    per-analyst workload. Read straight from the stored notables and use cases — no live Splunk call."""
    p = dict(request.query_params)
    days = _days(p)
    since = iso(now() - timedelta(days=days))
    with db.get_conn() as d:
        ss.ensure(d)
        uc = db.one(d, "SELECT COUNT(*) total, SUM(enabled) enabled, SUM(enabled=0) disabled, SUM(scheduled=1) scheduled FROM splunk_use_cases")
        uc_dom = db.rows(d, "SELECT COALESCE(NULLIF(domain,''),'(unset)') domain, COUNT(*) n, SUM(enabled) enabled FROM splunk_use_cases GROUP BY 1 ORDER BY n DESC")
        changes_7d = d.execute("SELECT COUNT(*) FROM splunk_use_case_changes WHERE at >= ?", (iso(now() - timedelta(days=7)),)).fetchone()[0]
        det = db.one(d, f"""SELECT COUNT(*) total, SUM({OPEN_SQL}) open, SUM(NOT ({OPEN_SQL})) closed,
            SUM(created_at >= ?) last_24h,
            SUM(urgency='critical') crit, SUM(urgency='high') high, SUM(urgency='medium') med, SUM(urgency='low') low,
            SUM(urgency IN ('critical','high') AND {OPEN_SQL}) open_crit_high,
            SUM(COALESCE(owner,'') IN ('','unassigned') AND {OPEN_SQL}) unassigned_open
            FROM splunk_notables WHERE created_at >= ?""", (iso(now() - timedelta(hours=24)), since))
        # MTTR: closed notables in the window; MTTD: simulated detect latency where present
        mt = db.one(d, """SELECT AVG(mttr) mttr, COUNT(mttr) mttr_n, AVG(detect_latency_s) mttd, COUNT(detect_latency_s) mttd_n FROM (
            SELECT (julianday(closed_at)-julianday(created_at))*86400.0 mttr, detect_latency_s FROM splunk_notables
            WHERE created_at >= ? AND closed_at IS NOT NULL)""", (since,))
        mttr_by = db.rows(d, """SELECT urgency, AVG((julianday(closed_at)-julianday(created_at))*86400.0) mttr, COUNT(*) n
            FROM splunk_notables WHERE created_at >= ? AND closed_at IS NOT NULL GROUP BY urgency""", (since,))
        # per-day detection volume for the trend
        trend = db.rows(d, """SELECT substr(created_at,1,10) day, COUNT(*) n, SUM(NOT (%s)) closed FROM splunk_notables
            WHERE created_at >= ? GROUP BY 1 ORDER BY 1""" % OPEN_SQL, (since,))
        workload = _workload(d, since)
    return {"configured": ss.configured(), "demo": config.DEMO, "days": days,
            "use_cases": {k: v or 0 for k, v in uc.items()}, "use_cases_by_domain": uc_dom, "use_case_changes_7d": changes_7d,
            "detections": {k: v or 0 for k, v in det.items()},
            "mttr_s": mt["mttr"], "mttr_n": mt["mttr_n"] or 0, "mttd_s": mt["mttd"], "mttd_n": mt["mttd_n"] or 0,
            "mttr_by_urgency": {r["urgency"]: {"s": r["mttr"], "n": r["n"]} for r in mttr_by},
            "trend": trend, "workload": workload}


def _workload(d, since):
    """Open notables per analyst (joined to the roster by Splunk owner where known), newest first by load."""
    rows = db.rows(d, f"""SELECT COALESCE(NULLIF(owner,''),'unassigned') owner,
        SUM({OPEN_SQL}) open, SUM(urgency IN ('critical','high') AND {OPEN_SQL}) open_crit_high,
        SUM(NOT ({OPEN_SQL}) AND created_at >= ?) closed, COUNT(*) total FROM splunk_notables
        WHERE created_at >= ? GROUP BY 1 ORDER BY open DESC, total DESC""", (since, since))
    roster = {(a["splunk_owner"] or a["name"]): a for a in db.rows(d, "SELECT * FROM splunk_analysts WHERE active=1")}
    for r in rows:
        a = roster.get(r["owner"])
        r["status"] = a["status"] if a else None
        r["max_load"] = a["max_load"] if a else None
        r["analyst_id"] = a["id"] if a else None
    return rows


# ------------------------------------------------------------------ detection use cases + change feed
@router.get("/api/splunk/use-cases")
def use_cases(request: Request):
    p = dict(request.query_params)
    w, prm = ["1=1"], []
    if p.get("q"):
        w.append("(name LIKE ? OR domain LIKE ? OR mitre LIKE ?)")
        prm += [f"%{p['q']}%"] * 3
    if p.get("enabled") in ("0", "1"):
        w.append("enabled=?")
        prm.append(int(p["enabled"]))
    if db.multi(p, "domain"):
        s, v = db.in_clause("COALESCE(NULLIF(domain,''),'(unset)')", db.multi(p, "domain"))
        w.append(s)
        prm += v
    if db.multi(p, "severity"):
        s, v = db.in_clause("severity", db.multi(p, "severity"))
        w.append(s)
        prm += v
    sort = {"name": "name", "severity": "severity", "domain": "domain", "enabled": "enabled", "updated_at": "updated_at"}.get(p.get("sort") or "", "name")
    order = f"{sort} {'DESC' if p.get('dir') == 'desc' else 'ASC'}"
    with db.get_conn() as d:
        ss.ensure(d)
        page, size = db.page_args(p)
        total = d.execute(f"SELECT COUNT(*) FROM splunk_use_cases WHERE {' AND '.join(w)}", prm).fetchone()[0]
        rows = db.rows(d, f"SELECT * FROM splunk_use_cases WHERE {' AND '.join(w)} ORDER BY {order} LIMIT ? OFFSET ?",
                       prm + [size, (page - 1) * size])
        facets = {"domain": db.rows(d, "SELECT COALESCE(NULLIF(domain,''),'(unset)') label, COUNT(*) n FROM splunk_use_cases GROUP BY 1 ORDER BY n DESC"),
                  "severity": db.rows(d, "SELECT COALESCE(NULLIF(severity,''),'(unset)') label, COUNT(*) n FROM splunk_use_cases GROUP BY 1 ORDER BY n DESC")}
    return {"total": total, "rows": rows, "facets": facets}


@router.get("/api/splunk/use-cases/changes")
def use_case_changes(request: Request):
    p = dict(request.query_params)
    days = _days(p, 30)
    with db.get_conn() as d:
        ss.ensure(d)
        page, size = db.page_args(p)
        since = iso(now() - timedelta(days=days))
        total = d.execute("SELECT COUNT(*) FROM splunk_use_case_changes WHERE at >= ?", (since,)).fetchone()[0]
        rows = db.rows(d, "SELECT * FROM splunk_use_case_changes WHERE at >= ? ORDER BY at DESC, id DESC LIMIT ? OFFSET ?",
                       (since, size, (page - 1) * size))
    return {"total": total, "rows": rows, "days": days}


# ------------------------------------------------------------------ analyst roster + status
def _analyst_out(a, load=None):
    return {**a, "open_load": load}


@router.get("/api/splunk/analysts")
def analysts():
    with db.get_conn() as d:
        ss.ensure(d)
        rows = db.rows(d, "SELECT * FROM splunk_analysts ORDER BY active DESC, name")
        load = _owner_load(d)
    for r in rows:
        r["open_load"] = load.get(r["splunk_owner"] or r["name"], 0)
    return {"rows": rows, "statuses": list(STATUSES)}


def _owner_load(d):
    return {r["owner"]: r["n"] for r in db.rows(d, f"SELECT COALESCE(NULLIF(owner,''),'unassigned') owner, COUNT(*) n "
                                                   f"FROM splunk_notables WHERE {OPEN_SQL} GROUP BY 1")}


@router.post("/api/splunk/analysts")
def analyst_create(data: dict = Body(...)):
    name = str(data.get("name") or "").strip()
    if not name:
        raise HTTPException(400, "A name is required")
    with db.get_conn() as d:
        ss.ensure(d)
        try:
            d.execute("""INSERT INTO splunk_analysts(name, email, shift, status, status_note, max_load, active, splunk_owner, created_at, status_at)
                         VALUES (?,?,?,?,?,?,?,?,?,?)""",
                      (name, str(data.get("email") or "").strip(), str(data.get("shift") or "").strip(),
                       data.get("status") if data.get("status") in STATUSES else "offline", "",
                       max(1, min(100, int(data.get("max_load") or 5))), 1,
                       str(data.get("splunk_owner") or "").strip() or name, iso(now()), iso(now())))
        except Exception as e:  # noqa: BLE001
            raise HTTPException(400, f"Could not add analyst: {e}")
    return analysts()


@router.patch("/api/splunk/analysts/{aid}")
def analyst_update(aid: int, data: dict = Body(...)):
    sets, prm = [], []
    for f in ("name", "email", "shift", "splunk_owner"):
        if f in data:
            sets.append(f"{f}=?")
            prm.append(str(data[f] or "").strip())
    if "max_load" in data:
        sets.append("max_load=?")
        prm.append(max(1, min(100, int(data["max_load"] or 5))))
    if "active" in data:
        sets.append("active=?")
        prm.append(1 if data["active"] else 0)
    if data.get("status") in STATUSES:
        sets += ["status=?", "status_note=?", "status_at=?"]
        prm += [data["status"], str(data.get("status_note") or "").strip(), iso(now())]
    if not sets:
        raise HTTPException(400, "Nothing to update")
    with db.get_conn() as d:
        ss.ensure(d)
        if not d.execute("SELECT 1 FROM splunk_analysts WHERE id=?", (aid,)).fetchone():
            raise HTTPException(404, "No such analyst")
        d.execute(f"UPDATE splunk_analysts SET {', '.join(sets)} WHERE id=?", prm + [aid])
    return analysts()


@router.put("/api/splunk/analysts/{aid}/status")
def analyst_status(aid: int, data: dict = Body(...)):
    st = data.get("status")
    if st not in STATUSES:
        raise HTTPException(400, f"status must be one of {', '.join(STATUSES)}")
    with db.get_conn() as d:
        ss.ensure(d)
        if not d.execute("SELECT 1 FROM splunk_analysts WHERE id=?", (aid,)).fetchone():
            raise HTTPException(404, "No such analyst")
        d.execute("UPDATE splunk_analysts SET status=?, status_note=?, status_at=? WHERE id=?",
                  (st, str(data.get("status_note") or "").strip(), iso(now()), aid))
    return analysts()


@router.delete("/api/splunk/analysts/{aid}")
def analyst_delete(aid: int):
    with db.get_conn() as d:
        ss.ensure(d)
        d.execute("DELETE FROM splunk_analysts WHERE id=?", (aid,))
    return analysts()


# ------------------------------------------------------------------ SOAR integration (API-key authenticated)
def soar_key(create=True):
    s = db.get_settings()
    key = s.get("soar_api_key")
    if not key and create:
        key = "soar_" + secrets.token_urlsafe(24)
        db.set_settings({"soar_api_key": key})
    return key


def _auth_soar(x_soar_key):
    key = soar_key()
    if not x_soar_key or not secrets.compare_digest(str(x_soar_key), str(key)):
        raise HTTPException(401, "Invalid or missing X-SOAR-Key")


@router.get("/api/splunk/soar/key")
def get_soar_key():
    """The current SOAR key (for the console UI, which is already authenticated). Rotate with POST."""
    return {"key": soar_key(), "header": "X-SOAR-Key"}


@router.post("/api/splunk/soar/key")
def rotate_soar_key():
    key = "soar_" + secrets.token_urlsafe(24)
    db.set_settings({"soar_api_key": key})
    return {"key": key, "header": "X-SOAR-Key"}


@router.get("/api/soar/analysts")
def soar_analysts(x_soar_key: str = Header(None)):
    """SOAR-facing roster: who is available and how loaded they are. Read-only."""
    _auth_soar(x_soar_key)
    with db.get_conn() as d:
        ss.ensure(d)
        load = _owner_load(d)
        rows = db.rows(d, "SELECT id, name, email, shift, status, status_note, max_load, splunk_owner, status_at FROM splunk_analysts WHERE active=1 ORDER BY name")
    for r in rows:
        r["open_load"] = load.get(r["splunk_owner"] or r["name"], 0)
        r["available_capacity"] = max(0, (r["max_load"] or 0) - r["open_load"]) if r["status"] == "available" else 0
    return {"analysts": rows, "generated_at": iso(now())}


@router.post("/api/soar/allocate")
def soar_allocate(data: dict = Body(default={}), x_soar_key: str = Header(None)):
    """Auto-allocate one incident to the least-loaded available analyst who still has capacity. Done in a single
    transaction so two incidents arriving together can never be handed the same analyst."""
    _auth_soar(x_soar_key)
    incident = str((data or {}).get("incident") or "").strip()
    urgency = str((data or {}).get("urgency") or "").strip().lower()
    with _ALLOC_LOCK:  # the load read and the slot-consuming write are one critical section
        with db.get_conn() as d:
            ss.ensure(d)
            load = _owner_load(d)
            cands = db.rows(d, "SELECT * FROM splunk_analysts WHERE active=1 AND status='available' ORDER BY max_load DESC")
            pick = None
            for a in sorted(cands, key=lambda a: load.get(a["splunk_owner"] or a["name"], 0)):
                if load.get(a["splunk_owner"] or a["name"], 0) < (a["max_load"] or 0):
                    pick = a
                    break
            if not pick:
                return {"allocated": False, "reason": "No available analyst with spare capacity", "analyst": None}
            # a synthetic open notable records the allocation so the analyst's load reflects it immediately (and the next
            # allocation in the same batch sees the higher load). Real notables from ES overwrite by event_id, not this id.
            owner = pick["splunk_owner"] or pick["name"]
            eid = "soar-" + secrets.token_hex(8)
            d.execute("""INSERT INTO splunk_notables(event_id, created_at, rule, urgency, status, owner, fetched_at, first_fetch_at)
                         VALUES (?,?,?,?,?,?,?,?)""",
                      (eid, iso(now()), incident or "SOAR allocation", urgency or "medium", "In Progress", owner, iso(now()), iso(now())))
            d.execute("INSERT INTO splunk_allocations(incident, analyst_id, analyst_name, urgency, at, source) VALUES (?,?,?,?,?,?)",
                      (incident, pick["id"], pick["name"], urgency, iso(now()), "soar"))
    return {"allocated": True, "analyst": {"id": pick["id"], "name": pick["name"], "email": pick["email"], "splunk_owner": owner},
            "incident": incident, "notable_id": eid, "assigned_at": iso(now())}


@router.get("/api/splunk/allocations")
def allocations(request: Request):
    p = dict(request.query_params)
    with db.get_conn() as d:
        ss.ensure(d)
        page, size = db.page_args(p)
        total = d.execute("SELECT COUNT(*) FROM splunk_allocations").fetchone()[0]
        rows = db.rows(d, "SELECT * FROM splunk_allocations ORDER BY id DESC LIMIT ? OFFSET ?", (size, (page - 1) * size))
    return {"total": total, "rows": rows}


# ------------------------------------------------------------------ editable SPL per sync step
@router.get("/api/splunk/queries")
def get_queries(full: bool = False):
    """Every sync step's searches with the default SPL and any saved override, for the editor."""
    c = ss.cfg()
    with db.get_conn() as d:
        ss.ensure(d)
        ov = {(r["step_key"], r["name"]): r for r in db.rows(d, "SELECT * FROM splunk_query_overrides")}
    steps = []
    for key, label, interval in ss.STEPS:
        qs = []
        for q in ss._base_queries(key, c, full):
            o = ov.get((key, q["name"]))
            qs.append({"name": q["name"], "default_query": q["query"], "override": o["spl"] if o else None,
                       "updated_at": o["updated_at"] if o else None, "earliest": q.get("earliest"), "latest": q.get("latest"),
                       "fallback": q.get("fallback", False)})
        if qs:
            steps.append({"key": key, "label": label, "queries": qs})
    return {"steps": steps, "index_filter": ss._idx(c), "note": "Overrides keep the computed time range; only the search body changes. "
            "Writing commands are rejected. Reset to run the built-in search again."}


@router.put("/api/splunk/queries")
def set_query(data: dict = Body(...)):
    key, name, spl = str(data.get("step_key") or ""), str(data.get("name") or ""), data.get("spl")
    if not any(k == key for k, _, _ in ss.STEPS):
        raise HTTPException(400, "Unknown sync step")
    c = ss.cfg()
    names = {q["name"] for q in ss._base_queries(key, c, True)}
    if name not in names:
        raise HTTPException(400, "Unknown query for this step")
    if data.get("reset") or spl is None or not str(spl).strip():  # reset to the built-in search
        with db.get_conn() as d:
            ss.ensure(d)
            d.execute("DELETE FROM splunk_query_overrides WHERE step_key=? AND name=?", (key, name))
        return {"ok": True, "reset": True}
    bad = ss.validate_spl(str(spl))
    if bad:
        raise HTTPException(400, bad)
    with db.get_conn() as d:
        ss.ensure(d)
        d.execute("""INSERT INTO splunk_query_overrides(step_key, name, spl, updated_at) VALUES (?,?,?,?)
                     ON CONFLICT(step_key, name) DO UPDATE SET spl=excluded.spl, updated_at=excluded.updated_at""",
                  (key, name, str(spl).strip(), iso(now())))
    return {"ok": True}

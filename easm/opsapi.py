"""HTTP routes for the operator features: digest, executive summary, exports, certificate inventory, finding workflow,
bulk seed import and the scan budget. server.py includes `router`; the logic lives in reports.py, workflow.py and
seedimport.py. Reads need the viewer role and writes the admin role (auth.required_role: every POST/PUT is admin
unless listed otherwise)."""
import json

from fastapi import APIRouter, Body, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

from . import db, reports, seedimport, vulnview, workflow

router = APIRouter()

# numeric settings these modules add, for server.py's settings validation
NUM_SETTINGS = {**reports.NUM_SETTINGS, **workflow.NUM_SETTINGS}


def _actor(request):
    try:
        from . import auth
        return auth.actor_name(request)
    except Exception:  # noqa: BLE001
        return "api"


def _params(request):
    return dict(request.query_params)


def _seed(p):
    v = p.get("seed")
    if v in (None, "", "0", "all"):
        return None
    if not str(v).isdigit():
        raise HTTPException(400, "seed must be a seed id")
    return int(v)


def _stamp():
    return db.iso()[:10]


def _download(body, media, name):
    return PlainTextResponse(body, media_type=media, headers={"Content-Disposition": f'attachment; filename="{name}"'})


# ------------------------------------------------------------------ console table parameters (easm/table_query.py)
_TQ_PREFIX = ("f_", "q_", "min_", "max_", "from_", "to_")


def _table_params(p):
    return any(k.startswith(_TQ_PREFIX) and str(v).strip() for k, v in p.items()) or bool(p.get("values")) or bool(p.get("sort"))


def _table(rows, cols, p):
    """f_/q_/min_/max_/from_/to_<col>, sort=<col>&dir=, values=<col> over a Python list (rows keep their order otherwise)."""
    from . import table_query as tq
    try:
        return tq.py_run(rows, cols, p, search=False)
    except tq.BadColumn as e:
        raise HTTPException(400, str(e))


def _tq_cols():
    from . import table_query as tq
    sev = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}
    wf = {k: tq.PyCol(field=k) for k in ("ip", "port", "vuln_id", "name", "hostname", "assignee", "workflow_status", "category",
                                          "cvss", "epss", "due_at", "first_seen", "last_seen", "days_open")}
    wf["severity"] = tq.PyCol(lambda r: (r.get("severity") or "info").lower(), sort=lambda r: sev.get((r.get("severity") or "").lower(), 0))
    wf["kev"] = tq.PyCol(lambda r: "yes" if r.get("kev") else "no")
    wf["overdue"] = tq.PyCol(lambda r: "yes" if r.get("overdue") else "no")
    cert = {k: tq.PyCol(field=k) for k in ("ip", "port", "hostname", "subject", "issuer", "expires", "days_left", "grade", "status")}
    return wf, cert


WF_COLS, CERT_COLS = _tq_cols()


def _run(fn, *a, **kw):
    try:
        return fn(*a, **kw)
    except LookupError as e:
        raise HTTPException(404, str(e).strip("'\""))
    except ValueError as e:
        raise HTTPException(400, str(e))


# ------------------------------------------------------------------ digest
@router.get("/api/easm/reports/digest")
def digest(request: Request):
    """What changed: ?period=daily|weekly|last-scan or ?hours=N or ?since=ISO, ?seed=<id>, ?cert_days=N, ?limit=N,
    ?format=json|csv|html (html/csv download with ?download=1), ?evidence=active (default) | passive | all for the
    new findings listed (easm/vulnview.py)."""
    p = _params(request)
    d = _run(reports.digest, period=p.get("period"), hours=p.get("hours"), since=p.get("since"), seed=_seed(p),
             cert_days=p.get("cert_days"), limit=p.get("limit") or 500, kind=vulnview.kind(p))
    fmt = str(p.get("format") or "json").lower()
    tag = f"seed{d['seed']['id']}-" if d.get("seed") else ""
    if fmt == "csv":
        return _download(reports.digest_csv(d), "text/csv", f"easm-digest-{tag}{_stamp()}.csv")
    if fmt == "html":
        page = reports.digest_html(d)
        if p.get("download") == "1":
            return _download(page, "text/html", f"easm-digest-{tag}{_stamp()}.html")
        return HTMLResponse(page, headers={"Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'"})
    if fmt != "json":
        raise HTTPException(400, "format must be json, csv or html")
    d["text"] = reports.digest_text(d)
    return d


@router.post("/api/easm/reports/digest/send")
def digest_send(data: dict = Body(default={})):
    """Send the digest now through the configured alert channels (also when nothing changed)."""
    seed = data.get("seed")
    if seed not in (None, "", 0) and not str(seed).isdigit():
        raise HTTPException(400, "seed must be a seed id")
    ok, detail = _run(reports.send_digest, period=data.get("period"), hours=data.get("hours"),
                      seed=int(seed) if seed not in (None, "", 0) else None, force=True)
    return {"ok": ok, "detail": detail}


@router.get("/api/easm/reports/status")
def reports_status():
    return reports.status()


# ------------------------------------------------------------------ executive summary
@router.get("/api/easm/reports/executive")
def executive(request: Request):
    """One-page summary for ?seed=<id> or everything; ?days=N for the change window; ?format=html|json;
    ?evidence=active (default) | passive | all for the finding numbers (easm/vulnview.py)."""
    p = _params(request)
    x = _run(reports.executive, seed=_seed(p), days=p.get("days") or 30, kind=vulnview.kind(p))
    fmt = str(p.get("format") or "html").lower()
    if fmt == "json":
        return x
    if fmt != "html":
        raise HTTPException(400, "format must be html or json")
    page = reports.executive_html(x)
    if p.get("download") == "1":
        tag = f"seed{x['seed']['id']}-" if x.get("seed") else ""
        return _download(page, "text/html", f"easm-executive-summary-{tag}{_stamp()}.html")
    return HTMLResponse(page, headers={"Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'"})


# ------------------------------------------------------------------ exports
@router.get("/api/easm/reports/export/{kind}")
def export(kind: str, request: Request):
    """hosts | ports | findings | certificates as ?fmt=csv|json, with filters (see reports.export_rows)."""
    p = _params(request)
    if p.get("seed") not in (None, ""):
        p["seed"] = _seed(p)
    rows, cols = _run(reports.export_rows, kind, p)
    fmt = str(p.get("fmt") or p.get("format") or "csv").lower()
    name = f"easm-{kind}-{_stamp()}"
    if fmt == "json":
        body = json.dumps({"generated": db.iso(), "kind": kind, "count": len(rows), "filters": p,
                           "rows": [{c: r.get(c) for c in cols} for r in rows]}, default=str)
        return JSONResponse(json.loads(body), headers={"Content-Disposition": f'attachment; filename="{name}.json"'})
    if fmt != "csv":
        raise HTTPException(400, "fmt must be csv or json")
    return _download(reports.to_csv(rows, cols), "text/csv", f"{name}.csv")


# ------------------------------------------------------------------ certificates
@router.get("/api/easm/reports/certificates")
def certificates(request: Request):
    """Certificate inventory: ?status=expired|expiring|soon|ok|unknown, ?within_days=N, ?seed, ?q, ?self_signed=1,
    ?page, ?size."""
    p = _params(request)
    if p.get("seed") not in (None, ""):
        p["seed"] = _seed(p)
    out = _run(reports.cert_inventory, p)
    size = reports._int(p.get("size"), 100, 1, 10000)
    page = reports._int(p.get("page"), 1, 1, 10**6)
    if _table_params(p):   # console table column filters / sort / value list
        t = _table(out["rows"], CERT_COLS, p)
        if p.get("values"):
            return t
        out.update(rows=t["rows"], total=t["total"], page=t["page"], size=t["size"])
        return out
    out["total"] = len(out["rows"])
    out["rows"] = out["rows"][(page - 1) * size: page * size]
    out.update(page=page, size=size)
    return out


@router.post("/api/easm/reports/certificates/check")
def certificates_check():
    """Run the certificate-expiry alert check now (it also runs hourly)."""
    return reports.cert_alert_tick()


# ------------------------------------------------------------------ finding workflow
@router.get("/api/easm/workflow/findings")
def wf_findings(request: Request):
    """Findings with status / assignee / due date: ?status=open|in-progress|accepted_risk|false_positive|fixed|all,
    ?severity, ?assignee (- = unassigned), ?overdue=1, ?kev=1, ?cve=only, ?min_cvss, ?evidence (active — the default —
    | passive | all | unverified), ?ip, ?q, ?seed, ?since_days, ?page, ?size."""
    p = _params(request)
    seed = _seed(p)
    sql, prm = (None, [])
    if seed:
        sql, prm, _ = _run(reports.seed_filter, seed)
    size = reports._int(p.get("size"), 100, 1, 10000)
    page = reports._int(p.get("page"), 1, 1, 10**6)
    if _table_params(p):   # console table column filters / sort / value list: over every matching row
        rows, _ = _run(workflow.query, p, sql, prm)
        out = _table(rows, WF_COLS, p)
        if p.get("values"):
            return out
        rows, total = out["rows"], out["total"]
        page, size = out["page"], out["size"]
    else:
        rows, total = _run(workflow.query, p, sql, prm, limit=page * size)
        rows = rows[(page - 1) * size: page * size]
    return {"rows": rows, "total": total, "page": page, "size": size,
            "statuses": list(workflow.STATUSES), "evidence_kind": str(p.get("evidence") or "").lower()
            if str(p.get("evidence") or "").lower() == "unverified" else vulnview.kind(p)}


@router.put("/api/easm/workflow/findings/{vid}")
def wf_update(vid: int, request: Request, data: dict = Body(...)):
    """Set status, assignee, note, due_at (YYYY-MM-DD or ISO; empty = back to the SLA) and accept_until."""
    n = _run(workflow.update, [vid], data, actor=_actor(request))
    row = db.one("SELECT id, ip, port, vuln_id, name, severity, status, first_seen FROM vulns WHERE id=?", (vid,))
    return {"ok": True, "updated": n, "finding": workflow.decorate([row])[0]}


@router.post("/api/easm/workflow/findings/bulk")
def wf_bulk(request: Request, data: dict = Body(...)):
    ids = [int(i) for i in (data.get("ids") or []) if str(i).isdigit()][:10000]
    if not ids:
        raise HTTPException(400, "no finding ids given")
    changes = {k: v for k, v in data.items() if k in ("status", "assignee", "note", "due_at", "accept_until")}
    return {"ok": True, "updated": _run(workflow.update, ids, changes, actor=_actor(request))}


@router.get("/api/easm/workflow/findings/{vid}/history")
def wf_history(vid: int):
    if not db.one("SELECT 1 FROM vulns WHERE id=?", (vid,)):
        raise HTTPException(404, "No such finding")
    return {"rows": workflow.history(vid)}


@router.get("/api/easm/workflow/sla")
def wf_sla(request: Request):
    p = _params(request)
    seed = _seed(p)
    sql, prm = (None, [])
    if seed:
        sql, prm, _ = _run(reports.seed_filter, seed)
    return workflow.sla_summary(sql, prm, kind=vulnview.kind(p))


# ------------------------------------------------------------------ seeds: bulk import + budget
@router.post("/api/easm/seeds/import")
def seeds_import(request: Request, data: dict = Body(...)):
    """{text: "...", dry_run, owner, tags, lob, note, schedule_minutes, surface, allow_private, confirm_overlap}.
    text is a list (one per line, or comma / space separated) or CSV with a value/target column."""
    text = data.get("text")
    if text is None and isinstance(data.get("values"), list):
        text = "\n".join(str(x) for x in data["values"])
    if not isinstance(text, str) or not text.strip():
        raise HTTPException(400, "text is required")
    if len(text) > 4_000_000:
        raise HTTPException(413, "import text is too large (4 MB at most)")
    return _run(seedimport.import_seeds, text, data, actor=_actor(request))


@router.get("/api/easm/seeds/budget")
def seeds_budget(hours: int = 24):
    return seedimport.budget(hours)

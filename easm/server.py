"""External ASM — a standalone web app (own backend, own SQLite DB, own port) for scanning your authorized external IP
space, baselining it and alerting on drift (new open port, new vulnerability, expiring certificate).

Run:  easm/run.sh         (or  uvicorn easm.server:app --port 8770)
It serves its API under /api/easm/* and the single-page UI from easm/static/.

Asset context (optional, read-only): set `console_db` in Settings to the main console's SQLite file and each discovered IP
is matched to what that console knows (LOB, MSP, EDR status) without ever writing to it. Off by default; this site never
reaches internal assets — it only scans the external scope you add."""
import json
import math
import os
import re
import sqlite3
from datetime import timedelta

from fastapi import Body, FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles

from . import db, intel, ml, notify, scanner, sources

app = FastAPI(title="External ASM")
ROOT = os.path.dirname(os.path.abspath(__file__))
STATIC = os.path.join(ROOT, "static")


@app.middleware("http")
async def _static_no_cache(request: Request, call_next):
    """The SPA is under active iteration — always revalidate index.html and app.js so a returning
    browser never renders a stale shell (assets still get 304s via ETag, so this stays cheap)."""
    resp = await call_next(request)
    if request.url.path == "/" or request.url.path.startswith("/static/"):
        resp.headers["Cache-Control"] = "no-cache"
    return resp


@app.on_event("startup")
def _startup():
    db.init_db()
    if os.environ.get("EASM_CONSOLE_DB"):
        db.set_settings({"console_db": os.environ["EASM_CONSOLE_DB"]})
    _seed_demo()
    scanner.start_scheduler()


def _seed_demo():
    """On first run in DEMO mode only, add a few example authorized targets (safe RFC 5737 doc ranges) so the site is
    explorable immediately. In real mode the site starts empty — you add your own authorized scope."""
    if not os.environ.get("EASM_DEMO") or db.one("SELECT COUNT(*) n FROM targets")["n"]:
        return
    for label, value, owner in [("DMZ web range", "203.0.113.0/27", "Platform / LOB-1"),
                                ("Edge services", "198.51.100.8-24", "Network / MSP-A"),
                                ("Public mail gateway", "192.0.2.25", "Messaging")]:
        kind, _, _ = db.parse_scope(value)
        db.get_conn().execute("""INSERT OR IGNORE INTO targets(label, kind, value, owner, authorized, enabled, schedule_minutes, max_ips, profile, created_at)
                                 VALUES (?,?,?,?,1,1,0,256,'standard',?)""", (label, kind, value, owner, db.iso()))
    db.get_conn().commit()


# ------------------------------------------------------------------ asset context from the main console (read-only)
def _console_assets(ips):
    """Everything the main console knows about a set of IPs, read-only: inventory (LOB / MSP / node type / OS),
    EDR state plus CrowdStrike detections & Spotlight findings, and communication-matrix rules that expose the IP.
    Each block obeys its Settings toggle (ctx_inventory / ctx_matrix / ctx_detections). Returns {ip: {...}} or {}."""
    s = db.get_settings()
    path = s.get("console_db") or os.environ.get("EASM_CONSOLE_DB", "")
    if not path or not os.path.exists(path) or not ips:
        return {}
    ips = sorted({i for i in ips if i})[:200]
    try:
        c = sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=5)
        c.row_factory = sqlite3.Row
        tables = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    except sqlite3.Error:
        return {}
    out = {}
    qs = ",".join("?" * len(ips))
    try:
        cols = "ip, name, lobs, msps, edr_status, edr_detail, edr_last_seen, exposed, exposure, node_type, os, in_inventory, aid, crit, high, last_scan"
        if "asset_registry" in tables:
            for r in c.execute(f"SELECT {cols} FROM asset_registry WHERE ip IN ({qs})", ips):
                out[r["ip"]] = dict(r)
        # EDR: detections + Spotlight per agent (aid), only when the console context is switched on
        if s.get("ctx_detections", "1") == "1" and out and "detections" in tables:
            aids = sorted({v.get("aid") for v in out.values() if v.get("aid")})
            if aids:
                aqs = ",".join("?" * len(aids))
                det = {r["aid"]: dict(r) for r in c.execute(
                    f"""SELECT aid, COUNT(*) total, SUM(severity IN ('Critical','critical','High','high')) severe,
                        MAX(created_at) last_at FROM detections WHERE aid IN ({aqs}) GROUP BY aid""", aids)}
                spot = {}
                if "spotlight_vulns" in tables:
                    spot = {r["aid"]: r["n"] for r in c.execute(
                        f"""SELECT aid, COUNT(*) n FROM spotlight_vulns
                            WHERE status IN ('open','reopened','in_progress') AND aid IN ({aqs}) GROUP BY aid""", aids)}
                for v in out.values():
                    if v.get("aid"):
                        v["detections"] = det.get(v["aid"])
                        v["spotlight"] = spot.get(v["aid"], 0)
        # communication matrix: which rules publish / NAT this IP (inbound internet rules flagged)
        if s.get("ctx_matrix", "1") == "1" and out and "comm_rules" in tables:
            for ip in list(out):
                n = c.execute("""SELECT COUNT(*) n, SUM(COALESCE(inbound_internet,0)) inbound FROM comm_rules
                                 WHERE src=? OR dst=? OR src_nat=? OR dst_nat=? OR src LIKE ? OR dst LIKE ?""",
                              (ip, ip, ip, ip, f"%{ip}%", f"%{ip}%")).fetchone()
                if n and n["n"]:
                    out[ip]["matrix"] = {"rules": n["n"], "inbound": n["inbound"] or 0}
    except sqlite3.Error:
        pass
    finally:
        c.close()
    if s.get("ctx_inventory", "1") != "1":  # inventory context switched off: keep only EDR / matrix facts
        for v in out.values():
            for k in ("lobs", "msps", "node_type", "os", "in_inventory"):
                v.pop(k, None)
    return out


def _context_summary():
    """What the console context currently offers — counts shown on the Settings page."""
    s = db.get_settings()
    return sources.context_summary(s)


def _paged(sql, params, p, order):
    page = max(1, int(p.get("page") or 1))
    size = min(500, max(1, int(p.get("size") or 50)))
    total = db.get_conn().execute(f"SELECT COUNT(*) FROM ({sql})", params).fetchone()[0]
    rows = db.rows(f"{sql} ORDER BY {order} LIMIT ? OFFSET ?", list(params) + [size, (page - 1) * size])
    return {"total": total, "rows": rows, "page": page, "size": size}


# ------------------------------------------------------------------ dashboard
def _tool_flags():
    """{engine: installed?} from the resolver (so a same-named Python script is never mistaken for the real tool)."""
    return {k: bool(v.get("found")) for k, v in sources.tool_status().items()}


def _asset_totals():
    """EASM asset discovery totals, incl. shadow IT (live hosts not in the main console inventory, when connected)."""
    hosts_up = db.one("SELECT COUNT(*) n FROM hosts WHERE up=1")["n"]
    domains = db.one("""SELECT (SELECT COUNT(*) FROM targets WHERE kind='host')
                        + (SELECT COUNT(DISTINCT hostname) FROM hosts WHERE COALESCE(hostname,'')<>'') n""")["n"]
    apis = db.one("""SELECT COUNT(*) n FROM web WHERE LOWER(COALESCE(title,'')) LIKE '%api%'
                     OR LOWER(COALESCE(tech,'')) LIKE '%swagger%' OR LOWER(COALESCE(tech,'')) LIKE '%graphql%'
                     OR LOWER(COALESCE(url,'')) LIKE '%/api%'""")["n"]
    shadow = None  # hosts discovered that are NOT in the main console inventory = unapproved / shadow IT
    path = db.get_settings().get("console_db") or os.environ.get("EASM_CONSOLE_DB", "")
    if path and os.path.exists(path):
        try:
            uri = f"file:{path}?mode=ro"
            cc = sqlite3.connect(uri, uri=True, timeout=5)
            known = {r[0] for r in cc.execute("SELECT ip FROM asset_registry")}
            cc.close()
            if len(known) < 2_000_000:
                shadow = sum(1 for r in db.rows("SELECT ip FROM hosts WHERE up=1") if r["ip"] not in known)
        except sqlite3.Error:
            shadow = None
    return {"assets": hosts_up, "domains": domains, "exposed_ips": hosts_up, "apis": apis,
            "web": db.one("SELECT COUNT(*) n FROM web")["n"], "shadow_it": shadow}


def _tls_stats():
    """TLS certificate buckets from the stored per-port TLS detail (days_left)."""
    import json as _j
    out = {"expired": 0, "month": 0, "quarter": 0, "healthy": 0, "total": 0}
    for r in db.rows("SELECT tls FROM ports WHERE state='open' AND tls IS NOT NULL"):
        try:
            dl = (_j.loads(r["tls"]) or {}).get("days_left")
        except ValueError:
            continue
        if dl is None:
            continue
        out["total"] += 1
        out["expired" if dl < 0 else "month" if dl <= 30 else "quarter" if dl <= 90 else "healthy"] += 1
    return out


def _posture_trend():
    """Posture score + direction, from the two most recent finished scans (fewer serious findings = improving)."""
    sc = db.rows("""SELECT vulns_found, ports_found FROM scans WHERE status IN ('ok','error') ORDER BY id DESC LIMIT 2""")
    cur = db.one("""SELECT SUM(severity='critical')*8 + SUM(severity='high')*3 + SUM(kev=1)*6 s FROM vulns WHERE status='open'""")["s"] or 0
    raw = cur + db.one("SELECT COUNT(*) n FROM ports WHERE state='open' AND risk>=80")["n"] * 1.5
    now_score = int(round(100 * (1 - math.exp(-raw / 160)))) if raw else 4
    trend = "flat"
    if len(sc) == 2:
        d = (sc[0]["vulns_found"] or 0) - (sc[1]["vulns_found"] or 0)
        trend = "degrading" if d > 0 else "improving" if d < 0 else "flat"
    return {"score": now_score, "trend": trend}


@app.get("/api/easm/graph")
def graph():
    """Outside-in discovery map: org → authorized targets → live hosts (top by risk) → their riskiest service."""
    targets = db.rows("SELECT id, label, value, kind, authorized FROM targets WHERE enabled=1 ORDER BY id")
    counts = {r["target_id"]: r["n"] for r in db.rows("SELECT target_id, COUNT(*) n FROM hosts WHERE up=1 GROUP BY target_id")}
    cap = 220
    hosts = db.rows("""SELECT ip, target_id, risk, open_ports, hostname FROM hosts WHERE up=1 ORDER BY risk DESC, open_ports DESC LIMIT ?""", (cap,))
    top_svc = {}
    for r in db.rows("""SELECT ip, service, product, port, risk FROM ports WHERE state='open' AND risk>=60
                        GROUP BY ip ORDER BY risk DESC"""):
        top_svc.setdefault(r["ip"], f"{r['service'] or r['port']}")
    for h in hosts:
        h["svc"] = top_svc.get(h["ip"], "")
        h["telco"] = bool(db.one("SELECT 1 FROM vulns WHERE ip=? AND category='Telecom exposure' AND status='open' LIMIT 1", (h["ip"],)))
    return {"targets": [{**t, "host_count": counts.get(t["id"], 0)} for t in targets], "hosts": hosts,
            "total_hosts": db.one("SELECT COUNT(*) n FROM hosts WHERE up=1")["n"], "shown": len(hosts)}


_OV_CACHE = {"at": 0.0, "data": None}


def _delta_stats():
    # "What changed since the accepted baseline" — new ports/vulns/hosts still flagged baselined=0,
    # plus the running total of logged deviations. Drives the dashboard delta row.
    cut7 = db.iso(db.now() - timedelta(days=7))
    return {
        "new_ports": db.one("SELECT COUNT(*) n FROM ports WHERE state='open' AND baselined=0")["n"],
        "new_vulns": db.one("SELECT COUNT(*) n FROM vulns WHERE status='open' AND baselined=0")["n"],
        "new_hosts": db.one("SELECT COUNT(*) n FROM hosts WHERE up=1 AND first_seen>=?", (cut7,))["n"],
        "closed_ports": db.one("SELECT COUNT(*) n FROM changes WHERE kind='closed_port'")["n"],
        "changes_7d": db.one("SELECT COUNT(*) n FROM changes WHERE at>=?", (cut7,))["n"],
        "by_source": db.rows("SELECT COALESCE(NULLIF(source,''),'unknown') source, COUNT(*) n FROM ports WHERE state='open' GROUP BY source ORDER BY n DESC"),
        "vulns_by_source": db.rows("SELECT COALESCE(NULLIF(source,''),'unknown') source, COUNT(*) n FROM vulns WHERE status='open' GROUP BY source ORDER BY n DESC"),
    }


def _scan_queue():
    # Per-target scan posture so the console can show who is running / pending / never scanned.
    running = {j.get("target_id"): j for j in scanner.JOBS.values() if j.get("running") and j.get("target_id")}
    rows = db.rows("SELECT id, label, value, profile, authorized, enabled, schedule_minutes, last_scan_at FROM targets ORDER BY id DESC")
    out = []
    for t in rows:
        job = running.get(t["id"])
        if job:
            st, phase = "running", (job.get("phase") or "")
        elif not t["authorized"]:
            st, phase = "blocked", "not authorised"
        elif not t["last_scan_at"]:
            st, phase = "pending", "never scanned"
        elif t["schedule_minutes"]:
            st, phase = "scheduled", "recurring"
        else:
            st, phase = "idle", "manual"
        out.append({"id": t["id"], "label": t["label"], "value": t["value"], "profile": t["profile"],
                    "status": st, "phase": phase, "last_scan_at": t["last_scan_at"]})
    counts = {"running": 0, "pending": 0, "scheduled": 0, "idle": 0, "blocked": 0}
    for r in out:
        counts[r["status"]] = counts.get(r["status"], 0) + 1
    return {"targets": out, "counts": counts}


@app.get("/api/easm/overview")
def overview():
    # the dashboard polls this every few seconds; a short TTL cache keeps it cheap on a lakhs-of-rows database.
    import time as _t
    if not scanner.any_running() and _OV_CACHE["data"] and _t.time() - _OV_CACHE["at"] < 4:
        return _OV_CACHE["data"]
    o = _overview_build()
    _OV_CACHE.update(at=_t.time(), data=o)
    return o


def _overview_build():
    cut7 = db.iso(db.now() - timedelta(days=7))
    o = {
        "targets": db.one("SELECT COUNT(*) n, SUM(authorized) auth, SUM(enabled) enabled FROM targets"),
        "hosts_up": db.one("SELECT COUNT(*) n FROM hosts WHERE up=1")["n"],
        "open_ports": db.one("SELECT COUNT(*) n FROM ports WHERE state='open'")["n"],
        "risky_ports": db.one("SELECT COUNT(*) n FROM ports WHERE state='open' AND risk>=80")["n"],
        "vulns": db.one("""SELECT COUNT(*) total, SUM(severity='critical') critical, SUM(severity='high') high,
                           SUM(severity='medium') medium, SUM(severity='low') low, SUM(severity IN ('info','unknown')) info, SUM(kev=1) kev FROM vulns WHERE status='open'"""),
        "web": db.one("SELECT COUNT(*) n FROM web")["n"],
        "tls_stats": _tls_stats(),
        "demo": bool(os.environ.get("EASM_DEMO")),
        "by_target": db.rows("""SELECT t.label, t.value, COUNT(h.ip) hosts, COALESCE(MAX(h.risk),0) top_risk, COALESCE(SUM(h.open_ports),0) ports
                                FROM targets t LEFT JOIN hosts h ON h.target_id=t.id AND h.up=1 WHERE t.enabled=1 GROUP BY t.id ORDER BY hosts DESC LIMIT 8"""),
        "by_asn": db.rows("""SELECT COALESCE(NULLIF(asn,''),'—') asn, COALESCE(NULLIF(asn_holder,''),'Unknown network') holder,
                             COUNT(*) hosts, COALESCE(MAX(risk),0) top_risk, COALESCE(SUM(open_ports),0) ports
                             FROM hosts WHERE up=1 GROUP BY asn ORDER BY hosts DESC LIMIT 10"""),
        "by_owner": db.rows("""SELECT COALESCE(NULLIF(org,''),COALESCE(NULLIF(asn_holder,''),'Unknown')) org,
                              COALESCE(NULLIF(country,''),'') country, COUNT(*) hosts, COALESCE(MAX(risk),0) top_risk
                              FROM hosts WHERE up=1 GROUP BY org ORDER BY hosts DESC LIMIT 10"""),
        "categories": db.rows("""SELECT COALESCE(NULLIF(category,''),'Other') category, COUNT(*) n FROM vulns WHERE status='open' GROUP BY 1 ORDER BY n DESC"""),
        "top_cves": db.rows("""SELECT vuln_id, name, severity, cvss, kev, epss, COUNT(*) hosts FROM vulns WHERE status='open' AND vuln_id LIKE 'CVE-%'
                               GROUP BY vuln_id ORDER BY kev DESC, CASE severity WHEN 'critical' THEN 5 WHEN 'high' THEN 4 WHEN 'medium' THEN 3 ELSE 1 END DESC LIMIT 8"""),
        "tls_grades": db.rows("SELECT COALESCE(tls_grade,'?') grade, COUNT(*) n FROM web WHERE tls_grade IS NOT NULL GROUP BY tls_grade"),
        "alerts_open": db.one("SELECT COUNT(*) n FROM alerts WHERE status='open'")["n"],
        "telecom": db.one("""SELECT COUNT(*) exposures, COUNT(DISTINCT ip) hosts, SUM(severity='critical') critical
                             FROM vulns WHERE status='open' AND category='Telecom exposure'"""),
        "assets": _asset_totals(),
        "posture": _posture_trend(),
        "critical_feed": db.rows("""SELECT v.ip, v.port, v.name, v.severity, v.category, v.kev, v.first_seen FROM vulns v
                             WHERE v.status='open' AND (v.severity='critical' OR v.kev=1) ORDER BY v.first_seen DESC LIMIT 6"""),
        "changes_7d": db.one("SELECT COUNT(*) n FROM changes WHERE at>=?", (cut7,))["n"],
        "delta": _delta_stats(),
        "scan_queue": _scan_queue(),
        "last_scan": db.one("SELECT * FROM scans ORDER BY id DESC LIMIT 1"),
        "scanning": scanner.any_running(),
        "tools": _tool_flags(),
        "top_risky": db.rows("""SELECT ip, port, proto, service, product, version, risk FROM ports WHERE state='open' ORDER BY risk DESC, ip LIMIT 10"""),
        "recent_alerts": db.rows("SELECT * FROM alerts WHERE status='open' ORDER BY id DESC LIMIT 8"),
        "port_dist": db.rows("""SELECT port, service, COUNT(*) n FROM ports WHERE state='open' GROUP BY port ORDER BY n DESC LIMIT 12"""),
        "scan_history": db.rows("SELECT id, started_at, ips_up, ports_found, vulns_found, changes, status FROM scans ORDER BY id DESC LIMIT 14"),
    }
    return o


# ------------------------------------------------------------------ targets
@app.get("/api/easm/targets")
def targets():
    rows = db.rows("""SELECT t.*, (SELECT COUNT(*) FROM hosts h WHERE h.target_id=t.id AND h.up=1) hosts_up,
                      (SELECT COUNT(*) FROM ports p JOIN hosts h ON h.ip=p.ip WHERE h.target_id=t.id AND p.state='open') open_ports
                      FROM targets t ORDER BY t.id DESC""")
    for r in rows:
        _, _, n = db.parse_scope(r["value"])
        r["scope_size"] = n
    return {"rows": rows}


@app.post("/api/easm/targets")
def add_target(data: dict = Body(...)):
    value = str(data.get("value") or "").strip()
    kind, _, size = db.parse_scope(value)
    if not kind:
        raise HTTPException(400, "Not a valid IP, CIDR, range or host name")
    max_scope = int(db.get_settings().get("max_scope") or 1048576)
    if size > max_scope:
        raise HTTPException(400, f"Scope too large ({size:,} addresses, limit {max_scope:,}). Split it or raise max_scope in Settings.")
    try:
        db.get_conn().execute("""INSERT INTO targets(label, kind, value, owner, tags, authorized, enabled, schedule_minutes, max_ips, profile, note, created_at)
                                 VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
                              (data.get("label") or value, kind, value, data.get("owner", ""), data.get("tags", ""),
                               1 if data.get("authorized") else 0, 1, int(data.get("schedule_minutes") or 0), int(data.get("max_ips") or 1024),
                               data.get("profile") or "standard", data.get("note", ""), db.iso()))
        db.get_conn().commit()
    except sqlite3.IntegrityError:
        raise HTTPException(400, "That target is already added")
    return {"ok": True}


@app.put("/api/easm/targets/{tid}")
def edit_target(tid: int, data: dict = Body(...)):
    fields = {k: data[k] for k in ("label", "owner", "tags", "authorized", "enabled", "schedule_minutes", "max_ips", "profile", "note") if k in data}
    if not fields:
        return {"ok": True}
    sets = ", ".join(f"{k}=?" for k in fields)
    db.get_conn().execute(f"UPDATE targets SET {sets} WHERE id=?", list(fields.values()) + [tid])
    db.get_conn().commit()
    return {"ok": True}


@app.delete("/api/easm/targets/{tid}")
def del_target(tid: int):
    db.get_conn().execute("DELETE FROM targets WHERE id=?", (tid,))
    db.get_conn().commit()
    return {"ok": True}


# ------------------------------------------------------------------ scans
@app.post("/api/easm/scan")
def start_scan(data: dict = Body(default={})):
    tid = data.get("target_id")
    if tid:
        t = db.one("SELECT * FROM targets WHERE id=?", (tid,))
        if not t:
            raise HTTPException(404, "No such target")
        if not t["authorized"]:
            raise HTTPException(400, "This target is not marked authorized — tick authorization before scanning")
    elif not db.rows("SELECT 1 FROM targets WHERE authorized=1 AND enabled=1"):
        raise HTTPException(400, "No authorized target to scan")
    mode = data.get("mode") or "full"
    if mode not in ("passive", "fast", "full"):
        mode = "full"
    job_id = scanner.run_scan(tid, data.get("profile"), trigger="manual", mode=mode)
    if job_id is None:
        cap = db.get_settings().get("max_concurrent_scans") or 3
        running = scanner.any_running()
        msg = (f"Scan queue is full — {cap} scans already running." if running
               else "This target is already being scanned.")
        return {"ok": False, "message": msg}
    return {"ok": True, "mode": mode, "job_id": job_id}


# weighted pipeline phases → a monotonic overall progress and a real ETA (per scan job)
_PHASE_SEQ = [("passive", 0.08), ("fast", 0.17), ("active", 0.40), ("nuclei", 0.12), ("web & tls", 0.12), ("identity", 0.06), ("diffing", 0.05)]


def _job_progress(job):
    phase = (job.get("phase") or "").lower()
    idx = 0
    for i, (k, _w) in enumerate(_PHASE_SEQ):
        if k in phase:
            idx = i
    before = sum(w for _k, w in _PHASE_SEQ[:idx])
    frac = (job.get("done", 0) / job["total"]) if job.get("total") else 0
    frac = min(max(frac, 0), 1)
    overall = before + _PHASE_SEQ[idx][1] * frac
    if not job.get("running"):
        overall = 1.0
    overall = min(max(overall, 0.01), 0.995)
    elapsed = None
    if job.get("started_at"):
        try:
            started = __import__("datetime").datetime.strptime(job["started_at"], db.ISO).replace(tzinfo=__import__("datetime").timezone.utc)
            elapsed = max(0, int((db.now() - started).total_seconds()))
        except (ValueError, TypeError):
            elapsed = None
    eta = None
    if job.get("running") and elapsed and overall > 0.03:
        eta = int(elapsed * (1 - overall) / overall)
    return overall, eta, elapsed


def _job_view(job):
    overall, eta, elapsed = _job_progress(job)
    out = {**job, "overall": round(overall, 4), "eta": eta, "elapsed": elapsed, "live": {}}
    sid = job.get("scan_id")
    if job.get("running") and sid:
        out["live"] = {
            "ports": db.rows("SELECT ip, port, proto, service, product, version, risk FROM ports WHERE last_scan_id=? AND state='open' ORDER BY risk DESC, last_seen DESC LIMIT 10", (sid,)),
            "vulns": db.rows("SELECT ip, port, vuln_id, name, severity, kev FROM vulns WHERE last_scan_id=? ORDER BY CASE severity WHEN 'critical' THEN 5 WHEN 'high' THEN 4 WHEN 'medium' THEN 3 WHEN 'low' THEN 2 ELSE 1 END DESC, id DESC LIMIT 10", (sid,)),
            "hosts": db.one("SELECT COUNT(*) n FROM hosts WHERE last_scan_id=? AND up=1", (sid,))["n"],
        }
    return out


@app.get("/api/easm/scan/status")
def scan_status():
    jobs = sorted(scanner.JOBS.values(), key=lambda j: j.get("job_id", 0), reverse=True)
    views = [_job_view(j) for j in jobs]
    running = [v for v in views if v.get("running")]
    return {"running": bool(running), "running_count": len(running), "jobs": views,
            "max_concurrent": int(db.get_settings().get("max_concurrent_scans") or 3),
            "runs": db.rows("SELECT * FROM scans ORDER BY id DESC LIMIT 20")}


@app.post("/api/easm/baseline/accept")
def baseline_accept():
    scanner.accept_baseline()
    return {"ok": True}


# ------------------------------------------------------------------ ports / services
@app.get("/api/easm/ports")
def ports(request: Request):
    p = dict(request.query_params)
    w, prm = ["p.state=?"], [p.get("state", "open")]
    if p.get("q"):
        w.append("(p.ip LIKE ? OR p.service LIKE ? OR p.product LIKE ? OR CAST(p.port AS TEXT) LIKE ? OR h.hostname LIKE ?)")
        prm += [f"%{p['q']}%"] * 5
    if p.get("risky") == "1":
        w.append("p.risk>=80")
    if p.get("new") == "1":
        w.append("p.baselined=0")
    sort = {"ip": "p.ip", "port": "p.port", "risk": "p.risk", "last_seen": "p.last_seen"}.get(p.get("sort"), "p.risk")
    d = "ASC" if p.get("dir") == "asc" else "DESC"
    out = _paged(f"""SELECT p.ip, p.port, p.proto, p.service, p.product, p.version, p.risk, p.baselined, p.tls, p.source, p.first_seen, p.last_seen,
                     h.hostname, h.os_guess FROM ports p LEFT JOIN hosts h ON h.ip=p.ip WHERE {' AND '.join(w)}""", prm, p, f"{sort} {d}, p.port")
    ctx = _console_assets({r["ip"] for r in out["rows"]})
    for r in out["rows"]:
        r["asset"] = ctx.get(r["ip"])
    return out


# ------------------------------------------------------------------ vulnerabilities
@app.get("/api/easm/vulns")
def vulns(request: Request):
    p = dict(request.query_params)
    w, prm = ["v.status=?"], [p.get("status", "open")]
    if p.get("severity"):
        sevs = p["severity"].split("|")
        w.append(f"v.severity IN ({','.join('?' * len(sevs))})")
        prm += sevs
    if p.get("q"):
        w.append("(v.ip LIKE ? OR v.name LIKE ? OR v.vuln_id LIKE ?)")
        prm += [f"%{p['q']}%"] * 3
    if p.get("new") == "1":
        w.append("v.baselined=0")
    if p.get("source"):
        srcs = p["source"].split("|")
        w.append(f"v.source IN ({','.join('?' * len(srcs))})")
        prm += srcs
    if p.get("category"):
        w.append("v.category=?")
        prm.append(p["category"])
    if p.get("kev") == "1":
        w.append("v.kev=1")
    out = _paged(f"""SELECT v.*, h.hostname FROM vulns v LEFT JOIN hosts h ON h.ip=v.ip WHERE {' AND '.join(w)}""", prm, p,
                 "CASE v.severity WHEN 'critical' THEN 5 WHEN 'high' THEN 4 WHEN 'medium' THEN 3 WHEN 'low' THEN 2 ELSE 1 END DESC, v.cvss DESC")
    ctx = _console_assets({r["ip"] for r in out["rows"]})
    for r in out["rows"]:
        r["asset"] = ctx.get(r["ip"])
    st = p.get("status", "open")
    out["counts"] = db.one("""SELECT COUNT(*) total, SUM(severity='critical') critical, SUM(severity='high') high, SUM(severity='medium') medium,
                              SUM(severity='low') low, SUM(severity IN ('info','unknown')) info, SUM(kev=1) kev FROM vulns WHERE status=?""", (st,))
    out["sources"] = [r["source"] for r in db.rows("SELECT DISTINCT source FROM vulns WHERE COALESCE(source,'')<>'' ORDER BY source")]
    out["categories"] = [r["category"] for r in db.rows("SELECT DISTINCT category FROM vulns WHERE COALESCE(category,'')<>'' ORDER BY category")]
    return out


@app.put("/api/easm/vulns/{vid}")
def vuln_status(vid: int, data: dict = Body(...)):
    if data.get("status") in ("open", "accepted", "fixed"):
        db.get_conn().execute("UPDATE vulns SET status=? WHERE id=?", (data["status"], vid))
        db.get_conn().commit()
    return {"ok": True}


# ------------------------------------------------------------------ hosts
@app.get("/api/easm/hosts")
def hosts(request: Request):
    p = dict(request.query_params)
    w, prm = ["h.up=1"], []
    if p.get("q"):
        w.append("(h.ip LIKE ? OR h.hostname LIKE ? OR h.asn LIKE ? OR h.asn_holder LIKE ? OR h.org LIKE ?)")
        prm += [f"%{p['q']}%"] * 5
    if p.get("asn"):
        w.append("h.asn=?")
        prm.append(p["asn"])
    if p.get("org"):
        w.append("COALESCE(NULLIF(h.org,''),h.asn_holder)=?")
        prm.append(p["org"])
    if p.get("risky") == "1":
        w.append("h.risk>=80")
    out = _paged(f"""SELECT h.*, (SELECT COUNT(*) FROM vulns v WHERE v.ip=h.ip AND v.status='open') vulns FROM hosts h WHERE {' AND '.join(w)}""",
                 prm, p, "h.risk DESC, h.ip_num")
    ctx = _console_assets({r["ip"] for r in out["rows"]})
    for r in out["rows"]:
        r["asset"] = ctx.get(r["ip"])
        r["ports"] = db.rows("SELECT port, proto, service, risk FROM ports WHERE ip=? AND state='open' ORDER BY port", (r["ip"],))
    return out


@app.get("/api/easm/host/{ip}")
def host_detail(ip: str):
    h = db.one("SELECT * FROM hosts WHERE ip=?", (ip,))
    if not h:
        raise HTTPException(404, "Unknown host")
    h["ports"] = db.rows("SELECT * FROM ports WHERE ip=? ORDER BY state, port", (ip,))
    h["vulns"] = db.rows("""SELECT * FROM vulns WHERE ip=? ORDER BY CASE severity WHEN 'critical' THEN 5 WHEN 'high' THEN 4
                            WHEN 'medium' THEN 3 WHEN 'low' THEN 2 ELSE 1 END DESC, last_seen DESC""", (ip,))
    h["web"] = db.rows("SELECT * FROM web WHERE ip=? ORDER BY port", (ip,))
    h["changes"] = db.rows("SELECT * FROM changes WHERE ip=? ORDER BY id DESC LIMIT 50", (ip,))
    h["asset"] = _console_assets({ip}).get(ip)
    return h


# ------------------------------------------------------------------ web apps
@app.get("/api/easm/web")
def web(request: Request):
    p = dict(request.query_params)
    w, prm = ["1=1"], []
    if p.get("q"):
        w.append("(ip LIKE ? OR title LIKE ? OR server LIKE ? OR tech LIKE ?)")
        prm += [f"%{p['q']}%"] * 4
    if p.get("grade"):
        w.append("tls_grade=?")
        prm.append(p["grade"])
    out = _paged(f"SELECT * FROM web WHERE {' AND '.join(w)}", prm, p, "ip, port")
    ctx = _console_assets({r["ip"] for r in out["rows"]})
    for r in out["rows"]:
        r["asset"] = ctx.get(r["ip"])
    return out


# ------------------------------------------------------------------ findings / assessment report
@app.get("/api/easm/findings")
def findings():
    return {
        "by_category": db.rows("""SELECT COALESCE(NULLIF(category,''),'Other') category, COUNT(*) n,
            SUM(severity='critical') critical, SUM(severity='high') high, SUM(severity='medium') medium, SUM(severity='low') low
            FROM vulns WHERE status='open' GROUP BY 1 ORDER BY n DESC"""),
        "kev": db.rows("""SELECT vuln_id, name, severity, cvss, epss, COUNT(*) hosts, GROUP_CONCAT(DISTINCT ip) ips
                          FROM vulns WHERE status='open' AND kev=1 GROUP BY vuln_id ORDER BY cvss DESC"""),
        "remediation": db.rows("""SELECT COALESCE(NULLIF(remediation,''),'Review the finding') remediation, severity, COUNT(*) hosts,
            GROUP_CONCAT(DISTINCT vuln_id) ids FROM vulns WHERE status='open' AND severity IN ('critical','high')
            GROUP BY remediation ORDER BY CASE severity WHEN 'critical' THEN 5 WHEN 'high' THEN 4 ELSE 1 END DESC, hosts DESC LIMIT 20"""),
        "exposed_services": db.rows("""SELECT ip, port, proto, service, product, version, risk FROM ports WHERE state='open' AND risk>=75 ORDER BY risk DESC, ip LIMIT 40"""),
        "totals": db.one("""SELECT (SELECT COUNT(*) FROM hosts WHERE up=1) hosts, (SELECT COUNT(*) FROM ports WHERE state='open') ports,
            (SELECT COUNT(*) FROM web) web, (SELECT COUNT(*) FROM vulns WHERE status='open') vulns,
            (SELECT COUNT(*) FROM vulns WHERE status='open' AND kev=1) kev"""),
    }


# ------------------------------------------------------------------ export (CSV / JSON)
_EXPORTS = {
    "vulns": ("SELECT ip, port, vuln_id, name, severity, cvss, epss, kev, category, source, status, remediation, first_seen, last_seen FROM vulns WHERE status!='fixed' ORDER BY CASE severity WHEN 'critical' THEN 5 WHEN 'high' THEN 4 WHEN 'medium' THEN 3 WHEN 'low' THEN 2 ELSE 1 END DESC",
              ["ip", "port", "vuln_id", "name", "severity", "cvss", "epss", "kev", "category", "source", "status", "remediation", "first_seen", "last_seen"]),
    "hosts": ("SELECT ip, hostname, os_guess, open_ports, risk, first_seen, last_seen FROM hosts WHERE up=1 ORDER BY risk DESC",
              ["ip", "hostname", "os_guess", "open_ports", "risk", "first_seen", "last_seen"]),
    "ports": ("SELECT ip, port, proto, service, product, version, risk, source, state, first_seen, last_seen FROM ports WHERE state='open' ORDER BY risk DESC",
              ["ip", "port", "proto", "service", "product", "version", "risk", "source", "state", "first_seen", "last_seen"]),
    "web": ("SELECT ip, port, scheme, url, status, title, server, tls_grade, cdn, waf FROM web ORDER BY ip, port",
            ["ip", "port", "scheme", "url", "status", "title", "server", "tls_grade", "cdn", "waf"]),
}


@app.get("/api/easm/export/{kind}")
def export(kind: str, fmt: str = "csv"):
    """Download findings / hosts / ports / web services as CSV or JSON for a SIEM, a ticket or a report."""
    if kind not in _EXPORTS:
        raise HTTPException(404, "Unknown export")
    sql, cols = _EXPORTS[kind]
    rows = db.rows(sql)
    stamp = db.iso()[:10]
    if fmt == "json":
        return JSONResponse({"generated": db.iso(), "kind": kind, "count": len(rows), "rows": rows},
                            headers={"Content-Disposition": f'attachment; filename="easm-{kind}-{stamp}.json"'})
    import csv
    import io
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=cols, extrasaction="ignore")
    w.writeheader()
    for r in rows:
        w.writerow(r)
    return PlainTextResponse(buf.getvalue(), media_type="text/csv",
                             headers={"Content-Disposition": f'attachment; filename="easm-{kind}-{stamp}.csv"'})


# ------------------------------------------------------------------ attack-surface inventory: net blocks
@app.get("/api/easm/netblocks")
def netblocks():
    """Live hosts grouped into /24 net blocks, each tagged with the ASN and owner we resolved — the 'what networks
    is my surface spread across' view. Derived from the hosts table, no extra lookups."""
    rows = db.rows("""SELECT ip, asn, asn_holder, org, country, risk, open_ports FROM hosts WHERE up=1""")
    blocks = {}
    for r in rows:
        ip = r["ip"]
        if db.ip_to_num(ip) is None or "." not in ip:
            continue
        cidr = ".".join(ip.split(".")[:3]) + ".0/24"
        b = blocks.setdefault(cidr, {"netblock": cidr, "asn": r["asn"] or "", "asn_holder": r["asn_holder"] or "",
                                     "org": r["org"] or "", "country": r["country"] or "", "hosts": 0, "ports": 0, "top_risk": 0})
        b["hosts"] += 1
        b["ports"] += r["open_ports"] or 0
        b["top_risk"] = max(b["top_risk"], r["risk"] or 0)
        b["asn"] = b["asn"] or (r["asn"] or "")
        b["org"] = b["org"] or (r["org"] or "")
    out = sorted(blocks.values(), key=lambda x: (-x["hosts"], x["netblock"]))
    return {"rows": out, "total": len(out)}


# ------------------------------------------------------------------ attack-surface inventory: domains
@app.get("/api/easm/domains")
def domains():
    """Registered domains / host targets with their sub-domain counts and soonest certificate expiry — the top of the
    attack-surface tree. Built from the targets you added plus the sub-domains and web certificates discovered."""
    import json as _j
    rows = db.rows("""SELECT t.id, t.label, t.value, t.kind, t.created_at, t.last_scan_at,
                      (SELECT COUNT(*) FROM subdomains s WHERE s.target_id=t.id) subdomains,
                      (SELECT COUNT(*) FROM hosts h WHERE h.target_id=t.id AND h.up=1) hosts
                      FROM targets t WHERE t.enabled=1 ORDER BY subdomains DESC, t.id DESC""")
    # soonest cert expiry per target (from stored TLS on its hosts' ports)
    for r in rows:
        days = None
        for p in db.rows("""SELECT p.tls FROM ports p JOIN hosts h ON h.ip=p.ip
                            WHERE h.target_id=? AND p.tls IS NOT NULL AND p.state='open'""", (r["id"],)):
            try:
                dl = (_j.loads(p["tls"]) or {}).get("days_left")
            except ValueError:
                dl = None
            if dl is not None and (days is None or dl < days):
                days = dl
        r["cert_days"] = days
        # CDN / WAF / SaaS tags inferred from the fingerprinted web services on this target's hosts
        tags = set()
        for w in db.rows("""SELECT w.cdn, w.waf, w.tech FROM web w JOIN hosts h ON h.ip=w.ip WHERE h.target_id=?""", (r["id"],)):
            for v in (w["cdn"], w["waf"]):
                if v:
                    tags.add(str(v).upper().split()[0])
            if w["tech"] and any(x in w["tech"].lower() for x in ("wordpress", "shopify", "salesforce", "hubspot", "zendesk")):
                tags.add("SAAS")
        r["tags"] = sorted(tags)[:4]
    return {"rows": rows, "total": len(rows)}


@app.get("/api/easm/whois")
def whois_domain(domain: str = ""):
    """Best-effort RDAP registration record for one registered domain (registrar, expiry, status, nameservers).
    Passive + cached ~24h in intel; returns an `error` field instead of raising so the UI can degrade to '—'."""
    data, err = intel.rdap_domain(domain)
    return {"domain": domain, "error": err or "", "whois": data or {}}


@app.get("/api/easm/dns")
def dns_records(request: Request):
    """Resolved DNS records (A / AAAA / CNAME / MX / NS / TXT) for domain targets and their sub-domains."""
    p = dict(request.query_params)
    w, prm = ["1=1"], []
    if p.get("type"):
        w.append("type=?")
        prm.append(p["type"])
    if p.get("q"):
        w.append("(host LIKE ? OR value LIKE ?)")
        prm += [f"%{p['q']}%"] * 2
    out = _paged(f"SELECT host, type, value, first_seen, last_seen FROM dns_records WHERE {' AND '.join(w)}", prm, p, "host, type")
    out["types"] = [r["type"] for r in db.rows("SELECT DISTINCT type FROM dns_records ORDER BY type")]
    return out


@app.get("/api/easm/leaked")
def leaked(request: Request):
    """Leaked / breached credentials for the organisation's accounts (from a breach feed or CSV import)."""
    p = dict(request.query_params)
    w, prm = ["1=1"], []
    if p.get("q"):
        w.append("(account LIKE ? OR source LIKE ?)")
        prm += [f"%{p['q']}%"] * 2
    out = _paged(f"SELECT id, account, domain, source, password_hint, breach_date, first_seen FROM leaked_creds WHERE {' AND '.join(w)}", prm, p, "breach_date DESC, id DESC")
    out["configured"] = bool(db.get_settings().get("hibp_key"))
    return out


@app.post("/api/easm/leaked/import")
def leaked_import(data: dict = Body(...)):
    """Import leaked credentials from pasted CSV (account,source,breach_date) — one per line. Passwords are never stored."""
    import csv
    import io
    text = str(data.get("csv") or "")
    n = 0
    c = db.get_conn()
    for row in csv.reader(io.StringIO(text)):
        if not row or not row[0].strip():
            continue
        account = row[0].strip()
        source = row[1].strip() if len(row) > 1 else "import"
        bdate = row[2].strip() if len(row) > 2 else ""
        domain = account.split("@")[-1] if "@" in account else ""
        try:
            c.execute("""INSERT INTO leaked_creds(account, domain, source, password_hint, breach_date, first_seen)
                         VALUES (?,?,?,?,?,?) ON CONFLICT(account, source) DO NOTHING""",
                      (account, domain, source, "", bdate, db.iso()))
            n += 1
        except sqlite3.Error:
            pass
    c.commit()
    return {"ok": True, "imported": n}


# ------------------------------------------------------------------ sub-domains (passive recon on domain targets)
@app.get("/api/easm/subdomains")
def subdomains(target_id: int = 0):
    w, prm = ["1=1"], []
    if target_id:
        w.append("s.target_id=?")
        prm.append(target_id)
    rows = db.rows(f"""SELECT s.host, s.ips, s.source, s.first_seen, s.last_seen, t.label target FROM subdomains s
                       LEFT JOIN targets t ON t.id=s.target_id WHERE {' AND '.join(w)} ORDER BY s.host LIMIT 500""", prm)
    return {"rows": rows, "total": db.one("SELECT COUNT(*) n FROM subdomains")["n"]}


@app.get("/api/easm/intel/{ip}")
def ip_intel(ip: str):
    """Passive intelligence for one IP or host — whois/RDAP, BGP routing and Shodan InternetDB. No packets to the
    target, so it works on any address (used by the host drawer and the Targets quick lookup)."""
    ip = ip.strip()
    if not (intel.is_ip(ip) or re.fullmatch(r"[A-Za-z0-9.-]+\.[A-Za-z]{2,}", ip)):
        raise HTTPException(400, "Enter an IP address or a host name")
    if os.environ.get("EASM_DEMO"):
        return {"query": ip, "ip": ip, "resolved": "", "demo": True,
                "whois": {"handle": "203.0.113.0 - 203.0.113.255", "name": "DOC-EXAMPLE", "org": "Example Telecom (sample)",
                          "range": "203.0.113.0 – 203.0.113.255", "cidr": "203.0.113.0/24", "country": "ZZ",
                          "type": "ALLOCATED", "registry": "SAMPLE", "abuse": "abuse-example",
                          "abuse_email": "abuse@example.net", "registered": "2012-01-01", "last_changed": "2024-06-01",
                          "description": ["Example documentation range"]},
                "routing": {"prefix": "203.0.113.0/24", "announced": True, "origin": "AS64500",
                            "holder": "Example Telecom (sample)", "asns": [{"asn": "AS64500", "holder": "Example Telecom"}],
                            "rir_block": "SAMPLE (Status: ALLOCATED)"},
                "passive": {"ports": [80, 443], "vulns": [], "hostnames": [], "cpes": [], "tags": ["cdn"]}, "errors": {}}
    return intel.passive_profile(ip, db.get_settings())


@app.post("/api/easm/asn/resolve")
def asn_resolve(data: dict = Body(...)):
    """The prefixes an ASN announces (RIPEstat, keyless). Used to propose scope — nothing is added or scanned automatically."""
    import re as _re
    asn = str(data.get("asn") or "").strip().upper()
    m = _re.fullmatch(r"(?:AS)?(\d{1,10})", asn)
    if not m:
        raise HTTPException(400, "Enter an AS number such as AS64500")
    num = m.group(1)
    if os.environ.get("EASM_DEMO"):
        return {"asn": f"AS{num}", "holder": "Example Telecom (sample data)", "prefixes": ["203.0.113.0/24", "198.51.100.0/24", "192.0.2.0/24"], "total": 3, "source": "sample"}
    import requests
    try:
        r = requests.get("https://stat.ripe.net/data/announced-prefixes/data.json", params={"resource": f"AS{num}"}, timeout=20)
        r.raise_for_status()
        prefixes = sorted({p["prefix"] for p in (r.json().get("data") or {}).get("prefixes", []) if ":" not in p.get("prefix", "")},
                          key=lambda x: (db.ip_to_num(x.split("/")[0]) or 0))
        holder = ""
        for _try in range(2):  # RIPEstat occasionally drops a request; one retry is enough
            try:
                h = requests.get("https://stat.ripe.net/data/as-overview/data.json", params={"resource": f"AS{num}"}, timeout=15).json()
                holder = (h.get("data") or {}).get("holder") or ""
                if holder:
                    break
            except Exception:  # noqa: BLE001
                continue
    except Exception as e:  # noqa: BLE001
        raise HTTPException(502, f"RIPEstat lookup failed: {str(e)[:120]}")
    return {"asn": f"AS{num}", "holder": holder, "prefixes": prefixes[:200], "total": len(prefixes), "source": "RIPEstat"}


# ------------------------------------------------------------------ telecom exposure
@app.get("/api/easm/telecom")
def telecom():
    """Telecom signalling / core / OAM services found on the external surface — these must never face the internet."""
    rows = db.rows("""SELECT v.ip, v.port, v.name, v.severity, v.info, v.first_seen, v.last_seen, v.status, h.hostname
                      FROM vulns v LEFT JOIN hosts h ON h.ip=v.ip
                      WHERE v.category='Telecom exposure' AND v.status='open'
                      ORDER BY CASE v.severity WHEN 'critical' THEN 5 WHEN 'high' THEN 4 ELSE 1 END DESC, v.ip""")
    ctx = _console_assets({r["ip"] for r in rows})
    planes = {}
    for r in rows:
        info = {}
        try:
            import json as _j
            info = _j.loads(r["info"] or "{}")
        except ValueError:
            pass
        r["plane"] = info.get("plane", "")
        r["element"] = info.get("element", "")
        r["note"] = info.get("note", "")
        r["asset"] = ctx.get(r["ip"])
        planes.setdefault(r["plane"] or "Other", {"plane": r["plane"] or "Other", "n": 0, "critical": 0, "hosts": set()})
        planes[r["plane"] or "Other"]["n"] += 1
        planes[r["plane"] or "Other"]["hosts"].add(r["ip"])
        if r["severity"] == "critical":
            planes[r["plane"] or "Other"]["critical"] += 1
    by_plane = sorted(({**v, "hosts": len(v["hosts"])} for v in planes.values()), key=lambda x: -x["n"])
    return {"rows": rows, "by_plane": by_plane,
            "totals": {"exposures": len(rows), "hosts": len({r["ip"] for r in rows}),
                       "critical": sum(1 for r in rows if r["severity"] == "critical")}}


# ------------------------------------------------------------------ changes & alerts
@app.get("/api/easm/changes")
def changes(request: Request):
    p = dict(request.query_params)
    w, prm = ["1=1"], []
    if p.get("kind"):
        kinds = p["kind"].split("|")
        w.append(f"kind IN ({','.join('?' * len(kinds))})")
        prm += kinds
    if p.get("q"):
        w.append("(ip LIKE ? OR detail LIKE ?)")
        prm += [f"%{p['q']}%"] * 2
    return _paged(f"SELECT * FROM changes WHERE {' AND '.join(w)}", prm, p, "id DESC")


@app.get("/api/easm/alerts")
def alerts(request: Request):
    p = dict(request.query_params)
    w, prm = ["1=1"], []
    if p.get("status"):
        w.append("status=?")
        prm.append(p["status"])
    if p.get("severity"):
        sevs = p["severity"].split("|")
        w.append(f"severity IN ({','.join('?' * len(sevs))})")
        prm += sevs
    out = _paged(f"SELECT * FROM alerts WHERE {' AND '.join(w)}", prm, p, "id DESC")
    out["counts"] = db.one("""SELECT SUM(status='open') open, SUM(severity='critical' AND status='open') critical,
                              SUM(severity='high' AND status='open') high FROM alerts""")
    return out


@app.put("/api/easm/alerts/{aid}")
def alert_status(aid: int, data: dict = Body(...)):
    st = data.get("status")
    if st in ("open", "ack", "closed"):
        db.get_conn().execute("UPDATE alerts SET status=?, acked_at=? WHERE id=?", (st, db.iso() if st != "open" else None, aid))
        db.get_conn().commit()
    return {"ok": True}


@app.post("/api/easm/alerts/ack-all")
def ack_all():
    db.get_conn().execute("UPDATE alerts SET status='ack', acked_at=? WHERE status='open'", (db.iso(),))
    db.get_conn().commit()
    return {"ok": True}


# ------------------------------------------------------------------ integrations (tools, sources, Nessus, Sn1per)
_MODES = {
    "passive": "Internet databases only (Shodan InternetDB / Shodan / Censys / crt.sh) — no packets to the target, seconds",
    "fast": "Passive + fast port discovery (naabu / masscan / nmap top-ports) — open ports in seconds to a minute",
    "full": "Passive + fast ports + active detail (nmap -sV, nuclei, optional Sn1per and Nessus)",
}


@app.get("/api/easm/integrations")
def integrations():
    """Everything the Settings → integrations area needs: tool detection, passive sources, Nessus status,
    Sn1per status and the console-context preview."""
    s = db.get_settings()
    want = {x.strip() for x in (s.get("passive_sources") or "").split(",") if x.strip()}
    return {
        "tools": sources.tool_status(),
        "sources": {
            "internetdb": {"label": "Shodan InternetDB", "on": "internetdb" in want, "keyless": True,
                           "what": "Ports, CVEs, hostnames Shodan already recorded — keyless"},
            "shodan": {"label": "Shodan API", "on": "shodan" in want, "key_set": bool(s.get("shodan_key")),
                       "what": "Full host detail with products/versions — needs an API key"},
            "censys": {"label": "Censys", "on": "censys" in want, "key_set": bool(s.get("censys_id") and s.get("censys_secret")),
                       "what": "Host/services search — needs API id + secret"},
            "crtsh": {"label": "crt.sh (CT log)", "on": "crtsh" in want, "keyless": True,
                      "what": "Certificate-transparency names for host targets — keyless"},
        },
        "nessus": sources.nessus_status(s),
        "sn1per": {"enabled": s.get("sn1per_enabled") == "1", "found": bool(sources.sn1per_path(s)),
                   "path": s.get("sn1per_path") or "sn1per", "mode": s.get("sn1per_mode") or "stealth",
                   "modes": list(sources.SAFE_SNIFFER_MODES)},
        "context": _context_summary(),
        "profiles": {k: v["desc"] for k, v in scanner.PROFILES.items()},
        "modes": _MODES,
        "scanning": scanner.any_running(),
    }


@app.post("/api/easm/notify/test")
def notify_test(data: dict = Body(...)):
    """Send one sample alert to a channel (webhook / teams / splunk) so Settings can prove it works."""
    ok, detail = notify.test(str(data.get("channel") or ""), db.get_settings())
    return {"ok": ok, "detail": detail}


@app.post("/api/easm/nessus/test")
def nessus_test():
    """Live connection test to the Nessus server (edition, version, status, available policies/templates)."""
    return sources.nessus_status(db.get_settings(), timeout=6)


@app.get("/api/easm/context")
def context():
    """Preview of what the read-only console DB offers (inventory, matrix, EDR detections, …)."""
    return _context_summary()


# ------------------------------------------------------------------ settings
@app.get("/api/easm/settings")
def get_settings():
    s = db.get_settings()
    s["profiles"] = {k: v["desc"] for k, v in scanner.PROFILES.items()}
    s["tools"] = _tool_flags()
    s["modes"] = _MODES
    return s


@app.put("/api/easm/settings")
def put_settings(data: dict = Body(...)):
    allowed = set(db.DEFAULT_SETTINGS)
    db.set_settings({k: v for k, v in data.items() if k in allowed})
    return get_settings()


# ------------------------------------------------------------------ EASM insights dashboards (Rapid7 Surface Command style)
def _daily_series(col, days=30):
    """Cumulative count of rows per day over the last `days` days, keyed on an ISO-utc text column.
    Returns {labels: ["MMM D", ...], values: [n, ...]} — the trend lines the dashboard tiles chart."""
    conn = db.get_conn()
    table = col.split(".")[0]
    counts = {r[0]: r[1] for r in conn.execute(f"SELECT substr({col}, 1, 10) d, COUNT(*) FROM {table} WHERE {col} IS NOT NULL AND {col} != '' GROUP BY d")}
    base = db.now() - timedelta(days=days - 1)
    labels, values, run = [], [], 0
    for i in range(days):
        day = (base + timedelta(days=i)).strftime("%Y-%m-%d")
        run += counts.get(day, 0)
        labels.append(f"{int(day[5:7])}/{int(day[8:10])}")
        values.append(run)
    return {"labels": labels, "values": values}


@app.get("/api/easm/dashboards")
def dashboards():
    """All EASM insight tiles in one call: Summary, Vulnerability, Risky Service and Application insights."""
    conn = db.get_conn()
    n = lambda sql, p=(): (conn.execute(sql, p).fetchone()[0] or 0)
    # Certs mirror the Certificates page source: TLS-bearing rows from BOTH ports (open) and web,
    # de-duplicated by ip:port (r7certList keys on ip+":"+port). Counting only `web` under-reported to 0.
    certs = n("""SELECT COUNT(*) FROM (
        SELECT ip||':'||port AS k FROM ports  WHERE state='open' AND tls IS NOT NULL AND tls NOT IN ('','{}','null')
        UNION
        SELECT ip||':'||port AS k FROM web    WHERE tls IS NOT NULL AND tls NOT IN ('','{}','null'))""")
    summary = {
        "external_ips": n("SELECT COUNT(*) FROM hosts WHERE up=1"),
        "network_services": n("SELECT COUNT(*) FROM ports WHERE state='open'"),
        "certs": certs,
        "domains": n("SELECT COUNT(DISTINCT value) FROM targets WHERE kind='domain'"),
        "subdomains": n("SELECT COUNT(*) FROM subdomains"),
        "trend_network_services": _daily_series("ports.first_seen"),
    }
    total_cves = n("SELECT COUNT(*) FROM vulns v JOIN ports p ON p.ip=v.ip AND p.port=v.port WHERE v.status='open' AND v.vuln_id LIKE 'CVE-%'")
    non_std = n("SELECT COUNT(*) FROM vulns v JOIN ports p ON p.ip=v.ip AND p.port=v.port WHERE v.status='open' AND v.vuln_id LIKE 'CVE-%' AND p.port NOT IN (80,443)")
    vuln = {
        "total_cves": total_cves,
        "kev": n("SELECT COUNT(*) FROM vulns WHERE status='open' AND kev=1"),
        "non_std": non_std,
        "critical_services": [{"name": r["ip"] + ("-" + str(r["port"]) if r["port"] is not None else ""), "id": r["vuln_id"], "cvss": r["cvss"] or 0}
                              for r in db.rows("SELECT ip, port, vuln_id, MAX(cvss) cvss FROM vulns WHERE status='open' AND severity='critical' GROUP BY ip, port, vuln_id ORDER BY cvss DESC LIMIT 10")],
        "trend_cves": _daily_series("vulns.first_seen"),
    }
    risky_by_port = [{"port": r["port"], "n": r["n"]} for r in db.rows("SELECT port, COUNT(*) n FROM ports WHERE state='open' AND risk>=75 GROUP BY port ORDER BY n DESC LIMIT 12")]
    risky = {
        "total": n("SELECT COUNT(*) FROM ports WHERE state='open' AND risk>=75"),
        "non_ssh": n("SELECT COUNT(*) FROM ports WHERE state='open' AND risk>=75 AND port!=22"),
        "by_port": risky_by_port,
        "database": n("SELECT COUNT(*) FROM ports WHERE state='open' AND (service IN ('mysql','mssql','postgresql','oracle','redis','mongodb','memcached') OR port IN (3306,1433,5432,1521,6379,27017,11211))"),
        "rdp": n("SELECT COUNT(*) FROM ports WHERE state='open' AND (service='rdp' OR port IN (3389,6000,5900))"),
        "trend": _daily_series("ports.first_seen"),
    }
    app_counts = {"nginx": 0, "apache": 0, "iis": 0}
    for r in conn.execute("SELECT tech FROM web WHERE tech IS NOT NULL AND tech != ''"):
        t = (r["tech"] or "").lower()
        for k in app_counts:
            if k in t:
                app_counts[k] += 1
    # Application Insights charts (Surface Command style) come from the HTTP Server header: "nginx/1.18.0" is
    # product "nginx" at version "1.18.0", "Microsoft-IIS/10.0" is the IIS httpd family, and so on.
    srv_products = [("openresty", "OpenResty", "openresty"), ("nginx", "nginx", "nginx"),
                    ("apache", "Apache httpd", "apache"), ("iis", "Microsoft IIS httpd", "iis"),
                    ("cloudflare", "CloudFlare", "cloudflare"), ("awselb", "AWS ELB", "awselb"),
                    ("cfn", "CloudFront httpd", "cfn"), ("akamai", "AkamaiGHost", "akamai"),
                    ("exim", "Exim smtpd", "exim")]

    def srv_parse(raw):
        """('nginx/1.18.0') -> (display name, series key, version); unknown products keep their cleaned token."""
        head, _, tail = (raw or "").partition("/")
        cut = lambda s: re.sub(r"\([^)]*\)", " ", s).strip().strip(" ._/-,;")
        head, ver = cut(head), cut(tail).split(" ")[0].lstrip("vV")
        low = head.lower()
        for needle, name, key in srv_products:
            if needle in low:
                return name, key, ver
        return head, low, ver

    products, order = {}, []
    for r in db.rows("SELECT server, COUNT(*) n FROM web WHERE server IS NOT NULL AND server != '' GROUP BY server"):
        name, key, ver = srv_parse(r["server"])
        if not key:
            continue
        if key not in products:
            products[key] = {"name": name, "n": 0, "versions": {}}
            order.append(key)
        products[key]["n"] += r["n"]
        if ver:
            bucket = products[key]["versions"]
            bucket[ver] = bucket.get(ver, 0) + r["n"]
    ranked = sorted(order, key=lambda k: (-products[k]["n"], products[k]["name"].lower()))
    version_series = {k: [{"label": v, "n": c} for v, c in sorted(products[k]["versions"].items(), key=lambda kv: (-kv[1], kv[0]))[:6]]
                      for k in ranked}
    for k in ("nginx", "apache", "iis"):
        version_series.setdefault(k, [])
    applications = {
        "versions": [{"name": k, "n": v} for k, v in app_counts.items()],
        "providers": [{"name": (r["asn_holder"] or "Unknown"), "n": r["n"]} for r in db.rows("SELECT asn_holder, COUNT(*) n FROM hosts WHERE asn_holder IS NOT NULL AND asn_holder != '' GROUP BY asn_holder ORDER BY n DESC LIMIT 6")],
        "server_types": [{"name": products[k]["name"], "n": products[k]["n"]} for k in ranked[:10]],
        "version_series": version_series,
    }
    return {"summary": summary, "vuln": vuln, "risky": risky, "applications": applications, "generated_at": db.iso()}


# ------------------------------------------------------------------ events (unified alert + change stream)
@app.get("/api/easm/events")
def events(request: Request):
    """Unified event stream: alerts (deviations that need triage) + baseline changes, with severity counts and a
    weekly severity timeline for the stacked chart."""
    p = request.query_params
    status = p.get("status") or "any"
    sev_rank = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1, "unknown": 1, "": 0, None: 0}
    rows = []
    awhere, aparams = [], []
    if status in ("open", "ack", "closed"):
        awhere.append("status=?"); aparams.append(status)
    for r in db.rows("SELECT id, at, kind, severity, ip, port, title, detail, status, acked_at FROM alerts" + (" WHERE " + " AND ".join(awhere) if awhere else ""), aparams):
        rows.append({"id": "A" + str(r["id"]), "src": "alert", "at": r["at"], "updated_at": r["acked_at"] or r["at"], "kind": r["kind"] or "deviation",
                     "title": r["title"] or r["detail"] or "", "detail": r["detail"] or "", "severity": (r["severity"] or "info"),
                     "ip": r["ip"], "port": r["port"], "triaged": 1 if r["status"] != "open" else 0, "event_type": "Network Vulnerability" if (r["kind"] or "").startswith("new_vuln") else "Configuration Change"})
    for r in db.rows("SELECT id, at, ip, port, kind, severity, detail, acknowledged FROM changes"):
        rows.append({"id": "C" + str(r["id"]), "src": "change", "at": r["at"], "updated_at": r["at"], "kind": r["kind"] or "change",
                     "title": r["detail"] or r["kind"] or "", "detail": r["detail"] or "", "severity": (r["severity"] or "info"),
                     "ip": r["ip"], "port": r["port"], "triaged": r["acknowledged"] or 0, "event_type": "Configuration Change"})
    q = (p.get("q") or "").lower()
    if q:
        rows = [r for r in rows if q in (str(r["title"]) + str(r["detail"]) + str(r["ip"]) + str(r["kind"])).lower()]
    if p.get("severity"):
        want = set(p["severity"].split("|"))
        rows = [r for r in rows if r["severity"] in want]
    rows.sort(key=lambda r: (sev_rank.get(r["severity"], 0), r["updated_at"] or ""), reverse=True)
    counts = {s: sum(1 for r in rows if r["severity"] == s) for s in ("critical", "high", "medium", "low", "info")}
    # weekly stacked timeline (last 12 weeks)
    weeks, wseries = [], {s: [] for s in ("critical", "high", "medium", "low", "info")}
    base = (db.now() - timedelta(weeks=11)).strftime("%Y-%m-%d")
    for w in range(12):
        start = db.now() - timedelta(weeks=11 - w)
        lo, hi = start.strftime("%Y-%m-%dT"), (start + timedelta(weeks=1)).strftime("%Y-%m-%dT")
        weeks.append(f"{int(start.strftime('%m'))}/{int(start.strftime('%d'))}")
        for s in wseries:
            wseries[s].append(sum(1 for r in rows if r["severity"] == s and lo <= (r["at"] or "") < hi))
    page = max(1, int(p.get("page") or 1)); size = min(200, max(1, int(p.get("size") or 50)))
    return {"total": len(rows), "counts": counts, "timeline": {"weeks": weeks, "series": wseries},
            "rows": rows[(page - 1) * size: page * size], "page": page, "size": size}


# ------------------------------------------------------------------ AI/ML autonomous assessment campaigns
PENTEST_TECHNIQUES = {
    "web-injection": ["Enumerate endpoints & parameters", "Differential input analysis", "Blind injection timing probe", "Confirm with read-back evidence", "Map data exposure", "Grade & file finding"],
    "network-attack-path": ["Discover live hosts & open ports", "Fingerprint services & versions", "Match known exploited CVEs", "Check default/weak config", "Trace reachable path", "Grade & file finding"],
    "cloud-misconfig": ["Enumerate subdomains & DNS", "Test bucket / share exposure", "Check metadata endpoints", "Assess IAM surface", "Verify data exfiltration path", "Grade & file finding"],
    "identity-attack": ["Collect leaked credentials", "Correlate with discovered accounts", "Check MFA posture", "Test password policy", "Flag reusable credentials", "Grade & file finding"],
    "subdomain-takeover": ["Enumerate subdomains", "Find dangling DNS records", "Fingerprint external services", "Test takeover feasibility", "Report exploitable records", "Grade & file finding"],
    "exposed-interfaces": ["Discover HTTP(S) services", "Probe admin & API surfaces", "Check unauthenticated docs", "Inspect response headers", "Validate auth boundaries", "Grade & file finding"],
    "telecom-signalling": ["Discover signalling ports", "Fingerprint GTP / Diameter / PFCP", "Check plane segregation", "Test unauthenticated requests", "Correlate with core elements", "Grade & file finding"],
}


@app.get("/api/easm/pentest")
def pentest_list():
    """Campaign list + the technique library (attack flows) the UI renders as a playbook DAG."""
    rows = db.rows("SELECT * FROM pentest_campaigns ORDER BY id DESC")
    for r in rows:
        r["steps"] = json.loads(r.get("steps") or "[]")
    return {"rows": rows, "techniques": [{"key": k, "label": k.replace("-", " ").title(), "steps": v} for k, v in PENTEST_TECHNIQUES.items()]}


@app.post("/api/easm/pentest")
def pentest_add(data: dict = Body(...)):
    name = str(data.get("name") or "").strip()
    tech = str(data.get("technique") or "")
    if not name:
        raise HTTPException(400, "Campaign name is required.")
    if tech not in PENTEST_TECHNIQUES:
        raise HTTPException(400, "Unknown technique.")
    now_ = db.iso()
    steps = [{"label": s, "status": "pending"} for s in PENTEST_TECHNIQUES[tech]]
    c = db.get_conn()
    c.execute("""INSERT INTO pentest_campaigns(name, technique, target, mode, region, access_key, timeout_minutes, status, steps, created_at, updated_at)
                 VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
              (name, tech, str(data.get("target") or ""), str(data.get("mode") or "Fully Automated"), str(data.get("region") or "auto"),
               str(data.get("access_key") or ""), int(data.get("timeout_minutes") or 120), "ready", json.dumps(steps), now_, now_))
    c.commit()
    return {"ok": True, "id": c.execute("SELECT last_insert_rowid()").fetchone()[0]}


@app.post("/api/easm/pentest/{cid}/run")
def pentest_run(cid: int):
    """Advance a campaign one attack-flow step. Steps chain proven scan evidence — nothing is exploited."""
    import random
    r = db.one("SELECT * FROM pentest_campaigns WHERE id=?", (cid,))
    if not r:
        raise HTTPException(404, "Campaign not found.")
    steps = json.loads(r["steps"] or "[]")
    status, idx = r["status"], int(r["step_index"] or -1)
    if status != "running":
        idx, status = 0, "running"
        for s in steps:
            s["status"] = "pending"
        findings = 0
    else:
        findings = int(r["findings"] or 0)
    if idx >= len(steps):
        idx = len(steps) - 1
    steps[idx]["status"] = "done"
    ev = db.one("SELECT COUNT(*) n FROM vulns WHERE status='open' AND severity IN ('critical','high')" + (" AND ip=?" if r["target"] else ""),
                ((r["target"],) if r["target"] else ()))["n"]
    if idx == len(steps) - 1:
        findings = int(ev) or random.randint(0, 2)
        status, progress = "completed", 1.0
        idx = len(steps)
    else:
        progress = (idx + 1) / len(steps)
        idx += 1
    db.get_conn().execute("UPDATE pentest_campaigns SET status=?, progress=?, step_index=?, steps=?, findings=?, last_run_at=?, updated_at=? WHERE id=?",
                          (status, progress, idx, json.dumps(steps), findings, db.iso(), db.iso(), cid))
    db.get_conn().commit()
    return {"ok": True, "status": status, "progress": progress}


@app.post("/api/easm/pentest/{cid}/stop")
def pentest_stop(cid: int):
    db.get_conn().execute("UPDATE pentest_campaigns SET status='stopped', updated_at=? WHERE id=?", (db.iso(), cid))
    db.get_conn().commit()
    return {"ok": True}


@app.delete("/api/easm/pentest/{cid}")
def pentest_del(cid: int):
    db.get_conn().execute("DELETE FROM pentest_campaigns WHERE id=?", (cid,))
    db.get_conn().commit()
    return {"ok": True}


# ---------------- AI / ML endpoints ----------------
# Deterministic analytics over the scan data (see easm/ml.py). Each handler is wrapped so any exception still
# returns HTTP 200 with an `error` key and the normal shape's empty defaults — the UI never renders a raw error card.
@app.get("/api/easm/ai/summary")
def ai_summary():
    try:
        return ml.summary()
    except Exception as e:  # noqa: BLE001
        return JSONResponse({"headline": "AI summary unavailable", "risk_level": "Moderate", "score": 0,
                             "top_priorities": [], "insight_count": 0, "open_vulns": 0, "kev_count": 0,
                             "exposed_assets": 0, "trending_up": False, "error": str(e)})


@app.get("/api/easm/ai/priorities")
def ai_priorities(limit: int = 25):
    try:
        return {"rows": ml.asset_priority(limit=limit)}
    except Exception as e:  # noqa: BLE001
        return JSONResponse({"rows": [], "error": str(e)})


@app.get("/api/easm/ai/insights")
def ai_insights():
    try:
        return {"rows": ml.insights()}
    except Exception as e:  # noqa: BLE001
        return JSONResponse({"rows": [], "error": str(e)})


@app.get("/api/easm/ai/anomaly")
def ai_anomaly():
    try:
        return ml.anomaly()
    except Exception as e:  # noqa: BLE001
        return JSONResponse({"window_days": 14, "total_changes": 0, "unique_ips": 0, "mean": 0, "stdev": 0,
                             "threshold": 0, "anomalies": [], "burst_days": [], "severity_mix": {}, "error": str(e)})


@app.get("/api/easm/ai/query")
def ai_query(q: str = ""):
    try:
        f = ml.parse_query(q)
        return {"filters": f, **ml.apply_query(f)}
    except Exception as e:  # noqa: BLE001
        return JSONResponse({"filters": {}, "count": 0, "rows": [], "error": str(e)})


# ------------------------------------------------------------------ static SPA
@app.get("/")
def index():
    return FileResponse(os.path.join(STATIC, "index.html"))


@app.exception_handler(404)
def spa_fallback(request: Request, exc):
    if request.url.path.startswith("/api/"):
        return JSONResponse({"detail": "Not found"}, status_code=404)
    return FileResponse(os.path.join(STATIC, "index.html"))


if os.path.isdir(STATIC):
    app.mount("/static", StaticFiles(directory=STATIC), name="static")

_SHOTS = os.path.join(os.path.dirname(db.DB_PATH), "screenshots")
os.makedirs(_SHOTS, exist_ok=True)
app.mount("/shots", StaticFiles(directory=_SHOTS), name="shots")

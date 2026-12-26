"""Scan timing, read-only: where a run spent its time, per stage, per tool and per host.

GET /api/easm/scan/{sid}/timeline is built from the command ledger (`scan_artifacts`: every external command a scan
ran, with its duration, exit code and the time it ended) plus the `scans` row, and — while the scan runs on this
console — the live job's phase log and progress. Everything is aggregated in SQL, so a run with thousands of
commands over 2,000 hosts answers in milliseconds; the per-host table is paged with `limit` / `offset` / `q`.

A command's stage comes from the tool and its flags (nmap -sn = host discovery, nmap -sU = UDP, masscan = port
discovery, …) and falls back to the phase label the scanner had when the command ended. The tool is the better
signal: stages overlap (passive look-ups run alongside the port sweep), so the job's phase label at the moment a
command ends can belong to a different stage."""
import time

from fastapi import APIRouter, HTTPException, Request

from . import db
from . import table_query as tq

router = APIRouter()

# stage key, label, icon (Phosphor) — in pipeline order
STAGES = [
    ("recon", "Passive & recon", "binoculars"),
    ("hosts", "Host discovery", "broadcast"),
    ("ports", "Port discovery", "plugs-connected"),
    ("verify", "Service scan", "crosshair"),
    ("udp", "UDP services", "wave-sine"),
    ("web", "Web & TLS", "globe"),
    ("crawl", "Crawl", "tree-structure"),
    ("vuln", "Vulnerability checks", "bug-beetle"),
    ("shots", "Screenshots", "camera"),
    ("deep", "Deep scan", "shield-check"),
    ("identity", "Identity (ASN / whois)", "identification-card"),
    ("diff", "Baseline diff", "git-diff"),
    ("other", "Other", "terminal-window"),
]
_ORDER = {k: i for i, (k, _l, _i) in enumerate(STAGES)}

_WEB = ("curl", "whatweb", "openssl", "sslscan", "testssl", "testssl.sh", "wafw00f", "httpx", "tlsx", "cdncheck", "wget")
_CRAWL = ("hakrawler", "gospider", "katana", "xnlinkfinder")
_VULN = ("nuclei", "nikto", "zap")
_RECON = ("assetfinder", "findomain", "subfinder", "bbot", "amass", "dig", "host", "dnsx", "gau", "recon-ng", "puredns", "whois")
_SHOTS = ("chromium", "chromium-browser", "chrome", "google-chrome", "headless-shell", "gowitness")
_DEEP = ("nessus", "openvas", "gvm", "gvm-cli", "omp")


def _in(names):
    return "(" + ",".join("'" + n + "'" for n in names) + ")"


# The stage of one scan_artifacts row, as SQL. instr() is case-sensitive (nmap -sN is a TCP null scan, not -sn).
STAGE_SQL = f"""CASE
  WHEN lower(tool)='nmap' AND instr(' '||COALESCE(command,'')||' ', ' -sn ')>0 THEN 'hosts'
  WHEN lower(tool)='nmap' AND instr(' '||COALESCE(command,'')||' ', ' -sU ')>0 THEN 'udp'
  WHEN lower(tool)='nmap' THEN 'verify'
  WHEN lower(tool) IN ('masscan','naabu') THEN 'ports'
  WHEN lower(tool) IN {_in(_SHOTS)} OR (lower(tool)='httpx' AND instr(' '||COALESCE(command,'')||' ', ' -ss ')>0) THEN 'shots'
  WHEN lower(tool) IN {_in(_WEB)} THEN 'web'
  WHEN lower(tool) IN {_in(_CRAWL)} THEN 'crawl'
  WHEN lower(tool) IN {_in(_VULN)} THEN 'vuln'
  WHEN lower(tool) IN {_in(_DEEP)} THEN 'deep'
  WHEN lower(COALESCE(phase,'')) LIKE 'identity%' THEN 'identity'
  WHEN lower(tool) IN {_in(_RECON)} THEN 'recon'
  WHEN lower(COALESCE(phase,'')) LIKE 'passive%' OR lower(COALESCE(phase,'')) LIKE 'cdn%' THEN 'recon'
  WHEN lower(COALESCE(phase,'')) LIKE 'fast port%' OR lower(COALESCE(phase,'')) LIKE 'mapcidr%' THEN 'ports'
  WHEN lower(COALESCE(phase,'')) LIKE 'udp%' THEN 'udp'
  WHEN lower(COALESCE(phase,'')) LIKE 'active%' OR lower(COALESCE(phase,'')) LIKE '%nmap%' THEN 'verify'
  WHEN lower(COALESCE(phase,'')) LIKE 'nuclei%' THEN 'vuln'
  WHEN lower(COALESCE(phase,'')) LIKE '%screenshot%' OR lower(COALESCE(phase,'')) LIKE '%snapshot%' OR lower(COALESCE(phase,'')) LIKE 'site mirror%' THEN 'shots'
  WHEN lower(COALESCE(phase,'')) LIKE '%deep%' THEN 'deep'
  WHEN lower(COALESCE(phase,'')) LIKE 'web%' OR lower(COALESCE(phase,'')) LIKE '%tls%' THEN 'web'
  WHEN lower(COALESCE(phase,'')) LIKE 'diff%' THEN 'diff'
  ELSE 'other' END"""

BAD_SQL = "(CASE WHEN timed_out=1 OR cancelled=1 OR (exit_code IS NOT NULL AND exit_code<>0) THEN 1 ELSE 0 END)"
END_SQL = "((julianday(created_at) - 2440587.5) * 86400.0)"      # epoch seconds the command ended
DUR_SQL = "(COALESCE(duration_ms, 0) / 1000.0)"

_BASE = f"""SELECT id, ip, tool, phase, command, exit_code, timed_out, cancelled, duration_ms, created_at,
                   {STAGE_SQL} AS stage, {BAD_SQL} AS bad, {END_SQL} AS t_end, {END_SQL} - {DUR_SQL} AS t_start
            FROM scan_artifacts WHERE scan_id=?"""

HOST_SORTS = {
    "time": "tool_ms DESC", "commands": "n DESC, tool_ms DESC", "errors": "errors DESC, tool_ms DESC",
    "timeouts": "timeouts DESC, tool_ms DESC", "max": "max_ms DESC", "span": "(t1 - t0) DESC",
    "ip": "h.ip_num IS NULL, h.ip_num ASC, g.ip ASC",
}


def stage_of_phase(phase):
    """The stage a live phase label belongs to ("active scan · nmap 120/600 hosts · ..." -> verify)."""
    p = str(phase or "").lower().strip()
    rules = (("identity", "identity"), ("passive", "recon"), ("cdn", "recon"), ("host discovery", "hosts"),
             ("fast port", "ports"), ("mapcidr", "ports"), ("udp", "udp"), ("active", "verify"), ("nmap", "verify"),
             ("nuclei", "vuln"), ("screenshot", "shots"), ("snapshot", "shots"), ("site mirror", "shots"),
             ("deep", "deep"), ("web", "web"), ("tls", "web"), ("diff", "diff"))
    for needle, key in rules:
        if p.startswith(needle) or (needle in ("nmap", "deep", "screenshot", "snapshot", "tls") and needle in p):
            return key
    return "other"


def _iso_epoch(t):
    from datetime import datetime, timezone
    if not t:
        return None
    try:
        return datetime.strptime(str(t), db.ISO).replace(tzinfo=timezone.utc).timestamp()
    except (TypeError, ValueError):
        return None


def _epoch_iso(x):
    from datetime import datetime, timezone
    return datetime.fromtimestamp(x, timezone.utc).strftime(db.ISO) if x is not None else None


def _live_job(sid):
    try:
        from . import scanner
        return next((j for j in scanner.jobs_snapshot() if j.get("scan_id") == sid and j.get("running")), None)
    except Exception:  # noqa: BLE001
        return None


def _job_progress(job):
    """overall fraction, eta seconds — the same numbers the status API reports (server._job_progress)."""
    try:
        from . import server
        overall, eta, _elapsed = server._job_progress(job)
        return overall, eta
    except Exception:  # noqa: BLE001
        return None, None


def _live_phases(job):
    """The running job's real phase timeline (start/end per phase), merged per stage, for the live Gantt."""
    out = {}
    now = time.time()
    for e in list((job or {}).get("phase_log") or []):
        k = stage_of_phase(e.get("phase"))
        if k == "other" and str(e.get("phase") or "").lower() in ("starting", "done"):
            continue
        s, en = e.get("start"), e.get("end") or now
        if s is None:
            continue
        cur = out.setdefault(k, {"stage": k, "start": s, "end": en, "open": False})
        cur["start"], cur["end"] = min(cur["start"], s), max(cur["end"], en)
        cur["open"] = cur["open"] or e.get("end") is None
    rows = sorted(out.values(), key=lambda r: r["start"])
    return [{**r, "wall_s": round(r["end"] - r["start"], 1)} for r in rows]


def host_cols():
    """Columns of the run page's per-host table (static/scanlive.js on static/etable.js); durations in seconds."""
    return {
        "ip": tq.Col("g.ip", sort="h.ip_num", text="g.ip || ' ' || COALESCE(h.hostname,'')"),
        "hostname": tq.Col("h.hostname"),
        "commands": tq.Col("g.n"),
        "tools": tq.Col("g.n_tools"),
        "time": tq.Col("(g.tool_ms / 1000.0)"),
        "max": tq.Col("(g.max_ms / 1000.0)"),
        "slowest_tool": tq.Col("sl.tool"),
        "span": tq.Col("(g.t1 - g.t0)"),
        "failed": tq.Col("(g.errors - g.timeouts)"),
        "timeouts": tq.Col("g.timeouts"),
    }


def _host_from(sid, with_slowest):
    """FROM clause of the per-host rows of one run (the scan id is an int, written into the SQL)."""
    base = _BASE.replace("scan_id=?", f"scan_id={int(sid)}")
    g = f"""(SELECT ip, COUNT(*) n, SUM(COALESCE(duration_ms,0)) tool_ms, MAX(COALESCE(duration_ms,0)) max_ms,
                    SUM(bad) errors, SUM(timed_out) timeouts, MIN(t_start) t0, MAX(t_end) t1, COUNT(DISTINCT tool) n_tools
             FROM ({base}) a WHERE ip<>'' AND instr(ip,'/')=0 GROUP BY ip) g LEFT JOIN hosts h ON h.ip=g.ip"""
    if with_slowest:
        g += f""" LEFT JOIN (SELECT ip, tool FROM (SELECT ip, tool, ROW_NUMBER() OVER (PARTITION BY ip
                     ORDER BY COALESCE(duration_ms,0) DESC, id) rn FROM ({base}) b WHERE ip<>'' AND instr(ip,'/')=0) WHERE rn=1) sl
                  ON sl.ip=g.ip"""
    return "FROM " + g


def _host_table(sid, p, q):
    """The per-host rows' Where, FROM and whether a table parameter asked for anything (column filter / values)."""
    cols = host_cols()
    w = tq.Where()
    like = f"%{q.strip()}%" if q and q.strip() else None
    if like:
        w.add("q", "(g.ip LIKE ? OR h.hostname LIKE ?)", [like, like])
    tq.apply(w, cols, p)
    slow = any(k.endswith("slowest_tool") for k in p) or p.get("values") == "slowest_tool" or p.get("sort") == "slowest_tool"
    return cols, w, _host_from(sid, slow)


@router.get("/api/easm/scan/{sid}/timeline")
def scan_timeline(sid: int, request: Request, q: str = "", sort: str = "time", limit: int = 50, offset: int = 0):
    """Per-stage, per-tool and per-host timing of one scan run, its slowest commands and — while it runs — progress
    and an estimate of the time left. `q` filters the host table by address (or host name), `sort` orders it
    (time | commands | errors | timeouts | max | span | ip), `limit` (1-500) / `offset` page it.
    The host table also takes the console table's parameters (easm/table_query.py): page / size instead of
    limit / offset, sort=<col>&dir=asc|desc, column filters f_/q_/min_/max_<col> (durations in seconds) and
    values=<col>&vsearch= (answers the value list only)."""
    sid = int(sid)
    p = dict(request.query_params)
    run = db.one("SELECT id, target_id, scope, kind, profile, status, started_at, finished_at, ips_total, ips_up,"
                 " ports_found, vulns_found, vulns_found_all, changes, tool, trigger, message, policy, scan_profile, profile_source"
                 " FROM scans WHERE id=?", (sid,))
    c = db.get_conn()
    total = c.execute("SELECT COUNT(*) FROM scan_artifacts WHERE scan_id=?", (sid,)).fetchone()[0]
    if not run and not total:
        raise HTTPException(404, "No such scan")
    if p.get("values"):
        cols, w, frm = _host_table(sid, p, q)
        try:
            return tq.values(cols, p, frm, w)
        except tq.BadColumn as e:
            raise HTTPException(400, str(e))
    if p.get("page") or p.get("size"):
        pg, limit = tq.page(p, default=50, cap=500)
        offset = (pg - 1) * limit
    else:
        limit = max(1, min(int(limit or 50), 500))
        offset = max(0, int(offset or 0))
    order = HOST_SORTS.get(sort, HOST_SORTS["time"])
    if p.get("dir"):   # a table column sort (sort=<col>&dir=); the plain sort keys above keep their own order
        order = tq.order_by(host_cols(), p) or order

    stages = db.rows(f"""WITH a AS ({_BASE})
        SELECT stage, COUNT(*) n, MIN(t_start) t0, MAX(t_end) t1, SUM(COALESCE(duration_ms,0)) tool_ms,
               MAX(COALESCE(duration_ms,0)) max_ms, SUM(bad) errors, SUM(timed_out) timeouts, SUM(cancelled) cancelled,
               COUNT(DISTINCT CASE WHEN ip<>'' AND instr(ip,'/')=0 THEN ip END) hosts,
               GROUP_CONCAT(DISTINCT tool) tools
        FROM a GROUP BY stage""", (sid,))
    for s in stages:
        s["tools"] = sorted({t for t in (s.get("tools") or "").split(",") if t})
        s["wall_s"] = round((s["t1"] or 0) - (s["t0"] or 0), 1) if s["t0"] is not None else 0
        s["tool_s"] = round((s["tool_ms"] or 0) / 1000, 1)
        # how many commands ran side by side on average: tool time over wall time
        s["parallel"] = round(s["tool_s"] / s["wall_s"], 1) if s["wall_s"] else None
        s["label"], s["icon"] = next(((lbl, ic) for k, lbl, ic in STAGES if k == s["stage"]), (s["stage"], "terminal-window"))
    stages.sort(key=lambda s: (s["t0"] if s["t0"] is not None else 9e18, _ORDER.get(s["stage"], 99)))

    tools = db.rows(f"""WITH a AS ({_BASE})
        SELECT tool, COUNT(*) n, SUM(COALESCE(duration_ms,0)) total_ms, CAST(AVG(COALESCE(duration_ms,0)) AS INTEGER) avg_ms,
               MAX(COALESCE(duration_ms,0)) max_ms, SUM(bad) errors, SUM(timed_out) timeouts,
               GROUP_CONCAT(DISTINCT stage) stages, MIN(t_start) t0, MAX(t_end) t1
        FROM a GROUP BY tool ORDER BY total_ms DESC""", (sid,))
    for t in tools:
        t["stages"] = sorted({x for x in (t.get("stages") or "").split(",") if x}, key=lambda k: _ORDER.get(k, 99))

    _cols, hw, hfrom = _host_table(sid, p, q)
    hwhere, hargs = hw.sql()
    hosts_total = c.execute(f"SELECT COUNT(*) {hfrom} WHERE {hwhere}", hargs).fetchone()[0]
    hosts = db.rows(f"""SELECT g.*, h.hostname {hfrom} WHERE {hwhere}
        ORDER BY {order}, g.ip LIMIT ? OFFSET ?""", list(hargs) + [limit, offset])
    if hosts:
        # the slowest command of each host on this page (not of every host: the page is all the reader sees)
        marks = ",".join("?" * len(hosts))
        slow = {r["ip"]: r for r in db.rows(f"""WITH a AS ({_BASE} AND ip IN ({marks}))
            SELECT ip, tool, stage FROM (SELECT ip, tool, stage, ROW_NUMBER() OVER (PARTITION BY ip
                                         ORDER BY COALESCE(duration_ms,0) DESC, id) rn FROM a) WHERE rn=1""",
                                            (sid,) + tuple(h["ip"] for h in hosts))}
    for h in hosts:
        h["slowest_tool"] = (slow.get(h["ip"]) or {}).get("tool")
        h["slowest_stage"] = (slow.get(h["ip"]) or {}).get("stage")
        h["span_s"] = round((h["t1"] or 0) - (h["t0"] or 0), 1)

    slowest = db.rows(f"""WITH a AS ({_BASE})
        SELECT id, ip, tool, stage, phase, exit_code, timed_out, cancelled, duration_ms, t_start, t_end,
               substr(command, 1, 400) command
        FROM a ORDER BY COALESCE(duration_ms,0) DESC LIMIT 10""", (sid,))
    failures = db.rows(f"""WITH a AS ({_BASE})
        SELECT id, ip, tool, stage, exit_code, timed_out, cancelled, duration_ms, t_end, substr(command, 1, 400) command
        FROM a WHERE bad=1 ORDER BY t_end DESC LIMIT 10""", (sid,))

    agg = c.execute(f"""WITH a AS ({_BASE}) SELECT MIN(t_start), MAX(t_end), SUM(COALESCE(duration_ms,0)), SUM(bad),
                        SUM(timed_out), SUM(cancelled), COUNT(DISTINCT tool),
                        COUNT(DISTINCT CASE WHEN ip<>'' AND instr(ip,'/')=0 THEN ip END) FROM a""", (sid,)).fetchone()
    first_cmd, last_cmd, tool_ms, n_bad, n_to, n_cx, n_tools, n_hosts = agg
    run = run or {"id": sid, "status": "unknown"}
    started = _iso_epoch(run.get("started_at")) or first_cmd
    finished = _iso_epoch(run.get("finished_at"))
    status = str(run.get("status") or "").lower()
    now = time.time()
    running = status == "running"
    end_for_elapsed = finished or (now if running else last_cmd)
    overall = {
        "status": status, "started_at": _epoch_iso(started), "finished_at": run.get("finished_at"),
        "started": started, "finished": finished,
        "elapsed_s": round(end_for_elapsed - started, 1) if started and end_for_elapsed else None,
        "commands": total, "tool_s": round((tool_ms or 0) / 1000, 1), "errors": n_bad or 0, "timeouts": n_to or 0,
        "cancelled": n_cx or 0, "tools": n_tools or 0, "hosts": n_hosts or 0,
        "first_command": first_cmd, "last_command": last_cmd,
    }
    span = (last_cmd - first_cmd) if (first_cmd is not None and last_cmd is not None) else None
    overall["parallel"] = round(overall["tool_s"] / span, 1) if span else None

    live = None
    if running:
        job = _live_job(sid)
        live = {"job": bool(job), "phase": None, "done": None, "total": None, "overall": None, "eta_s": None,
                "eta_basis": None, "phases": []}
        if job:
            frac, eta = _job_progress(job)
            live.update({"job_id": job.get("job_id"), "phase": job.get("phase"), "done": job.get("done"),
                         "total": job.get("total"), "overall": frac, "eta_s": eta,
                         "eta_basis": "progress" if eta is not None else None, "phases": _live_phases(job),
                         "found_ports": job.get("found_ports"), "found_vulns": job.get("found_vulns")})
        if live["eta_s"] is None and started:
            # no live progress (a remote scanner's run, or the job is still starting): the last finished run of the
            # same seed and kind is the best guide to how long this one takes
            prev = db.one("""SELECT started_at, finished_at FROM scans WHERE id<>? AND status='ok' AND finished_at IS NOT NULL
                             AND COALESCE(target_id,-1)=COALESCE(?,-1) AND COALESCE(kind,'')=COALESCE(?,'')
                             ORDER BY id DESC LIMIT 1""", (sid, run.get("target_id"), run.get("kind")))
            if prev:
                typical = (_iso_epoch(prev["finished_at"]) or 0) - (_iso_epoch(prev["started_at"]) or 0)
                if typical > 0:
                    live["typical_s"] = round(typical)
                    live["eta_s"] = max(0, round(typical - (now - started)))
                    live["eta_basis"] = "previous run"
                    if live["overall"] is None:
                        live["overall"] = round(min(0.99, (now - started) / typical), 3)

    if run:
        from . import policy   # lazy: keeps this module's imports light
        run["scan_profile_name"] = policy.scan_profile_label(run)
    return {"scan_id": sid, "run": run, "overall": overall, "live": live, "now": now,
            "stage_order": [{"stage": k, "label": lbl, "icon": ic} for k, lbl, ic in STAGES],
            "stages": stages, "tools": tools,
            "hosts": hosts, "hosts_total": hosts_total, "hosts_sort": sort if sort in HOST_SORTS else "time",
            "limit": limit, "offset": offset,
            "slowest": slowest, "failures": failures}

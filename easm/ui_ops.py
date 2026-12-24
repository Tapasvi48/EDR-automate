"""Operations pages (read-only): Scan Records, the Activity Logbook, Rules & alerts and Domain security.

GET /api/easm/ops/scans                          scan history: seed, profile, status, issues by severity, coverage
GET /api/easm/ops/scans/{sid}                    one scan: summary boxes, profile, duration, checks run, coverage warnings
GET /api/easm/ops/scans/{sid}/issues             findings of that scan grouped by check (with their occurrences)
GET /api/easm/ops/scans/{sid}/issue              one occurrence with the scanner output that produced it
GET /api/easm/ops/scans/{sid}/targets            seeds and hosts the scan covered (hosts that did not answer flagged)
GET /api/easm/ops/scans/{sid}/urls               web services the scan fingerprinted
GET /api/easm/ops/scans/{sid}/shots              landing-page / crawled-page screenshots the scan took
GET /api/easm/ops/scans/{sid}/evidence           commands the scan ran (tool, exit code, duration, output tail)
GET /api/easm/ops/scans/{sid}/evidence/{aid}     one command with its whole stored output
GET /api/easm/ops/logbook                        every observation change, newest first, filterable by type
GET /api/easm/ops/changes-card                   latest changes, new technologies, new IPs, newly opened ports
GET /api/easm/ops/domain-activity                one domain: overview, discovery path and its recent activity
GET /api/easm/ops/rules                          the console's alert rules and routing, read from settings
GET /api/easm/ops/rules/{key}                    one rule: details and its evaluation history
GET /api/easm/ops/channels                       notification channels, their state and last deliveries
GET /api/easm/ops/domain-security                SPF / DMARC / MX / CAA / DNSSEC checks from the stored DNS records

Nothing here writes. Turning a rule or a channel on and off goes through PUT /api/easm/settings (the same switches
the Settings and Connectors pages use), so how alerts are produced does not change. Every list aggregates in SQL
over the page it returns, so the pages answer in tens of milliseconds on 2,000 hosts and 6,000 ports."""
import json
import re
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, HTTPException, Request

from . import db

router = APIRouter()

SEV_ORDER = ("critical", "high", "medium", "low", "info")
_RUNNING = ("running", "queued", "pending")
_DONE = ("ok", "done", "completed", "partial")


def _int(v, default, lo, hi):
    try:
        n = int(v)
    except (TypeError, ValueError):
        return default
    return max(lo, min(hi, n))


def _ts(v):
    if not v:
        return None
    try:
        s = str(v).strip().replace(" ", "T")
        if s.endswith("Z"):
            s = s[:-1] + "+00:00"
        d = datetime.fromisoformat(s)
        return d if d.tzinfo else d.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _secs(a, b):
    x, y = _ts(a), _ts(b)
    return int((y - x).total_seconds()) if x and y else None


def _marks(n):
    return ",".join("?" * n)


def _profiles():
    try:
        from . import policy
        return {p["key"]: p for p in policy.profiles_brief()}
    except Exception:  # noqa: BLE001 — a label is cosmetic
        return {}


def _bucket(status):
    st = str(status or "").lower()
    if st in _RUNNING:
        return "running"
    if st in _DONE:
        return "completed"
    return "failed"


def _seed_names(rows):
    """target id -> (label, value) for the scans on this page (one query)."""
    ids = set()
    for r in rows:
        if r.get("target_id"):
            ids.add(int(r["target_id"]))
        for t in _target_ids(r):
            ids.add(t)
    if not ids:
        return {}
    got = db.rows(f"SELECT id, label, value, kind FROM targets WHERE id IN ({_marks(len(ids))})", sorted(ids))
    return {g["id"]: g for g in got}


def _target_ids(r):
    raw = r.get("target_ids")
    if not raw:
        return []
    try:
        v = json.loads(raw) if isinstance(raw, str) else raw
        return [int(x) for x in v if str(x).isdigit()] if isinstance(v, list) else []
    except (ValueError, TypeError):
        return [int(x) for x in re.findall(r"\d+", str(raw))]


# ================================================================== scan records
def _scan_aggregates(ids):
    """Per scan: open findings by severity, commands run / timed out / failed, engine failures and hosts that stopped
    answering — four grouped queries for the whole page."""
    if not ids:
        return {}
    m = _marks(len(ids))
    out = {i: {"sev": {s: 0 for s in SEV_ORDER}, "commands": 0, "timed_out": 0, "errors": 0, "engine_failures": 0,
               "hosts_down": 0} for i in ids}
    for r in db.rows(f"""SELECT last_scan_id sid, LOWER(COALESCE(severity,'info')) sev, COUNT(*) n FROM vulns
                         WHERE last_scan_id IN ({m}) AND status='open' AND vuln_id NOT LIKE 'telco-exposure-%'
                         GROUP BY 1, 2""", ids):
        sev = r["sev"] if r["sev"] in SEV_ORDER else "info"
        out[r["sid"]]["sev"][sev] += r["n"]
    for r in db.rows(f"""SELECT scan_id sid, COUNT(*) n, SUM(COALESCE(timed_out,0)) t,
                                SUM(CASE WHEN COALESCE(timed_out,0)=0 AND COALESCE(cancelled,0)=0 AND exit_code IS NOT NULL
                                         AND exit_code<>0 THEN 1 ELSE 0 END) e
                         FROM scan_artifacts WHERE scan_id IN ({m}) GROUP BY 1""", ids):
        out[r["sid"]].update(commands=r["n"], timed_out=r["t"] or 0, errors=r["e"] or 0)
    for r in db.rows(f"SELECT scan_id sid, COUNT(*) n FROM scan_engine_failures WHERE scan_id IN ({m}) AND status='failed' GROUP BY 1", ids):
        out[r["sid"]]["engine_failures"] = r["n"]
    for r in db.rows(f"SELECT scan_id sid, COUNT(*) n FROM changes WHERE scan_id IN ({m}) AND kind='host_down' GROUP BY 1", ids):
        out[r["sid"]]["hosts_down"] = r["n"]
    return out


def _scan_row(r, agg, names, profs):
    a = agg.get(r["id"]) or {"sev": {s: 0 for s in SEV_ORDER}, "commands": 0, "timed_out": 0, "errors": 0,
                             "engine_failures": 0, "hosts_down": 0}
    sev = a["sev"]
    by_sev = sum(sev.values())
    issues = max(by_sev, int(r.get("vulns_found") or 0))
    bucket = _bucket(r["status"])
    tids = _target_ids(r) or ([int(r["target_id"])] if r.get("target_id") else [])
    seeds = [names[t] for t in tids if t in names]
    prof = r.get("scan_profile") or r.get("profile") or ""
    end = r.get("finished_at") or (r.get("interrupted_at") if bucket != "running" else None)
    incomplete = bool(a["engine_failures"] or a["timed_out"] or a["hosts_down"] or r.get("interrupted_at")
                      or str(r.get("status") or "").lower() in ("partial", "error", "cancelled"))
    if bucket == "running":
        result = "running"
    elif bucket == "failed":
        result = "cancelled" if str(r["status"]).lower() == "cancelled" else "failed"
    else:
        result = "issues" if issues else "passed"
    return {
        "id": r["id"], "status": r["status"], "bucket": bucket, "result": result, "incomplete": incomplete,
        "seed": (seeds[0]["label"] or seeds[0]["value"]) if len(seeds) == 1 else (f"{len(seeds)} seeds" if seeds else (r.get("scope") or "")),
        "seeds": [{"id": s["id"], "label": s["label"], "value": s["value"]} for s in seeds[:20]],
        "target_id": tids[0] if len(tids) == 1 else None,
        "scope": r.get("scope") or "", "kind": r.get("kind") or "", "trigger": r.get("trigger") or "",
        "profile": prof, "profile_label": (profs.get(prof) or {}).get("label") or (prof.title() if prof else "Default"),
        "started_at": r.get("started_at"), "finished_at": r.get("finished_at"),
        "duration_s": _secs(r.get("started_at"), end) if end else _secs(r.get("started_at"), db.iso()),
        "addresses": int(r.get("ips_total") or 0), "answered": int(r.get("ips_up") or 0),
        "ports": int(r.get("ports_found") or 0), "changes": int(r.get("changes") or 0),
        "issues": issues, "severity": sev, "breakdown_partial": by_sev < issues,
        "commands": a["commands"], "timed_out": a["timed_out"], "errors": a["errors"],
        "engine_failures": a["engine_failures"], "hosts_down": a["hosts_down"], "message": r.get("message") or "",
    }


@router.get("/api/easm/ops/scans")
def scans(request: Request):
    """?status=completed|running|failed|all (default all) · ?q= seed / scope · ?profile= · ?seed=<id> · ?from= · ?to=
    · ?result=issues|passed|incomplete · ?limit (≤200) · ?offset."""
    p = request.query_params
    w, prm = ["1=1"], []
    if p.get("q"):
        q = f"%{str(p['q'])[:120]}%"
        w.append("(s.scope LIKE ? OR t.label LIKE ? OR t.value LIKE ? OR CAST(s.id AS TEXT)=?)")
        prm += [q, q, q, str(p["q"]).lstrip("#")]
    if p.get("profile"):
        w.append("COALESCE(NULLIF(s.scan_profile,''), s.profile)=?")
        prm.append(str(p["profile"])[:40])
    if str(p.get("seed") or "").isdigit():
        w.append("(s.target_id=? OR s.target_ids LIKE ?)")
        prm += [int(p["seed"]), f"%{int(p['seed'])}%"]
    if p.get("from"):
        w.append("s.started_at>=?")
        prm.append(str(p["from"])[:25])
    if p.get("to"):
        to = str(p["to"])[:25]
        w.append("s.started_at<=?")
        prm.append(to + ("T23:59:59Z" if len(to) == 10 else ""))
    base = f"FROM scans s LEFT JOIN targets t ON t.id=s.target_id WHERE {' AND '.join(w)}"
    counts = {"all": 0, "completed": 0, "running": 0, "failed": 0}
    for r in db.rows(f"SELECT LOWER(COALESCE(s.status,'')) st, COUNT(*) n {base} GROUP BY 1", prm):
        counts[_bucket(r["st"])] += r["n"]
        counts["all"] += r["n"]
    status = str(p.get("status") or "all").lower()
    sw, sprm = "", []
    if status == "running":
        sw = f" AND LOWER(COALESCE(s.status,'')) IN ({_marks(len(_RUNNING))})"
        sprm = list(_RUNNING)
    elif status == "completed":
        sw = f" AND LOWER(COALESCE(s.status,'')) IN ({_marks(len(_DONE))})"
        sprm = list(_DONE)
    elif status == "failed":
        sw = f" AND LOWER(COALESCE(s.status,'')) NOT IN ({_marks(len(_DONE) + len(_RUNNING))})"
        sprm = list(_DONE) + list(_RUNNING)
    limit, offset = _int(p.get("limit"), 50, 1, 200), _int(p.get("offset"), 0, 0, 10**7)
    result = str(p.get("result") or "").lower()
    rows = db.rows(f"SELECT s.* {base}{sw} ORDER BY s.id DESC", prm + sprm)
    if result:   # needs the aggregates: filter the (small) scans table in Python
        agg = _scan_aggregates([r["id"] for r in rows])
        names, profs = _seed_names(rows), _profiles()
        full = [_scan_row(r, agg, names, profs) for r in rows]
        full = [x for x in full if (x["incomplete"] if result == "incomplete" else x["result"] == result)]
        return {"rows": full[offset:offset + limit], "total": len(full), "counts": counts, "profiles": _profile_list(profs)}
    page = rows[offset:offset + limit]
    agg = _scan_aggregates([r["id"] for r in page])
    names, profs = _seed_names(page), _profiles()
    return {"rows": [_scan_row(r, agg, names, profs) for r in page], "total": len(rows), "counts": counts,
            "profiles": _profile_list(profs)}


def _profile_list(profs):
    used = [r["p"] for r in db.rows("SELECT DISTINCT COALESCE(NULLIF(scan_profile,''), profile) p FROM scans WHERE COALESCE(NULLIF(scan_profile,''), profile) IS NOT NULL")]
    return [{"key": k, "label": (profs.get(k) or {}).get("label") or k.title()} for k in used if k]


def _scan(sid):
    r = db.one("SELECT * FROM scans WHERE id=?", (sid,))
    if not r:
        raise HTTPException(404, "No such scan")
    return r


@router.get("/api/easm/ops/scans/{sid}")
def scan_detail(sid: int):
    r = _scan(sid)
    profs = _profiles()
    row = _scan_row(r, _scan_aggregates([sid]), _seed_names([r]), profs)
    prof = profs.get(row["profile"]) or {}
    row["profile_note"] = prof.get("note") or ""
    tools = db.rows("""SELECT tool, COUNT(*) n, SUM(COALESCE(timed_out,0)) timed_out,
                              SUM(CASE WHEN COALESCE(timed_out,0)=0 AND exit_code IS NOT NULL AND exit_code<>0 THEN 1 ELSE 0 END) errors,
                              SUM(COALESCE(duration_ms,0)) ms
                       FROM scan_artifacts WHERE scan_id=? GROUP BY tool ORDER BY n DESC""", (sid,))
    row["tools"] = tools
    row["hosts_scanned"] = (db.one("SELECT COUNT(*) n FROM hosts WHERE last_scan_id=?", (sid,)) or {}).get("n", 0)
    row["web_services"] = (db.one("SELECT COUNT(*) n FROM web WHERE last_scan_id=?", (sid,)) or {}).get("n", 0)
    row["screenshots"] = _shot_count(sid)
    row["settings"] = {"kind": r.get("kind") or "full", "trigger": r.get("trigger") or "", "engines": r.get("tool") or "",
                       "policy": r.get("policy") or "", "scope": r.get("scope") or ""}
    # coverage: every reason the scan may not have seen everything
    cov = []
    if r.get("interrupted_at"):
        cov.append({"kind": "interrupted", "text": f"The scan was interrupted at {r['interrupted_at']} and resumed or stopped there"})
    if str(r.get("status") or "").lower() in ("error", "cancelled", "partial"):
        cov.append({"kind": "status", "text": r.get("message") or f"The scan ended as {r['status']}"})
    if row["hosts_down"]:
        cov.append({"kind": "hosts_down", "count": row["hosts_down"],
                    "text": f"{row['hosts_down']} host{'s' if row['hosts_down'] != 1 else ''} that answered before did not answer"})
    for f in db.rows("""SELECT engine, COUNT(*) n, MIN(error) error FROM scan_engine_failures
                        WHERE scan_id=? AND status='failed' GROUP BY engine ORDER BY n DESC""", (sid,)):
        cov.append({"kind": "engine", "engine": f["engine"], "count": f["n"],
                    "text": f"{f['engine']} failed on {f['n']} address{'es' if f['n'] != 1 else ''}" + (f" ({f['error']})" if f["error"] else "")})
    for t in tools:
        if t["timed_out"]:
            cov.append({"kind": "timeout", "tool": t["tool"], "count": t["timed_out"],
                        "text": f"{t['tool']} hit its time limit {t['timed_out']} time{'s' if t['timed_out'] != 1 else ''}"})
    for t in tools:
        if t["errors"]:
            cov.append({"kind": "error", "tool": t["tool"], "count": t["errors"],
                        "text": f"{t['tool']} exited with an error {t['errors']} time{'s' if t['errors'] != 1 else ''}"})
    row["coverage"] = cov
    # findings this scan raised that are not open any more (fixed / accepted since)
    row["closed_since"] = (db.one("SELECT COUNT(*) n FROM vulns WHERE last_scan_id=? AND status<>'open'", (sid,)) or {}).get("n", 0)
    row["reports"] = {"seed": row["target_id"]}
    return row


def _shot_count(sid):
    a = (db.one("SELECT COUNT(*) n FROM page_shots WHERE last_scan_id=? AND file IS NOT NULL AND file<>''", (sid,)) or {}).get("n", 0)
    b = (db.one("""SELECT COUNT(*) n FROM web w WHERE w.last_scan_id=? AND w.screenshot IS NOT NULL AND w.screenshot<>''
                   AND NOT EXISTS (SELECT 1 FROM page_shots s WHERE s.file=w.screenshot)""", (sid,)) or {}).get("n", 0)
    return a + b


@router.get("/api/easm/ops/scans/{sid}/issues")
def scan_issues(sid: int, request: Request):
    """Findings of the scan grouped by check: ?severity=a|b · ?q= · ?ip= · ?limit (groups, ≤100) · ?offset."""
    _scan(sid)
    p = request.query_params
    w, prm = ["v.last_scan_id=?", "v.status='open'", "v.vuln_id NOT LIKE 'telco-exposure-%'"], [sid]
    if p.get("severity"):
        sevs = [s for s in str(p["severity"]).lower().split("|") if s in SEV_ORDER][:5]
        if sevs:
            w.append(f"LOWER(v.severity) IN ({_marks(len(sevs))})")
            prm += sevs
    if p.get("q"):
        q = f"%{str(p['q'])[:120]}%"
        w.append("(v.vuln_id LIKE ? OR v.name LIKE ? OR v.ip LIKE ?)")
        prm += [q, q, q]
    if p.get("ip"):
        w.append("v.ip=?")
        prm.append(str(p["ip"])[:64])
    where = " AND ".join(w)
    limit, offset = _int(p.get("limit"), 50, 1, 100), _int(p.get("offset"), 0, 0, 10**6)
    rank = "CASE LOWER(v.severity) WHEN 'critical' THEN 5 WHEN 'high' THEN 4 WHEN 'medium' THEN 3 WHEN 'low' THEN 2 ELSE 1 END"
    total = (db.one(f"SELECT COUNT(DISTINCT v.vuln_id) n FROM vulns v WHERE {where}", prm) or {}).get("n", 0)
    groups = db.rows(f"""SELECT v.vuln_id, MAX(v.name) name, MAX({rank}) sr, MAX(v.cvss) cvss, MAX(v.kev) kev, MAX(v.epss) epss,
                                COUNT(*) n, MIN(v.first_seen) first_seen, MAX(v.last_seen) last_seen
                         FROM vulns v WHERE {where} GROUP BY v.vuln_id ORDER BY sr DESC, n DESC, v.vuln_id
                         LIMIT ? OFFSET ?""", prm + [limit, offset])
    sevname = {5: "critical", 4: "high", 3: "medium", 2: "low", 1: "info"}
    occ = {}
    if groups:
        vids = [g["vuln_id"] for g in groups]
        for o in db.rows(f"""SELECT v.id, v.vuln_id, v.ip, v.port, v.severity, v.source, v.first_seen, v.last_seen, h.hostname
                             FROM vulns v LEFT JOIN hosts h ON h.ip=v.ip
                             WHERE {where} AND v.vuln_id IN ({_marks(len(vids))}) ORDER BY v.ip, v.port""", prm + vids):
            lst = occ.setdefault(o["vuln_id"], [])
            if len(lst) < 25:
                lst.append(o)
    out = []
    for g in groups:
        out.append({"vuln_id": g["vuln_id"], "name": g["name"] or g["vuln_id"], "severity": sevname.get(g["sr"], "info"),
                    "cvss": g["cvss"], "kev": bool(g["kev"]), "epss": g["epss"], "count": g["n"],
                    "first_seen": g["first_seen"], "last_seen": g["last_seen"], "occurrences": occ.get(g["vuln_id"], [])})
    return {"rows": out, "total": total}


_TOOL_OF = {"nmap": "nmap", "vulners": "nmap", "sslscan": "sslscan", "testssl": "testssl", "openssl": "openssl",
            "whatweb": "whatweb", "zap": "zap", "nuclei": "nuclei", "nikto": "nikto", "curl": "curl", "httpx": "httpx",
            "tlsx": "tlsx", "openvas": "openvas", "nessus": "nessus"}


@router.get("/api/easm/ops/scans/{sid}/issue")
def scan_issue(sid: int, id: int = 0):
    """One occurrence (?id=<finding id>) with the command output of the tool that reported it in this scan."""
    _scan(sid)
    v = db.one("""SELECT v.*, h.hostname FROM vulns v LEFT JOIN hosts h ON h.ip=v.ip WHERE v.id=?""", (id,))
    if not v:
        raise HTTPException(404, "No such finding")
    tools = [t for k, t in _TOOL_OF.items() if k in str(v.get("source") or "").lower()]
    art = None
    if tools:
        art = db.one(f"""SELECT id, tool, phase, command, exit_code, duration_ms, timed_out, created_at, output
                         FROM scan_artifacts WHERE scan_id=? AND ip=? AND tool IN ({_marks(len(tools))})
                         ORDER BY (CASE WHEN command LIKE ? THEN 0 ELSE 1 END), id DESC LIMIT 1""",
                     [sid, v["ip"]] + tools + [f"%{v.get('port') or ''}%"])
    if not art:
        art = db.one("""SELECT id, tool, phase, command, exit_code, duration_ms, timed_out, created_at, output
                        FROM scan_artifacts WHERE scan_id=? AND ip=? ORDER BY id DESC LIMIT 1""", (sid, v["ip"]))
    if art:
        art["output"] = _tail(art.get("output"), 6000)
    return {"finding": v, "evidence": art}


def _tail(text, n):
    s = str(text or "")
    return s if len(s) <= n else "…" + s[-n:]


@router.get("/api/easm/ops/scans/{sid}/targets")
def scan_targets(sid: int, request: Request):
    """Seeds the scan covered (live hosts, ports, findings, failures each) and its hosts: ?q= · ?state=down|failed ·
    ?limit (≤200) · ?offset."""
    r = _scan(sid)
    p = request.query_params
    tids = _target_ids(r) or ([int(r["target_id"])] if r.get("target_id") else [])
    seeds = []
    if tids:
        m = _marks(len(tids))
        hs = {x["t"]: x for x in db.rows(f"""SELECT target_id t, COUNT(*) hosts, SUM(up=1) up FROM hosts
                                             WHERE last_scan_id=? AND target_id IN ({m}) GROUP BY 1""", [sid] + tids)}
        ps = {x["t"]: x["n"] for x in db.rows(f"""SELECT h.target_id t, COUNT(*) n FROM ports p JOIN hosts h ON h.ip=p.ip
                                                  WHERE p.last_scan_id=? AND p.state='open' AND h.target_id IN ({m}) GROUP BY 1""", [sid] + tids)}
        vs = {x["t"]: x["n"] for x in db.rows(f"""SELECT h.target_id t, COUNT(*) n FROM vulns v JOIN hosts h ON h.ip=v.ip
                                                  WHERE v.last_scan_id=? AND v.status='open' AND h.target_id IN ({m}) GROUP BY 1""", [sid] + tids)}
        fs = {x["t"]: x["n"] for x in db.rows(f"""SELECT target_id t, COUNT(*) n FROM scan_engine_failures
                                                  WHERE scan_id=? AND status='failed' AND target_id IN ({m}) GROUP BY 1""", [sid] + tids)}
        for t in db.rows(f"SELECT id, label, value, kind FROM targets WHERE id IN ({m}) ORDER BY id", tids):
            h = hs.get(t["id"]) or {}
            seeds.append({**t, "hosts": h.get("hosts") or 0, "up": h.get("up") or 0, "ports": ps.get(t["id"], 0),
                          "findings": vs.get(t["id"], 0), "failures": fs.get(t["id"], 0)})
    w, prm = ["h.last_scan_id=?"], [sid]
    if p.get("q"):
        q = f"%{str(p['q'])[:120]}%"
        w.append("(h.ip LIKE ? OR h.hostname LIKE ?)")
        prm += [q, q]
    down = {x["ip"] for x in db.rows("SELECT DISTINCT ip FROM changes WHERE scan_id=? AND kind='host_down'", (sid,))}
    failed = {}
    for f in db.rows("SELECT ip, engine, error FROM scan_engine_failures WHERE scan_id=? AND status='failed'", (sid,)):
        failed.setdefault(f["ip"], []).append({"engine": f["engine"], "error": f["error"]})
    state = str(p.get("state") or "")
    if state in ("down", "failed"):
        ips = sorted(down if state == "down" else set(failed))[:500]
        if not ips:
            return {"seeds": seeds, "rows": [], "total": 0, "down": len(down), "failed": len(failed)}
        w = [f"h.ip IN ({_marks(len(ips))})"] + w[1:]
        prm = ips + prm[1:]
    where = " AND ".join(w)
    limit, offset = _int(p.get("limit"), 50, 1, 200), _int(p.get("offset"), 0, 0, 10**7)
    total = (db.one(f"SELECT COUNT(*) n FROM hosts h WHERE {where}", prm) or {}).get("n", 0)
    hosts = db.rows(f"""SELECT h.ip, h.hostname, h.up, h.open_ports, h.risk, h.target_id, t.label seed
                        FROM hosts h LEFT JOIN targets t ON t.id=h.target_id WHERE {where}
                        ORDER BY h.risk DESC, h.ip_num LIMIT ? OFFSET ?""", prm + [limit, offset])
    if hosts:
        ips = [h["ip"] for h in hosts]
        vc = {x["ip"]: x for x in db.rows(f"""SELECT ip, COUNT(*) n, SUM(LOWER(severity)='critical') c, SUM(LOWER(severity)='high') hi
                                              FROM vulns WHERE status='open' AND last_scan_id=? AND ip IN ({_marks(len(ips))}) GROUP BY ip""", [sid] + ips)}
        for h in hosts:
            v = vc.get(h["ip"]) or {}
            h.update(findings=v.get("n") or 0, critical=v.get("c") or 0, high=v.get("hi") or 0,
                     not_answered=h["ip"] in down, failures=failed.get(h["ip"], []))
    return {"seeds": seeds, "rows": hosts, "total": total, "down": len(down), "failed": len(failed)}


@router.get("/api/easm/ops/scans/{sid}/urls")
def scan_urls(sid: int, request: Request):
    """Web services the scan fingerprinted: ?q= · ?limit (≤200) · ?offset."""
    _scan(sid)
    p = request.query_params
    w, prm = ["w.last_scan_id=?"], [sid]
    if p.get("q"):
        q = f"%{str(p['q'])[:120]}%"
        w.append("(w.url LIKE ? OR w.title LIKE ? OR w.server LIKE ?)")
        prm += [q, q, q]
    where = " AND ".join(w)
    limit, offset = _int(p.get("limit"), 50, 1, 200), _int(p.get("offset"), 0, 0, 10**7)
    total = (db.one(f"SELECT COUNT(*) n FROM web w WHERE {where}", prm) or {}).get("n", 0)
    rows = db.rows(f"""SELECT w.ip, w.port, w.scheme, w.url, w.status, w.title, w.server, w.tls_grade, w.screenshot, w.source,
                              w.missing_headers, w.last_seen, h.hostname,
                              (SELECT COUNT(*) FROM page_shots s WHERE s.ip=w.ip AND s.port=w.port AND s.last_scan_id=?) pages
                       FROM web w LEFT JOIN hosts h ON h.ip=w.ip WHERE {where}
                       ORDER BY w.ip, w.port LIMIT ? OFFSET ?""", [sid] + prm + [limit, offset])
    for r in rows:
        try:
            r["missing_headers"] = len(json.loads(r["missing_headers"] or "[]"))
        except ValueError:
            r["missing_headers"] = 0
    return {"rows": rows, "total": total}


@router.get("/api/easm/ops/scans/{sid}/shots")
def scan_shots(sid: int, ip: str = "", limit: int = 200):
    """Screenshots the scan took (crawled pages and landing pages), newest first: file is served under /shots/."""
    _scan(sid)
    limit = _int(limit, 200, 1, 500)
    w, prm = "", []
    if ip:
        w, prm = " AND ip=?", [ip[:64]]
    rows = db.rows(f"""SELECT url, ip, port, file, title, status, last_seen captured FROM page_shots
                       WHERE last_scan_id=? AND file IS NOT NULL AND file<>''{w}
                       UNION ALL
                       SELECT w.url, w.ip, w.port, w.screenshot, w.title, w.status, w.last_seen FROM web w
                       WHERE w.last_scan_id=? AND w.screenshot IS NOT NULL AND w.screenshot<>''{w.replace('ip=', 'w.ip=')}
                         AND NOT EXISTS (SELECT 1 FROM page_shots s WHERE s.file=w.screenshot)
                       ORDER BY 7 DESC, 2, 3 LIMIT ?""", [sid] + prm + [sid] + prm + [limit])
    svc = {(x["ip"], x["port"]): x for x in db.rows(f"""SELECT ip, port, proto, service FROM ports
                                                       WHERE ip IN (SELECT DISTINCT ip FROM page_shots WHERE last_scan_id=?)
                                                          OR ip IN (SELECT ip FROM web WHERE last_scan_id=? AND screenshot<>'')""", (sid, sid))}
    for r in rows:
        s = svc.get((r["ip"], r["port"])) or {}
        r["label"] = f"{r['port']}/{s.get('proto') or 'tcp'}/{s.get('service') or ('https' if str(r['url']).startswith('https') else 'http')}"
    return {"rows": rows, "total": _shot_count(sid) if not ip else len(rows)}


@router.get("/api/easm/ops/scans/{sid}/evidence")
def scan_evidence(sid: int, request: Request):
    """Commands the scan ran: ?tool= · ?q= (address, command) · ?only=timeout|error · ?limit (≤200) · ?offset."""
    _scan(sid)
    p = request.query_params
    w, prm = ["scan_id=?"], [sid]
    if p.get("tool"):
        w.append("tool=?")
        prm.append(str(p["tool"])[:40])
    if p.get("q"):
        q = f"%{str(p['q'])[:120]}%"
        w.append("(ip LIKE ? OR command LIKE ? OR phase LIKE ?)")
        prm += [q, q, q]
    only = str(p.get("only") or "")
    if only == "timeout":
        w.append("COALESCE(timed_out,0)=1")
    elif only == "error":
        w.append("COALESCE(timed_out,0)=0 AND exit_code IS NOT NULL AND exit_code<>0")
    where = " AND ".join(w)
    limit, offset = _int(p.get("limit"), 50, 1, 200), _int(p.get("offset"), 0, 0, 10**7)
    total = (db.one(f"SELECT COUNT(*) n FROM scan_artifacts WHERE {where}", prm) or {}).get("n", 0)
    rows = db.rows(f"""SELECT id, ip, phase, tool, command, exit_code, duration_ms, bytes_out, truncated, timed_out, cancelled,
                              created_at, SUBSTR(output, -1600) tail, LENGTH(output) size
                       FROM scan_artifacts WHERE {where} ORDER BY id DESC LIMIT ? OFFSET ?""", prm + [limit, offset])
    tools = db.rows("SELECT tool, COUNT(*) n FROM scan_artifacts WHERE scan_id=? GROUP BY tool ORDER BY n DESC", (sid,))
    return {"rows": rows, "total": total, "tools": tools}


@router.get("/api/easm/ops/scans/{sid}/evidence/{aid}")
def scan_evidence_one(sid: int, aid: int):
    r = db.one("SELECT * FROM scan_artifacts WHERE id=? AND scan_id=?", (aid, sid))
    if not r:
        raise HTTPException(404, "No such command in this scan")
    return r

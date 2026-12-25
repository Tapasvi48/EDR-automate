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

from . import db, vulnview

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
def _scan_aggregates(ids, kind=vulnview.DEFAULT_KIND):
    """Per scan: open findings by severity, commands run / timed out / failed, engine failures and hosts that stopped
    answering — four grouped queries for the whole page."""
    if not ids:
        return {}
    m = _marks(len(ids))
    out = {i: {"sev": {s: 0 for s in SEV_ORDER}, "commands": 0, "timed_out": 0, "errors": 0, "engine_failures": 0,
               "hosts_down": 0} for i in ids}
    for r in db.rows(f"""SELECT last_scan_id sid, LOWER(COALESCE(severity,'info')) sev, COUNT(*) n FROM vulns
                         WHERE last_scan_id IN ({m}) AND {vulnview.open_sql('')} AND {vulnview.evidence_sql(kind, '')}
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
        agg = _scan_aggregates([r["id"] for r in rows], vulnview.kind(dict(p)))
        names, profs = _seed_names(rows), _profiles()
        full = [_scan_row(r, agg, names, profs) for r in rows]
        full = [x for x in full if (x["incomplete"] if result == "incomplete" else x["result"] == result)]
        return {"rows": full[offset:offset + limit], "total": len(full), "counts": counts, "profiles": _profile_list(profs)}
    page = rows[offset:offset + limit]
    agg = _scan_aggregates([r["id"] for r in page], vulnview.kind(dict(p)))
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
def scan_detail(sid: int, request: Request):
    r = _scan(sid)
    profs = _profiles()
    row = _scan_row(r, _scan_aggregates([sid], vulnview.kind(dict(request.query_params))), _seed_names([r]), profs)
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
        # the raw ISO stamp read as "2026-12-25T08:47:49Z" on the page: say it as a readable UTC time
        at = str(r["interrupted_at"]).replace("T", " ").rstrip("Z")[:16]
        cov.append({"kind": "interrupted", "at": r["interrupted_at"],
                    "text": f"The scan was interrupted at {at} UTC and resumed or stopped there"})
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
    w, prm = ["v.last_scan_id=?", vulnview.open_sql("v"),
              vulnview.evidence_sql(vulnview.kind(dict(p)), "v")], [sid]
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
        # exact = the command of the tool that reported the finding; otherwise the latest command on the address, which
        # the page must not present as the finding's own scanner output
        art["exact"] = bool(tools) and art.get("tool") in tools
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
    vk = vulnview.evidence_sql(vulnview.kind(dict(p)), "v")   # ?evidence= (easm/vulnview.py): the findings counted
    tids = _target_ids(r) or ([int(r["target_id"])] if r.get("target_id") else [])
    seeds = []
    if tids:
        m = _marks(len(tids))
        hs = {x["t"]: x for x in db.rows(f"""SELECT target_id t, COUNT(*) hosts, SUM(up=1) up FROM hosts
                                             WHERE last_scan_id=? AND target_id IN ({m}) GROUP BY 1""", [sid] + tids)}
        ps = {x["t"]: x["n"] for x in db.rows(f"""SELECT h.target_id t, COUNT(*) n FROM ports p JOIN hosts h ON h.ip=p.ip
                                                  WHERE p.last_scan_id=? AND p.state='open' AND h.target_id IN ({m}) GROUP BY 1""", [sid] + tids)}
        vs = {x["t"]: x["n"] for x in db.rows(f"""SELECT h.target_id t, COUNT(*) n FROM vulns v JOIN hosts h ON h.ip=v.ip
                                                  WHERE v.last_scan_id=? AND {vulnview.open_sql('v')} AND {vk} AND h.target_id IN ({m}) GROUP BY 1""", [sid] + tids)}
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
                                              FROM vulns v WHERE {vulnview.open_sql('v')} AND {vk} AND last_scan_id=? AND ip IN ({_marks(len(ips))}) GROUP BY ip""", [sid] + ips)}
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
                       ORDER BY (COALESCE(w.screenshot,'')=''), w.ip, w.port LIMIT ? OFFSET ?""", [sid] + prm + [limit, offset])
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


# ================================================================== activity logbook
LOG_TYPES = [("general", "General"), ("certificate", "Certificate"), ("vulnerability", "Vulnerability"),
             ("host_cert", "Host/Cert association"), ("host", "Host"), ("host_risk", "Host risk"), ("port", "Port"),
             ("protocol", "Protocol"), ("software", "Software"), ("domain", "Domain")]
LOG_LABEL = dict(LOG_TYPES)
_ADDED = ("new_port", "new_host", "host_back_up", "vuln_reopened", "subdomain-takeover")
_REMOVED = ("closed_port", "port_closed", "host_down", "vuln_fixed")
# change kinds another source already logs (the finding rows themselves, the sub-domain table)
_SKIP_KINDS = ("new_vuln", "vuln_fixed", "new-subdomain")


def _events_sql():
    """Every observation change as one row shape: cat, act (added / removed / changed), at, subject (address or name),
    port, a, b, c, sev, rid. Built from changes, alerts, findings, ports, web services, sub-domains, DNS and scans."""
    ch_cat = """CASE WHEN kind IN ('new_port','closed_port','port_closed') THEN 'port'
                     WHEN kind IN ('new_host','host_down','host_back_up') THEN 'host'
                     WHEN kind='cert_change' THEN 'host_cert' WHEN kind='cert_expiring' THEN 'certificate'
                     WHEN kind IN ('vuln_reopened','vuln_confirmed') THEN 'vulnerability'
                     WHEN kind='subdomain-takeover' THEN 'domain' ELSE 'general' END"""
    ch_act = f"""CASE WHEN kind IN ({','.join(repr(k) for k in _ADDED)}) THEN 'added'
                      WHEN kind IN ({','.join(repr(k) for k in _REMOVED)}) THEN 'removed' ELSE 'changed' END"""
    return f"""
      SELECT {ch_cat} cat, {ch_act} act, at, ip subject, port, kind a, detail b, CAST(scan_id AS TEXT) c, severity sev,
             'chg:' || id rid FROM changes WHERE kind NOT IN ({','.join(repr(k) for k in _SKIP_KINDS)})
      UNION ALL
      SELECT 'host_risk', CASE WHEN status='open' THEN 'added' ELSE 'changed' END, at, ip, port, kind, title, status, severity,
             'alert:' || id FROM alerts
      UNION ALL
      SELECT 'vulnerability', 'added', first_seen, ip, port, vuln_id, name, CAST(cvss AS TEXT), LOWER(severity), 'vuln:' || id || ':a'
        FROM vulns WHERE vuln_id NOT LIKE 'telco-exposure-%' AND first_seen IS NOT NULL
      UNION ALL
      SELECT 'vulnerability', 'removed', last_seen, ip, port, vuln_id, name, CAST(cvss AS TEXT), LOWER(severity), 'vuln:' || id || ':r'
        FROM vulns WHERE status='fixed' AND vuln_id NOT LIKE 'telco-exposure-%' AND last_seen IS NOT NULL
      UNION ALL
      SELECT 'certificate', 'added', first_seen, ip, port, json_extract(tls,'$.subject'), json_extract(tls,'$.issuer'),
             json_extract(tls,'$.expires'), NULL, 'cert:' || ip || ':' || port || ':a'
        FROM ports WHERE tls IS NOT NULL AND tls<>'' AND json_valid(tls) AND first_seen IS NOT NULL
      UNION ALL
      SELECT 'certificate', 'changed', json_extract(tls,'$.expires'), ip, port, json_extract(tls,'$.subject'),
             json_extract(tls,'$.issuer'), json_extract(tls,'$.expires'), 'medium', 'cert:' || ip || ':' || port || ':x'
        FROM ports WHERE tls IS NOT NULL AND tls<>'' AND json_valid(tls) AND json_extract(tls,'$.expires') <= :now
      UNION ALL
      SELECT 'protocol', 'added', first_seen, ip, port, scheme, title, CAST(status AS TEXT), NULL, 'web:' || ip || ':' || port
        FROM web WHERE first_seen IS NOT NULL
      UNION ALL
      SELECT 'software', 'added', first_seen, ip, port, product, version, service, NULL, 'sw:' || ip || ':' || port || ':' || proto
        FROM ports WHERE COALESCE(product,'')<>'' AND first_seen IS NOT NULL
      UNION ALL
      SELECT 'domain', 'added', first_seen, host, NULL, 'subdomain', source, ips, NULL, 'sub:' || target_id || ':' || host
        FROM subdomains WHERE first_seen IS NOT NULL
      UNION ALL
      SELECT 'domain', 'added', first_seen, host, NULL, 'dns:' || type, value, NULL, NULL, 'dns:' || target_id || ':' || host || ':' || type || ':' || value
        FROM dns_records WHERE first_seen IS NOT NULL
      UNION ALL
      SELECT 'general', CASE WHEN finished_at IS NULL THEN 'added' ELSE 'changed' END, COALESCE(finished_at, started_at), scope, NULL,
             'scan', CAST(id AS TEXT), status, NULL, 'scan:' || id FROM scans WHERE started_at IS NOT NULL"""


_DNS_WORD = {"MX": "Mail exchange server", "NS": "Name server", "A": "Address record", "AAAA": "IPv6 address record",
             "CNAME": "Alias (CNAME)", "TXT": "TXT record", "CAA": "CAA record", "DS": "DNSSEC delegation record",
             "DNSKEY": "DNSSEC key"}


def _cn(subject):
    m = re.search(r"CN=([^,/]+)", str(subject or ""))
    return m.group(1) if m else (str(subject or "").strip() or "a certificate")


def _event(r, scans):
    cat, act, subj, port, a, b, c = r["cat"], r["act"], r["subject"] or "", r["port"], r["a"] or "", r["b"] or "", r["c"] or ""
    at_port = f"{subj}:{port}" if port else subj
    new = old = None
    link = {"host": subj} if re.fullmatch(r"[0-9a-fA-F:.]+", subj or "") and ("." in subj or ":" in subj) else {}
    if cat == "vulnerability":
        val = f"{a} · {b} · {(r['sev'] or 'info').title()}" + (f" · CVSS {c}" if c and c not in ("None", "0.0") else "") + f" on {at_port}"
        if a in ("vuln_reopened", "vuln_confirmed"):
            text = f"{_cve(b) or 'A finding'} {'came back on' if a == 'vuln_reopened' else 'confirmed on'} {subj}"
            new, old = b, ("fixed" if a == "vuln_reopened" else "unconfirmed")
        elif act == "added":
            text, new, old = f"{a} added to {subj}", val, None
        else:
            text, new, old = f"{a} removed from {subj}", None, val
    elif cat == "port":
        text = f"Port {port} {'opened' if act == 'added' else 'closed' if act == 'removed' else 'changed'} on {subj}"
        val = f"{port} · {b}" if b else str(port)
        new, old = (val, None) if act == "added" else (None, val) if act == "removed" else (b, None)
    elif cat == "host":
        text = {"new_host": f"Host {subj} added", "host_down": f"Host {subj} stopped answering",
                "host_back_up": f"Host {subj} answering again"}.get(a, f"Host {subj} changed")
        new, old = (("up", "down") if act == "added" else ("down", "up")) if a != "new_host" else ("up", None)
    elif cat == "host_cert":
        text = f"Certificate changed on {at_port}"
        new, old = b, None
        link["cert"] = True
    elif cat == "certificate":
        if a == "cert_expiring":
            text, new = f"Certificate about to expire on {at_port}", b
        elif act == "changed":
            text, new, old = f"Certificate {_cn(a)} expired on {at_port}", f"expired {str(c)[:10]}", f"valid until {str(c)[:10]}"
        else:
            text, new = f"Certificate {_cn(a)} observed on {at_port}", f"{_cn(a)} · issued by {b or 'unknown'} · expires {str(c)[:10] or '—'}"
        link["cert"] = True
    elif cat == "host_risk":
        text = f"{b or a} (alert)"
        new, old = f"{b} · {(r['sev'] or '').title()} · {c}", None
    elif cat == "protocol":
        text = f"{a.upper() or 'HTTP'} service added on {at_port}"
        new = f"HTTP {c}" + (f" · {b}" if b else "")
    elif cat == "software":
        text = f"{a}{(' ' + b) if b else ''} observed on {at_port}"
        new = f"{a} {b}".strip() + (f" ({c})" if c else "")
    elif cat == "domain":
        if a == "subdomain":
            parent = subj.split(".", 1)[1] if subj.count(".") >= 2 else subj
            ips = ", ".join(re.findall(r"[0-9a-fA-F:.]*[.:][0-9a-fA-F:.]+", c)[:4])
            text, new = f"Subdomain {subj} added to {parent}", f"{subj} · found by {b or 'recon'}" + (f" · resolves to {ips}" if ips else "")
        elif a.startswith("dns:"):
            typ = a[4:]
            text, new = f"{_DNS_WORD.get(typ, typ + ' record')} added to {subj}", f"{typ} {b}"
        else:
            text, new = (b or f"{a} on {subj}"), b
        link = {"domain": subj.split(".", 1)[-1] if subj.startswith("_") else subj}
    elif a == "scan":
        sc = scans.get(int(b)) if str(b).isdigit() else None
        verb = "started" if act == "added" else ("finished" if c in _DONE else f"ended ({c})")
        text = f"Scan #{b} {verb} on {subj}"
        if sc:
            new = f"{int(sc.get('ips_up') or 0):,} of {int(sc.get('ips_total') or 0):,} addresses answered · {int(sc.get('ports_found') or 0):,} open ports · {int(sc.get('vulns_found') or 0):,} findings"
        link = {"scan": b}
    else:
        text, new = (b or f"{a} on {at_port}"), b
    return {"id": r["rid"], "cat": cat, "type": LOG_LABEL.get(cat, cat), "act": act, "at": r["at"], "text": text,
            "subject": subj, "port": port, "severity": r["sev"], "kind": a,
            "diff": {"new": new, "old": old}, "link": link}


def _cve(s):
    m = re.search(r"CVE-\d{4}-\d{4,}", str(s or ""), re.I)
    return m.group(0).upper() if m else ""


def _log_filter(p, with_type=True):
    w, prm = ["at IS NOT NULL", "at<>''"], {}
    if with_type and p.get("types"):
        cats = [c for c in str(p["types"]).split(",") if c in LOG_LABEL]
        if cats:
            w.append(f"cat IN ({','.join(':t%d' % i for i in range(len(cats)))})")
            prm.update({f"t{i}": c for i, c in enumerate(cats)})
    if with_type and p.get("actions"):
        acts = [a for a in str(p["actions"]).split(",") if a in ("added", "removed", "changed")]
        if acts:
            w.append(f"act IN ({','.join(':a%d' % i for i in range(len(acts)))})")
            prm.update({f"a{i}": a for i, a in enumerate(acts)})
    if p.get("q"):
        w.append("(subject LIKE :q OR a LIKE :q OR b LIKE :q)")
        prm["q"] = f"%{str(p['q'])[:120]}%"
    if p.get("ip"):
        w.append("subject=:ip")
        prm["ip"] = str(p["ip"])[:255]
    if str(p.get("target") or "").isdigit():
        # one seed's activity: rows on its hosts (db.seed_host_sql), names under its domain, and the changes its own
        # scans wrote (db.seed_change_sql) — the rule the Exposure page's "Since last scan" tiles count by
        tid = int(p["target"])
        hsql, hprm = db.seed_host_sql(tid, "sh")
        csql, cprm = db.seed_change_sql(tid, "c")
        parts = [f"subject IN (SELECT sh.ip FROM hosts sh WHERE {hsql})", f"rid IN (SELECT 'chg:' || c.id FROM changes c WHERE {csql})"]
        t = db.one("SELECT value FROM targets WHERE id=?", (tid,)) or {}
        if db.parse_scope(t.get("value"))[0] == "host":
            parts.append("(LOWER(subject)=:sgd OR LOWER(subject) LIKE :sgdl)")
            v = str(t["value"]).strip().lower()
            prm.update(sgd=v, sgdl=f"%.{v}")
        sql, vals = "(" + " OR ".join(parts) + ")", list(hprm) + list(cprm)
        for i, val in enumerate(vals):   # the seed helpers bind by position; this query binds by name
            sql = sql.replace("?", f":sg{i}", 1)
            prm[f"sg{i}"] = val
        w.append(sql)
    if p.get("domain"):
        d = str(p["domain"]).strip().lower().strip(".")[:255]
        w.append("(LOWER(subject)=:d OR LOWER(subject) LIKE :dl)")
        prm.update(d=d, dl=f"%.{d}")
    if p.get("since"):
        w.append("at>=:since")
        prm["since"] = str(p["since"])[:25]
    if p.get("until"):
        w.append("at<=:until")
        prm["until"] = str(p["until"])[:25]
    return " AND ".join(w), prm


def logbook_rows(p, limit=50, offset=0):
    now = db.iso()
    where, prm = _log_filter(p)
    prm.update(now=now, lim=limit, off=offset)
    sql = _events_sql()
    rows = db.rows(f"WITH ev AS ({sql}) SELECT * FROM ev WHERE {where} AND at<=:nowplus ORDER BY at DESC, rid DESC LIMIT :lim OFFSET :off",
                   {**prm, "nowplus": db.iso(db.now() + timedelta(days=1))})
    scans = {}
    sids = [int(r["b"]) for r in rows if r["a"] == "scan" and str(r["b"]).isdigit()]
    if sids:
        scans = {s["id"]: s for s in db.rows(f"SELECT id, ips_up, ips_total, ports_found, vulns_found FROM scans WHERE id IN ({_marks(len(sids))})", sids)}
    return [_event(r, scans) for r in rows]


@router.get("/api/easm/ops/logbook")
def logbook(request: Request):
    """?types=port,vulnerability,… · ?actions=added,removed,changed · ?q= · ?ip= · ?domain= · ?since= · ?until= ·
    ?limit (≤200) · ?offset. Counts per type (and per type and action) follow every filter except the type and action."""
    p = dict(request.query_params)
    limit, offset = _int(p.get("limit"), 50, 1, 200), _int(p.get("offset"), 0, 0, 10**7)
    rows = logbook_rows(p, limit, offset)
    where, prm = _log_filter(p, with_type=False)
    prm.update(now=db.iso(), nowplus=db.iso(db.now() + timedelta(days=1)))
    counts = {k: {"total": 0, "added": 0, "removed": 0, "changed": 0} for k, _ in LOG_TYPES}
    for r in db.rows(f"WITH ev AS ({_events_sql()}) SELECT cat, act, COUNT(*) n FROM ev WHERE {where} AND at<=:nowplus GROUP BY cat, act", prm):
        if r["cat"] in counts:
            counts[r["cat"]][r["act"]] = r["n"]
            counts[r["cat"]]["total"] += r["n"]
    where2, prm2 = _log_filter(p)
    prm2.update(now=db.iso(), nowplus=db.iso(db.now() + timedelta(days=1)))
    total = (db.one(f"WITH ev AS ({_events_sql()}) SELECT COUNT(*) n FROM ev WHERE {where2} AND at<=:nowplus", prm2) or {}).get("n", 0)
    return {"rows": rows, "total": total, "types": [{"key": k, "label": l, **counts[k]} for k, l in LOG_TYPES]}


# ------------------------------------------------------------------ changes overview card
_CARD_BADGE = {"port": "Port", "host": "IP", "vulnerability": "Vulnerability", "host_cert": "Certificate",
               "certificate": "Certificate", "domain": "Domain", "general": "Change"}


@router.get("/api/easm/ops/changes-card")
def changes_card(days: int = 7):
    """Latest 50 changes, plus what is new in the last ?days (1-90): technologies, IP addresses and opened ports."""
    days = _int(days, 7, 1, 90)
    since = db.iso(db.now() - timedelta(days=days))
    latest = []
    for r in db.rows("SELECT id, at, ip, port, kind, severity, detail FROM changes ORDER BY at DESC, id DESC LIMIT 50"):
        k = r["kind"] or ""
        cat = ("port" if k in ("new_port", "closed_port", "port_closed") else "host" if k in ("new_host", "host_down", "host_back_up")
               else "vulnerability" if "vuln" in k else "host_cert" if k == "cert_change" else "certificate" if k == "cert_expiring"
               else "domain" if "subdomain" in k else "general")
        title = str(r["port"]) if cat == "port" and r["port"] else (_cve(r["detail"]) if cat == "vulnerability" and _cve(r["detail"]) else (r["ip"] or ""))
        verb = {"new_port": "Opened on", "closed_port": "Closed on", "port_closed": "Closed on", "new_host": "New host",
                "host_down": "Stopped answering", "host_back_up": "Answering again", "new_vuln": "Found on", "vuln_fixed": "Fixed on",
                "vuln_reopened": "Came back on", "cert_change": "Certificate changed on", "cert_expiring": "Expiring on"}.get(k)
        sub = f"{verb} {r['ip']}" if verb and cat != "host" else (verb or (r["detail"] or k))
        latest.append({"id": r["id"], "at": r["at"], "title": title, "sub": sub, "badge": _CARD_BADGE.get(cat, "Change"),
                       "ip": r["ip"], "port": r["port"], "severity": r["severity"]})
    ports = db.rows("""SELECT port, COUNT(DISTINCT ip) n, MAX(at) at FROM changes WHERE kind='new_port' AND at>=? AND port IS NOT NULL
                       GROUP BY port ORDER BY at DESC LIMIT 100""", (since,))
    ips = db.rows("""SELECT ip, MAX(at) at, MAX(kind) kind FROM changes WHERE kind IN ('new_host','host_back_up') AND at>=?
                     GROUP BY ip ORDER BY at DESC LIMIT 100""", (since,))
    techs = db.rows("""SELECT j.value tech, COUNT(*) n, MAX(w.first_seen) at
                       FROM web w, json_each(CASE WHEN json_valid(w.tech) THEN w.tech ELSE '[]' END) j
                       WHERE w.first_seen>=? AND j.type='text' GROUP BY 1 ORDER BY at DESC LIMIT 100""", (since,))
    return {"days": days, "latest": latest,
            "ports": [{"title": str(r["port"]), "sub": f"Opened on {r['n']} host{'s' if r['n'] != 1 else ''}", "badge": "Port",
                       "at": r["at"], "port": r["port"]} for r in ports],
            "ips": [{"title": r["ip"], "sub": "Answering again" if r["kind"] == "host_back_up" else "New host", "badge": "IP",
                     "at": r["at"], "ip": r["ip"]} for r in ips],
            "techs": [{"title": r["tech"], "sub": f"Seen on {r['n']} web service{'s' if r['n'] != 1 else ''}", "badge": "Tech",
                       "at": r["at"]} for r in techs]}


# ------------------------------------------------------------------ one domain's activity
def _is_domain(v):
    return bool(re.fullmatch(r"(?=.{3,253}$)([a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}", str(v or "").lower()))


@router.get("/api/easm/ops/domain-activity")
def domain_activity(domain: str = ""):
    """Overview (seed, registrar / expiry when already looked up, name servers, mail servers, addresses), discovery
    path with the reason the name belongs to the surface, and its recent activity (the domain and its sub-domains)."""
    d = str(domain or "").strip().lower().strip(".")
    if not _is_domain(d):
        raise HTTPException(400, "domain must be a domain name")
    seed = db.one("SELECT id, label, value, kind, created_at FROM targets WHERE LOWER(value)=?", (d,))
    subs = db.rows("SELECT target_id, host, ips, source, first_seen, last_seen FROM subdomains WHERE LOWER(host)=?", (d,))
    recs = db.rows("SELECT host, type, value, first_seen, last_seen FROM dns_records WHERE LOWER(host)=? ORDER BY type, value", (d,))
    if not seed and not subs and not recs and not db.one("SELECT 1 FROM subdomains WHERE LOWER(host) LIKE ? LIMIT 1", (f"%.{d}",)):
        raise HTTPException(404, "This domain is not in the inventory")
    n_subs = (db.one("SELECT COUNT(DISTINCT host) n FROM subdomains WHERE LOWER(host) LIKE ?", (f"%.{d}",)) or {}).get("n", 0)
    reg = {}
    try:
        from . import attribution, cache
        got = cache.peek("rdap-domain", attribution.registrable(d) or d)
        if isinstance(got, (list, tuple)) and got and isinstance(got[0], dict):
            reg = got[0]
    except Exception:  # noqa: BLE001 — registration data is a bonus, never a lookup from here
        reg = {}
    ips = sorted({x for s in subs for x in re.split(r"[,\s\"\[\]]+", str(s.get("ips") or "")) if re.fullmatch(r"[0-9a-fA-F:.]{3,}", x)}
                 | {r["value"] for r in recs if r["type"] in ("A", "AAAA")})
    path, reason = [], ""
    if seed:
        path = [{"name": seed["value"], "kind": "Domain", "tag": "Seed", "seed_id": seed["id"]}]
        reason = f"{d} was added as a discovery seed ({seed['label'] or seed['value']}) on {str(seed['created_at'] or '')[:10] or 'an unknown date'}."
    elif subs:
        s = subs[0]
        t = db.one("SELECT id, label, value, kind FROM targets WHERE id=?", (s["target_id"],)) or {}
        path = [{"name": d, "kind": "Domain"}, {"name": t.get("value") or "seed", "kind": "CIDR" if "/" in str(t.get("value") or "") else "Domain",
                                                "tag": "Seed", "seed_id": t.get("id")}]
        reason = (f"The name {d} was found by {s['source'] or 'passive recon'} while mapping seed {t.get('label') or t.get('value') or '?'}"
                  f" on {str(s['first_seen'] or '')[:10]}" + (f", and resolves to {', '.join(ips[:3])}" if ips else "") + ".")
    first = min([x for x in [seed and seed.get("created_at")] + [s["first_seen"] for s in subs] + [r["first_seen"] for r in recs] if x] or [None])
    return {
        "domain": d, "seed": seed, "subdomains": n_subs, "addresses": ips[:20],
        "overview": {"registrar": reg.get("registrar") or "", "expiry": reg.get("expiry") or "", "created": reg.get("created") or "",
                     "name_servers": [r["value"] for r in recs if r["type"] == "NS"] or reg.get("nameservers") or [],
                     "mail_servers": [r["value"] for r in recs if r["type"] == "MX"], "first_seen": first},
        "discovery": {"path": path, "reason": reason, "added": first},
        "records": recs,
        "events": logbook_rows({"domain": d}, 50, 0),
    }


# ================================================================== rules & alerts
# Every rule here is a switch (and sometimes a threshold) the console already has in its settings; the scanner,
# reports.py and integrations.py read the same keys. `alerts`: alert kinds the rule raises; `changes`: change kinds it
# evaluates; `eval`: where its last evaluation is recorded (scan = end of each scan, else an ops / integration job).
RULES = [
    {"key": "new_port", "name": "Newly opened port", "category": "Deviation alert", "switch": "alert_new_port",
     "severity": "high", "alerts": ("new_port",), "changes": ("new_port",), "eval": "scan", "tags": ["Deviation", "Ports"],
     "frequency": "At the end of every scan (final results only)",
     "description": "A port that was not open before is open now, verified by the service scan. A scan that dies half way, "
                    "or a host whose verification failed, raises nothing."},
    {"key": "new_vuln", "name": "New or returning vulnerability", "category": "Deviation alert", "switch": "alert_new_vuln",
     "threshold": ("alert_min_vuln_severity", "Lowest severity that alerts", ["critical", "high", "medium", "low", "info"]),
     "alerts": ("new_vuln", "vuln_reopened"), "changes": ("new_vuln", "vuln_reopened"), "eval": "scan",
     "tags": ["Deviation", "Vulnerabilities"], "frequency": "At the end of every scan (final results only)",
     "description": "An active engine measured a new finding, or a fixed one came back, at the chosen severity or above. "
                    "Claims from third-party data (internet databases, banners) are leads on the Risks page, not alerts."},
    {"key": "host_down", "name": "Host stopped answering", "category": "Deviation alert", "switch": "alert_new_host",
     "severity": "low", "alerts": ("host_down",), "changes": ("host_down",), "eval": "scan", "tags": ["Deviation", "Hosts"],
     "frequency": "At the end of every scan",
     "description": "A host that answered before missed several scans in a row (Settings: port_close_misses) while host "
                    "discovery itself was reliable."},
    {"key": "cert_expiring", "name": "Certificate about to expire", "category": "Threshold alert", "switch": "cert_alert_enabled",
     "threshold": ("alert_cert_days", "Days before expiry", None), "severity": "medium", "alerts": ("cert_expiring",),
     "changes": (), "eval": "ops:last_hourly", "tags": ["Threshold", "Certificates"], "frequency": "Every hour",
     "description": "A certificate on an open port expires within the chosen number of days (high at 7 days or fewer). "
                    "Raised once per certificate; more than five at once are notified as one summary."},
    {"key": "new_subdomain", "name": "New sub-domain", "category": "Deviation event", "switch": "alert_new_subdomain",
     "severity": "info", "alerts": (), "changes": ("new-subdomain",), "eval": "scan", "tags": ["Deviation", "Domains"],
     "frequency": "At the end of every scan",
     "description": "A sub-domain appears on a seed that was already mapped. It is recorded in the logbook and on the Events "
                    "page; no notification is sent for it."},
    {"key": "digest", "name": "Change digest", "category": "Notification", "switch": "digest_enabled",
     "threshold": ("digest_hours", "Every (hours)", None), "severity": "info", "alerts": (), "changes": (),
     "eval": "ops:last_digest_result", "tags": ["Report", "Routing"], "frequency": "Every digest window",
     "description": "Sends what changed in the window (new ports, findings, hosts, certificates) through the alert channels."},
    {"key": "auto_ticket", "name": "Automatic tickets for confirmed findings", "category": "Notification",
     "switch": "ticket_auto_enabled", "threshold": ("ticket_auto_min_severity", "Lowest severity that opens a ticket", ["critical", "high", "medium", "low"]),
     "severity": "info", "alerts": (), "changes": (), "eval": "job:auto_ticket", "tags": ["Ticketing", "Routing"],
     "frequency": "Every minute",
     "description": "New confirmed findings at or above the chosen severity open a ticket in the configured system (Jira or ServiceNow)."},
    {"key": "siem_splunk", "name": "Forward findings to Splunk", "category": "Notification", "switch": "siem_splunk_enabled",
     "threshold": ("siem_push_minutes", "Every (minutes)", None), "severity": "info", "alerts": (), "changes": (),
     "eval": "job:siem", "tags": ["SIEM", "Routing"], "frequency": "Every push interval",
     "description": "Pushes new and changed findings to the Splunk HTTP Event Collector."},
    {"key": "siem_webhook", "name": "Forward findings to a SIEM webhook", "category": "Notification", "switch": "siem_webhook_enabled",
     "threshold": ("siem_push_minutes", "Every (minutes)", None), "severity": "info", "alerts": (), "changes": (),
     "eval": "job:siem", "tags": ["SIEM", "Routing"], "frequency": "Every push interval",
     "description": "Pushes new and changed findings to a signed SIEM webhook."},
    {"key": "report", "name": "Scheduled summary report", "category": "Notification", "switch": "report_enabled",
     "threshold": ("report_hours", "Every (hours)", None), "severity": "info", "alerts": (), "changes": (),
     "eval": "job:report", "tags": ["Report", "Routing"], "frequency": "Every report interval",
     "description": "Sends the summary report through the alert channels."},
]
RULE = {r["key"]: r for r in RULES}
CHANNELS = [("webhook", "Webhook (Slack-compatible)", "webhook_url", None), ("teams", "Microsoft Teams", "teams_webhook_url", "notify_teams"),
            ("splunk", "Splunk HEC", "splunk_hec_url", "notify_splunk")]


def _table(name):
    return bool(db.one("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (name,)))


def _last_eval(rule, last_scan):
    """(when, ok, detail) of the rule's last evaluation, from where its evaluator records it."""
    ev = rule["eval"]
    if ev == "scan":
        return (last_scan["finished_at"], True, f"Scan #{last_scan['id']}") if last_scan else (None, None, "")
    if ev.startswith("ops:") and _table("ops_state"):
        r = db.one("SELECT value FROM ops_state WHERE key=?", (ev[4:],))
        if not r:
            return None, None, ""
        try:
            v = json.loads(r["value"])
            if isinstance(v, dict):
                return v.get("at"), bool(v.get("ok")), str(v.get("detail") or "")[:300]
        except ValueError:
            pass
        return r["value"], True, ""
    if ev.startswith("job:") and _table("integration_runs"):
        r = db.one("SELECT at, ok, detail FROM integration_runs WHERE job=? ORDER BY id DESC LIMIT 1", (ev[4:],))
        if r:
            return r["at"], bool(r["ok"]), str(r["detail"] or "")[:300]
    return None, None, ""


def _channel_state(s):
    from . import notify
    return {k: notify.channel_state(s, k) for k, *_ in CHANNELS}


def _rule_row(rule, s, stats, last_scan, chan):
    enabled = s.get(rule["switch"], "0") == "1"
    st = stats.get(rule["key"]) or {}
    when, ok, detail = _last_eval(rule, last_scan)
    if rule["key"] in ("siem_splunk", "siem_webhook"):
        ready = all(str(s.get(k) or "").strip() for k in (("splunk_hec_url", "splunk_hec_token") if rule["key"] == "siem_splunk" else ("siem_webhook_url",)))
    elif rule["key"] == "auto_ticket":
        sysname = s.get("ticket_auto_system") or "jira"
        ready = s.get(f"{sysname}_enabled") == "1" and bool(str(s.get(f"{sysname}_url") or "").strip())
    elif rule["category"] == "Notification":
        ready = any(v == "ready" for v in chan.values())
    else:
        ready = True
    if not enabled:
        evaluation = ("off", "Off")
    elif not ready:
        evaluation = ("not_configured", "Not configured")
    elif ok is False:
        evaluation = ("failed", "Failed")
    elif st.get("open"):
        evaluation = ("alerting", "Alerting")
    elif when:
        evaluation = ("done", "Done")
    else:
        evaluation = ("never", "Not run yet")
    th = rule.get("threshold")
    sev = rule.get("severity") or "info"
    if rule["key"] == "new_vuln":
        sev = s.get("alert_min_vuln_severity") or "medium"
    actions = ["Events page"] + ([n for k, n, *_ in CHANNELS if chan.get(k) == "ready"] if rule["alerts"] or rule["category"] == "Notification" else [])
    if rule["key"] == "auto_ticket":
        actions = [(s.get("ticket_auto_system") or "jira").title()]
    elif rule["key"].startswith("siem_"):
        actions = ["Splunk HEC" if rule["key"] == "siem_splunk" else "SIEM webhook"]
    elif rule["key"] == "new_subdomain":
        actions = ["Events page", "Logbook"]
    return {
        "key": rule["key"], "name": rule["name"], "category": rule["category"], "description": rule["description"],
        "severity": sev, "enabled": enabled, "switch": rule["switch"], "tags": rule["tags"], "frequency": rule["frequency"],
        "threshold": ({"key": th[0], "label": th[1], "value": s.get(th[0], ""), "choices": th[2]} if th else None),
        "findings": st.get("n", 0), "open": st.get("open", 0), "first_triggered": st.get("first"), "last_triggered": st.get("last"),
        "evaluation": evaluation[0], "evaluation_label": evaluation[1], "last_evaluated": when, "last_detail": detail,
        "actions": actions, "ready": ready, "raises_alerts": bool(rule["alerts"]),
    }


def _rule_stats(days=30):
    since = db.iso(db.now() - timedelta(days=days))
    by_kind = {r["kind"]: r for r in db.rows("""SELECT kind, COUNT(*) n, SUM(status='open') open, MIN(at) first, MAX(at) last
                                                 FROM alerts WHERE at>=? GROUP BY kind""", (since,))}
    out = {}
    for rule in RULES:
        rows = [by_kind[k] for k in rule["alerts"] if k in by_kind]
        if rule["key"] == "new_subdomain":
            r = db.one("SELECT COUNT(*) n, MIN(at) first, MAX(at) last FROM changes WHERE kind='new-subdomain' AND at>=?", (since,)) or {}
            out[rule["key"]] = {"n": r.get("n") or 0, "open": 0, "first": r.get("first"), "last": r.get("last")}
            continue
        if rule["key"] == "auto_ticket" and _table("tickets"):
            r = db.one("SELECT COUNT(*) n, MIN(created_at) first, MAX(created_at) last FROM tickets WHERE auto=1 AND created_at>=?", (since,)) or {}
            out[rule["key"]] = {"n": r.get("n") or 0, "open": 0, "first": r.get("first"), "last": r.get("last")}
            continue
        out[rule["key"]] = {"n": sum(r["n"] for r in rows), "open": sum(r["open"] or 0 for r in rows),
                            "first": min([r["first"] for r in rows if r["first"]] or [None]), "last": max([r["last"] for r in rows if r["last"]] or [None])}
    return out


def _last_scan():
    return db.one("SELECT id, finished_at FROM scans WHERE finished_at IS NOT NULL AND LOWER(COALESCE(status,'')) IN ('ok','done','completed','partial') ORDER BY finished_at DESC LIMIT 1")


@router.get("/api/easm/ops/rules")
def rules(request: Request):
    """The console's alert rules and notification routing: severity, findings (last 30 days), on / off, last
    evaluation and tags. ?q= · ?severity= · ?evaluation= · ?tag= · ?alerting=1."""
    p = request.query_params
    s = db.get_settings()
    chan = _channel_state(s)
    stats, last = _rule_stats(), _last_scan()
    rows = [_rule_row(r, s, stats, last, chan) for r in RULES]
    allrows = rows
    if p.get("q"):
        q = str(p["q"]).lower()
        rows = [r for r in rows if q in r["name"].lower() or q in r["description"].lower() or any(q in t.lower() for t in r["tags"])]
    if p.get("severity"):
        rows = [r for r in rows if r["severity"] == p["severity"]]
    if p.get("evaluation"):
        rows = [r for r in rows if r["evaluation"] == p["evaluation"]]
    if p.get("tag"):
        rows = [r for r in rows if p["tag"] in r["tags"]]
    if p.get("alerting") == "1":
        rows = [r for r in rows if r["evaluation"] == "alerting"]
    return {"rows": rows, "total": len(allrows), "alerting": sum(r["evaluation"] == "alerting" for r in allrows),
            "tags": sorted({t for r in allrows for t in r["tags"]}), "channels": chan, "admin_note": "Switches save through PUT /api/easm/settings."}


@router.get("/api/easm/ops/rules/{key}")
def rule_detail(key: str, days: int = 14):
    """One rule: its details, alerts per day (?days 1-90), evaluation history and the latest alerts with delivery."""
    rule = RULE.get(key)
    if not rule:
        raise HTTPException(404, "No such rule")
    days = _int(days, 14, 1, 90)
    s = db.get_settings()
    chan = _channel_state(s)
    row = _rule_row(rule, s, _rule_stats(), _last_scan(), chan)
    since = db.iso(db.now() - timedelta(days=days))
    daily = {}
    kinds = list(rule["alerts"])
    if kinds:
        for r in db.rows(f"""SELECT SUBSTR(at,1,10) d, COUNT(*) n FROM alerts WHERE kind IN ({_marks(len(kinds))}) AND at>=? GROUP BY 1""", kinds + [since]):
            daily[r["d"]] = r["n"]
    elif rule["changes"]:
        for r in db.rows(f"""SELECT SUBSTR(at,1,10) d, COUNT(*) n FROM changes WHERE kind IN ({_marks(len(rule['changes']))}) AND at>=? GROUP BY 1""",
                         list(rule["changes"]) + [since]):
            daily[r["d"]] = r["n"]
    today = db.now().date()
    series = [{"day": (today - timedelta(days=i)).isoformat(), "n": daily.get((today - timedelta(days=i)).isoformat(), 0)} for i in range(days - 1, -1, -1)]
    evals = []
    if rule["eval"] == "scan":
        scans = db.rows("""SELECT s.id, s.status, s.started_at, s.finished_at, s.scope, t.label seed FROM scans s LEFT JOIN targets t ON t.id=s.target_id
                           WHERE s.finished_at IS NOT NULL ORDER BY s.finished_at DESC LIMIT 20""")
        ids = [x["id"] for x in scans]
        matched, alerted = {}, {}
        if ids and rule["changes"]:
            ck = list(rule["changes"])
            for r in db.rows(f"""SELECT c.scan_id sid, COUNT(*) n, COUNT(a.id) a FROM changes c LEFT JOIN alerts a ON a.change_id=c.id
                                 WHERE c.scan_id IN ({_marks(len(ids))}) AND c.kind IN ({_marks(len(ck))}) GROUP BY c.scan_id""", ids + ck):
                matched[r["sid"]], alerted[r["sid"]] = r["n"], r["a"]
        for x in scans:
            ok = str(x["status"] or "").lower() in _DONE
            evals.append({"at": x["finished_at"], "ok": ok, "scan_id": x["id"], "scope": x["seed"] or x["scope"],
                          "matched": matched.get(x["id"], 0), "alerted": alerted.get(x["id"], 0),
                          "detail": ("Evaluated on the final results" if ok else f"Not evaluated: the scan ended as {x['status']}"),
                          "duration_s": _secs(x["started_at"], x["finished_at"])})
    elif rule["eval"].startswith("job:") and _table("integration_runs"):
        for r in db.rows("SELECT at, ok, detail FROM integration_runs WHERE job=? ORDER BY id DESC LIMIT 20", (rule["eval"][4:],)):
            evals.append({"at": r["at"], "ok": bool(r["ok"]), "detail": str(r["detail"] or "")[:300]})
    else:
        when, ok, detail = _last_eval(rule, None)
        if when:
            evals.append({"at": when, "ok": ok is not False, "detail": detail or "Evaluated"})
    recent = []
    if kinds:
        recent = db.rows(f"""SELECT id, at, kind, severity, ip, port, title, status FROM alerts WHERE kind IN ({_marks(len(kinds))})
                             ORDER BY at DESC, id DESC LIMIT 20""", kinds)
        if recent:
            ids = [r["id"] for r in recent]
            dl = {}
            for d in db.rows(f"SELECT alert_id, channel, status, detail FROM alert_delivery WHERE alert_id IN ({_marks(len(ids))})", ids):
                dl.setdefault(d["alert_id"], []).append(d)
            for r in recent:
                r["delivery"] = dl.get(r["id"], [])
    th = row["threshold"]
    steps = [{"title": "Input", "detail": {"scan": "Changes the scan committed on its final apply", "ops:last_hourly": "Certificates on open ports",
                                            "ops:last_digest_result": "Changes in the digest window"}.get(rule["eval"], "New and changed findings")},
             {"title": "Condition", "detail": (f"{th['label']}: {th['value']}" if th else "Any match") + ("" if row["enabled"] else " · the rule is switched off")},
             {"title": "Actions", "detail": ", ".join(row["actions"]) or "None"}]
    return {**row, "daily": series, "evaluations": evals, "recent": recent, "steps": steps}


@router.get("/api/easm/ops/channels")
def channels():
    """Where notifications go: each channel's state (ready / off / not configured — never its URL or token), its
    switch, the last delivery and the last 30 days' sent / failed counts; ticketing and SIEM destinations; and which
    rules reach which channel."""
    s = db.get_settings()
    chan = _channel_state(s)
    since = db.iso(db.now() - timedelta(days=30))
    counts = {r["channel"]: r for r in db.rows("""SELECT channel, SUM(status='sent') sent, SUM(status='failed') failed
                                                   FROM alert_delivery WHERE updated_at>=? GROUP BY channel""", (since,))}
    out = []
    for k, name, _key, switch in CHANNELS:
        last = db.one("SELECT status, detail, updated_at FROM alert_delivery WHERE channel=? ORDER BY updated_at DESC LIMIT 1", (k,))
        c = counts.get(k) or {}
        out.append({"key": k, "name": name, "state": chan[k], "switch": switch, "switch_on": (s.get(switch, "1") == "1") if switch else None,
                    "last": last, "sent": c.get("sent") or 0, "failed": c.get("failed") or 0, "testable": True})
    other = [{"key": "jira", "name": "Jira", "kind": "Ticketing", "state": "ready" if s.get("jira_enabled") == "1" and s.get("jira_url") else ("off" if s.get("jira_url") else "not_configured"), "switch": "jira_enabled"},
             {"key": "servicenow", "name": "ServiceNow", "kind": "Ticketing", "state": "ready" if s.get("servicenow_enabled") == "1" and s.get("servicenow_url") else ("off" if s.get("servicenow_url") else "not_configured"), "switch": "servicenow_enabled"},
             {"key": "siem_splunk", "name": "Splunk (SIEM push)", "kind": "SIEM", "state": "ready" if s.get("siem_splunk_enabled") == "1" and s.get("splunk_hec_url") else ("off" if s.get("splunk_hec_url") else "not_configured"), "switch": "siem_splunk_enabled"},
             {"key": "siem_webhook", "name": "SIEM webhook", "kind": "SIEM", "state": "ready" if s.get("siem_webhook_enabled") == "1" and s.get("siem_webhook_url") else ("off" if s.get("siem_webhook_url") else "not_configured"), "switch": "siem_webhook_enabled"}]
    groups = [("Deviation alerts", ["new_port", "new_vuln", "host_down", "new_subdomain"]), ("Threshold alerts", ["cert_expiring"]), ("Reports", ["digest"])]
    matrix = []
    for g, keys in groups:
        items = []
        for k in keys:
            r = RULE[k]
            on = s.get(r["switch"], "0") == "1"
            cells = {"app": "on" if on else "rule_off"}
            for ck, *_ in CHANNELS:
                if not r["alerts"] and k != "digest":
                    cells[ck] = "none"
                elif not on:
                    cells[ck] = "rule_off"
                else:
                    cells[ck] = "on" if chan[ck] == "ready" else chan[ck]
            items.append({"key": k, "name": r["name"], "switch": r["switch"], "enabled": on, "cells": cells})
        matrix.append({"group": g, "rows": items})
    return {"channels": out, "destinations": other, "matrix": matrix,
            "columns": [{"key": "app", "name": "In app"}] + [{"key": k, "name": n.split(" (")[0]} for k, n, *_ in CHANNELS]}


# ================================================================== domain security (from stored DNS records only)
DS_CHECKS = [("SPF", "SPF"), ("DMARC", "DMARC"), ("MX", "MX"), ("CAA", "CAA"), ("DNSSEC", "DNSSEC")]
_SEV_RANK = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1, "": 0, None: 0}
_STATUS_RANK = {"fail": 3, "warn": 2, "unknown": 1, "pass": 0}


def _unq(v):
    s = str(v or "").strip()
    if len(s) >= 2 and s[0] == s[-1] == '"':
        s = s[1:-1]
    return s.replace('" "', "")


def _det(check, status, severity, title, description, recommendation=""):
    return {"check": check, "status": status, "severity": severity if status in ("fail", "warn") else ("info" if status == "unknown" else ""),
            "title": title, "description": description, "recommendation": recommendation}


def spf_check(txt, mx, has_records):
    """Evaluate the SPF TXT record(s) of one name. Returns (detection, the SPF values)."""
    spf = [_unq(t) for t in txt if _unq(t).lower().startswith("v=spf1")]
    if not has_records:
        return _det("SPF", "unknown", "", "No DNS records recorded", "The scan recorded no DNS records for this name, so SPF could not be judged."), []
    if not spf:
        if mx:
            return _det("SPF", "fail", "high", "No SPF record", "The domain receives mail (it has MX records) but publishes no SPF record, so "
                        "receivers cannot tell which servers may send mail for it.", "Publish a TXT record such as v=spf1 mx include:<your mail provider> -all."), []
        return _det("SPF", "warn", "medium", "No SPF record", "The name publishes no SPF record. A name that sends no mail should say so, or "
                    "anyone can send mail that appears to come from it.", "Publish v=spf1 -all for names that never send mail."), []
    if len(spf) > 1:
        return _det("SPF", "fail", "high", "Multiple SPF records", "More than one v=spf1 record is published; receivers treat this as a "
                    "permanent error and ignore SPF entirely (RFC 7208 section 4.5).", "Merge them into one record."), spf
    rec = spf[0]
    toks = rec.split()[1:]
    lookups = sum(1 for t in toks if re.match(r"^[+?~-]?(include:|a\b|a:|a/|mx\b|mx:|mx/|ptr|exists:)", t, re.I) or t.lower().startswith("redirect="))
    alls = [t for t in toks if re.fullmatch(r"[+?~-]?all", t, re.I)]
    if alls and alls[-1].lstrip("+").lower() == "all" and not alls[-1].startswith(("?", "~", "-")):
        return _det("SPF", "fail", "high", "SPF allows any sender (+all)", "The record ends in +all, which authorises every server on the "
                    "internet to send mail as this domain.", "End the record in -all (or ~all while testing)."), spf
    if lookups > 10:
        return _det("SPF", "warn", "medium", "Too many DNS lookups in SPF", f"The record needs {lookups} DNS lookups; more than 10 is a "
                    "permanent error and receivers ignore SPF.", "Flatten includes or drop unused mechanisms."), spf
    if not alls and not any(t.lower().startswith("redirect=") for t in toks):
        return _det("SPF", "warn", "medium", "SPF has no all mechanism", "Without an all mechanism the record ends neutral: mail from "
                    "unlisted servers is neither accepted nor rejected by SPF.", "End the record in -all."), spf
    if alls and alls[-1].startswith("?"):
        return _det("SPF", "warn", "medium", "SPF is neutral (?all)", "?all tells receivers nothing about unlisted senders.", "End the record in -all."), spf
    if any(t.lower().lstrip("+?~-").startswith("ptr") for t in toks):
        return _det("SPF", "warn", "low", "SPF uses the deprecated ptr mechanism", "ptr is slow, unreliable and deprecated by RFC 7208.",
                    "Replace ptr with ip4 / ip6 / include mechanisms."), spf
    if alls and alls[-1].startswith("~"):
        return _det("SPF", "warn", "low", "SPF soft-fails unlisted senders (~all)", "~all asks receivers to accept but mark mail from "
                    "unlisted servers; with an enforcing DMARC policy this is usually fine.", "Move to -all once every sender is listed."), spf
    return _det("SPF", "pass", "", "SPF rejects unlisted senders (-all)", "The record lists the allowed senders and fails everything else."), spf


def dmarc_check(values, has_dmarc_data, inherited_from=None):
    recs = [_unq(v) for v in values if _unq(v).lower().startswith("v=dmarc1")]
    if not values and not has_dmarc_data:
        return _det("DMARC", "unknown", "", "DMARC not recorded", "The scan does not record _dmarc names yet, so DMARC could not be judged."), []
    if not recs:
        return _det("DMARC", "fail", "high", "No DMARC record", "No v=DMARC1 record is published at _dmarc of this domain, so receivers have "
                    "no instruction for mail that fails SPF and DKIM.", "Publish v=DMARC1; p=none; rua=mailto:<reports address> and tighten to quarantine / reject."), [_unq(v) for v in values]
    tags = {}
    for part in recs[0].split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            tags[k.strip().lower()] = v.strip()
    p = tags.get("p", "").lower()
    via = f" (inherited from {inherited_from})" if inherited_from else ""
    if p not in ("none", "quarantine", "reject"):
        return _det("DMARC", "fail", "high", "DMARC record without a valid policy", f"The record has no valid p= tag{via}.", "Set p=quarantine or p=reject."), recs
    if p == "none":
        return _det("DMARC", "warn", "medium", "DMARC policy is monitoring only (p=none)", f"Receivers report but still deliver spoofed mail{via}.",
                    "Move to p=quarantine, then p=reject, once the reports show every sender passes."), recs
    try:
        pct = int(tags.get("pct", "100"))
    except ValueError:
        pct = 100
    if pct < 100:
        return _det("DMARC", "warn", "low", f"DMARC applies to {pct}% of mail", f"pct={pct} leaves the rest of the failing mail unenforced{via}.", "Raise pct to 100."), recs
    if not tags.get("rua"):
        return _det("DMARC", "warn", "low", "DMARC sends no aggregate reports", f"Without rua= nobody sees who sends mail as this domain{via}.",
                    "Add rua=mailto:<reports address>."), recs
    return _det("DMARC", "pass", "", f"DMARC enforces p={p}", f"Mail that fails SPF and DKIM alignment is {'rejected' if p == 'reject' else 'quarantined'}{via}."), recs


def mx_check(mx, has_records, apex):
    if not has_records:
        return _det("MX", "unknown", "", "No DNS records recorded", "The scan recorded no DNS records for this name."), []
    vals = [str(v).strip() for v in mx]
    if any(re.fullmatch(r"0\s+\.?", v) for v in vals):
        return _det("MX", "pass", "", "Null MX: the domain accepts no mail", "A null MX (RFC 7505) tells senders not to try."), vals
    if not vals:
        if apex:
            return _det("MX", "warn", "low", "No MX and no null MX", "Senders fall back to the A record and may try to deliver mail here.",
                        "Publish a null MX (0 .) if the domain receives no mail."), []
        return _det("MX", "pass", "", "No MX record", "The name receives no mail."), []
    hosts = [v.split()[-1].rstrip(".") for v in vals]
    if any(re.fullmatch(r"[0-9.]+|[0-9a-f:]+", h, re.I) for h in hosts):
        return _det("MX", "fail", "high", "MX points at an IP address", "MX targets must be host names (RFC 5321); many senders will not deliver.",
                    "Point the MX record at a host name."), vals
    if any(h.lower() in ("localhost", "") for h in hosts):
        return _det("MX", "fail", "medium", "MX points at localhost", "Mail for this name cannot be delivered.", "Fix or remove the MX record."), vals
    if len(hosts) == 1:
        return _det("MX", "warn", "low", "A single mail server", "Only one MX is published; mail queues elsewhere while it is down.", "Add a second MX if mail matters here."), vals
    return _det("MX", "pass", "", f"{len(hosts)} mail servers", "Mail is accepted by more than one server."), vals


def caa_check(caa, collected):
    if not collected:
        return _det("CAA", "unknown", "", "CAA not recorded", "The scan does not record CAA records yet, so certificate-issuance limits could not be judged."), []
    vals = [str(v) for v in caa]
    if not vals:
        return _det("CAA", "warn", "low", "No CAA record", "Any certificate authority may issue certificates for this domain.",
                    'Publish CAA records naming the authorities you use, e.g. 0 issue "letsencrypt.org".'), []
    cas = [re.sub(r'^\d+\s+issue(wild)?\s+', "", v).strip('"') for v in vals if re.search(r"\sissue", v)]
    return _det("CAA", "pass", "", "CAA limits certificate issuance", f"Only {', '.join(cas) or 'the listed authorities'} may issue certificates."), vals


def dnssec_check(rows, collected):
    if not collected:
        return _det("DNSSEC", "unknown", "", "DNSSEC not recorded", "The scan does not record DS / DNSKEY records yet, so DNSSEC could not be judged."), []
    if not rows:
        return _det("DNSSEC", "warn", "medium", "DNSSEC not enabled", "No DS or DNSKEY record was recorded; answers for this zone can be forged on the path.",
                    "Sign the zone and publish the DS record at the registrar."), []
    return _det("DNSSEC", "pass", "", "DNSSEC is enabled", "The zone publishes DS / DNSKEY records."), [f"{r['type']} {r['value']}" for r in rows]


def domain_security_rows():
    """One detection per (name, check) for every domain seed and its sub-domains that publish mail records."""
    seeds = [t for t in db.rows("SELECT id, label, value, kind FROM targets") if _is_domain(str(t["value"] or "").strip().lower())]
    if not seeds:
        return [], set()
    by_host = {}
    for r in db.rows("SELECT host, type, value, first_seen, last_seen FROM dns_records"):
        by_host.setdefault(str(r["host"] or "").lower().rstrip("."), []).append(r)
    types = {r["type"] for rs in by_host.values() for r in rs}
    has_dmarc = any(h.startswith("_dmarc.") for h in by_host)
    subs = {}
    for r in db.rows("SELECT DISTINCT LOWER(host) h FROM subdomains"):
        subs[r["h"]] = True
    out = []
    for seed in seeds:
        apex = str(seed["value"]).strip().lower().rstrip(".")
        names = {apex} | {h for h in list(by_host) + list(subs) if h.endswith("." + apex) and not h.split(".")[0].startswith("_")}
        for name in sorted(names, key=lambda n: (n != apex, n)):
            recs = by_host.get(name, [])
            txt = [r["value"] for r in recs if r["type"] == "TXT"]
            mx = [r["value"] for r in recs if r["type"] == "MX"]
            is_apex = name == apex
            mailish = bool(mx) or any(_unq(t).lower().startswith("v=spf1") for t in txt)
            if not is_apex and not mailish:
                continue
            dm_host = f"_dmarc.{name}"
            dm = by_host.get(dm_host, [])
            inherited = None
            if not dm and not is_apex and by_host.get(f"_dmarc.{apex}"):
                dm, inherited, dm_host = by_host[f"_dmarc.{apex}"], apex, f"_dmarc.{apex}"
            checks = [(spf_check(txt, mx, bool(recs)), name, [r for r in recs if r["type"] == "TXT"]),
                      (dmarc_check([r["value"] for r in dm], has_dmarc, inherited), dm_host, dm),
                      (mx_check(mx, bool(recs), is_apex), name, [r for r in recs if r["type"] == "MX"])]
            if is_apex:
                caa = [r for r in recs if r["type"] == "CAA"]
                sec = [r for r in recs if r["type"] in ("DS", "DNSKEY")]
                checks += [(caa_check([r["value"] for r in caa], "CAA" in types), name, caa),
                           (dnssec_check(sec, bool({"DS", "DNSKEY"} & types)), name, sec)]
            for (det, values), ident, ev in checks:
                firsts = [r["first_seen"] for r in ev if r.get("first_seen")] or [r["first_seen"] for r in recs if r.get("first_seen")]
                lasts = [r["last_seen"] for r in ev if r.get("last_seen")] or [r["last_seen"] for r in recs if r.get("last_seen")]
                out.append({**det, "id": f"{det['check']}:{name}", "domain": apex, "seed_id": seed["id"], "seed": seed["label"] or apex,
                            "name": name, "identifier": ident, "apex": is_apex, "result": values,
                            "evidence": [{"host": r["host"], "type": r["type"], "value": r["value"], "first_seen": r["first_seen"],
                                          "last_seen": r["last_seen"]} for r in ev],
                            "first_seen": min(firsts) if firsts else None, "last_seen": max(lasts) if lasts else None})
    return out, types


@router.get("/api/easm/ops/domain-security")
def domain_security(request: Request):
    """SPF / DMARC / MX / CAA / DNSSEC detections for domain seeds and their mail-sending sub-domains, judged only from
    the DNS records the scans stored (no lookups here). ?q= · ?check= · ?status=fail|warn|pass|unknown|findings ·
    ?severity= · ?domain= · ?limit (≤500) · ?offset. A check whose record type the scan does not record is "unknown"."""
    p = request.query_params
    rows, types = domain_security_rows()
    allrows = rows
    if p.get("domain"):
        d = str(p["domain"]).lower()
        rows = [r for r in rows if r["domain"] == d or r["name"] == d]
    summary_base = rows
    if p.get("q"):
        q = str(p["q"]).lower()
        rows = [r for r in rows if q in r["name"] or q in r["title"].lower() or q in r["identifier"]]
    if p.get("check"):
        rows = [r for r in rows if r["check"] == str(p["check"]).upper()]
    st = str(p.get("status") or "")
    if st == "findings":
        rows = [r for r in rows if r["status"] in ("fail", "warn")]
    elif st:
        rows = [r for r in rows if r["status"] == st]
    if p.get("severity"):
        rows = [r for r in rows if r["severity"] == p["severity"]]
    rows.sort(key=lambda r: (-_STATUS_RANK.get(r["status"], 0), -_SEV_RANK.get(r["severity"], 0), not r["apex"], r["domain"], r["name"], r["check"]))
    limit, offset = _int(p.get("limit"), 100, 1, 500), _int(p.get("offset"), 0, 0, 10**6)
    by_check = {k: {"pass": 0, "fail": 0, "warn": 0, "unknown": 0} for k, _ in DS_CHECKS}
    by_sev, by_status = {}, {"pass": 0, "fail": 0, "warn": 0, "unknown": 0}
    for r in summary_base:
        by_check[r["check"]][r["status"]] += 1
        by_status[r["status"]] += 1
        if r["status"] in ("fail", "warn"):
            by_sev[r["severity"]] = by_sev.get(r["severity"], 0) + 1
    return {"rows": rows[offset:offset + limit], "total": len(rows),
            "summary": {"findings": by_status["fail"] + by_status["warn"], "checks": len(summary_base), "by_check": by_check,
                        "by_status": by_status, "by_severity": by_sev,
                        "domains": sorted({r["domain"] for r in allrows}), "names": len({r["name"] for r in summary_base})},
            "collected_types": sorted(types)}

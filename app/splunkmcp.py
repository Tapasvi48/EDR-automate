"""Splunk MCP Server connector.

The console acts as an MCP client to the official **Splunk MCP Server** app (Splunkbase 7931), which runs *inside*
Splunk and exposes MCP over streamable HTTP at `…/services/mcp`. Unlike the Falcon MCP connector (which can run a
managed local process), there is nothing to start here: the server lives in the customer's Splunk, so this connector is
**external only** — a URL plus a Splunk **user bearer token** (Settings → Tokens, or a token minted by the app's
`/services/mcp_token`). Auth is `Authorization: Bearer <token>`.

Every tool the server offers is listed with its input schema, can be run from the Splunk MCP page, and each call is
recorded (who / what / when / result) in `splunk_mcp_runs`. Read-only by default: a tool that is not marked read-only
needs "Allow write tools" on plus an explicit confirmation. The token never reaches the browser."""
import asyncio
import json
import threading
import time
from collections import deque

from fastapi import APIRouter, Body, HTTPException, Request

from . import config, db

router = APIRouter()
SETTING_KEYS = ("splunk_mcp_mode", "splunk_mcp_url", "splunk_mcp_token", "splunk_mcp_read_only", "splunk_mcp_verify_ssl")
STATE = {"url": None, "token": None, "cfg": None, "tools": None, "info": None, "error": None, "connected_at": None}
LOG = deque(maxlen=200)
# Splunk MCP tool names that change state (alert throttling, saved-search edits, etc.) — kept read-only unless allowed.
WRITE_WORDS = ("create", "update", "delete", "remove", "set_", "add_", "enable", "disable", "throttle", "suppress",
               "acknowledge", "assign", "edit_", "run_", "execute", "write_")


def _cfg():
    s = db.get_settings()
    return {"mode": s.get("splunk_mcp_mode") or "off", "url": (s.get("splunk_mcp_url") or "").strip(),
            "token": s.get("splunk_mcp_token") or "", "read_only": (s.get("splunk_mcp_read_only") or "1") != "0",
            "verify_ssl": (s.get("splunk_mcp_verify_ssl") or "1") != "0",
            "fetch_alerts": (s.get("splunk_mcp_fetch_alerts") or "1") != "0",
            "fetch_telemetry": (s.get("splunk_mcp_fetch_telemetry") or "1") != "0",
            "window_hours": int(s.get("splunk_mcp_window_hours") or 24),
            "alert_index": (s.get("splunk_mcp_alert_index") or "notable").strip(),
            "search_tool": (s.get("splunk_mcp_search_tool") or "").strip(),
            "last_alert_sync": s.get("splunk_mcp_last_alert_sync") or ""}


def _mcp_url(raw):
    """Accept either the Splunk base (https://sh:8089) or the full MCP endpoint; normalise to …/services/mcp."""
    u = (raw or "").strip().rstrip("/")
    if not u:
        return ""
    if u.endswith("/services/mcp") or u.endswith("/mcp"):
        return u
    return u + "/services/mcp"


# ------------------------------------------------------------------ MCP client (one long-lived session on a bg loop)
class _Conn:
    """One long-lived MCP session on a background event loop, reconnecting on failure. Mirrors the Falcon MCP client."""

    def __init__(self):
        self.loop = asyncio.new_event_loop()
        threading.Thread(target=self.loop.run_forever, daemon=True, name="splunk-mcp-client").start()
        self.session, self.closing, self.target = None, None, None

    async def _holder(self, url, token, verify, ready):
        import ssl
        from mcp import ClientSession
        from mcp.client.streamable_http import streamablehttp_client
        self.closing = asyncio.Event()
        headers = {"Authorization": f"Bearer {token}"} if token else {}
        # httpx inside the MCP client honours an SSL context passed via httpx_client_factory; disable verify when asked
        # (Splunk search heads use a self-signed cert on 8089 by default).
        kwargs = {}
        if not verify:
            import httpx
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            kwargs["httpx_client_factory"] = lambda headers=None, timeout=None, auth=None: httpx.AsyncClient(
                headers=headers, timeout=timeout, auth=auth, verify=ctx)
        try:
            async with streamablehttp_client(url, headers=headers, timeout=20, sse_read_timeout=900, **kwargs) as (r, w, _):
                async with ClientSession(r, w) as sess:
                    init = await sess.initialize()
                    STATE["info"] = {"name": init.serverInfo.name, "version": init.serverInfo.version}
                    self.session = sess
                    ready.set_result(True)
                    await self.closing.wait()
        except BaseException as e:  # noqa: BLE001
            if not ready.done():
                ready.set_exception(e if isinstance(e, Exception) else RuntimeError(str(e)))
        finally:
            self.session = None

    async def _open(self):
        if self.session is not None and self.target == (STATE["url"], STATE["token"]):
            return
        await self._close()
        self.target = (STATE["url"], STATE["token"])
        ready = self.loop.create_future()
        cfg = STATE["cfg"] or _cfg()
        self.loop.create_task(self._holder(STATE["url"], STATE["token"], cfg["verify_ssl"], ready))
        await asyncio.wait_for(ready, 25)

    async def _close(self):
        if self.closing is not None:
            self.closing.set()
        self.session, self.target = None, None

    async def _do(self, fn):
        await self._open()
        try:
            return await fn(self.session)
        except Exception:  # noqa: BLE001 — reconnect once
            await self._close()
            await self._open()
            return await fn(self.session)

    def run(self, fn, timeout):
        return asyncio.run_coroutine_threadsafe(self._do(fn), self.loop).result(timeout)

    def close(self):
        if self.session is not None or self.closing is not None:
            asyncio.run_coroutine_threadsafe(self._close(), self.loop)


_conn = None


def _run(fn, timeout=180):
    global _conn
    if _conn is None:
        _conn = _Conn()
    return _conn.run(fn, timeout)


def _tool(t):
    ann = getattr(t, "annotations", None)
    read_only = bool(ann.readOnlyHint) if ann and ann.readOnlyHint is not None else not any(w in t.name for w in WRITE_WORDS)
    return {"name": t.name, "title": t.name.replace("splunk_", "").replace("_", " ").strip().capitalize(),
            "description": t.description or "", "summary": (t.description or "").strip().split("\n")[0][:200],
            "schema": t.inputSchema or {}, "read_only": read_only,
            "destructive": bool(ann.destructiveHint) if ann and ann.destructiveHint is not None else not read_only}


async def _list_tools(s):
    STATE["tools"] = [_tool(t) for t in (await s.list_tools()).tools]
    return STATE["tools"]


def connect():
    """Open (or refresh) the session using the saved URL + token. No-op server to start — it lives in Splunk."""
    cfg = _cfg()
    if cfg["mode"] == "off":
        raise HTTPException(400, "The Splunk MCP connector is switched off — set it to 'external' and save the URL + token first")
    if not cfg["url"]:
        raise HTTPException(400, "Enter the Splunk MCP Server URL (e.g. https://splunk-sh.example.com:8089)")
    if not cfg["token"]:
        raise HTTPException(400, "Enter a Splunk user bearer token (Settings → Tokens, or the app's /services/mcp_token)")
    STATE.update(url=_mcp_url(cfg["url"]), token=cfg["token"], cfg=cfg, error=None)
    try:
        _run(_list_tools)
        STATE["connected_at"] = db.now_iso()
    except Exception as e:  # noqa: BLE001
        STATE["error"] = str(e)[:500]
        raise HTTPException(502, f"Could not reach the Splunk MCP Server: {str(e)[:300]}")
    # One-time alert pull at connect, then the scheduler keeps it fresh every 24h.
    if cfg["fetch_alerts"]:
        try:
            collect_alerts(user="connect")
        except Exception as e:  # noqa: BLE001
            LOG.append(f"initial collect_alerts failed: {str(e)[:200]}")
    start_scheduler()
    return status()


def _ensure():
    if STATE["tools"] is None or STATE["error"]:
        connect()


def tools(refresh=False):
    _ensure()
    if refresh or not STATE["tools"]:
        _run(_list_tools)
    return STATE["tools"]


def call(tool, arguments, user="", confirm=False):
    """Run one tool; refused for write tools unless allowed + confirmed. Recorded in splunk_mcp_runs."""
    meta = next((t for t in tools() if t["name"] == tool), None)
    if not meta:
        raise HTTPException(404, f"{tool} is not offered by the Splunk MCP Server")
    cfg = _cfg()
    if not meta["read_only"]:
        if cfg["read_only"]:
            raise HTTPException(403, f"{tool} can change Splunk, and this connector is in read-only mode")
        if not confirm:
            raise HTTPException(409, f"{tool} changes Splunk: confirm to run it")
    args = {k: v for k, v in (arguments or {}).items() if v not in (None, "", [])}
    t0 = time.time()
    ok, text, err = True, "", None
    try:
        res = _run(lambda s: s.call_tool(tool, args))
        text = "".join(getattr(c, "text", "") or "" for c in res.content)
        if res.isError:
            ok, err = False, text[:2000]
    except Exception as e:  # noqa: BLE001
        ok, err = False, str(e)[:2000]
    secs = round(time.time() - t0, 2)
    try:
        parsed = json.loads(text) if text else None
    except ValueError:
        parsed = None
    with db.get_conn() as c:
        rid = c.execute("""INSERT INTO splunk_mcp_runs(at, tool, args, ok, error, seconds, result, size, user, read_only)
                           VALUES (?,?,?,?,?,?,?,?,?,?)""", (db.now_iso(), tool, json.dumps(args), 1 if ok else 0, err, secs,
                                                             text[:400_000], len(text), user, 1 if meta["read_only"] else 0)).lastrowid
    return {"id": rid, "ok": ok, "error": err, "seconds": secs, "text": text if parsed is None else None, "data": parsed,
            "size": len(text), "tool": tool, "args": args}


def status():
    cfg = STATE["cfg"] or _cfg()
    live = _cfg()
    n = None
    if STATE["tools"] is not None:
        n = {"tools": len(STATE["tools"]), "write": sum(1 for t in STATE["tools"] if not t["read_only"])}
    return {"mode": cfg["mode"], "connected": STATE["tools"] is not None and not STATE["error"],
            "url": live["url"], "token_set": bool(live["token"]), "read_only": cfg["read_only"], "verify_ssl": cfg["verify_ssl"],
            "fetch_alerts": live["fetch_alerts"], "fetch_telemetry": live["fetch_telemetry"], "window_hours": live["window_hours"],
            "alert_index": live["alert_index"], "search_tool": _search_tool_name(), "last_alert_sync": live["last_alert_sync"],
            "connected_at": STATE["connected_at"], "error": STATE["error"], "counts": n, "server": STATE["info"], "log": list(LOG)[-60:]}


# ------------------------------------------------------------------ Splunk searches over MCP (the data we fetch)
# Every search below runs through the MCP search tool, so it is recorded in splunk_mcp_runs (the audit log) via call().
SEARCH_HINTS = ("run_oneshot", "oneshot", "run_splunk_search", "run_search", "search_splunk", "splunk_search", "search")


def _search_tool_name():
    """The MCP tool used to run SPL: an explicit override, else auto-detect by name from the server's tools."""
    override = _cfg()["search_tool"]
    names = [t["name"] for t in (STATE["tools"] or [])]
    if override and override in names:
        return override
    for hint in SEARCH_HINTS:
        for nm in names:
            if hint in nm.lower():
                return nm
    return None


def _search_arg_names(tool_name):
    """Map our (query, earliest, latest) to the selected tool's actual parameter names from its JSON schema."""
    meta = next((t for t in (STATE["tools"] or []) if t["name"] == tool_name), None)
    props = list(((meta or {}).get("schema") or {}).get("properties", {}).keys())
    q = next((p for p in ("query", "search", "spl", "search_query", "search_string") if p in props), "query")
    early = next((p for p in ("earliest_time", "earliest", "from", "time_from") if p in props), "earliest_time")
    late = next((p for p in ("latest_time", "latest", "to", "time_to") if p in props), "latest_time")
    return q, early, late


def run_search(spl, earliest="-24h", latest="now", user="system"):
    """Run one SPL search via the MCP search tool and return parsed rows. Recorded in the audit log."""
    tool = _search_tool_name()
    if not tool:
        raise HTTPException(400, "No search tool found on the Splunk MCP server (set an override in settings)")
    q, early, late = _search_arg_names(tool)
    res = call(tool, {q: spl, early: earliest, late: latest}, user=user)
    if not res["ok"]:
        raise HTTPException(502, f"Splunk search failed: {res.get('error') or 'unknown error'}")
    data = res.get("data")
    if isinstance(data, dict):
        for k in ("results", "rows", "data", "events"):
            if isinstance(data.get(k), list):
                return data[k]
        return [data]
    if isinstance(data, list):
        return data
    return []


def _win(cfg):
    return f"-{cfg['window_hours']}h"


def collect_alerts(user="scheduler"):
    """Pull ES notable events over the last window (1 day) and upsert into splunk_notables (the alert store)."""
    cfg = _cfg()
    if cfg["mode"] == "off" or not cfg["fetch_alerts"]:
        return {"ok": False, "detail": "Alert fetch is off"}
    idx = cfg["alert_index"] or "notable"
    spl = (f'search index={idx} earliest={_win(cfg)} latest=now '
           '| eval event_id=coalesce(event_id,event_hash,_cd) '
           '| table _time, event_id, rule_name, urgency, security_domain, src, dest, dvc, host, status_label')
    rows = run_search(spl, earliest=_win(cfg), latest="now", user=user)
    n = _store_notables(rows)
    db.set_settings({"splunk_mcp_last_alert_sync": db.now_iso()})
    LOG.append(f"collect_alerts: {len(rows)} rows, {n} stored")
    return {"ok": True, "fetched": len(rows), "stored": n, "at": db.now_iso()}


def _store_notables(rows):
    """Upsert rows from the alert search into splunk_notables by event_id (works alongside the direct-REST sync)."""
    stored = 0
    with db.get_conn() as c:
        c.execute("""CREATE TABLE IF NOT EXISTS splunk_notables (event_id TEXT PRIMARY KEY, created_at TEXT, rule TEXT, urgency TEXT,
                     domain TEXT, src TEXT, dest TEXT, user TEXT, host TEXT, status TEXT, owner TEXT, asset_ip TEXT, fetched_at TEXT)""")
        for r in rows:
            eid = str(r.get("event_id") or r.get("_cd") or r.get("event_hash") or "").strip()
            if not eid:
                continue
            c.execute("""INSERT INTO splunk_notables(event_id, created_at, rule, urgency, domain, src, dest, user, host, status, owner, asset_ip, fetched_at)
                         VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)
                         ON CONFLICT(event_id) DO UPDATE SET created_at=excluded.created_at, urgency=excluded.urgency,
                           status=excluded.status, fetched_at=excluded.fetched_at""",
                      (eid, r.get("_time") or r.get("created_at") or "", r.get("rule_name") or r.get("rule") or "",
                       r.get("urgency") or "", r.get("security_domain") or r.get("domain") or "", r.get("src") or "",
                       r.get("dest") or "", r.get("user") or "", r.get("host") or r.get("dvc") or "",
                       r.get("status_label") or r.get("status") or "", r.get("owner") or "", r.get("src") or "", db.now_iso()))
            stored += 1
    return stored


def host_telemetry(names, ips, user="asset360"):
    """On-demand: does this host send logs to Splunk in the last window? Returns yes/no + last event time."""
    cfg = _cfg()
    if cfg["mode"] == "off" or not cfg["fetch_telemetry"]:
        return {"enabled": False}
    terms = [t for t in (list(names) + list(ips)) if t]
    if not terms:
        return {"enabled": True, "logging": False, "note": "no host identifiers"}
    hosts = " OR ".join(f'host="{t}"' for t in terms)
    spl = f"| tstats latest(_time) as last_seen count where index=* ({hosts}) earliest={_win(cfg)} by host"
    rows = run_search(spl, earliest=_win(cfg), latest="now", user=user)
    count = sum(int(float(r.get("count") or 0)) for r in rows)
    last = max((r.get("last_seen") or "" for r in rows), default="")
    return {"enabled": True, "logging": count > 0, "events": count, "last_seen": last, "sources": len(rows), "window_hours": cfg["window_hours"]}


# ------------------------------------------------------------------ 24h scheduler (delta alert fetch)
_sched = {"thread": None, "stop": None}


def _scheduler_loop(stop_event):
    while not stop_event.is_set():
        cfg = _cfg()
        if cfg["mode"] == "external" and cfg["fetch_alerts"]:
            try:
                collect_alerts(user="scheduler")
            except Exception as e:  # noqa: BLE001
                LOG.append(f"scheduled collect_alerts failed: {str(e)[:200]}")
        stop_event.wait(max(3600, cfg["window_hours"] * 3600))  # every 24h (one window)


def start_scheduler():
    import threading as _t
    if _sched["thread"] and _sched["thread"].is_alive():
        return
    _sched["stop"] = _t.Event()
    _sched["thread"] = _t.Thread(target=_scheduler_loop, args=(_sched["stop"],), daemon=True, name="splunk-mcp-scheduler")
    _sched["thread"].start()


# ------------------------------------------------------------------ routes
@router.get("/api/splunk-mcp/status")
def smcp_status():
    return status()


@router.post("/api/splunk-mcp/connect")
def smcp_connect():
    return connect()


@router.put("/api/splunk-mcp/config")
def smcp_config(data: dict = Body(...)):
    """{mode: external | off, url, token, read_only: bool, verify_ssl: bool}."""
    vals = {}
    if "mode" in data:
        if data["mode"] not in ("external", "off"):
            raise HTTPException(400, "mode must be external or off")
        vals["splunk_mcp_mode"] = data["mode"]
    if "url" in data:
        vals["splunk_mcp_url"] = str(data["url"] or "").strip()
    if data.get("token"):
        vals["splunk_mcp_token"] = str(data["token"]).strip()
    if "read_only" in data:
        vals["splunk_mcp_read_only"] = "1" if data["read_only"] else "0"
    if "verify_ssl" in data:
        vals["splunk_mcp_verify_ssl"] = "1" if data["verify_ssl"] else "0"
    if "fetch_alerts" in data:
        vals["splunk_mcp_fetch_alerts"] = "1" if data["fetch_alerts"] else "0"
    if "fetch_telemetry" in data:
        vals["splunk_mcp_fetch_telemetry"] = "1" if data["fetch_telemetry"] else "0"
    if data.get("alert_index"):
        vals["splunk_mcp_alert_index"] = str(data["alert_index"]).strip()
    if "search_tool" in data:
        vals["splunk_mcp_search_tool"] = str(data["search_tool"] or "").strip()
    db.set_settings(vals)
    # drop the current session so the next call reconnects with the new settings
    STATE.update(tools=None, error=None, info=None, connected_at=None)
    if _conn is not None:
        _conn.close()
    return status()


@router.post("/api/splunk-mcp/test")
def smcp_test():
    try:
        connect()
        return {"ok": True, "detail": f"Connected — {STATE['counts']['tools'] if (STATE.get('counts')) else len(STATE['tools'] or [])} tools available"
                if STATE["tools"] is not None else "Connected"}
    except HTTPException as e:
        return {"ok": False, "detail": e.detail}


@router.get("/api/splunk-mcp/tools")
def smcp_tools(refresh: int = 0):
    return {"rows": tools(bool(refresh)), **status()}


@router.post("/api/splunk-mcp/call")
def smcp_call(request: Request, data: dict = Body(...)):
    user = request.headers.get("x-user") or ""
    return call(str(data.get("tool") or ""), data.get("arguments") or {}, user, bool(data.get("confirm")))


@router.post("/api/splunk-mcp/collect")
def smcp_collect(request: Request):
    """Manually trigger the 24h alert pull (same call the scheduler makes). Recorded in the audit log."""
    return collect_alerts(user=request.headers.get("x-user") or "manual")


@router.get("/api/splunk-mcp/telemetry")
def smcp_telemetry(names: str = "", ips: str = ""):
    """On-demand 'does this host log to Splunk?' check for Asset 360. Recorded in the audit log."""
    nm = [x for x in names.split(",") if x]
    ip = [x for x in ips.split(",") if x]
    try:
        return host_telemetry(nm, ip)
    except HTTPException as e:
        return {"enabled": True, "logging": None, "error": e.detail}


@router.get("/api/splunk-mcp/runs")
def smcp_runs(tool: str = "", limit: int = 100):
    w, p = ("WHERE tool=?", [tool]) if tool else ("", [])
    with db.get_conn() as c:
        rows = db.rows(c, f"SELECT id, at, tool, args, ok, error, seconds, size, user, read_only FROM splunk_mcp_runs {w} ORDER BY id DESC LIMIT ?",
                       p + [min(500, limit)])
    for r in rows:
        r["args"] = db.jloads(r["args"], {})
    return {"rows": rows}


@router.get("/api/splunk-mcp/runs/{run_id}")
def smcp_run(run_id: int):
    with db.get_conn() as c:
        r = db.one(c, "SELECT * FROM splunk_mcp_runs WHERE id=?", (run_id,))
    if not r:
        raise HTTPException(404, "Run not found")
    r["args"] = db.jloads(r["args"], {})
    try:
        r["data"], r["text"] = json.loads(r.pop("result") or "null"), None
    except ValueError:
        r["data"], r["text"] = None, r.pop("result", "")
    return r


def shutdown():
    if _conn is not None:
        _conn.close()

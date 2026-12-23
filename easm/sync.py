"""Run the whole console on a laptop and push every finished scan to the central console on the VM.

    EASM_SYNC_URL=https://easm-vm.corp.example   (the VM console, reached over the VPN)
    EASM_SYNC_NODE_ID=3                          (Scanners → Add scanner on the VM, e.g. "Tapasvi laptop")
    EASM_SYNC_TOKEN=...                          (that scanner's token, shown once)
    EASM_CENTRAL_CA=/certs/vm-ca.crt             (optional: the CA that signed the VM console's certificate)

With these set, the laptop console starts a background sync (server startup) that every EASM_SYNC_SECONDS (60) looks
for local scans that finished since sync was switched on and pushes each one, oldest first, to
POST /api/easm/nodes/<id>/push. The VM ingests it exactly like a remote scanner's result: its own baseline diff,
Events and alerts, and the usual rules on what may close a finding. It is not a database copy:

  * only the laptop's own finished scans go up — hosts, ports, findings, web, TLS, sub-domains, DNS, takeovers,
    e-mail identities, the passive RDAP / reputation intelligence, screenshots and page snapshots, command artifacts;
  * nothing on the VM is overwritten wholesale, and nothing travels back to the laptop;
  * each laptop scan is applied once (a retried push is answered as a duplicate), in order; the VM refuses a scan older
    than one it already applied for the same seed;
  * a scan that could not be pushed (VPN down, VM restarting) stays pending and is retried on the next round.

Command line:
    python -m easm.sync --check      connection and token test
    python -m easm.sync --status     what is pending / pushed / failed
    python -m easm.sync --once       push what is pending now and exit
    python -m easm.sync --all        also push scans that finished before sync was switched on (oldest first)
"""
from __future__ import annotations

import json
import os
import socket
import sys
import threading
import time

from . import db

INTERVAL = max(15, int(os.environ.get("EASM_SYNC_SECONDS") or 60))
SCHEMA = """CREATE TABLE IF NOT EXISTS sync_state (
  scan_id INTEGER PRIMARY KEY, status TEXT, attempts INTEGER DEFAULT 0, remote_scan_id INTEGER, message TEXT,
  updated_at TEXT);"""
_STATE = {"thread": None, "last": None, "last_error": ""}
_LOCK = threading.Lock()


def configured():
    return all(os.environ.get(k, "").strip() for k in ("EASM_SYNC_URL", "EASM_SYNC_NODE_ID", "EASM_SYNC_TOKEN"))


def _config():
    if not configured():
        raise SystemExit("Set EASM_SYNC_URL, EASM_SYNC_NODE_ID and EASM_SYNC_TOKEN (a scanner made on the VM console)")
    return (os.environ["EASM_SYNC_URL"].strip().rstrip("/"), int(os.environ["EASM_SYNC_NODE_ID"].strip()),
            os.environ["EASM_SYNC_TOKEN"].strip())


def _agent():
    # agent.py picks a throw-away database when EASM_DB_PATH is unset; here the console's own database is the source
    os.environ.setdefault("EASM_DB_PATH", db.DB_PATH)
    from . import agent
    return agent


def ensure():
    c = db.get_conn()
    c.executescript(SCHEMA)
    if not db.get_settings().get("sync_since"):
        # sync starts from now: scans that finished before it was switched on are pushed only with --all
        db.set_settings({"sync_since": db.iso()})
    c.commit()


def pending(include_old=False, limit=50):
    """Local scans that finished and still have to go up, oldest first. A scan this console ran for a remote console
    (trigger "remote") and a deep-only run are never pushed."""
    since = "" if include_old else (db.get_settings().get("sync_since") or "")
    return db.rows("""SELECT s.id, s.target_id, s.kind, s.status, s.started_at, s.finished_at, s.message, s.policy, s.asset_ips,
                             t.value, t.label, t.max_ips, COALESCE(st.attempts, 0) attempts
                      FROM scans s JOIN targets t ON t.id = s.target_id
                      LEFT JOIN sync_state st ON st.scan_id = s.id
                      WHERE s.status IN ('ok', 'cancelled') AND s.finished_at IS NOT NULL
                        AND COALESCE(s.trigger, '') NOT IN ('remote', 'engine-retry') AND s.kind IN ('full', 'fast', 'passive')
                        AND COALESCE(st.status, '') NOT IN ('pushed', 'refused')
                        AND COALESCE(s.finished_at, '') >= ?
                      ORDER BY s.id LIMIT ?""", (since, int(limit)))


def _settings_for(row):
    """The settings the scan ran with: today's settings narrowed by the policy it ran (if any)."""
    s = db.get_settings()
    if row.get("policy"):
        from . import policy as _policy
        s = _policy.effective_settings(s, _policy.get(row["policy"]))
    return s


def build(row):
    """The push body for one local scan: the same payload a remote scanner uploads, plus the seed and the scan id."""
    agent = _agent()
    sid, tid, mode = int(row["id"]), int(row["target_id"]), row.get("kind") or "full"
    payload = agent._collect(tid, sid)
    s = _settings_for(row)
    ran = agent._ran_engines(s, mode)
    phases = {"passive"} if mode == "passive" else ({"passive", "fast"} if mode == "fast" else {"passive", "fast", "active"})
    try:
        asset_ips = json.loads(row.get("asset_ips") or "[]")
    except ValueError:
        asset_ips = []
    payload.update({
        "asset_ips": asset_ips,
        "ran_engines": ran,
        "close_vulns": "active" in phases and "nmap" in ran,
        "close_ports": bool({"nmap", "masscan", "naabu"} & set(ran) and mode != "passive"),
        "udp_probed": bool(s.get("udp_enabled") == "1" and "nmap" in ran and "active" in phases),
    })
    meta = agent._meta()
    return {"source_scan_id": sid, "started_at": row.get("started_at") or "", "mode": mode, "policy": row.get("policy") or "",
            "cancelled": row.get("status") == "cancelled", "message": row.get("message") or "",
            "target": {"value": row["value"], "label": row.get("label") or row["value"], "max_ips": row.get("max_ips") or 1024},
            "payload": payload, "version": meta.get("version"), "hostname": socket.gethostname(), "tools": meta.get("tools")}


def _mark(sid, status, message="", remote_sid=None):
    c = db.get_conn()
    c.execute("""INSERT INTO sync_state(scan_id, status, attempts, remote_scan_id, message, updated_at) VALUES (?,?,1,?,?,?)
                 ON CONFLICT(scan_id) DO UPDATE SET status=excluded.status, attempts=sync_state.attempts+1,
                 remote_scan_id=COALESCE(excluded.remote_scan_id, sync_state.remote_scan_id), message=excluded.message,
                 updated_at=excluded.updated_at""", (sid, status, remote_sid, str(message)[:500], db.iso()))
    c.commit()


def run_once(include_old=False, log=print):
    """Push every pending scan, oldest first. Stops at the first connection failure (the rest waits for the next
    round, in order). -> {"pushed": n, "refused": n, "failed": n}"""
    ensure()
    base, node_id, token = _config()
    agent = _agent()
    out = {"pushed": 0, "refused": 0, "failed": 0}
    with _LOCK:
        for row in pending(include_old):
            sid = int(row["id"])
            try:
                body = build(row)
                res = agent._post(base, node_id, token, f"/api/easm/nodes/{node_id}/push", body, timeout=600)
            except RuntimeError as exc:   # the VM answered with an HTTP error
                msg = str(exc)
                if "HTTP 409" in msg and "newer scan" in msg or "HTTP 400" in msg:
                    _mark(sid, "refused", msg)
                    out["refused"] += 1
                    log(f"scan {sid}: not applied by the console: {msg[:160]}")
                    continue
                if "HTTP 401" in msg or "HTTP 403" in msg:
                    _mark(sid, "failed", "the console rejected the token (rotated, or the scanner was deleted)")
                    out["failed"] += 1
                    _STATE["last_error"] = "token rejected"
                    log(f"scan {sid}: token rejected by the console — not retrying until the token is fixed")
                    break
                _mark(sid, "failed", msg)
                out["failed"] += 1
                _STATE["last_error"] = msg[:200]
                log(f"scan {sid}: push failed, will retry: {msg[:160]}")
                break
            except Exception as exc:  # noqa: BLE001 - VPN down, timeout: keep it pending, keep the order
                _mark(sid, "failed", str(exc))
                out["failed"] += 1
                _STATE["last_error"] = str(exc)[:200]
                log(f"scan {sid}: console not reachable, will retry: {exc}")
                break
            _mark(sid, "pushed", "duplicate" if res.get("duplicate") else (res.get("status") or "ok"), res.get("scan_id"))
            out["pushed"] += 1
            _STATE["last_error"] = ""
            log(f"scan {sid}: pushed as scan {res.get('scan_id')} on the console ({res.get('status') or 'ok'})")
    _STATE["last"] = db.iso()
    return out


def status():
    ensure()
    rows = db.rows("SELECT status, COUNT(*) n FROM sync_state GROUP BY status")
    counts = {r["status"]: r["n"] for r in rows}
    return {"configured": configured(), "url": os.environ.get("EASM_SYNC_URL", ""), "since": db.get_settings().get("sync_since"),
            "pending": len(pending()), "pushed": counts.get("pushed", 0), "refused": counts.get("refused", 0),
            "failed_attempts": counts.get("failed", 0), "last_round": _STATE["last"], "last_error": _STATE["last_error"],
            "recent": db.rows("SELECT scan_id, status, remote_scan_id, message, updated_at FROM sync_state ORDER BY updated_at DESC LIMIT 20")}


def start():
    """Background sync for a laptop console (server startup). Does nothing unless EASM_SYNC_* is set."""
    if not configured() or (_STATE["thread"] and _STATE["thread"].is_alive()):
        return False

    def loop():
        while True:
            try:
                run_once(log=lambda m: print("[sync] " + m, flush=True))
            except SystemExit:
                return
            except Exception as exc:  # noqa: BLE001 - never let the sync thread die
                _STATE["last_error"] = str(exc)[:200]
            time.sleep(INTERVAL)
    th = threading.Thread(target=loop, daemon=True, name="easm-sync")
    th.start()
    _STATE["thread"] = th
    return True


def check():
    base, node_id, token = _config()
    agent = _agent()
    print(f"console : {base}")
    print(f"scanner : #{node_id}")
    try:
        res = agent._post(base, node_id, token, f"/api/easm/nodes/{node_id}/ping", agent._meta(), timeout=20)
    except Exception as exc:  # noqa: BLE001
        print(f"FAILED  : {exc}")
        return 1
    print(f"OK      : connected as \"{(res.get('node') or {}).get('name')}\"")
    return 0


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    db.init_db()
    if "--check" in argv:
        return check()
    if "--status" in argv:
        print(json.dumps(status(), indent=2, default=str))
        return 0
    res = run_once(include_old="--all" in argv)
    print(json.dumps(res))
    return 0 if not res["failed"] else 1


if __name__ == "__main__":
    sys.exit(main() or 0)

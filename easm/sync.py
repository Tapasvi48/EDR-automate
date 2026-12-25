"""Run the whole console on a laptop and push every finished scan to the central console on the VM.

    EASM_SYNC_URL=https://easm-vm.corp.example   (the VM console, reached over the VPN)
    EASM_SYNC_NODE_ID=3                          (Scanners → Add scanner on the VM, e.g. "Tapasvi laptop")
    EASM_SYNC_TOKEN=...                          (that scanner's token, shown once)
    EASM_CENTRAL_CA=/certs/vm-ca.crt             (optional: the CA that signed the VM console's certificate)

The same four values can be set in the console itself: Administration → Central console sync (environment variables,
when all three are set, win). The console runs a background sync that every EASM_SYNC_SECONDS (60) looks
for local scans that finished since sync was switched on and pushes each one, oldest first, to
POST /api/easm/nodes/<id>/push. The VM ingests it exactly like a remote scanner's result: its own baseline diff,
Events and alerts, and the usual rules on what may close a finding. It is not a database copy:

  * only the laptop's own finished scans go up — hosts, ports, findings, web, TLS, sub-domains, DNS, takeovers,
    e-mail identities, the passive RDAP / reputation intelligence, screenshots and page snapshots, command artifacts;
  * nothing on the VM is overwritten wholesale, and nothing travels back to the laptop;
  * each laptop scan is applied once (a retried push is answered as a duplicate), in order; the VM refuses a scan older
    than one it already applied for the same seed;
  * a scan that could not be pushed (VPN down, VM restarting) stays pending and is retried on the next round;
  * a batch scan (the scheduler packs small seeds into one run) goes up as one push per seed, each with only that
    seed's hosts and its own push id (batch_push_id), so the VM applies each seed as its own scan.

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


_ENV_KEYS = ("EASM_SYNC_URL", "EASM_SYNC_NODE_ID", "EASM_SYNC_TOKEN")
_WAKE = threading.Event()


def env_locked():
    """True when the sync is set by environment variables (they win over the settings page)."""
    return all(os.environ.get(k, "").strip() for k in _ENV_KEYS)


def config():
    """The sync settings in force: EASM_SYNC_* when all three are set, else the console's own settings (Administration →
    Central console sync). -> {enabled, url, node_id, token, ca_pem, insecure, source}"""
    if env_locked():
        ca_pem = ""
        ca = os.environ.get("EASM_CENTRAL_CA", "").strip()
        return {"enabled": True, "url": os.environ["EASM_SYNC_URL"].strip().rstrip("/"),
                "node_id": os.environ["EASM_SYNC_NODE_ID"].strip(), "token": os.environ["EASM_SYNC_TOKEN"].strip(),
                "ca_pem": ca_pem, "ca_file": ca, "insecure": os.environ.get("EASM_NODE_INSECURE") == "1", "source": "environment"}
    s = db.get_settings()
    return {"enabled": s.get("sync_enabled") == "1", "url": str(s.get("sync_url") or "").strip().rstrip("/"),
            "node_id": str(s.get("sync_node_id") or "").strip(), "token": str(s.get("sync_token") or "").strip(),
            "ca_pem": str(s.get("sync_ca_pem") or ""), "ca_file": "", "insecure": s.get("sync_insecure") == "1",
            "source": "settings"}


def configured(cfg=None):
    cfg = cfg or config()
    return bool(cfg["enabled"] and cfg["url"] and str(cfg["node_id"]).isdigit() and cfg["token"])


def _config():
    cfg = config()
    if not configured(cfg):
        raise SystemExit("Sync is not set up: Administration → Central console sync, or EASM_SYNC_URL / _NODE_ID / _TOKEN")
    return cfg["url"], int(cfg["node_id"]), cfg["token"]


def _post(path, body, timeout=90, cfg=None):
    cfg = cfg or config()
    from . import outside
    why = outside.offline_destination_refusal(cfg.get("url") or "")
    if why:   # an offline install pushes only to a console on its own network (raised like a dropped connection)
        raise ConnectionError(why)
    agent = _agent()
    if cfg.get("ca_file") and not cfg.get("ca_pem"):
        return agent._post(cfg["url"], int(cfg["node_id"]), cfg["token"], path, body, timeout, insecure=cfg["insecure"])
    return agent._post(cfg["url"], int(cfg["node_id"]), cfg["token"], path, body, timeout,
                       ca_pem=cfg.get("ca_pem") or None, insecure=cfg["insecure"])


def wake():
    """Run the next sync round now instead of at the end of the interval."""
    _WAKE.set()


def _agent():
    # agent.py picks a throw-away database when EASM_DB_PATH is unset; here the console's own database is the source
    os.environ.setdefault("EASM_DB_PATH", db.DB_PATH)
    from . import agent
    return agent


def ensure():
    c = db.get_conn()
    c.executescript(SCHEMA)
    if configured() and not db.get_settings().get("sync_since"):
        # sync starts from now: scans that finished before it was switched on are pushed only with --all
        db.set_settings({"sync_since": db.iso()})
    c.commit()


BATCH_BASE = 1 << 40   # push ids of a batch scan's seeds start here: never a real scan id


def batch_push_id(scan_id, index):
    """The push id (and sync_state key) of seed number `index` (in target id order) of local batch scan `scan_id`."""
    return BATCH_BASE + int(scan_id) * (1 << 12) + int(index)


def pending(include_old=False, limit=50):
    """Local scans that finished and still have to go up, oldest first. A scan this console ran for a remote console
    (trigger "remote") and a deep-only run are never pushed. A batch scan (no target_id, its seeds in target_ids) is
    one row per seed: `id` is that seed's push id, `local_scan_id` the scan."""
    since = "" if include_old else (db.get_settings().get("sync_since") or "")
    rows = db.rows("""SELECT s.id, s.target_id, s.kind, s.status, s.started_at, s.finished_at, s.message, s.policy, s.asset_ips,
                             s.scan_profile, s.profile_source, t.value, t.label, t.max_ips, COALESCE(st.attempts, 0) attempts
                      FROM scans s JOIN targets t ON t.id = s.target_id
                      LEFT JOIN sync_state st ON st.scan_id = s.id
                      WHERE s.status IN ('ok', 'cancelled') AND s.finished_at IS NOT NULL
                        AND COALESCE(s.trigger, '') NOT IN ('remote', 'engine-retry') AND s.kind IN ('full', 'fast', 'passive')
                        AND COALESCE(st.status, '') NOT IN ('pushed', 'refused')
                        AND COALESCE(s.finished_at, '') >= ?
                      ORDER BY s.id LIMIT ?""", (since, int(limit)))
    # A batch whose seeds have all gone up (or were refused / deleted) is marked 'batch-done' under its own scan id
    # (never a push id: those are a seed scan's id or >= BATCH_BASE). Without that mark every finished batch stayed a
    # candidate, so once `limit` old batches existed one page of them was all the query returned and no newer batch
    # ever synced. Pages are read until `limit` seed rows are found or the batches run out.
    batch_rows, after = [], 0
    while len(batch_rows) < int(limit):
        page = db.rows("""SELECT s.id, s.kind, s.status, s.started_at, s.finished_at, s.message, s.policy, s.asset_ips,
                                 s.target_ids, s.scan_profile, s.profile_source
                          FROM scans s LEFT JOIN sync_state bd ON bd.scan_id = s.id
                          WHERE s.target_id IS NULL AND COALESCE(s.target_ids, '') NOT IN ('', '[]')
                            AND s.status IN ('ok', 'cancelled') AND s.finished_at IS NOT NULL
                            AND COALESCE(s.trigger, '') NOT IN ('remote', 'engine-retry') AND s.kind IN ('full', 'fast', 'passive')
                            AND COALESCE(s.finished_at, '') >= ? AND COALESCE(bd.status, '') <> 'batch-done' AND s.id > ?
                          ORDER BY s.id LIMIT ?""", (since, after, int(limit)))
        if not page:
            break
        after = page[-1]["id"]
        batch_rows += _batch_seed_rows(page)
    rows += batch_rows
    rows.sort(key=lambda r: (int(r.get("local_scan_id") or r["id"]), int(r["id"])))
    return rows[:int(limit)]


def _batch_seed_rows(batches):
    """The pending per-seed rows of these batch scans; a batch with none left is marked batch-done."""
    rows = []
    for b in batches:
        try:
            tids = sorted({int(x) for x in json.loads(b["target_ids"] or "[]")})
        except (TypeError, ValueError):
            continue
        open_seeds = 0
        for idx, tid in enumerate(tids):
            pid = batch_push_id(b["id"], idx)
            st = db.one("SELECT status, attempts FROM sync_state WHERE scan_id=?", (pid,)) or {}
            if st.get("status") in ("pushed", "refused"):
                continue
            t = db.one("SELECT value, label, max_ips FROM targets WHERE id=?", (tid,))
            if not t:
                continue   # the seed was deleted since
            open_seeds += 1
            rows.append({**{k: b[k] for k in ("kind", "status", "started_at", "finished_at", "message", "policy",
                                              "asset_ips", "scan_profile", "profile_source")},
                         **t, "id": pid, "local_scan_id": b["id"], "target_id": tid,
                         "attempts": int(st.get("attempts") or 0)})
        if not open_seeds:
            db.get_conn().execute("""INSERT INTO sync_state(scan_id, status, attempts, message, updated_at)
                                     VALUES (?, 'batch-done', 0, 'every seed of this batch scan went up', ?)
                                     ON CONFLICT(scan_id) DO UPDATE SET status='batch-done'""", (int(b["id"]), db.iso()))
    return rows


def _settings_for(row):
    """The settings the scan ran with: today's settings narrowed by the policy it ran (if any), or by the profile
    chosen for that run (scans.scan_profile)."""
    s = db.get_settings()
    if row.get("policy") or row.get("scan_profile"):
        from . import policy as _policy
        prof = row.get("scan_profile") or None
        s = _policy.run_settings(s, row.get("policy") or "ondemand", prof)
    return s


def build(row):
    """The push body for one local scan: the same payload a remote scanner uploads, plus the seed and the scan id."""
    agent = _agent()
    sid, tid, mode = int(row.get("local_scan_id") or row["id"]), int(row["target_id"]), row.get("kind") or "full"
    if row.get("local_scan_id"):
        # one seed of a batch scan: only its own hosts go up under it
        payload = agent._collect(tid, sid, with_media=False)
        # the seed's hosts: those it found first (target_id) and every host inside its range or under its domain. A
        # host keeps the seed that found it first, so a host another seed had found was left out of this seed's push,
        # and the central console counted it as a miss and took it offline after a few batches.
        msql, mprm = db.seed_match_sql([{"id": tid, "value": row.get("value")}], "h")
        mine = {r["ip"] for r in db.rows(f"SELECT h.ip FROM hosts h WHERE {msql}", mprm)}
        for key, val in list(payload.items()):
            if isinstance(val, list) and val and isinstance(val[0], dict) and "ip" in val[0]:
                payload[key] = [r for r in val if r.get("ip") in mine]
        payload["media"] = agent._media(payload["web"], payload["page_shots"])
    else:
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
    return {"source_scan_id": int(row["id"]), "started_at": row.get("started_at") or "", "mode": mode, "policy": row.get("policy") or "",
            "scan_profile": row.get("scan_profile") or "", "profile_source": row.get("profile_source") or "",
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
    base, node_id, _token = _config()
    cfg = config()
    out = {"pushed": 0, "refused": 0, "failed": 0}
    with _LOCK:
        for row in pending(include_old):
            sid = int(row["id"])
            try:
                body = build(row)
                res = _post(f"/api/easm/nodes/{node_id}/push", body, timeout=600, cfg=cfg)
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
    cfg = config()
    return {"configured": configured(cfg), "source": cfg["source"], "url": cfg["url"], "since": db.get_settings().get("sync_since"),
            "pending": len(pending()), "pushed": counts.get("pushed", 0), "refused": counts.get("refused", 0),
            "failed_attempts": counts.get("failed", 0), "last_round": _STATE["last"], "last_error": _STATE["last_error"],
            "recent": db.rows("""SELECT scan_id, status, remote_scan_id, message, updated_at FROM sync_state
                                WHERE status <> 'batch-done' ORDER BY updated_at DESC LIMIT 20""")}


def start():
    """The background sync of a console (server startup). It runs whether or not the sync is set up yet, so switching it
    on in Administration → Central console sync takes effect without a restart; while it is off a round does nothing."""
    if _STATE["thread"] and _STATE["thread"].is_alive():
        return False

    def loop():
        while True:
            try:
                if configured():
                    run_once(log=lambda m: print("[sync] " + m, flush=True))
            except SystemExit:
                pass
            except Exception as exc:  # noqa: BLE001 - never let the sync thread die
                _STATE["last_error"] = str(exc)[:200]
            _WAKE.wait(INTERVAL)
            _WAKE.clear()
    th = threading.Thread(target=loop, daemon=True, name="easm-sync")
    th.start()
    _STATE["thread"] = th
    return True


def test_connection():
    """Reach the central console with the saved settings and prove the token. -> {ok, message, scanner}"""
    cfg = config()
    if not (cfg["url"] and str(cfg["node_id"]).isdigit() and cfg["token"]):
        return {"ok": False, "message": "Enter the central console URL, the scanner id and its token first."}
    try:
        res = _post(f"/api/easm/nodes/{int(cfg['node_id'])}/ping", _agent()._meta(), timeout=20, cfg=cfg)
    except Exception as exc:  # noqa: BLE001 - shown to the operator as is
        msg = str(exc)
        if "HTTP 401" in msg or "HTTP 403" in msg:
            msg = "The central console rejected the token (wrong scanner id or token, or the token was rotated)."
        elif "Tunnel connection failed" in msg or "407" in msg:
            msg = ("A proxy from HTTPS_PROXY answered instead of the central console. Add the console's address to NO_PROXY "
                   "in this console's environment so it goes over the VPN. " + msg[:120])
        elif "CERTIFICATE_VERIFY_FAILED" in msg:
            msg = ("The central console's certificate is not trusted. Add the CA that signed it below, or the Zscaler root "
                   "CA if Zscaler inspects this link. " + msg[:120])
        return {"ok": False, "message": msg[:400]}
    name = (res.get("node") or {}).get("name") or ""
    return {"ok": True, "message": f'Connected as "{name}"', "scanner": name}


def check():
    cfg = config()
    print(f"console : {cfg['url'] or '(not set)'}  ({cfg['source']})")
    print(f"scanner : #{cfg['node_id'] or '?'}")
    res = test_connection()
    print(("OK      : " if res["ok"] else "FAILED  : ") + res["message"])
    return 0 if res["ok"] else 1


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    db.init_db(recover=False)   # run beside the live console (docker exec ... easm.sync): its running scans are not ours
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

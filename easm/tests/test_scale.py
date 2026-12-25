"""Scale features of the scan engine (easm/scanner.py, easm/db.py): batch scans of many small seeds, batched and
streamed discovery, the scan-wide active pipeline, the process-wide discovery rate, the scheduler's batching and
daily spread, recovery of scans a restart interrupted and the resumed run that skips finished hosts. Every tool is
mocked; throw-away SQLite only. Run:
    python -m pytest easm/tests/test_scale.py -q
"""
import ipaddress
import os
import shutil
import tempfile
import threading
import time
import unittest
from datetime import timedelta
from unittest import mock

from easm import db, scanner

_TMP = None
_ORIG_DB = None


def setUpModule():
    global _TMP, _ORIG_DB
    _TMP = tempfile.mkdtemp(prefix="easm-scale-test-")
    _ORIG_DB = db.DB_PATH


def tearDownModule():
    _close_conn()
    db.DB_PATH = _ORIG_DB
    shutil.rmtree(_TMP, ignore_errors=True)


def _close_conn():
    c = getattr(db._local, "conn", None)
    if c is not None:
        c.close()
        db._local.conn = None


def _rec(ip, ports=(80,)):
    return {ip: {"ports": [{"port": p, "proto": "tcp", "service": "http", "product": "nginx", "version": "1",
                            "source": "nmap"} for p in ports], "vulns": []}}


class Base(unittest.TestCase):
    def setUp(self):
        _close_conn()
        db.DB_PATH = os.path.join(_TMP, f"easm-{time.time_ns()}.db")
        db._FERNET["checked"] = False
        db.init_db()
        self.c = db.get_conn()
        db.set_settings({"deep_recheck_hours": "0", "snapshot_enabled": "0", "mirror_enabled": "0",
                         "cve_match_enabled": "0", "first_scan_deep": "0", "deep_scan_biweekly": "0",
                         "port_close_misses": "1"})
        scanner._DISC_SEM["sem"] = None
        self.lock = threading.Lock()
        self.log = []          # (event, detail, time)

    def mark(self, what, detail=None):
        with self.lock:
            self.log.append((what, detail, time.monotonic()))

    def add(self, value, schedule=0, **kw):
        cur = self.c.execute("INSERT INTO targets(label, kind, value, authorized, enabled, schedule_minutes, max_ips, created_at,"
                             " scanner_id) VALUES (?,?,?,1,1,?,1024,?,?)",
                             (value, db.parse_scope(value)[0], value, schedule, db.iso(), kw.get("scanner_id")))
        self.c.commit()
        return cur.lastrowid

    def run(self, result=None):
        with mock.patch.object(scanner.notify, "dispatch", return_value={}):
            return super().run(result)

    def scan(self, target_id=None, target_ids=None, live=None, disc_delay=0.0, nmap_delay=0.0, udp=True,
             full=None):
        """Drive scanner._worker with every tool mocked. `live` = {ip: [ports]}."""
        live = live or {}

        def fake_disc(value, profile, s, phase, cancel_event=None, ports=None, errors=None, exclude=None, status=None):
            addrs = set()
            for tok in value.split():
                kind, data, _n = db.parse_scope(tok)
                if kind == "cidr":
                    addrs.update(str(a) for a in data)
                elif kind == "range":
                    addrs.update(str(ipaddress.ip_address(i)) for i in range(int(data[0]), int(data[1]) + 1))
                else:
                    addrs.add(tok)
            self.mark("disc_start", (value, ports is None))
            time.sleep(disc_delay)
            self.mark("disc_end", (value, ports is None))
            return {ip: {p: {"masscan"} for p in ps if ports is None or p in ports}
                    for ip, ps in live.items() if ip in addrs}, "masscan"

        def fake_detail(value, pset, profile, s, phase, cancel_event=None, retries=1, errors=None):
            self.mark("nmap", value)
            time.sleep(nmap_delay)
            out = {}
            for ip in value.split():
                if ip in live:
                    out.update(_rec(ip, live[ip]))
            return out

        def fake_udp(value, s, phase, cancel_event=None, errors=None):
            self.mark("udp", value)
            return {}

        def fake_enrich(ip, rec, s, profile, allow_shot=False):
            self.mark("enrich", ip)
            return {"ports": [], "vulns": [], "web": [], "failed": set()}

        def fake_nuclei(ip, ports, phase, cancel_event, urls, status, s):
            self.mark("nuclei", ip)
            status["status"] = "ok"
            return []
        settings = {"udp_enabled": "1" if udp else "0"}
        if full is not None:
            settings["full_sweep_batch_one_stage"] = full
        db.set_settings(settings)
        with mock.patch.object(scanner, "have", side_effect=lambda t: t in ("nmap", "masscan")), \
             mock.patch.object(scanner, "_fast_discover", side_effect=fake_disc), \
             mock.patch.object(scanner, "_nmap_detail", side_effect=fake_detail), \
             mock.patch.object(scanner, "_nmap_udp", side_effect=fake_udp), \
             mock.patch.object(scanner, "_run_nuclei", side_effect=fake_nuclei), \
             mock.patch.object(scanner, "cdn_classify", return_value={}), \
             mock.patch.object(scanner.enrich, "enrich_host", side_effect=fake_enrich), \
             mock.patch.object(scanner.enrich, "crawl_ready", return_value=False), \
             mock.patch.object(scanner.sources, "passive_many", return_value=[]), \
             mock.patch.object(scanner.sources, "tool_exe", return_value=None), \
             mock.patch.object(scanner, "cached_call", return_value={}), \
             mock.patch.object(scanner, "WARM_PROFILES_IN_BACKGROUND", False):
            job = scanner._new_job("t", "full", target_id)
            if target_ids:
                job["scope_target_ids"] = list(target_ids)
            scanner._worker(job, target_id, None, "manual", "full", [], False)
        return job

    def events(self, what):
        return [x for x in self.log if x[0] == what]


class HelperTests(unittest.TestCase):
    def test_chunk_scope_splits_large_cidr_and_range(self):
        self.assertEqual(scanner._chunk_scope("10.0.0.0/22", 256)[:2], ["10.0.0.0/24", "10.0.1.0/24"])
        self.assertEqual(len(scanner._chunk_scope("10.0.0.0/22", 256)), 4)
        self.assertEqual(scanner._chunk_scope("10.0.0.0/24", 256), ["10.0.0.0/24"])   # not larger than 2 x n
        self.assertEqual(scanner._chunk_scope("10.0.0.0-10.0.2.255", 256),
                         ["10.0.0.0-10.0.0.255", "10.0.1.0-10.0.1.255", "10.0.2.0-10.0.2.255"])
        self.assertEqual(scanner._chunk_scope("example.com", 16), ["example.com"])
        self.assertEqual(scanner._chunk_scope("10.0.0.0/22", 0), ["10.0.0.0/22"])

    def test_expand_and_within(self):
        self.assertEqual(scanner._expand_addrs("10.0.0.0/30 10.0.0.9", 10),
                         ["10.0.0.0", "10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.9"])
        self.assertIsNone(scanner._expand_addrs("10.0.0.0/24", 100))      # over the cap
        self.assertIsNone(scanner._expand_addrs("example.com", 100))      # a name cannot be grouped
        w = scanner._within_fn("10.0.0.0/30 10.0.1.5-10.0.1.6 10.0.2.1")
        self.assertTrue(w("10.0.0.3") and w("10.0.1.6") and w("10.0.2.1"))
        self.assertFalse(w("10.0.0.4") or w("10.0.1.7"))

    def test_batch_members_caps_addresses(self):
        mem = [(i, {"value": str(i)}, [f"10.0.0.{i}"]) for i in range(5)] + [(9, {"value": "x"}, ["a"] * 10)]
        groups = scanner._batch_members(mem, 2)
        self.assertEqual([len(g) for g in groups], [2, 2, 1, 1])   # the big seed is a batch of its own



class DBTests(Base):
    def test_new_settings_have_defaults(self):
        st = db.get_settings()
        for k in ("scan_batch_ips", "scan_batch_seeds", "daily_spread", "discovery_batch_ips", "discovery_stream_ips",
                  "discovery_stream_hosts", "discovery_parallel", "udp_batch_hosts", "udp_workers",
                  "silent_verify_batch", "post_workers", "resume_interrupted_minutes", "resume_window_hours",
                  "full_sweep_batch_one_stage"):
            self.assertIn(k, db.DEFAULT_SETTINGS)
            self.assertEqual(st[k], db.DEFAULT_SETTINGS[k])

    def test_wal_busy_timeout_and_status_index(self):
        self.assertEqual(self.c.execute("PRAGMA journal_mode").fetchone()[0], "wal")
        self.assertGreaterEqual(self.c.execute("PRAGMA busy_timeout").fetchone()[0], 20000)
        plan = " ".join(r[3] for r in self.c.execute("EXPLAIN QUERY PLAN SELECT id FROM scans WHERE status='running'"))
        self.assertIn("ix_scans_status", plan)

    def test_restart_marks_running_scans_interrupted(self):
        tid = self.add("45.33.32.1")
        sid = self.c.execute("INSERT INTO scans(target_id, status, started_at) VALUES (?, 'running', ?)", (tid, db.iso())).lastrowid
        done = self.c.execute("INSERT INTO scans(target_id, status, started_at) VALUES (?, 'ok', ?)", (tid, db.iso())).lastrowid
        self.c.commit()
        db.init_db()   # what a service start does
        row = db.one("SELECT status, interrupted_at, finished_at, message FROM scans WHERE id=?", (sid,))
        self.assertEqual(row["status"], "error")      # never left 'running'
        self.assertTrue(row["interrupted_at"] and row["finished_at"])
        self.assertIn("Interrupted", row["message"])
        self.assertIsNone(db.one("SELECT interrupted_at FROM scans WHERE id=?", (done,))["interrupted_at"])
        self.assertEqual(db.recover_interrupted(), [])  # idempotent

    def test_known_tcp_query_starts_from_the_seeds_hosts(self):
        plan = " | ".join(r[3] for r in self.c.execute("EXPLAIN QUERY PLAN " + scanner._KNOWN_TCP_SQL.format(ph="?,?"), (1, 2)))
        self.assertTrue(plan.startswith("SEARCH h USING INDEX ix_hosts_tgt"), plan)   # never every port of the DB

    def test_known_tcp_many_by_seed_and_by_name(self):
        a = self.add("45.33.32.0/30")
        d = self.add("example.com")
        for ip, tid, hn in (("45.33.32.1", a, ""), ("45.33.32.2", a, "www.example.com"), ("9.9.9.9", 99, "")):
            self.c.execute("INSERT INTO hosts(ip, target_id, hostname, up) VALUES (?,?,?,1)", (ip, tid, hn))
            self.c.execute("INSERT INTO ports(ip, port, proto, state) VALUES (?, 443, 'tcp', 'open')", (ip,))
        self.c.execute("INSERT INTO ports(ip, port, proto, state) VALUES ('45.33.32.1', 22, 'tcp', 'closed')")
        self.c.commit()
        rows = db.rows("SELECT * FROM targets ORDER BY id")
        got = scanner._known_tcp_many(rows)
        self.assertEqual(got[a], {"45.33.32.1": {443}, "45.33.32.2": {443}})
        self.assertEqual(got[d], {"45.33.32.2": {443}})          # the domain seed matches its host by name
        excl = scanner.Exclusions({"scan_exclusions": "45.33.32.1"}, attributed=[])
        self.assertEqual(scanner._known_tcp_many(rows, excl, skip={"45.33.32.2"})[a], {})


class SchedulerTests(Base):
    def test_spread_quota(self):
        s = {"daily_spread": "1"}
        now = db.now().astimezone().replace(hour=23, minute=0, second=0, microsecond=0)
        self.assertEqual(scanner._spread_quota(600, s, now), 10)    # 60 ticks left: a tenth of 600 each
        self.assertIsNone(scanner._spread_quota(600, {"daily_spread": "0"}, now))
        self.assertEqual(scanner._spread_quota(1, s, now), 1)

    def test_plan_batches_packs_small_seeds(self):
        db.set_settings({"scan_batch_ips": "4", "scan_batch_seeds": "3"})
        for i in range(1, 8):
            self.add(f"45.33.32.{i}", schedule=60)
        self.add("45.33.40.0/29", schedule=60)                       # 8 addresses: over the cap, alone
        self.add("45.33.32.99", schedule=60, scanner_id=1)            # pinned to a remote scanner, alone
        items = scanner.plan_batches(scanner.due_targets(), db.get_settings())
        self.assertEqual([len(i) for i in items], [3, 3, 1, 1, 1])
        self.assertEqual(items[3][0]["value"], "45.33.40.0/29")
        db.set_settings({"scan_batch_ips": "0"})
        self.assertTrue(all(len(i) == 1 for i in scanner.plan_batches(scanner.due_targets(), db.get_settings())))

    def test_tick_starts_one_batch_scan_and_skips_busy_seeds(self):
        ids = [self.add(f"45.33.32.{i}", schedule=60) for i in range(1, 6)]
        calls = []

        def fake_run(tid=None, *a, **kw):
            calls.append((tid, sorted(kw.get("target_ids") or [])))
            return 7
        busy = [{"running": True, "scope_target_id": ids[0]}]
        with mock.patch.object(scanner, "run_scan", side_effect=fake_run), \
             mock.patch.object(scanner, "jobs_snapshot", return_value=busy):
            started = scanner.scheduler_tick()
        self.assertEqual(started, [7])
        self.assertEqual(calls, [(None, ids[1:])])   # one batch, without the seed a running job covers

    def test_all_seeds_job_blocks_the_tick(self):
        self.add("45.33.32.1", schedule=60)
        with mock.patch.object(scanner, "run_scan") as run, \
             mock.patch.object(scanner, "jobs_snapshot", return_value=[{"running": True, "scope_target_id": None}]):
            self.assertEqual(scanner.scheduler_tick(), [])
        run.assert_not_called()

    def test_daily_spread_limits_a_tick(self):
        db.set_settings({"daily_spread": "1", "scan_batch_ips": "0"})
        for i in range(1, 6):
            self.add(f"45.33.32.{i}", schedule=60)
        calls = []
        with mock.patch.object(scanner, "run_scan", side_effect=lambda tid=None, **kw: calls.append(tid) or 1), \
             mock.patch.object(scanner, "jobs_snapshot", return_value=[]):
            scanner.scheduler_tick(db.now().astimezone().replace(hour=12, minute=0))
        self.assertEqual(len(calls), 1)   # 5 addresses over 720 ticks: one item this tick

    def test_interrupted_seed_is_due_again_soon(self):
        db.set_settings({"resume_interrupted_minutes": "15"})
        tid = self.add("45.33.32.1", schedule=1440)
        t0 = db.now() - timedelta(minutes=30)
        sid = self.c.execute("INSERT INTO scans(target_id, status, started_at, interrupted_at) VALUES (?, 'error', ?, ?)",
                             (tid, db.iso(t0), db.iso(db.now() - timedelta(minutes=20)))).lastrowid
        self.c.execute("UPDATE targets SET last_scan_at=?, last_attempt_at=?, last_attempt_scan_id=? WHERE id=?",
                       (db.iso(t0), db.iso(t0), sid, tid))
        self.c.commit()
        self.assertEqual([t["id"] for t in scanner.due_targets()], [tid])
        db.set_settings({"resume_interrupted_minutes": "60"})
        self.assertEqual(scanner.due_targets(), [])   # restart 20 min ago: not yet
        db.set_settings({"resume_interrupted_minutes": "0"})
        self.assertEqual(scanner.due_targets(), [])   # off: waits its whole interval

    def test_batch_attempt_counts_for_back_off(self):
        tid = self.add("45.33.32.1", schedule=60)
        self.c.execute("UPDATE targets SET last_attempt_at=? WHERE id=?", (db.iso(db.now() - timedelta(minutes=5)), tid))
        self.c.commit()
        self.assertEqual(scanner.due_targets(), [])


class ConflictTests(Base):
    def test_batch_conflicts_with_its_seeds_and_all_seeds(self):
        running = [{"running": True, "scope_target_id": None, "scope_target_ids": [1, 2, 3]}]
        self.assertTrue(scanner._conflict(running, 2))
        self.assertTrue(scanner._conflict(running, None, [3, 4]))
        self.assertIsNone(scanner._conflict(running, 5))
        self.assertIsNone(scanner._conflict(running, None, [4, 5]))
        self.assertTrue(scanner._conflict([{"running": True, "scope_target_id": None}], None, [9]))

    def test_run_scan_registers_a_batch_and_refuses_its_seeds(self):
        ids = [self.add(f"45.33.32.{i}") for i in range(1, 4)]
        gate = threading.Event()
        with mock.patch.object(scanner, "_worker_guarded", side_effect=lambda job, *a: gate.wait(5)):
            jid = scanner.run_scan(None, target_ids=ids, trigger="scheduled")
            try:
                self.assertIsNotNone(jid)
                self.assertEqual(sorted(scanner.JOBS[jid]["scope_target_ids"]), ids)
                self.assertIsNone(scanner.run_scan(ids[1]))
            finally:
                gate.set()
                scanner.JOBS[jid]["running"] = False


class BatchScanTests(Base):
    def test_batch_scan_sweeps_together_and_checks_silent_seeds_in_batches(self):
        ips = [f"45.33.32.{i}" for i in range(1, 9)]
        ids = [self.add(ip) for ip in ips]
        for tid in ids:   # every seed swept recently: a top-port scan
            self.c.execute("UPDATE targets SET last_full_sweep_at=? WHERE id=?", (db.iso(), tid))
        self.c.commit()
        live = {ips[0]: [80], ips[3]: [22, 443]}
        job = self.scan(target_ids=ids, live=live)
        row = db.one("SELECT * FROM scans ORDER BY id DESC LIMIT 1")
        self.assertEqual(row["status"], "ok", row["message"])
        self.assertIsNone(row["target_id"])
        self.assertEqual(sorted(__import__("json").loads(row["target_ids"])), ids)
        # one top-port run for the eight seeds, not eight; then the two new hosts' own full sweep
        runs = [e[1] for e in self.events("disc_start")]
        self.assertEqual(len(runs), 2)
        self.assertEqual((len(runs[0][0].split()), runs[0][1]), (8, False))
        self.assertEqual((sorted(runs[1][0].split()), runs[1][1]), (sorted([ips[0], ips[3]]), True))
        nmap_runs = [e[1] for e in self.events("nmap")]
        self.assertIn(ips[0], nmap_runs)
        self.assertIn(ips[3], nmap_runs)
        silent = [r for r in nmap_runs if len(r.split()) > 1]   # the six silent seeds: one batched nmap run
        self.assertEqual(len(silent), 1)
        self.assertEqual(sorted(silent[0].split()), sorted(set(ips) - {ips[0], ips[3]}))
        self.assertEqual(len(self.events("udp")), 1)             # one UDP batch for all eight
        self.assertEqual(db.one("SELECT COUNT(*) n FROM ports WHERE state='open'")["n"], 3)
        for tid in ids:
            t = db.one("SELECT last_scan_id, last_attempt_scan_id FROM targets WHERE id=?", (tid,))
            self.assertEqual((t["last_scan_id"], t["last_attempt_scan_id"]), (row["id"], row["id"]))
        self.assertEqual(job["found_ports"], 3)

    def test_one_address_seeds_of_a_batch_get_the_two_stage_full_sweep(self):
        ips = [f"45.33.32.{i}" for i in range(1, 5)]
        ids = [self.add(ip) for ip in ips]   # never swept: full sweep due
        self.scan(target_ids=ids, live={ips[1]: [80, 31337]})
        first = self.events("disc_start")[0][1]
        self.assertFalse(first[1])   # stage 1 is a top-port sweep of the batch, not 65,535 ports on every address
        fulls = [e[1][0] for e in self.events("disc_start") if e[1][1]]
        self.assertEqual(fulls, [ips[1]])   # stage 2: only the host that answered
        self.assertEqual(db.one("SELECT COUNT(*) n FROM ports WHERE ip=? AND port=31337", (ips[1],))["n"], 1)
        for tid in ids:
            self.assertTrue(db.one("SELECT last_full_sweep_at FROM targets WHERE id=?", (tid,))["last_full_sweep_at"])

    def test_batch_one_stage_setting_keeps_every_seeds_rule(self):
        ips = [f"45.33.32.{i}" for i in range(1, 5)]
        ids = [self.add(ip) for ip in ips]
        self.scan(target_ids=ids, live={ips[1]: [80]}, full="1")
        first = self.events("disc_start")[0][1]
        self.assertTrue(first[1])   # every address gets all 65,535 ports


class StreamingTests(Base):
    def test_large_range_blocks_stream_hosts_to_nmap(self):
        db.set_settings({"discovery_stream_ips": "16"})
        tid = self.add("45.33.32.0/26")   # 64 addresses: 4 blocks of 16
        self.c.execute("UPDATE targets SET last_full_sweep_at=? WHERE id=?", (db.iso(), tid))
        self.c.execute("UPDATE targets SET max_ips=8 WHERE id=?", (tid,))   # a large, unexpanded seed
        self.c.commit()
        live = {"45.33.32.1": [80], "45.33.32.50": [443]}
        self.scan(target_id=tid, live=live, disc_delay=0.4)
        starts = [e for e in self.events("disc_start") if not e[1][1]]   # the top-port block sweeps
        self.assertEqual(len(starts), 4)
        self.assertEqual(sorted(e[1][0] for e in starts),
                         ["45.33.32.0/28", "45.33.32.16/28", "45.33.32.32/28", "45.33.32.48/28"])
        # the host of block 1 is in nmap before the last block's sweep is over
        nmap_first = next(e[2] for e in self.events("nmap") if e[1] == "45.33.32.1")
        last_disc_end = max(e[2] for e in self.events("disc_end"))
        self.assertLess(nmap_first, last_disc_end)
        # blocks run one after another (the whole rate each), never side by side
        blocks = sorted((e[2], e[1][0]) for e in starts)
        block_end = {e[1][0]: e[2] for e in self.events("disc_end") if not e[1][1]}
        for (_t0, prev), (t1, _nxt) in zip(blocks, blocks[1:]):
            self.assertLessEqual(block_end[prev], t1 + 0.01)
        self.assertEqual(db.one("SELECT COUNT(*) n FROM ports WHERE state='open'")["n"], 2)

    def test_full_sweep_groups_stream_to_nmap_and_stamp_once(self):
        db.set_settings({"discovery_stream_hosts": "4", "full_sweep_one_stage_secs": "0"})
        tid = self.add("45.33.32.0/28")   # 16 addresses, one-stage full sweep due (address-count rule only)
        live = {"45.33.32.1": [80], "45.33.32.14": [22]}
        self.scan(target_id=tid, live=live, disc_delay=0.4)
        fulls = [e for e in self.events("disc_start") if e[1][1]]
        self.assertEqual(len(fulls), 4)   # 16 addresses in groups of 4
        nmap_first = next(e[2] for e in self.events("nmap") if e[1] == "45.33.32.1")
        self.assertLess(nmap_first, max(e[2] for e in self.events("disc_end")))
        self.assertTrue(db.one("SELECT last_full_sweep_at FROM targets WHERE id=?", (tid,))["last_full_sweep_at"])
        self.assertEqual(db.one("SELECT COUNT(*) n FROM ports WHERE state='open'")["n"], 2)


class DiscoverySlotTests(unittest.TestCase):
    def setUp(self):
        scanner._DISC_SEM["sem"] = None

    def test_sweeps_share_the_rate_across_scans(self):
        active, peak, rates = [0], [0], []
        lock = threading.Lock()

        def run(value, profile, s, *a, **k):
            with lock:
                active[0] += 1
                peak[0] = max(peak[0], active[0])
                rates.append(s["fast_rate"])
            time.sleep(0.05)
            with lock:
                active[0] -= 1
            return {}, "masscan"
        s = {"discovery_parallel": "2", "fast_rate": "3000", "scan_rate_pps": "3000"}
        with mock.patch.object(scanner, "_fast_discover_run", side_effect=run):
            ts = [threading.Thread(target=scanner._fast_discover, args=("10.0.0.1", "standard", s, lambda m: None))
                  for _ in range(6)]
            for t in ts:
                t.start()
            for t in ts:
                t.join()
        self.assertEqual(peak[0], 2)
        self.assertEqual(set(rates), {"1500"})

    def test_the_rate_ceiling_caps_fast_rate(self):
        """fast_rate above scan_rate_pps is cut to the ceiling before it is split over the slots."""
        rates = []

        def run(value, profile, s, *a, **k):
            rates.append(s["fast_rate"])
            return {}, "masscan"
        s = {"discovery_parallel": "2", "fast_rate": "3000"}   # scan_rate_pps: its default, 1,000
        with mock.patch.object(scanner, "_fast_discover_run", side_effect=run):
            scanner._fast_discover("10.0.0.1", "standard", s, lambda m: None)
        self.assertEqual(rates, ["500"])

    def test_waiting_for_a_slot_is_cancellable(self):
        s = {"discovery_parallel": "1"}
        sem, _n = scanner._discovery_slots(s)
        sem.acquire()
        try:
            ev = threading.Event()
            ev.set()
            with self.assertRaises(scanner.ScanCancelled):
                scanner._fast_discover("10.0.0.1", "standard", s, lambda m: None, cancel_event=ev)
        finally:
            sem.release()


class ResumeTests(Base):
    def test_resumed_scan_skips_hosts_the_interrupted_one_finished(self):
        tid = self.add("45.33.32.0/29")
        self.c.execute("UPDATE targets SET last_full_sweep_at=? WHERE id=?", (db.iso(), tid))
        self.c.commit()
        live = {"45.33.32.1": [80], "45.33.32.2": [80]}
        self.scan(target_id=tid, live=live)
        self.assertEqual(len(self.events("nuclei")), 2)
        first = db.one("SELECT id FROM scans ORDER BY id DESC LIMIT 1")["id"]
        row = db.one("SELECT pass_scan_id, pass_fp FROM hosts WHERE ip='45.33.32.1'")
        self.assertEqual(row["pass_scan_id"], first)   # stamped as the host's deep pass ended
        # the next scan is interrupted by a restart; .1 had finished its deep pass in it, .2 had not
        sid = self.c.execute("INSERT INTO scans(target_id, status, started_at) VALUES (?, 'running', ?)",
                             (tid, db.iso(db.now() - timedelta(minutes=10)))).lastrowid
        self.c.execute("UPDATE targets SET last_attempt_scan_id=? WHERE id=?", (sid, tid))
        self.c.execute("UPDATE hosts SET pass_scan_id=? WHERE ip='45.33.32.1'", (sid,))
        self.c.commit()
        db.recover_interrupted()
        self.c.commit()
        self.log.clear()
        self.scan(target_id=tid, live=live)
        self.assertEqual([e[1] for e in self.events("nuclei")], ["45.33.32.2"])   # .1 resumed: not run again
        self.assertEqual(sorted({e[1] for e in self.events("nmap")}), ["45.33.32.1", "45.33.32.2"])  # still measured
        msg = db.one("SELECT message FROM scans ORDER BY id DESC LIMIT 1")["message"]
        self.assertIn("interrupted scan", msg)
        # the scan after that resumes nothing: its predecessor finished
        self.log.clear()
        self.scan(target_id=tid, live=live)
        self.assertEqual(len(self.events("nuclei")), 2)

    def test_changed_services_are_not_resumed(self):
        tid = self.add("45.33.32.0/29")
        self.c.execute("UPDATE targets SET last_full_sweep_at=? WHERE id=?", (db.iso(), tid))
        sid = self.c.execute("INSERT INTO scans(target_id, status, started_at, interrupted_at) VALUES (?, 'error', ?, ?)",
                             (tid, db.iso(), db.iso())).lastrowid
        self.c.execute("UPDATE targets SET last_attempt_scan_id=? WHERE id=?", (sid, tid))
        self.c.execute("INSERT INTO hosts(ip, target_id, up, pass_scan_id, pass_fp) VALUES ('45.33.32.1', ?, 1, ?, 'old')",
                       (tid, sid))
        self.c.commit()
        self.scan(target_id=tid, live={"45.33.32.1": [80]})
        self.assertEqual([e[1] for e in self.events("nuclei")], ["45.33.32.1"])

    def test_no_resume_outside_the_window(self):
        tid = self.add("45.33.32.0/29")
        db.set_settings({"resume_window_hours": "1"})
        sid = self.c.execute("INSERT INTO scans(target_id, status, started_at, interrupted_at) VALUES (?, 'error', ?, ?)",
                             (tid, db.iso(db.now() - timedelta(hours=3)), db.iso())).lastrowid
        self.c.execute("UPDATE targets SET last_attempt_scan_id=? WHERE id=?", (sid, tid))
        self.c.commit()
        self.assertIsNone(scanner._resume_since([tid], db.get_settings()))
        db.set_settings({"resume_window_hours": "24"})
        self.assertTrue(scanner._resume_since([tid], db.get_settings()))


class PostStepTests(Base):
    def test_page_steps_run_per_host_after_its_deep_pass(self):
        db.set_settings({"mirror_enabled": "1", "page_shots_per_host": "0"})
        tid = self.add("45.33.32.0/29")
        self.c.execute("UPDATE targets SET last_full_sweep_at=? WHERE id=?", (db.iso(), tid))
        self.c.commit()
        mirrored = []

        def mirror(base, d, cap):
            self.mark("mirror", base)
            mirrored.append(base)
            return {base + "a": {"title": "A", "status": 200, "html_path": "/x", "body_hash": "h", "size": 1,
                                 "content_type": "text/html"}}
        with mock.patch.object(scanner.enrich, "mirror_site", side_effect=mirror), \
             mock.patch.object(scanner.enrich, "mirror_pages", return_value={}):
            self.scan(target_id=tid, live={"45.33.32.1": [80], "45.33.32.2": [8080]})
        self.assertEqual(sorted(mirrored), ["http://45.33.32.1:80/", "http://45.33.32.2:8080/"])
        self.assertEqual(db.one("SELECT COUNT(*) n FROM page_shots")["n"], 2)
        for ip in ("45.33.32.1", "45.33.32.2"):   # each host's mirror starts after its own deep pass
            enr = next(e[2] for e in self.events("enrich") if e[1] == ip)
            mir = next(e[2] for e in self.events("mirror") if ip in e[1])
            self.assertLess(enr, mir)
        self.assertIn("2 page(s) mirrored", db.one("SELECT message FROM scans ORDER BY id DESC LIMIT 1")["message"])


if __name__ == "__main__":
    unittest.main()


class SyncBatchTests(Base):
    def test_batch_scan_goes_up_as_one_push_per_seed(self):
        from easm import sync
        a, b = self.add("203.0.113.1"), self.add("203.0.113.2")
        c = self.c
        sync.ensure()
        sid = c.execute("""INSERT INTO scans(target_id, scope, kind, status, started_at, finished_at, trigger, target_ids)
                           VALUES (NULL, 'batch', 'full', 'ok', ?, ?, 'scheduled', ?)""",
                        (db.iso(), db.iso(), f"[{b}, {a}]")).lastrowid
        for ip, tid, port in (("203.0.113.1", a, 443), ("203.0.113.2", b, 22)):
            c.execute("INSERT INTO hosts(ip, target_id, up, last_scan_id) VALUES (?,?,1,?)", (ip, tid, sid))
            c.execute("INSERT INTO ports(ip, port, proto, state, source, last_scan_id) VALUES (?,?, 'tcp', 'open', 'nmap', ?)",
                      (ip, port, sid))
        c.commit()
        rows = sync.pending(include_old=True)
        self.assertEqual([(r["local_scan_id"], r["target_id"]) for r in rows], [(sid, a), (sid, b)])
        self.assertEqual([r["id"] for r in rows], [sync.batch_push_id(sid, 0), sync.batch_push_id(sid, 1)])
        body = sync.build(rows[1])
        self.assertEqual(body["source_scan_id"], sync.batch_push_id(sid, 1))
        self.assertEqual(body["target"]["value"], "203.0.113.2")
        self.assertEqual([(h["ip"]) for h in body["payload"]["hosts"]], ["203.0.113.2"])
        self.assertEqual({p["port"] for p in body["payload"]["ports"]}, {22})
        sync._mark(rows[0]["id"], "pushed")
        self.assertEqual([r["target_id"] for r in sync.pending(include_old=True)], [b])

    def test_finished_batches_do_not_starve_newer_ones(self):
        """More than `limit` fully pushed batch scans used to fill the LIMIT of the batch query, so a newer batch
        never came up again: it must still be pending."""
        from easm import sync
        a = self.add("203.0.113.1")
        c = self.c
        sync.ensure()
        old = []
        for _ in range(4):
            sid = c.execute("""INSERT INTO scans(target_id, scope, kind, status, started_at, finished_at, trigger, target_ids)
                               VALUES (NULL, 'batch', 'full', 'ok', ?, ?, 'scheduled', ?)""",
                            (db.iso(), db.iso(), f"[{a}]")).lastrowid
            old.append(sid)
            sync._mark(sync.batch_push_id(sid, 0), "pushed")
        new = c.execute("""INSERT INTO scans(target_id, scope, kind, status, started_at, finished_at, trigger, target_ids)
                           VALUES (NULL, 'batch', 'full', 'ok', ?, ?, 'scheduled', ?)""",
                        (db.iso(), db.iso(), f"[{a}]")).lastrowid
        c.commit()
        self.assertEqual([r["local_scan_id"] for r in sync.pending(include_old=True, limit=2)], [new])
        self.assertEqual([r["local_scan_id"] for r in sync.pending(include_old=True, limit=2)], [new])
        self.assertEqual(sync.status()["pushed"], 4)    # the batch-done marks are not counted as pushes


class DeleteSeedOfBatchTests(Base):
    def test_other_seeds_of_a_stopped_batch_are_due_again_soon(self):
        from easm import server
        a, b = self.add("203.0.113.1", schedule=1440), self.add("203.0.113.2", schedule=1440)
        db.set_settings({"resume_interrupted_minutes": "15"})
        sid = self.c.execute("""INSERT INTO scans(target_id, scope, kind, status, started_at, target_ids)
                                VALUES (NULL, 'batch', 'full', 'running', ?, ?)""", (db.iso(), f"[{a}, {b}]")).lastrowid
        self.c.execute("UPDATE targets SET last_attempt_at=?, last_attempt_scan_id=?", (db.iso(), sid))
        with scanner._JOBS_LOCK:
            job = scanner._new_job("batch", "full", None)
            job.update(scope_target_ids=[a, b], scan_id=sid)
        with mock.patch.object(scanner, "cancel_scan", side_effect=lambda jid: job.update(running=False)):
            self.assertEqual(server._stop_seed_scans(a, wait_seconds=1), 1)
        self.c.execute("UPDATE scans SET status='cancelled', finished_at=? WHERE id=?", (db.iso(), sid))
        self.assertIsNotNone(db.one("SELECT interrupted_at FROM scans WHERE id=?", (sid,))["interrupted_at"])
        self.assertEqual([t["id"] for t in scanner.due_targets()], [])
        later = db.now() + timedelta(minutes=16)
        self.assertEqual([t["id"] for t in scanner.due_targets(later)], [a, b])


class SyncCliTests(Base):
    def test_sync_cli_leaves_the_consoles_running_scans_alone(self):
        """`docker exec aether-easm python -m easm.sync --status` runs beside the live console on its database: it
        must not mark the console's running scan as interrupted (that made the seed due again 15 minutes later)."""
        from easm import sync
        tid = self.add("203.0.113.9")
        sid = self.c.execute("INSERT INTO scans(target_id, status, started_at) VALUES (?, 'running', ?)",
                             (tid, db.iso())).lastrowid
        with mock.patch.object(sync, "status", return_value={}), mock.patch("builtins.print"):
            self.assertEqual(sync.main(["--status"]), 0)
        row = db.one("SELECT status, interrupted_at FROM scans WHERE id=?", (sid,))
        self.assertEqual((row["status"], row["interrupted_at"]), ("running", None))
        db.init_db()   # the console's own start-up still recovers it
        self.assertEqual(db.one("SELECT status FROM scans WHERE id=?", (sid,))["status"], "error")

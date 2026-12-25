"""Per-host pipelining of the active phase (easm/scanner.py `_active_one`): a host goes on to its crawl / nuclei /
web & TLS pass as soon as ITS OWN nmap verification finishes, instead of every host waiting for the slowest host's
nmap. The scan's results must not change, a cancel must stop it, and a host whose nmap failed must stay
"unmeasured". nmap / nuclei / the web tools are mocked; throw-away SQLite only. Run:
    python -m unittest discover -s easm/tests -t .
"""
import os
import shutil
import tempfile
import threading
import time
import unittest
from unittest import mock

from easm import db, scanner

_TMP = None
_ORIG_DB = None
NET = "198.51.100.0/28"
HOSTS = [f"198.51.100.{i}" for i in range(1, 7)]


def setUpModule():
    global _TMP, _ORIG_DB
    _TMP = tempfile.mkdtemp(prefix="easm-pipeline-test-")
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


def _nmap_rec(ip, ports=(80,)):
    return {ip: {"ports": [{"port": p, "proto": "tcp", "service": "http", "product": "nginx", "version": f"1.{p}",
                            "source": "nmap"} for p in ports], "vulns": []}}


class PipelineTests(unittest.TestCase):
    def setUp(self):
        _close_conn()
        db.DB_PATH = os.path.join(_TMP, f"easm-{time.time_ns()}.db")
        db._FERNET["checked"] = False
        db.init_db()
        self.c = db.get_conn()
        db.set_settings({"udp_enabled": "1", "deep_recheck_hours": "0", "snapshot_enabled": "0",
                         "mirror_enabled": "0", "cve_match_enabled": "0", "port_close_misses": "1", "verify_workers": "16", "deep_workers": "6"})
        cur = self.c.execute("INSERT INTO targets(label, value, kind, enabled, authorized, schedule_minutes, max_ips, created_at)"
                             " VALUES (?,?,?,?,?,?,?,?)", (NET, NET, "cidr", 1, 1, 1440, 256, db.iso()))
        self.c.commit()
        self.tid = cur.lastrowid
        self.lock = threading.Lock()
        self.ev = {}          # (event, ip) -> time.monotonic()
        self.enrich_calls = []

    def mark(self, what, ip):
        with self.lock:
            self.ev[(what, ip)] = time.monotonic()

    def run_scan(self, nmap_delay, ports=None, nmap_fail=(), on_nmap=None, enrich_delay=0.05, live=HOSTS, disc=None,
                 cached_call=None):
        """Drive scanner._worker over the /28 with mocked discovery / nmap / nuclei / enrich. Returns the job."""
        ports = ports or {}
        disc = disc or {}

        def fake_disc(value, profile, s, phase, cancel_event=None, ports=None, errors=None, exclude=None, status=None):
            return {ip: {p: {"masscan"} for p in disc.get(ip, (80, 8443))} for ip in live}, []

        def fake_detail(ip, pset, profile, s, phase, cancel_event=None, retries=1, errors=None):
            self.mark("nmap_start", ip)
            if on_nmap:
                on_nmap(ip)
            end = time.monotonic() + nmap_delay(ip)
            while time.monotonic() < end:   # a cancelled nmap stops, as the real one does on the cancel event
                if cancel_event is not None and cancel_event.is_set():
                    break
                time.sleep(0.01)
            self.mark("nmap_end", ip)
            if ip in nmap_fail:
                errors.append(ip)   # what a timed-out / crashed nmap reports
                return {}
            return _nmap_rec(ip, ports.get(ip, (80,)))

        def fake_enrich(ip, rec, s, profile, allow_shot=False):
            self.mark("enrich_start", ip)
            with self.lock:
                self.enrich_calls.append((ip, [dict(p) for p in rec["ports"]]))
            time.sleep(enrich_delay)
            self.mark("enrich_end", ip)
            return {"ports": [], "vulns": [{"port": 80, "vuln_id": f"WEB-{ip}", "name": "missing header",
                                            "severity": "low", "cvss": 0, "source": "curl"}],
                    "web": [{"port": 80, "scheme": "http", "status": 200, "title": f"home {ip}"}], "failed": set()}

        def fake_nuclei(ip, ports, phase, cancel_event, urls, status, s):
            self.mark("nuclei", ip)
            return []

        with mock.patch.object(scanner, "have", side_effect=lambda t: t == "nmap"), \
             mock.patch.object(scanner, "_fast_discover", side_effect=fake_disc), \
             mock.patch.object(scanner, "_nmap_detail", side_effect=fake_detail), \
             mock.patch.object(scanner, "_nmap_udp", side_effect=lambda *a, **k: self.mark("udp", "all") or {}), \
             mock.patch.object(scanner, "_run_nuclei", side_effect=fake_nuclei), \
             mock.patch.object(scanner, "cdn_classify", return_value={}), \
             mock.patch.object(scanner.enrich, "enrich_host", side_effect=fake_enrich), \
             mock.patch.object(scanner.enrich, "mirror_site", return_value={}), \
             mock.patch.object(scanner.enrich, "page_snapshot", return_value=None), \
             mock.patch.object(scanner.sources, "passive_many", return_value=[]), \
             mock.patch.object(scanner.sources, "tool_exe", return_value=None), \
             mock.patch.object(scanner, "cached_call", **({"side_effect": cached_call} if cached_call else {"return_value": {}})), \
             mock.patch.object(scanner.intel, "_get", return_value=(None, "offline (test)")), \
             mock.patch.object(scanner.notify, "dispatch", return_value={}):
            job = scanner._new_job("t", "full", self.tid)
            self.job = job
            scanner._worker(job, self.tid, None, "manual", "full", [], False)
        return job

    def scan_row(self):
        return db.one("SELECT * FROM scans WHERE target_id=? ORDER BY id DESC LIMIT 1", (self.tid,))

    # (a) ------------------------------------------------------------------------------------------------------
    def test_a_fast_host_is_enriched_while_a_slow_host_is_still_in_nmap(self):
        slow, fast = HOSTS[0], HOSTS[1]
        seen_version = {}

        def on_nmap(ip):
            if ip != slow:
                return

            def watch():   # while the slow host is in nmap, the fast host's version must already be in the DB
                end = time.monotonic() + 1.5
                while time.monotonic() < end and "v" not in seen_version:
                    r = db.one("SELECT version FROM ports WHERE ip=? AND port=80", (fast,))
                    if r and r["version"]:
                        seen_version["v"] = (r["version"], time.monotonic())
                    time.sleep(0.02)
            threading.Thread(target=watch, daemon=True).start()
        self.run_scan(lambda ip: 2.0 if ip == slow else 0.05, on_nmap=on_nmap)
        self.assertEqual(self.scan_row()["status"], "ok")
        self.assertLess(self.ev[("enrich_start", fast)], self.ev[("nmap_end", slow)])
        self.assertLess(self.ev[("enrich_end", fast)], self.ev[("nmap_end", slow)])
        self.assertLess(self.ev[("nuclei", fast)], self.ev[("nmap_end", slow)])
        # versions land at once (partial apply), not after the whole seed's nmap pass
        self.assertEqual(seen_version["v"][0], "1.80")
        self.assertLess(seen_version["v"][1], self.ev[("nmap_end", slow)])
        # the slow host still gets its own deep pass, after its own nmap
        self.assertGreater(self.ev[("enrich_start", slow)], self.ev[("nmap_end", slow)])
        # UDP runs beside the TCP pass, not after it
        self.assertLess(self.ev[("udp", "all")], self.ev[("nmap_end", slow)])

    # (b) ------------------------------------------------------------------------------------------------------
    def test_b_every_host_lands_with_the_same_results(self):
        ports = {ip: ((80, 443) if i % 2 else (80,)) for i, ip in enumerate(HOSTS)}
        self.run_scan(lambda ip: 0.02 * (int(ip.rsplit(".", 1)[1]) % 3), ports=ports)
        row = self.scan_row()
        self.assertEqual(row["status"], "ok", row["message"])
        # each host enriched exactly once, on the record its nmap pass produced (versions included)
        self.assertEqual(sorted(ip for ip, _ in self.enrich_calls), sorted(HOSTS))
        for ip, eports in self.enrich_calls:
            self.assertEqual(sorted((p["port"], p["version"]) for p in eports if p.get("version")),
                             sorted((p, f"1.{p}") for p in ports[ip]))
        for ip in HOSTS:
            got = {(r["port"], r["version"], r["state"]) for r in db.rows("SELECT port, version, state FROM ports WHERE ip=? AND proto='tcp'", (ip,))}
            for p in ports[ip]:
                self.assertIn((p, f"1.{p}", "open"), got)
            self.assertIsNotNone(db.one("SELECT 1 FROM vulns WHERE ip=? AND vuln_id=?", (ip, f"WEB-{ip}")))
            self.assertIsNotNone(db.one("SELECT 1 FROM web WHERE ip=? AND port=80", (ip,)))
            self.assertTrue((db.one("SELECT deep_fp FROM hosts WHERE ip=?", (ip,)) or {}).get("deep_fp"))
            self.assertIn(("nuclei", ip), self.ev)
        self.assertEqual(self.job["found_vulns"], len(HOSTS))
        self.assertIsNone(db.one("SELECT 1 FROM hosts WHERE ip='198.51.100.9'"))   # not live: never touched

    # (c) ------------------------------------------------------------------------------------------------------
    def test_c_a_cancelled_scan_stops(self):
        many = [f"198.51.100.{i}" for i in range(1, 15)]
        db.set_settings({"verify_workers": "4", "max_tool_procs": "4"})

        def on_nmap(ip):
            if ip == many[0]:
                scanner.cancel_scan(self.job["job_id"])
        t0 = time.monotonic()
        self.run_scan(lambda ip: 0.3, on_nmap=on_nmap, live=many)
        self.assertLess(time.monotonic() - t0, 5)
        self.assertEqual(self.scan_row()["status"], "cancelled")
        started = [ip for (what, ip) in self.ev if what == "nmap_start"]
        self.assertLessEqual(len(started), 4)           # the queued hosts were never handed to nmap
        self.assertEqual(self.enrich_calls, [])          # nor to the deep stage

    # (d) ------------------------------------------------------------------------------------------------------
    def test_d_a_host_whose_nmap_failed_stays_unmeasured(self):
        bad, good = HOSTS[0], HOSTS[1]
        both = {bad: (80, 8443), good: (80, 8443)}
        self.run_scan(lambda ip: 0.01, ports=both, live=[bad, good])     # baseline: 8443 open on both
        self.assertEqual(self.scan_row()["status"], "ok")
        self.c.execute("UPDATE hosts SET deep_fp=NULL, deep_at=NULL")
        self.c.commit()
        self.enrich_calls.clear()
        # second scan: nmap fails on `bad`; `good` no longer has 8443
        self.run_scan(lambda ip: 0.01, ports={good: (80,)}, nmap_fail={bad}, live=[bad, good], disc={good: (80,), bad: (80,)})
        row = self.scan_row()
        self.assertIn("nmap verification incomplete on 1 host(s)", row["message"])
        st = {(r["ip"], r["port"]): r["state"] for r in db.rows("SELECT ip, port, state FROM ports WHERE proto='tcp'")}
        self.assertEqual(st[(good, 8443)], "closed")     # measured: the miss counts
        self.assertEqual(st[(bad, 8443)], "open")        # unmeasured: its silence closes nothing
        self.assertEqual(st[(bad, 80)], "open")
        # its deep pass ran only on what discovery / earlier scans know — never on versions nmap did not measure
        bad_calls = [ps for ip, ps in self.enrich_calls if ip == bad]
        self.assertTrue(bad_calls)
        for ps in bad_calls:
            self.assertEqual([p for p in ps if p.get("version")], [])
        # and a failed verification is no baseline for skipping the slow engines next time
        self.assertFalse((db.one("SELECT deep_fp FROM hosts WHERE ip=?", (bad,)) or {}).get("deep_fp"))
        self.assertTrue((db.one("SELECT deep_fp FROM hosts WHERE ip=?", (good,)) or {}).get("deep_fp"))

    def test_d_a_raising_nmap_marks_the_host_unreliable_and_the_others_finish(self):
        bad = HOSTS[2]

        def detail_raises(ip):
            if ip == bad:
                raise RuntimeError("nmap crashed")
        self.run_scan(lambda ip: 0.01, on_nmap=detail_raises)
        row = self.scan_row()
        self.assertEqual(row["status"], "ok", row["message"])
        self.assertIn("nmap verification incomplete on 1 host(s)", row["message"])
        for ip in HOSTS:
            if ip != bad:
                self.assertEqual((db.one("SELECT version FROM ports WHERE ip=? AND port=80", (ip,)) or {}).get("version"), "1.80")
        self.assertFalse((db.one("SELECT deep_fp FROM hosts WHERE ip=?", (bad,)) or {}).get("deep_fp"))

    def test_concurrency_stays_bounded(self):
        """Total busy workers never exceed the larger of verify_workers / deep_workers."""
        many = [f"198.51.100.{i}" for i in range(1, 15)]
        db.set_settings({"verify_workers": "4", "deep_workers": "3", "max_tool_procs": "12"})
        busy = {"n": 0, "max": 0}

        def enter(_ip=None):
            with self.lock:
                busy["n"] += 1
                busy["max"] = max(busy["max"], busy["n"])

        def leave():
            with self.lock:
                busy["n"] -= 1
        orig_detail_mark = self.mark

        def mark(what, ip):
            orig_detail_mark(what, ip)
            if what in ("nmap_start", "enrich_start"):
                enter()
            elif what in ("nmap_end", "enrich_end"):
                leave()
        self.mark = mark
        self.run_scan(lambda ip: 0.05 + 0.05 * (int(ip.rsplit(".", 1)[1]) % 4), live=many, enrich_delay=0.1)
        self.assertEqual(self.scan_row()["status"], "ok")
        self.assertLessEqual(busy["max"], 4)
        self.assertEqual(len(self.enrich_calls), len(many))


    def test_owner_lookups_overlap_the_scan_and_never_hold_its_end(self):
        """RDAP / routing used to start only after every host's web & TLS pass, one wait per host on the scan's own
        thread (127 s for one host on a network that drops the connection). They now start as each host is
        verified, and the end of the scan waits at most identity_wait for the ones still running."""
        db.set_settings({"identity_wait": "0.3"})
        started, nmap_done = {}, {}
        slow = HOSTS[0]

        def identities(ips, workers=1):
            ip = ips[0]
            started[ip] = time.monotonic()
            if ip == slow:
                time.sleep(2.0)   # an owner lookup that does not answer in time
            return {ip: {"asn": "AS64500", "asn_holder": "TEST-NET", "org": "Example", "whois": {}}}

        def on_nmap(ip):
            nmap_done.setdefault("first", time.monotonic())
        t0 = time.monotonic()
        # HOSTS are documentation addresses, which are never sent to an outside service: count them as public here
        with mock.patch.object(scanner.intel, "identities", side_effect=identities), \
                mock.patch.object(scanner.intel, "is_public", return_value=True):
            self.run_scan(lambda ip: 0.4 if ip == HOSTS[-1] else 0.05, on_nmap=on_nmap,
                          cached_call=lambda ns, key, ttl, fn, *a, **kw: fn())
            took = time.monotonic() - t0
            last_nmap_end = max(v for (what, _ip), v in self.ev.items() if what == "nmap_end")
            self.assertEqual(set(started), set(HOSTS))
            # the hosts verified early were being looked up while the last host was still in nmap
            self.assertLess(min(started.values()), last_nmap_end)
            self.assertLess(took, 2.0)   # the scan did not wait out the slow lookup
            row = self.scan_row()
            self.assertIn("owner lookup (RDAP / routing) still running for 1 host", row["message"])
            self.assertEqual(db.one("SELECT asn FROM hosts WHERE ip=?", (HOSTS[1],))["asn"], "AS64500")
            time.sleep(2.2)   # the slow one finishes in the background and writes its own host
            self.assertEqual(db.one("SELECT asn FROM hosts WHERE ip=?", (slow,))["asn"], "AS64500")

    def test_private_addresses_are_never_sent_to_outside_lookups(self):
        from easm import intel, sources
        with mock.patch.object(intel, "_get") as g, mock.patch.object(sources, "internetdb") as idb:
            self.assertEqual(intel.host_identity("10.1.2.3"), {})
            self.assertEqual(intel.host_identity("127.0.77.10"), {})
            out = sources.passive_lookup("192.168.1.10", {"passive_sources": "internetdb"})
            prof = intel.passive_profile("100.64.0.9")
        g.assert_not_called()
        idb.assert_not_called()
        self.assertEqual(out["errors"], {})
        self.assertIn("scope", prof["errors"])
        self.assertTrue(intel.is_public("8.8.8.8"))
        self.assertFalse(intel.is_public("::1"))
        self.assertFalse(intel.is_public("::ffff:10.0.0.1"))

if __name__ == "__main__":
    unittest.main()

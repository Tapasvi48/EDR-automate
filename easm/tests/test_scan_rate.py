"""One packet-rate ceiling for every scanner (scan_rate_pps), masscan's command, the time-bounded full sweep and a
subnet seed's asset list (user report, Dec 24: a /26 seed at 3,000 pps took a home laptop and its router down, and a
host with no open port took minutes)."""
import os
import shutil
import tempfile
import threading
import time
import unittest
from unittest import mock

from fastapi import HTTPException

from easm import db, ratebudget, scanner, server, ui_explorer

_TMP = None
_ORIG = None


def setUpModule():
    global _TMP, _ORIG
    _TMP = tempfile.mkdtemp(prefix="easm-rate-")
    _ORIG = db.DB_PATH


def tearDownModule():
    _close()
    db.DB_PATH = _ORIG
    shutil.rmtree(_TMP, ignore_errors=True)


def _close():
    c = getattr(db._local, "conn", None)
    if c is not None:
        c.close()
        db._local.conn = None


class Base(unittest.TestCase):
    def setUp(self):
        _close()
        db.DB_PATH = os.path.join(_TMP, f"r-{time.time_ns()}.db")
        db._FERNET["checked"] = False
        db.init_db()
        self.c = db.get_conn()
        ratebudget.BUDGET.__init__()


class RateSettings(unittest.TestCase):
    def test_defaults_and_floor(self):
        self.assertEqual(db.DEFAULT_SETTINGS["scan_rate_pps"], "1000")
        self.assertEqual(ratebudget.total({}), 1000)
        self.assertEqual(ratebudget.total({"scan_rate_pps": "5"}), ratebudget.MIN_PPS)
        self.assertEqual(ratebudget.total({"scan_rate_pps": "50"}), 50)
        self.assertEqual(ratebudget.total({"scan_rate_pps": "junk"}), 1000)
        # fast_rate never goes above the ceiling
        self.assertEqual(ratebudget.discovery_rate({"fast_rate": "3000", "scan_rate_pps": "1000"}), 1000)
        self.assertEqual(ratebudget.discovery_rate({"fast_rate": "200", "scan_rate_pps": "1000"}), 200)
        # a full verify pool fits the ceiling exactly
        # at least 250/s per run (a lone host got 62/s before and its verify took 3x longer); the Budget keeps the sum
        self.assertEqual(ratebudget.probe_rate({"scan_rate_pps": "1000", "verify_workers": "16"}), 250)
        self.assertEqual(ratebudget.probe_rate({"scan_rate_pps": "4000", "verify_workers": "8"}), 500)
        self.assertEqual(ratebudget.probe_rate({"scan_rate_pps": "50", "verify_workers": "32"}), 50)

    def test_setting_is_validated(self):
        self.assertEqual(server._validate_setting("scan_rate_pps", "50"), "50")
        self.assertEqual(server._validate_setting("fast_rate", "50"), "50")   # lower than the old floor of 100
        with self.assertRaises(HTTPException):
            server._validate_setting("scan_rate_pps", "5")
        with self.assertRaises(HTTPException):
            server._validate_setting("masscan_wait", "0")


class Commands(unittest.TestCase):
    def test_masscan_command(self):
        cmd = scanner._disc_cmd("masscan", "198.51.100.0/26", False, "80,443", 250, wait=5)
        self.assertEqual(cmd[cmd.index("--rate") + 1], "250")
        self.assertEqual(cmd[cmd.index("--wait") + 1], "5")
        self.assertEqual(cmd[cmd.index("--retries") + 1], "0")
        self.assertIn("198.51.100.0/26", cmd)
        self.assertEqual(scanner._disc_cmd("masscan", "198.51.100.1", True, None, 1000)[3], "1-65535")

    def test_nmap_discovery_has_a_max_rate(self):
        cmd = scanner._disc_cmd("nmap", "198.51.100.1", False, "80", 300)
        self.assertEqual(cmd[cmd.index("--max-rate") + 1], "300")
        self.assertEqual(cmd[cmd.index("--min-rate") + 1], "300")

    def test_verify_and_udp_take_their_share(self):
        s = {"scan_rate_pps": "50", "verify_workers": "8", "rate_limit": "1000"}
        for cmd in (scanner._nmap_detail_cmd("198.51.100.1", [80], "standard", s), scanner._nmap_udp_cmd("198.51.100.1", s)[0]):
            self.assertEqual(cmd[cmd.index("--max-rate") + 1], "50")
            self.assertEqual(cmd[cmd.index("--min-rate") + 1], "50")   # never above --max-rate (nmap refuses)
        ident = scanner._nmap_ident_cmd("198.51.100.1", [5060], s)
        self.assertEqual(ident[ident.index("--max-rate") + 1], "50")
        low = scanner._nmap_detail_cmd("198.51.100.1", [80], "standard", dict(s, rate_limit="20"))
        self.assertEqual(low[low.index("--min-rate") + 1], "20")

    def test_apply_rewrites_rates(self):
        m = ratebudget.apply(["masscan", "1.2.3.4", "-p", "80", "--rate", "3000"], 120)
        self.assertEqual(m[m.index("--rate") + 1], "120")
        n = ratebudget.apply(["nmap", "-sV", "--min-rate", "1000", "-p", "80", "1.2.3.4"], 40)
        self.assertEqual(n[n.index("--max-rate") + 1], "40")
        self.assertEqual(n[n.index("--min-rate") + 1], "40")
        self.assertEqual(n[-1], "1.2.3.4")   # the target stays last
        k = ratebudget.apply(["naabu", "-rate", "1000", "-host", "1.2.3.4"], 75)
        self.assertEqual(k[k.index("-rate") + 1], "75")
        self.assertEqual(ratebudget.role(["nmap", "-sn", "1.2.3.0/24"]), "probe")
        self.assertEqual(ratebudget.role(["nmap", "-n", "-Pn", "-p", "80", "1.2.3.4"]), "discovery")
        self.assertIsNone(ratebudget.role(["nuclei", "-l", "x"]))
        # a verify built for a 32-host pool keeps its smaller share; one without --max-rate gets the default share
        self.assertEqual(ratebudget.wanted(["nmap", "-sV", "--max-rate", "31", "x"], {"scan_rate_pps": "1000"})[0], 31)
        self.assertEqual(ratebudget.wanted(["nmap", "-sV", "x"], {"scan_rate_pps": "1000", "verify_workers": "16"})[0], 250)

    def test_preview_shows_the_rate(self):
        from easm import policy
        _close()
        db.DB_PATH = os.path.join(_TMP, f"p-{time.time_ns()}.db")
        db.init_db()
        s = dict(db.get_settings(), scan_rate_pps="300", fast_rate="3000")
        out = scanner.command_preview(policy.PROFILES["standard"], s)
        cmds = " | ".join(c["cmd"] for c in out["ports"])
        self.assertIn("--rate 300", cmds)
        self.assertIn("--wait 5", cmds)
        self.assertIn("packet-rate ceiling 300 packets/s", cmds)
        self.assertIn("--max-rate", " ".join(c["cmd"] for c in out["verify"]))


class BudgetTests(Base):
    def test_concurrent_runs_never_exceed_the_ceiling(self):
        db.set_settings({"scan_rate_pps": "300", "verify_workers": "4"})
        live, peak, seen = [0], [0], []
        lock = threading.Lock()

        def fake_inner(cmd, timeout, cancel_event=None, **kw):
            flag = "--rate" if cmd[0] == "masscan" else "--max-rate"
            r = int(cmd[cmd.index(flag) + 1])
            with lock:
                live[0] += r
                peak[0] = max(peak[0], live[0])
                seen.append((cmd[0], r))
            time.sleep(0.05)
            with lock:
                live[0] -= r
            return mock.Mock(returncode=0, stdout="", stderr="")
        cmds = [["masscan", "198.51.100.1", "-p", "80", "--rate", "1000"]] * 3 + \
               [["nmap", "-sV", "--min-rate", "1000", "-p", "80", "198.51.100.1"]] * 8
        with mock.patch.object(scanner, "_run_cancellable_inner", side_effect=fake_inner), \
             mock.patch.object(scanner, "_record_artifact"):
            ts = [threading.Thread(target=scanner._run_cancellable, args=(c, 60)) for c in cmds]
            for t in ts:
                t.start()
            for t in ts:
                t.join()
        self.assertEqual(len(seen), 11)
        self.assertLessEqual(peak[0], 300)
        nm = [r for tool, r in seen if tool == "nmap"]
        self.assertTrue(nm and all(62 <= r <= 250 for r in nm), nm)   # wants 250, starts with at least a quarter
        self.assertTrue(all(r <= 300 for tool, r in seen if tool == "masscan"))
        self.assertEqual(ratebudget.BUDGET.used, 0)

    def test_waiting_for_budget_is_cancellable(self):
        ev = threading.Event()
        b = ratebudget.Budget()
        b.acquire(100, 100, 100)
        ev.set()
        with self.assertRaises(ratebudget.Cancelled):
            b.acquire(50, 50, 100, cancel_event=ev, poll=0.01)
        self.assertEqual(b.used, 100)

    def test_a_slower_start_gets_a_longer_time_limit(self):
        db.set_settings({"scan_rate_pps": "100"})
        got = {}

        def fake_inner(cmd, timeout, cancel_event=None, **kw):
            got["cmd"], got["timeout"] = cmd, timeout
            return mock.Mock(returncode=0, stdout="", stderr="")
        with mock.patch.object(scanner, "_run_cancellable_inner", side_effect=fake_inner), \
             mock.patch.object(scanner, "_record_artifact"):
            scanner._run_cancellable(["masscan", "198.51.100.1", "-p", "1-65535", "--rate", "1000"], 100)
        self.assertEqual(got["cmd"][got["cmd"].index("--rate") + 1], "100")
        self.assertEqual(got["timeout"], 1001)   # rate was capped from 1,000 to 100 -> 10x the limit


class FullSweepBounds(unittest.TestCase):
    def test_one_stage_time_rule(self):
        s = {"scan_rate_pps": "1000", "fast_rate": "1000", "full_sweep_one_stage_secs": "90"}
        self.assertTrue(scanner.full_sweep_one_stage_ok(1, s)[0])      # 1 address: ~66 s
        self.assertFalse(scanner.full_sweep_one_stage_ok(1, dict(s, full_sweep_one_stage_secs="30"))[0])
        self.assertFalse(scanner.full_sweep_one_stage_ok(64, s)[0])    # a /26: ~70 min
        self.assertFalse(scanner.full_sweep_one_stage_ok(1, dict(s, scan_rate_pps="50"))[0])   # ~22 min at 50 pps
        self.assertTrue(scanner.full_sweep_one_stage_ok(64, dict(s, full_sweep_one_stage_secs="0"))[0])

    def test_max_minutes_defers_the_rest(self):
        s = {"scan_rate_pps": "1000", "fast_rate": "1000", "full_sweep_max_minutes": "3"}
        hosts = [f"198.51.100.{i}" for i in range(10)]
        keep, later = scanner.full_sweep_fit(hosts, s, swept_before=lambda ip: ip.endswith(".0"))
        self.assertEqual(len(keep), 2)   # 180 s / 65.5 s per host
        self.assertNotIn("198.51.100.0", keep)   # a host swept before goes last
        self.assertEqual(len(keep) + len(later), 10)
        self.assertEqual(scanner.full_sweep_fit(hosts, dict(s, full_sweep_max_minutes="0")), (hosts, []))


class SilentHostSweep(Base):
    def _scan(self, value, settings, answer=None):
        db.set_settings(settings)
        tid = self.c.execute("INSERT INTO targets(label, kind, value, authorized, enabled, schedule_minutes, max_ips, created_at)"
                             " VALUES ('s','ip',?,1,1,0,256,?)", (value, db.iso())).lastrowid
        self.c.commit()
        top, full = [], []

        def fake_disc(value, profile, s, phase, cancel_event=None, ports=None, errors=None, exclude=None, status=None):
            (full if ports is None else top).append(value)
            return (answer or {}), []
        with mock.patch.object(scanner, "have", side_effect=lambda t: t in ("nmap", "masscan")), \
             mock.patch.object(scanner, "_fast_discover", side_effect=fake_disc), \
             mock.patch.object(scanner, "_nmap_detail", return_value={}), \
             mock.patch.object(scanner, "_nmap_udp", return_value={}), \
             mock.patch.object(scanner, "_run_nuclei", return_value=({}, set())), \
             mock.patch.object(scanner, "cdn_classify", return_value={}), \
             mock.patch.object(scanner.enrich, "enrich_host", return_value={"ports": [], "vulns": [], "web": [], "failed": set()}), \
             mock.patch.object(scanner.enrich, "mirror_site"), \
             mock.patch.object(scanner.sources, "passive_many", return_value=[]), \
             mock.patch.object(scanner.sources, "tool_exe", return_value=None), \
             mock.patch.object(scanner, "cached_call", return_value={}), \
             mock.patch.object(scanner.notify, "dispatch", return_value={}):
            job = scanner._new_job("t", "full", tid)
            scanner._worker(job, tid, None, "manual", "full", [], False, "ondemand")
        scan = db.one("SELECT message FROM scans ORDER BY id DESC LIMIT 1") or {}
        return top, full, scan.get("message") or ""

    def test_silent_address_at_a_low_rate_gets_top_ports_only(self):
        top, full, msg = self._scan("45.33.32.9", {"scan_rate_pps": "50"})
        self.assertEqual(top, ["45.33.32.9"])
        self.assertEqual(full, [])
        self.assertIn("two stages", msg)

    def test_one_address_at_the_default_rate_is_one_pass(self):
        """1 address x 65,535 ports at 1,000 pps is ~66 s, within full_sweep_one_stage_secs (180): a single address is
        swept in one masscan pass, with no top-port liveness pre-pass — there is nothing to narrow down on one host,
        so the pre-pass was a second, redundant masscan. A low rate, where the full sweep is slow, still goes two
        stages (test_silent_address_at_a_low_rate_gets_top_ports_only)."""
        top, full, _msg = self._scan("45.33.32.9", {})
        self.assertEqual((top, full), ([], ["45.33.32.9"]))
        top, full, _msg = self._scan("45.33.32.10", {}, answer={"45.33.32.10": {80: {"masscan"}}})
        self.assertEqual((top, full), ([], ["45.33.32.10"]))

    def test_one_address_with_a_generous_time_rule_keeps_one_pass(self):
        top, full, _msg = self._scan("45.33.32.9", {"full_sweep_one_stage_secs": "90"})
        self.assertEqual((top, full), ([], ["45.33.32.9"]))

    def test_a_26_is_two_stage_and_every_address_is_swept(self):
        top, full, _msg = self._scan("45.33.32.0/26", {})
        swept = set(" ".join(top).split())
        self.assertEqual(len(swept), 64)   # network and broadcast address included
        self.assertIn("45.33.32.0", swept)
        self.assertIn("45.33.32.63", swept)
        self.assertEqual(full, [])         # nothing answered: no 65,535-port pass on 64 silent addresses


class SeedAssets(Base):
    def setUp(self):
        super().setUp()
        add = lambda v, k: self.c.execute("INSERT INTO targets(label, kind, value, authorized, enabled, schedule_minutes, max_ips, created_at)"
                                          " VALUES (?,?,?,1,1,0,256,?)", (v, k, v, db.iso())).lastrowid
        self.net = add("198.51.100.0/26", "cidr")
        self.other = add("198.51.100.7", "ip")
        self.dom = add("example.com", "host")
        for ip, tid, name, up in (("198.51.100.1", self.net, "", 1), ("198.51.100.7", self.other, "www.example.com", 1),
                                  ("198.51.100.63", self.other, "", 1), ("198.51.100.64", self.net, "", 1),
                                  ("198.51.100.20", self.net, "", 0)):
            self.c.execute("INSERT INTO hosts(ip, ip_num, target_id, up, hostname, first_seen, last_seen) VALUES (?,?,?,?,?,?,?)",
                           (ip, db.ip_to_num(ip), tid, up, name, db.iso(), db.iso()))
        self.c.execute("INSERT INTO ports(ip, port, proto, state, service, first_seen, last_seen) VALUES ('198.51.100.7',443,'tcp','open','https',?,?)",
                       (db.iso(), db.iso()))
        self.c.execute("INSERT INTO vulns(ip, port, vuln_id, name, severity, source, status, first_seen, last_seen) "
                       "VALUES ('198.51.100.63',22,'CVE-1','x','high','nmap','open',?,?)", (db.iso(), db.iso()))
        self.c.commit()

    def req(self, **q):
        r = mock.MagicMock()
        r.query_params = q
        return r

    def test_subnet_seed_lists_every_host_inside_it(self):
        out = server.target_assets(self.net, self.req())
        ips = [r["ip"] for r in out["rows"]]
        # .64 was scanned under the /26 seed (it is outside it now), .7 and .63 by another seed: all belong here
        self.assertEqual(ips, ["198.51.100.1", "198.51.100.7", "198.51.100.63", "198.51.100.64"])
        by = {r["ip"]: r for r in out["rows"]}
        self.assertEqual(by["198.51.100.7"]["match"], "range")
        self.assertEqual(by["198.51.100.1"]["match"], "seed")
        self.assertEqual(by["198.51.100.7"]["open_ports"], 1)
        self.assertEqual(by["198.51.100.63"]["vulns_high"], 1)
        self.assertEqual(out["totals"], {"assets": 5, "live": 4, "open_ports": 1, "vulns_open": 1,
                                         "vulns_open_all": 1})   # assets: down too
        self.assertEqual(out["seed"]["first"], "198.51.100.0")
        self.assertEqual(out["seed"]["last"], "198.51.100.63")
        self.assertEqual(len(server.target_assets(self.net, self.req(up="all"))["rows"]), 5)
        self.assertEqual([r["ip"] for r in server.target_assets(self.net, self.req(q="100.6"))["rows"]],
                         ["198.51.100.63", "198.51.100.64"])
        self.assertEqual(server.target_assets(self.net, self.req(size="2", page="2"))["total"], 4)
        with self.assertRaises(HTTPException):
            server.target_assets(99999, self.req())

    def test_domain_seed_and_counts(self):
        out = server.target_assets(self.dom, self.req())
        self.assertEqual([r["ip"] for r in out["rows"]], ["198.51.100.7"])
        self.assertEqual(out["rows"][0]["match"], "hostname")
        rows = {r["id"]: r for r in server.targets()["rows"]}
        self.assertEqual(rows[self.net]["hosts_up"], 4)
        self.assertEqual(rows[self.net]["assets"], 5)
        self.assertEqual(rows[self.net]["open_ports"], 1)
        self.assertEqual(rows[self.net]["vulns_open"], 1)
        self.assertEqual(rows[self.other]["hosts_up"], 2)
        self.assertEqual(rows[self.dom]["hosts_up"], 1)

    def test_host_lists_filter_by_seed_range(self):
        out = server.hosts(self.req(target=str(self.net)))
        self.assertEqual(sorted(r["ip"] for r in out["rows"]),
                         ["198.51.100.1", "198.51.100.63", "198.51.100.64", "198.51.100.7"])
        w = ui_explorer.Where()
        ui_explorer._host_filters(w, {"target": str(self.net)}, "host")
        sql, prm = w.sql()
        n = self.c.execute(f"SELECT COUNT(*) FROM hosts h WHERE {sql}", prm).fetchone()[0]
        self.assertEqual(n, 5)   # the explorer's seed filter (#qips?target=) counts down hosts too: its own up filter

    def test_iter_scope_yields_every_address(self):
        self.assertEqual(len(list(db.iter_scope("198.51.100.0/26"))), 64)
        self.assertEqual(db.seed_span("198.51.100.0/30"), (db.ip_to_num("198.51.100.0"), db.ip_to_num("198.51.100.3")))
        self.assertIsNone(db.seed_span("example.com"))


if __name__ == "__main__":
    unittest.main()

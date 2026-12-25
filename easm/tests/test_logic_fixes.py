"""Regression tests for logic bugs found in the Dec 25 backend review: counts that disagreed with the pages they link
to, triage lost on re-import, and similar. Throw-away SQLite only; nothing is scanned.
Run:  python -m pytest -q easm/tests/test_logic_fixes.py"""
import os
import shutil
import tempfile
import time
import unittest
from unittest import mock

from easm import auth, db

PW = "correct-horse-battery"
_TMP = None
_ORIG_DB = None


def setUpModule():
    global _TMP, _ORIG_DB
    _TMP = tempfile.mkdtemp(prefix="easm-logic-test-")
    _ORIG_DB = db.DB_PATH


def tearDownModule():
    _close()
    db.DB_PATH = _ORIG_DB
    shutil.rmtree(_TMP, ignore_errors=True)


def _close():
    c = getattr(db._local, "conn", None)
    if c is not None:
        c.close()
        db._local.conn = None


def _fresh_db():
    _close()
    db.DB_PATH = os.path.join(_TMP, f"easm-{time.time_ns()}.db")
    db._FERNET["checked"] = False
    db.init_db()


def _host(ip, tid, up=1):
    db.get_conn().execute("INSERT INTO hosts(ip, ip_num, target_id, up, first_seen, last_seen) VALUES (?,?,?,?,?,?)",
                          (ip, db.ip_to_num(ip), tid, up, db.iso(), db.iso()))


def _vuln(ip, vid, source, status="open", severity="high", port=443):
    cur = db.get_conn().execute(
        """INSERT INTO vulns(ip, port, vuln_id, name, severity, cvss, source, status, first_seen, last_seen)
           VALUES (?,?,?,?,?,?,?,?,?,?)""", (ip, port, vid, vid, severity, 7.5, source, status, db.iso(), db.iso()))
    return cur.lastrowid


class ApiBase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from fastapi.testclient import TestClient
        from easm import server
        cls.TestClient = TestClient
        cls.server = server

    def setUp(self):
        _fresh_db()
        auth.reset_rate_limits()
        self._env = mock.patch.dict(os.environ, {"EASM_API_TOKEN": "", "EASM_COOKIE_SECURE": "auto"})
        self._env.start()
        auth.create_user("adm", PW, "admin", must_change=False)

    def tearDown(self):
        self._env.stop()

    def client(self):
        c = self.TestClient(self.server.app)
        r = c.post("/api/easm/auth/login", json={"username": "adm", "password": PW})
        self.assertEqual(r.status_code, 200, r.text)
        c.headers["X-CSRF-Token"] = c.cookies.get(auth.CSRF_COOKIE)
        return c

    def get(self, path):
        r = self.client().get("/api/easm" + path)
        self.assertEqual(r.status_code, 200, r.text)
        return r.json()


class SeedFindingCounts(ApiBase):
    """The seed list and a seed's asset list counted every status='open' row: passive third-party claims were counted
    (the console counts active findings by default) and in-progress findings were not."""

    def _seed(self):
        c = db.get_conn()
        tid = c.execute("INSERT INTO targets(label, kind, value, enabled, created_at) VALUES ('net','cidr','198.18.0.0/26',1,?)",
                        (db.iso(),)).lastrowid
        _host("198.18.0.5", tid)
        _vuln("198.18.0.5", "CVE-2021-41773", "nuclei")                         # active, open
        _vuln("198.18.0.5", "CVE-2023-44487", "nuclei", status="in-progress")    # active, being worked on
        _vuln("198.18.0.5", "CVE-2022-0778", "internetdb", port=0)               # passive claim
        _vuln("198.18.0.5", "TLS-EXPIRED", "testssl", status="fixed")            # closed
        c.commit()
        return tid

    def test_seed_list_counts_active_findings_by_default(self):
        tid = self._seed()
        row = {r["id"]: r for r in self.get("/targets")["rows"]}[tid]
        self.assertEqual(row["vulns_open"], 2)
        self.assertEqual(row["vulns_open_all"], 3)
        row = {r["id"]: r for r in self.get("/targets?evidence=all")["rows"]}[tid]
        self.assertEqual(row["vulns_open"], 3)

    def test_seed_assets_count_active_findings_by_default(self):
        tid = self._seed()
        d = self.get(f"/targets/{tid}/assets")
        self.assertEqual(d["totals"]["vulns_open"], 2)
        self.assertEqual(d["totals"]["vulns_open_all"], 3)
        self.assertEqual(d["rows"][0]["vulns_open"], 2)
        self.assertEqual(d["rows"][0]["vulns_high"], 2)
        # the same number the Vulnerabilities page shows for the seed's host
        self.assertEqual(self.get("/vulns?ip=198.18.0.5&status=open|in-progress").get("total"), 2)


if __name__ == "__main__":
    unittest.main()


class ImportKeepsTriage(ApiBase):
    """Re-importing a scanner export set status='open' on every finding it listed: a finding marked false positive,
    risk-accepted or in progress went back to open (the scanner itself keeps those), and host risk scores were not
    recomputed after an import."""
    CSV = "Plugin ID,CVE,Risk,Host,Port,Name\n10001,CVE-2021-41773,Critical,198.18.0.9,443,Apache path traversal\n" \
          "10002,,High,198.18.0.9,22,Weak SSH\n"

    def _import(self):
        r = self.client().post("/api/easm/import/nessus", json={"format": "nessus-csv", "csv": self.CSV})
        self.assertEqual(r.status_code, 200, r.text)
        return r.json()

    def test_reimport_keeps_false_positive_and_in_progress(self):
        from easm import workflow
        self._import()
        ids = {r["vuln_id"]: r["id"] for r in db.rows("SELECT id, vuln_id FROM vulns WHERE ip='198.18.0.9'")}
        workflow.update([ids["CVE-2021-41773"]], {"status": "false_positive"})
        workflow.update([ids["nessus-10002"]], {"status": "in-progress"})
        self._import()
        st = {r["vuln_id"]: r["status"] for r in db.rows("SELECT vuln_id, status FROM vulns WHERE ip='198.18.0.9'")}
        self.assertEqual(st["CVE-2021-41773"], "accepted")
        self.assertEqual(st["nessus-10002"], "in-progress")
        w = db.one("SELECT resolution FROM finding_workflow WHERE vid=?", (ids["CVE-2021-41773"],))
        self.assertEqual(w["resolution"], "false_positive")

    def test_reimport_reopens_a_fixed_finding_and_scores_the_host(self):
        self._import()
        self.assertGreater(db.one("SELECT risk FROM hosts WHERE ip='198.18.0.9'")["risk"], 0)
        db.get_conn().execute("UPDATE vulns SET status='fixed', miss_count=2 WHERE ip='198.18.0.9'")
        db.get_conn().execute("UPDATE hosts SET risk=0 WHERE ip='198.18.0.9'")
        self._import()
        rows = db.rows("SELECT status, miss_count FROM vulns WHERE ip='198.18.0.9'")
        self.assertEqual({(r["status"], r["miss_count"]) for r in rows}, {("open", 0)})
        self.assertGreater(db.one("SELECT risk FROM hosts WHERE ip='198.18.0.9'")["risk"], 0)


class SettingsThatBrokeScans(ApiBase):
    """Settings the scan code reads with int() / float() or hands to nmap were stored unchecked: "abc" in
    ident_host_timeout or identity_wait ended every scan with an error, and nmap refuses a version intensity above 9.
    "inf" in any numeric setting answered 500."""

    def put(self, **kw):
        return self.client().put("/api/easm/settings", json=kw)

    def test_bad_numbers_are_refused(self):
        for k, v in (("ident_host_timeout", "abc"), ("identity_wait", "x"), ("ident_max_ports", "-1"),
                     ("ident_version_intensity", "12"), ("nuclei_template_days", "0"), ("nmap_script_timeout", "abc"),
                     ("nmap_version_intensity", "12"), ("nmap_version_intensity", "fast"), ("fast_rate", "inf"),
                     ("outside_connect_timeout", "soon")):
            with self.subTest(k=k, v=v):
                self.assertEqual(self.put(**{k: v}).status_code, 400)
        self.assertEqual(db.get_settings()["identity_wait"], db.DEFAULT_SETTINGS["identity_wait"])

    def test_good_values_still_save(self):
        r = self.put(ident_host_timeout="90", identity_wait="0", nmap_script_timeout="", nmap_version_intensity="light")
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(self.put(nmap_version_intensity="7", nmap_script_timeout="30").status_code, 200)
        s = db.get_settings()
        self.assertEqual((s["ident_host_timeout"], s["nmap_version_intensity"], s["nmap_script_timeout"]), ("90", "7", "30"))

    def test_profile_tuning_checks_the_version_intensity(self):
        from easm import policy
        self.assertEqual(policy.validate_tuning({"nmap_version_intensity": "light"}), ({"nmap_version_intensity": "light"}, []))
        self.assertEqual(policy.validate_tuning({"nmap_version_intensity": 7}), ({"nmap_version_intensity": "7"}, []))
        clean, errs = policy.validate_tuning({"nmap_version_intensity": 50})
        self.assertIsNone(clean)
        self.assertTrue(errs)


class RemoteBase(unittest.TestCase):
    """A seed 203.0.113.0/30 and a registered scanner; nothing is sent anywhere."""

    def setUp(self):
        from easm import remote, scanner
        self.remote = remote
        _fresh_db()
        self._notify = mock.patch.object(scanner.notify, "dispatch", return_value={})
        self._notify.start()
        c = db.get_conn()
        self.tid = c.execute("INSERT INTO targets(label, kind, value, authorized, enabled, schedule_minutes, max_ips, created_at)"
                             " VALUES ('seed','cidr','203.0.113.0/30',1,1,0,16,?)", (db.iso(),)).lastrowid
        node, token = remote.create_node("laptop", "tester")
        self.auth = remote.authenticate_node(node["id"], token)

    def tearDown(self):
        self._notify.stop()

    def payload(self, ports=(22, 443)):
        return {"scan": {"status": "ok"}, "hosts": [{"ip": "203.0.113.1"}],
                "ports": [{"ip": "203.0.113.1", "port": p, "proto": "tcp", "service": "ssh", "source": "nmap"} for p in ports],
                "vulns": [], "web": [], "ran_engines": ["nmap"], "close_vulns": True, "close_ports": True}


class RestartWithRemoteScans(RemoteBase):
    """A console restart marked every 'running' scan interrupted, the ones a remote scanner (or a laptop push) was still
    running too, and left a job that was mid-ingest 'ingesting': the worker's retried upload was answered "already
    closed" (409) and the laptop's retried push "duplicate", so the results were dropped."""

    def test_remote_scan_survives_a_restart_and_a_local_one_does_not(self):
        rid, sid = self.remote.dispatch(self.auth["id"], db.one("SELECT * FROM targets WHERE id=?", (self.tid,)))
        self.remote.next_job(self.auth, {}, "127.0.0.1")
        local = db.get_conn().execute("INSERT INTO scans(target_id, status, started_at) VALUES (?, 'running', ?)",
                                      (self.tid, db.iso())).lastrowid
        self.assertEqual(db.recover_interrupted(), [local])
        row = db.one("SELECT status, interrupted_at FROM scans WHERE id=?", (sid,))
        self.assertEqual((row["status"], row["interrupted_at"]), ("running", None))
        res = self.remote.finish(self.auth, rid, {"ok": True, "payload": self.payload()})
        self.assertEqual(res["status"], "ok")
        self.assertEqual(db.one("SELECT status FROM scans WHERE id=?", (sid,))["status"], "ok")

    def test_an_upload_cut_off_by_a_restart_is_ingested_on_retry(self):
        rid, sid = self.remote.dispatch(self.auth["id"], db.one("SELECT * FROM targets WHERE id=?", (self.tid,)))
        self.remote.next_job(self.auth, {}, "127.0.0.1")
        db.get_conn().execute("UPDATE remote_jobs SET status='ingesting' WHERE id=?", (rid,))   # restart mid-ingest
        db.recover_interrupted()
        res = self.remote.finish(self.auth, rid, {"ok": True, "payload": self.payload()})
        self.assertIsNotNone(res)
        self.assertEqual(db.one("SELECT status FROM remote_jobs WHERE id=?", (rid,))["status"], "done")
        self.assertEqual(db.one("SELECT COUNT(*) n FROM ports WHERE ip='203.0.113.1' AND state='open'")["n"], 2)

    def test_a_laptop_push_cut_off_by_a_restart_is_ingested_on_retry(self):
        body = {"source_scan_id": 7, "started_at": "2026-12-24T10:00:00Z", "mode": "full",
                "target": {"value": "203.0.113.0/30"}, "payload": self.payload()}
        with mock.patch.object(self.remote, "finish", return_value={"ok": True, "status": "ok"}):
            first = self.remote.push(self.auth, body)   # the console stops before the ingest completes
        rid = db.one("SELECT remote_job_id FROM sync_pushes WHERE source_scan_id=7")["remote_job_id"]
        db.get_conn().execute("UPDATE remote_jobs SET status='ingesting' WHERE id=?", (rid,))
        db.recover_interrupted()
        again = self.remote.push(self.auth, body)
        self.assertFalse(again.get("duplicate"))
        self.assertEqual(again["scan_id"], first["scan_id"])
        self.assertEqual(db.one("SELECT status FROM scans WHERE id=?", (first["scan_id"],))["status"], "ok")
        self.assertEqual(db.one("SELECT COUNT(*) n FROM ports WHERE ip='203.0.113.1' AND state='open'")["n"], 2)
        self.assertTrue(self.remote.push(self.auth, body).get("duplicate"))   # once stored, a replay is a duplicate

    def test_remote_scan_records_the_seed_size_as_its_scope(self):
        rid, sid = self.remote.dispatch(self.auth["id"], db.one("SELECT * FROM targets WHERE id=?", (self.tid,)))
        self.remote.next_job(self.auth, {}, "127.0.0.1")
        self.remote.finish(self.auth, rid, {"ok": True, "payload": self.payload()})
        row = db.one("SELECT ips_total, ips_up FROM scans WHERE id=?", (sid,))
        self.assertEqual((row["ips_total"], row["ips_up"]), (4, 1))   # 203.0.113.0/30: one of four answered


class WorkerHarness(unittest.TestCase):
    """The scan worker with discovery and nmap faked (nothing is sent anywhere): `open` maps ip -> open ports."""

    def setUp(self):
        from easm import scanner
        self.scanner = scanner
        _fresh_db()
        self.c = db.get_conn()
        db.set_settings({"passive_enabled": "0", "udp_enabled": "0", "katana_enabled": "0", "enrich_enabled": "0",
                         "snapshot_enabled": "0", "mirror_enabled": "0", "nuclei_enabled": "0", "cdncheck_enabled": "0",
                         "nmap_enabled": "1", "port_close_misses": "2", "alert_new_host": "1", "alert_new_port": "1"})
        self.open = {}
        self.patches = [
            mock.patch.object(scanner.notify, "dispatch", return_value={}),
            mock.patch.object(scanner, "have", side_effect=lambda t: t == "nmap"),
            mock.patch.object(scanner, "_fast_discover", side_effect=self._disc),
            mock.patch.object(scanner, "_nmap_detail", side_effect=self._detail),
            mock.patch.object(scanner, "cached_call", return_value={}),
        ]
        for p in self.patches:
            p.start()

    def tearDown(self):
        for p in self.patches:
            p.stop()

    def _in(self, ip, value):
        """`value` is what the scanner hands the tool: an address, a range / CIDR, or a list of them"""
        vals = value if isinstance(value, (list, tuple, set)) else str(value).replace(",", " ").split()
        for v in vals:
            span = db.seed_span(v)
            if span and span[0] <= db.ip_to_num(ip) <= span[1]:
                return True
        return False

    def _disc(self, value, profile, s, phase, cancel_event=None, ports=None, errors=None, exclude=None, status=None):
        return {ip: {p: {"masscan"} for p in ps} for ip, ps in self.open.items() if ps and self._in(ip, value)}, "masscan"

    def _detail(self, value, ports, profile, s, phase, cancel_event=None, retries=1, errors=None):
        out = {}
        for ip, ps in self.open.items():
            live = [p for p in ports if p in ps]
            if live and self._in(ip, value):
                out[ip] = {"hostname": "", "os_guess": "", "vulns": [],
                           "ports": [{"port": p, "proto": "tcp", "service": "x", "product": "", "version": "",
                                      "source": "nmap"} for p in live]}
        return out

    def add_seed(self, value):
        tid = self.c.execute("INSERT INTO targets(label, kind, value, authorized, enabled, schedule_minutes, max_ips, created_at)"
                             " VALUES (?,?,?,1,1,60,1024,?)", (value, db.parse_scope(value)[0], value, db.iso())).lastrowid
        self.c.commit()
        return tid

    def scan(self, tid):
        with self.scanner._JOBS_LOCK:
            job = self.scanner._new_job("t", "full", tid)
        self.scanner._worker(job, tid, None, "manual", "full", [], False)
        return db.one("SELECT * FROM scans ORDER BY id DESC LIMIT 1")

    def changes(self, kind):
        return db.one("SELECT COUNT(*) n FROM changes WHERE kind=?", (kind,))["n"]


class SubnetSeedOverEarlierSeed(WorkerHarness):
    """A host keeps the seed that found it first (hosts.target_id). A /26 seed added over an address an earlier seed had
    measured owned none of its hosts, so every scan of the /26 was a silent first baseline: no new-port change, and a
    host inside it that went offline was never marked down by the /26's scans."""
    IP = "10.20.30.10"

    def test_subnet_scans_diff_and_mark_hosts_down(self):
        self.open = {self.IP: {22}}
        single = self.add_seed(self.IP)
        self.scan(single)
        net = self.add_seed("10.20.30.0/26")
        self.scan(net)
        self.open = {self.IP: {22, 443}}
        r = self.scan(net)
        self.assertEqual(r["status"], "ok", r["message"])
        self.assertEqual(self.changes("new_port"), 1)
        self.open = {}
        self.scan(net)
        self.scan(net)
        self.assertEqual(db.one("SELECT up FROM hosts WHERE ip=?", (self.IP,))["up"], 0)
        self.assertEqual(self.changes("host_down"), 1)

    def test_first_scan_of_a_new_seed_stays_silent(self):
        self.open = {self.IP: {22, 443}}
        net = self.add_seed("10.20.30.0/26")
        self.scan(net)
        self.assertEqual(self.changes("new_port"), 0)
        self.assertEqual(self.changes("new_host"), 0)


class RemoteSubnetSeedOverEarlierSeed(RemoteBase):
    """The remote / laptop ingest decided "first scan of this seed" and "who may go offline" by hosts.target_id alone."""

    def test_subnet_seed_result_is_diffed(self):
        c = db.get_conn()
        single = c.execute("INSERT INTO targets(label, kind, value, authorized, enabled, max_ips, created_at)"
                           " VALUES ('one','ip','203.0.113.1',1,1,1,?)", (db.iso(),)).lastrowid
        rid, _ = self.remote.dispatch(self.auth["id"], db.one("SELECT * FROM targets WHERE id=?", (single,)))
        self.remote.next_job(self.auth, {}, "127.0.0.1")
        self.remote.finish(self.auth, rid, {"ok": True, "payload": self.payload((22,))})
        net = db.one("SELECT * FROM targets WHERE id=?", (self.tid,))
        rid, _ = self.remote.dispatch(self.auth["id"], net)
        self.remote.next_job(self.auth, {}, "127.0.0.1")
        self.remote.finish(self.auth, rid, {"ok": True, "payload": self.payload((22, 443))})
        self.assertEqual(db.one("SELECT COUNT(*) n FROM changes WHERE kind='new_port'")["n"], 1)
        for _ in range(2):   # the host stops answering: two results without it take it offline
            rid, _ = self.remote.dispatch(self.auth["id"], net)
            self.remote.next_job(self.auth, {}, "127.0.0.1")
            self.remote.finish(self.auth, rid, {"ok": True, "payload": {**self.payload(()), "hosts": [{"ip": "203.0.113.2"}],
                                                                        "ports": [{"ip": "203.0.113.2", "port": 80, "proto": "tcp", "source": "nmap"}]}})
        self.assertEqual(db.one("SELECT up FROM hosts WHERE ip='203.0.113.1'")["up"], 0)


class DeleteSeedKeepsHostsAnotherSeedCovers(ApiBase):
    """Deleting a seed deleted every host it had found first, with their ports and findings, even a host another seed
    still covers (a /26 over a single-IP seed): the /26 lost it, and its next scan raised it as a new host."""

    def test_covered_host_moves_to_the_covering_seed(self):
        c = db.get_conn()
        one = c.execute("INSERT INTO targets(label, kind, value, created_at) VALUES ('one','ip','198.18.0.5',?)", (db.iso(),)).lastrowid
        net = c.execute("INSERT INTO targets(label, kind, value, created_at) VALUES ('net','cidr','198.18.0.0/26',?)", (db.iso(),)).lastrowid
        dom = c.execute("INSERT INTO targets(label, kind, value, created_at) VALUES ('d','host','demo.example',?)", (db.iso(),)).lastrowid
        _host("198.18.0.5", one)
        _host("198.18.1.9", one)          # outside the /26
        c.execute("UPDATE hosts SET hostname='www.demo.example' WHERE ip='198.18.1.9'")
        _host("198.18.2.9", one)          # covered by no other seed
        for ip in ("198.18.0.5", "198.18.1.9", "198.18.2.9"):
            c.execute("INSERT INTO ports(ip, port, proto, state, source) VALUES (?,443,'tcp','open','nmap')", (ip,))
            _vuln(ip, "CVE-2021-41773", "nuclei")
        c.commit()
        r = self.client().delete(f"/api/easm/targets/{one}")
        self.assertEqual(r.status_code, 200, r.text)
        owners = {h["ip"]: h["target_id"] for h in db.rows("SELECT ip, target_id FROM hosts")}
        self.assertEqual(owners, {"198.18.0.5": net, "198.18.1.9": dom})
        self.assertEqual(db.one("SELECT COUNT(*) n FROM ports WHERE ip='198.18.0.5'")["n"], 1)
        self.assertEqual(db.one("SELECT COUNT(*) n FROM vulns WHERE ip='198.18.1.9'")["n"], 1)
        self.assertEqual(db.one("SELECT COUNT(*) n FROM ports WHERE ip='198.18.2.9'")["n"], 0)


class FindingsExport(ApiBase):
    """GET /api/easm/export/vulns listed risk-accepted and false-positive findings as open ones (only fixed and retired
    were left out), and the CSV exports wrote scanned text that starts with = + - @ as is, which a spreadsheet runs as
    a formula."""

    def test_export_holds_the_open_findings_the_pages_count(self):
        from easm import workflow
        _host("198.18.0.5", None)
        _vuln("198.18.0.5", "CVE-2021-41773", "nuclei")
        _vuln("198.18.0.5", "CVE-2023-44487", "nuclei", status="in-progress")
        fp = _vuln("198.18.0.5", "CVE-2024-6387", "nuclei")
        _vuln("198.18.0.5", "CVE-2022-0778", "internetdb", port=0)
        db.get_conn().commit()
        workflow.update([fp], {"status": "false_positive"})
        ids = sorted(r["vuln_id"] for r in self.get("/export/vulns?fmt=json")["rows"])
        self.assertEqual(ids, ["CVE-2021-41773", "CVE-2023-44487"])
        ids = sorted(r["vuln_id"] for r in self.get("/export/vulns?fmt=json&evidence=all")["rows"])
        self.assertEqual(ids, ["CVE-2021-41773", "CVE-2022-0778", "CVE-2023-44487"])

    def test_csv_cells_never_start_a_formula(self):
        _host("198.18.0.6", None)
        db.get_conn().execute("INSERT INTO web(ip, port, scheme, url, status, title, server, source) VALUES "
                              "('198.18.0.6', 80, 'http', 'http://198.18.0.6:80', 200, '=HYPERLINK(\"http://x\")', '@evil', 'httpx')")
        db.get_conn().commit()
        r = self.client().get("/api/easm/export/web")
        self.assertEqual(r.status_code, 200)
        self.assertIn("'=HYPERLINK", r.text)
        self.assertIn("'@evil", r.text)


class FirstScanDeepPassAndBatches(unittest.TestCase):
    """first_scan_deep runs Nessus / OpenVAS on a seed's first scan. "Scanned before" was looked up by scans.target_id,
    which a batch scan leaves empty, so a seed the scheduler only ever scanned in batches got the slow deep pass on
    every batch."""

    def setUp(self):
        _fresh_db()
        self.s = {**db.get_settings(), "nessus_enabled": "1", "nessus_url": "https://nessus:8834", "nessus_user": "u",
                  "nessus_pass": "p", "deep_scan_engine": "nessus", "first_scan_deep": "1", "deep_scan_biweekly": "0"}
        c = db.get_conn()
        self.a = c.execute("INSERT INTO targets(label, kind, value, created_at) VALUES ('a','ip','10.9.0.1',?)", (db.iso(),)).lastrowid
        self.b = c.execute("INSERT INTO targets(label, kind, value, created_at) VALUES ('b','ip','10.9.0.2',?)", (db.iso(),)).lastrowid

    def test_a_finished_batch_counts_as_the_seeds_first_scan(self):
        from easm import scanner
        self.assertEqual(scanner._auto_deep_reason([self.a], self.s), "first scan of this seed")
        sid = db.get_conn().execute("INSERT INTO scans(target_id, target_ids, scope, kind, status, started_at) "
                                    "VALUES (NULL, ?, 'batch', 'full', 'ok', ?)", (f"[{self.a}, {self.b}]", db.iso())).lastrowid
        self.assertIsNone(scanner._auto_deep_reason([self.a], self.s))
        self.assertIsNone(scanner._auto_deep_reason([self.b], self.s))
        self.assertEqual(scanner._auto_deep_reason([self.a], self.s, sid), "first scan of this seed")   # this very run


class LaptopBatchPushCarriesCoveredHosts(unittest.TestCase):
    """A batch scan goes up one push per seed with that seed's hosts. They were picked by hosts.target_id, the seed
    that found a host first, so a host inside the seed that another seed had found was left out of the push and the
    central console counted it as a miss (offline after a few batches)."""

    def setUp(self):
        _fresh_db()

    def test_batch_push_holds_every_host_inside_the_seed(self):
        from easm import sync
        c = db.get_conn()
        add = lambda v, k: c.execute("INSERT INTO targets(label, kind, value, created_at) VALUES (?,?,?,?)", (v, k, v, db.iso())).lastrowid
        net, other, single = add("203.0.113.0/29", "cidr"), add("203.0.113.64/29", "cidr"), add("203.0.113.5", "ip")
        sync.ensure()
        sid = c.execute("""INSERT INTO scans(target_id, scope, kind, status, started_at, finished_at, trigger, target_ids)
                           VALUES (NULL, 'batch', 'full', 'ok', ?, ?, 'scheduled', ?)""",
                        (db.iso(), db.iso(), f"[{net}, {other}]")).lastrowid
        for ip, tid in (("203.0.113.5", single), ("203.0.113.6", net), ("203.0.113.66", other)):
            c.execute("INSERT INTO hosts(ip, ip_num, target_id, up, last_scan_id) VALUES (?,?,?,1,?)",
                      (ip, db.ip_to_num(ip), tid, sid))
            c.execute("INSERT INTO ports(ip, port, proto, state, source, last_scan_id) VALUES (?,443,'tcp','open','nmap',?)",
                      (ip, sid))
        c.commit()
        rows = {r["target_id"]: r for r in sync.pending(include_old=True)}
        body = sync.build(rows[net])
        self.assertEqual(sorted(h["ip"] for h in body["payload"]["hosts"]), ["203.0.113.5", "203.0.113.6"])
        self.assertEqual(sorted(p["ip"] for p in body["payload"]["ports"]), ["203.0.113.5", "203.0.113.6"])
        self.assertEqual([h["ip"] for h in sync.build(rows[other])["payload"]["hosts"]], ["203.0.113.66"])


class ScanSeedBreakdown(ApiBase):
    """GET /api/easm/scan/{id}/targets found a run's seeds by targets.last_scan_id only (a batch's seeds vanished from
    its breakdown once they were scanned again) and counted a seed's hosts by hosts.target_id (a /26 over hosts another
    seed had found first read 0 hosts)."""

    def test_batch_breakdown_lists_its_seeds_and_their_hosts(self):
        c = db.get_conn()
        add = lambda v, k: c.execute("INSERT INTO targets(label, kind, value, created_at) VALUES (?,?,?,?)", (v, k, v, db.iso())).lastrowid
        net, single, other = add("198.18.0.0/26", "cidr"), add("198.18.0.5", "ip"), add("198.18.1.1", "ip")
        sid = c.execute("INSERT INTO scans(target_id, target_ids, scope, kind, status, started_at) VALUES (NULL, ?, 'b', 'full', 'ok', ?)",
                        (f"[{net}, {other}]", db.iso())).lastrowid
        later = c.execute("INSERT INTO scans(target_id, scope, kind, status, started_at) VALUES (?, 'x', 'full', 'ok', ?)",
                          (other, db.iso())).lastrowid
        c.execute("UPDATE targets SET last_scan_id=? WHERE id=?", (later, other))
        for ip, tid in (("198.18.0.5", single), ("198.18.0.9", net)):
            _host(ip, tid)
            c.execute("UPDATE hosts SET last_scan_id=? WHERE ip=?", (sid, ip))
            c.execute("INSERT INTO ports(ip, port, proto, state, source, last_scan_id) VALUES (?,443,'tcp','open','nmap',?)", (ip, sid))
        v = _vuln("198.18.0.5", "CVE-2021-41773", "nuclei")
        c.execute("UPDATE vulns SET last_scan_id=? WHERE id=?", (sid, v))
        c.commit()
        rows = {r["id"]: r for r in self.get(f"/scan/{sid}/targets")["targets"]}
        self.assertEqual(sorted(rows), [net, other])
        self.assertEqual((rows[net]["hosts_up"], rows[net]["ports"], rows[net]["vulns"]), (2, 2, 1))
        self.assertEqual(rows[other]["hosts_up"], 0)


class SeedFilterOnExposureAndRisks(ApiBase):
    """The Exposure dashboard (?target_id=) and the Risks page (?target=) kept a seed's rows by hosts.target_id, the seed
    that found a host first, while the seed list and its asset list count every host inside the seed's range: a /26
    over hosts an earlier single-IP seed had found showed them on its asset list and nothing on these pages."""

    def setUp(self):
        super().setUp()
        c = db.get_conn()
        self.one = c.execute("INSERT INTO targets(label, kind, value, created_at) VALUES ('one','ip','198.18.0.5',?)", (db.iso(),)).lastrowid
        self.net = c.execute("INSERT INTO targets(label, kind, value, created_at) VALUES ('net','cidr','198.18.0.0/26',?)", (db.iso(),)).lastrowid
        _host("198.18.0.5", self.one)
        c.execute("INSERT INTO ports(ip, port, proto, state, service, risk, source) VALUES ('198.18.0.5',3389,'tcp','open','ms-wbt-server',70,'nmap')")
        _vuln("198.18.0.5", "CVE-2021-41773", "nuclei", severity="critical")
        c.commit()

    def test_exposure_for_the_subnet_seed(self):
        d = self.get(f"/exposure?target_id={self.net}")
        self.assertEqual((d["totals"]["hosts"], d["totals"]["open_ports"], d["findings"]["total"]), (1, 1, 1))
        self.assertEqual([h["ip"] for h in d["risky_hosts"]], ["198.18.0.5"])

    def test_risks_for_the_subnet_seed(self):
        rows = {r["key"]: r for r in self.get(f"/risks?target={self.net}")["rows"]}
        self.assertEqual(rows["f:CVE-2021-41773"]["affected"], 1)
        assets = self.get(f"/risks/f:CVE-2021-41773/assets?target={self.net}")
        self.assertEqual([r["ip"] for r in assets["rows"]], ["198.18.0.5"])


class ReopenedFindingAlerts(unittest.TestCase):
    """A finding that comes back after being fixed raises a vuln_reopened change, which is one of the three changes
    that alert. The alert step read the finding id from the change text up to the first colon, which for this change
    is "<id> is back after being fixed", so it never found the finding and never alerted."""

    def setUp(self):
        from easm import scanner
        self.scanner = scanner
        _fresh_db()
        self.s = {**db.get_settings(), "alert_new_vuln": "1", "alert_min_vuln_severity": "low", "port_close_misses": "1"}
        self._n = mock.patch.object(scanner.notify, "dispatch", return_value={})
        self._n.start()

    def tearDown(self):
        self._n.stop()

    def apply(self, sid, vulns):
        rec = {"ports": [{"port": 443, "proto": "tcp", "service": "https", "source": "nmap"}],
               "vulns": [dict(v) for v in vulns], "web": [], "hostname": ""}
        self.scanner._apply_host(sid, "10.1.2.3", rec, self.s, sid == 1, target_id=1, ran_engines={"nmap", "nuclei"})

    def test_came_back_alert(self):
        v = {"port": 443, "vuln_id": "CVE-2021-41773", "name": "Apache path traversal", "severity": "critical", "source": "nuclei"}
        self.apply(1, [v])        # baseline
        self.apply(2, [])         # not seen: fixed (one miss closes it here)
        self.assertEqual(db.one("SELECT status FROM vulns")["status"], "fixed")
        self.apply(3, [v])        # back
        self.assertEqual(db.one("SELECT COUNT(*) n FROM changes WHERE kind='vuln_reopened'")["n"], 1)
        a = db.one("SELECT kind, title FROM alerts WHERE kind='vuln_reopened'")
        self.assertIsNotNone(a)
        self.assertIn("CVE-2021-41773 came back", a["title"])


class PassiveOnlyHostIsNotLive(unittest.TestCase):
    """A host first heard of from a third-party database alone was stored live (up=1): it counted among the live hosts,
    and after two silent scans raised "was reachable before but did not answer" for an address that never answered."""

    def setUp(self):
        from easm import scanner
        self.scanner = scanner
        _fresh_db()
        self.s = {**db.get_settings(), "alert_new_host": "1"}
        self._n = mock.patch.object(scanner.notify, "dispatch", return_value={})
        self._n.start()
        # the seed already has a measured host, so these scans are not its silent first baseline
        db.get_conn().execute("INSERT INTO hosts(ip, ip_num, target_id, up) VALUES ('10.1.2.1', ?, 1, 1)", (db.ip_to_num("10.1.2.1"),))
        db.get_conn().execute("INSERT INTO ports(ip, port, proto, state, source) VALUES ('10.1.2.1', 22, 'tcp', 'open', 'nmap')")

    def tearDown(self):
        self._n.stop()

    def apply(self, sid, source):
        rec = {"ports": [{"port": 443, "proto": "tcp", "service": "https", "source": source}], "vulns": [], "web": [], "hostname": ""}
        self.scanner._apply_host(sid, "10.1.2.3", rec, self.s, False, target_id=1)

    def test_claim_then_answer(self):
        self.apply(1, "internetdb")
        self.assertEqual(db.one("SELECT up FROM hosts WHERE ip='10.1.2.3'")["up"], 0)
        self.assertEqual(db.one("SELECT COUNT(*) n FROM changes WHERE kind='new_host'")["n"], 0)
        self.apply(2, "nmap")    # our own engine gets an answer: now it is a new live host
        self.assertEqual(db.one("SELECT up FROM hosts WHERE ip='10.1.2.3'")["up"], 1)
        self.assertEqual([r["kind"] for r in db.rows("SELECT kind FROM changes WHERE kind IN ('new_host','host_back_up')")], ["new_host"])

    def test_measured_new_host_is_live_and_new(self):
        self.apply(1, "nmap")
        self.assertEqual(db.one("SELECT up FROM hosts WHERE ip='10.1.2.3'")["up"], 1)
        self.assertEqual(db.one("SELECT COUNT(*) n FROM changes WHERE kind='new_host'")["n"], 1)


class RemoteOfflineIgnoresThirdPartyListings(RemoteBase):
    """The remote / laptop ingest kept a host up whenever the payload mentioned it, so a dead address that InternetDB
    still listed (a passive port in the payload) never went offline on the central console."""

    def test_passive_listing_does_not_keep_a_host_up(self):
        net = db.one("SELECT * FROM targets WHERE id=?", (self.tid,))
        rid, _ = self.remote.dispatch(self.auth["id"], net)
        self.remote.next_job(self.auth, {}, "127.0.0.1")
        self.remote.finish(self.auth, rid, {"ok": True, "payload": {**self.payload((22,)),
                                                                   "hosts": [{"ip": "203.0.113.1"}, {"ip": "203.0.113.2"}],
                                                                   "ports": self.payload((22,))["ports"] + [
                                                                       {"ip": "203.0.113.2", "port": 80, "proto": "tcp", "source": "nmap"}]}})
        for _ in range(2):
            rid, _ = self.remote.dispatch(self.auth["id"], net)
            self.remote.next_job(self.auth, {}, "127.0.0.1")
            body = {**self.payload((22,)), "hosts": [{"ip": "203.0.113.1"}],
                    "ports": self.payload((22,))["ports"] + [{"ip": "203.0.113.2", "port": 80, "proto": "tcp", "source": "internetdb"}]}
            self.remote.finish(self.auth, rid, {"ok": True, "payload": body})
        self.assertEqual(db.one("SELECT up FROM hosts WHERE ip='203.0.113.2'")["up"], 0)
        self.assertEqual(db.one("SELECT up FROM hosts WHERE ip='203.0.113.1'")["up"], 1)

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


class RestartWithRemoteScans(unittest.TestCase):
    """A console restart marked every 'running' scan interrupted, the ones a remote scanner (or a laptop push) was still
    running too, and left a job that was mid-ingest 'ingesting': the worker's retried upload was answered "already
    closed" (409) and the laptop's retried push "duplicate", so the results were dropped."""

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

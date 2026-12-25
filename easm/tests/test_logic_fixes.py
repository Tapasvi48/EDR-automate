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

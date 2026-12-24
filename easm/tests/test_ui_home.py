"""Overview home API (easm/ui_home.py): coverage grid, security-program rings and the emergent-threats banner.
Throw-away SQLite only; the seed data is the Overview insights test's.
Run:  python -m pytest -q easm/tests/test_ui_home.py"""
import os
import shutil
import tempfile
import time
import unittest
from datetime import timedelta
from unittest import mock

from easm import ui_active  # noqa: E402
from easm import auth, db
from easm.tests.test_ui_overview import _ago, _seed

PW = "correct-horse-battery"
_TMP = None
_ORIG_DB = None


def setUpModule():
    # These tests predate the Active / Passive / All switch (easm/ui_active.py) and check counts over every finding,
    # so they run with the "all" default; test_ui_active.py covers the active default and the three modes.
    global _MODE_PATCH
    _MODE_PATCH = mock.patch.object(ui_active, "DEFAULT", "all")
    _MODE_PATCH.start()
    global _TMP, _ORIG_DB
    _TMP = tempfile.mkdtemp(prefix="easm-home-test-")
    _ORIG_DB = db.DB_PATH


def tearDownModule():
    _MODE_PATCH.stop()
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


CAT_KEYS = ["discovery", "verify", "web", "vulns", "passive", "osint", "shots", "deep", "alerts", "scanners"]


class OverviewHomeTests(unittest.TestCase):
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
        auth.create_user("viewer1", PW, "viewer", must_change=False)

    def tearDown(self):
        self._env.stop()

    def get(self):
        c = self.TestClient(self.server.app)
        r = c.post("/api/easm/auth/login", json={"username": "viewer1", "password": PW})
        self.assertEqual(r.status_code, 200, r.text)
        r = c.get("/api/easm/overview/home")
        self.assertEqual(r.status_code, 200, r.text)
        return r.json()

    def test_needs_sign_in(self):
        self.assertEqual(self.TestClient(self.server.app).get("/api/easm/overview/home").status_code, 401)

    def test_empty_console(self):
        d = self.get()
        self.assertEqual([c["key"] for c in d["coverage"]["categories"]], CAT_KEYS)
        chips = {"Ready", "Fallback", "Not set up", "Off", "Needs key", "Error", "Offline"}
        for cat in d["coverage"]["categories"]:
            self.assertEqual(cat["total"], len(cat["items"]))
            self.assertEqual(cat["ready"], sum(1 for i in cat["items"] if i["status"] in ("ready", "fallback")))
            for i in cat["items"]:
                self.assertIn(i["chip"], chips)
                self.assertTrue(i["href"].startswith("#"))
        p = d["program"]
        self.assertIsNone(p["hosts_verified"]["pct"])
        self.assertIsNone(p["certs_valid"]["pct"])
        self.assertIsNone(p["findings_triaged"]["pct"])
        self.assertEqual(d["emergent"]["n"], 0)
        self.assertEqual(d["emergent"]["items"], [])

    def test_program_rings(self):
        _seed()
        p = self.get()["program"]
        # live hosts .1 .2 .3: .1 and .2 have an nmap-measured port; .3 only a passive claim
        self.assertEqual((p["hosts_verified"]["n"], p["hosts_verified"]["of"], p["hosts_verified"]["pct"]), (2, 3, 67))
        self.assertEqual(p["hosts_verified"]["href"], "#qservices?evidence=active")
        # two TLS endpoints: one expired, one valid for 10 more days
        cv = p["certs_valid"]
        self.assertEqual((cv["n"], cv["of"], cv["expired"], cv["self_signed"], cv["pct"]), (1, 2, 1, 0, 50))
        self.assertEqual(cv["expired_href"], "#certificates?bucket=expired")
        # unresolved non-telco findings: CVE-1 x2 + CVE-2 (the fixed CVE-3 and the telco roll-up are left out)
        ft = p["findings_triaged"]
        self.assertEqual((ft["n"], ft["of"], ft["pct"]), (0, 3, 0))
        db.get_conn().execute("UPDATE vulns SET status='accepted' WHERE vuln_id='CVE-2'")
        db.get_conn().commit()
        ft = self.get()["program"]["findings_triaged"]
        self.assertEqual((ft["n"], ft["of"], ft["pct"], ft["untriaged"]), (1, 3, 33, 2))
        self.assertEqual(ft["href"], "#vulns?status=in-progress|accepted&mode=all")

    def test_emergent_threats(self):
        _seed()
        # every open KEV row predates the latest scans (seed 1: #3 an hour ago, seed 2: #2 two days ago)
        self.assertEqual(self.get()["emergent"]["n"], 0)
        c = db.get_conn()
        c.execute("""INSERT INTO vulns(ip,port,vuln_id,name,severity,status,kev,source,first_seen,last_seen)
                     VALUES ('10.0.0.2',443,'CVE-2024-0001','New KEV','high','open',1,'nuclei',?,?)""", (_ago(0, 1), _ago(0)))
        c.execute("""INSERT INTO vulns(ip,port,vuln_id,name,severity,status,kev,source,first_seen,last_seen)
                     VALUES ('10.0.0.1',443,'CVE-2024-0001','New KEV','critical','open',1,'nuclei',?,?)""", (_ago(0, 1), _ago(0)))
        c.execute("""INSERT INTO vulns(ip,port,vuln_id,name,severity,status,kev,source,first_seen,last_seen)
                     VALUES ('10.0.0.1',80,'CVE-2024-0002','Fixed KEV','high','fixed',1,'nuclei',?,?)""", (_ago(0, 1), _ago(0)))
        c.commit()
        e = self.get()["emergent"]
        self.assertEqual((e["n"], e["findings"], e["hosts"]), (1, 2, 2))
        self.assertEqual(e["items"][0]["vuln_id"], "CVE-2024-0001")
        self.assertEqual(e["items"][0]["severity"], "critical")          # worst severity across its rows
        self.assertEqual(e["items"][0]["href"], "#vulns?cve_id=CVE-2024-0001&kev=1&mode=all")
        # the earliest latest-scan started two days and an hour ago: the list link covers three days
        self.assertEqual(e["href"], "#vulns?kev=1&mode=all&first_days=3")

    def test_alert_delivery_and_switches(self):
        db.set_settings({"webhook_url": "https://hooks.example.test/x", "teams_webhook_url": "https://teams.example.test/y",
                         "notify_teams": "0", "jira_url": "https://jira.example.test", "jira_enabled": "1",
                         "cve_match_enabled": "0"})
        cats = {c["key"]: c for c in self.get()["coverage"]["categories"]}
        al = {i["key"]: i["chip"] for i in cats["alerts"]["items"]}
        self.assertEqual(al, {"webhook": "Ready", "teams": "Off", "splunk": "Not set up", "jira": "Ready",
                              "servicenow": "Not set up"})
        self.assertEqual(cats["alerts"]["ready"], 2)
        self.assertEqual({i["key"]: i["chip"] for i in cats["vulns"]["items"]}["cve_match"], "Off")

    def test_tool_states_from_policy_resolver(self):
        fake = {"naabu": {"state": "warn", "label": "Removed", "note": "not used"},
                "masscan": {"state": "ok", "label": "Ready", "note": ""},
                "nmap": {"state": "warn", "label": "Scanner offline", "note": "installed on lab, which is offline"},
                "httpx": {"state": "ok", "label": "Ready", "note": "httpx missing: curl runs instead"},
                "nuclei": {"state": "fail", "label": "Test failed", "note": "no templates"},
                "virustotal": {"state": "warn", "label": "Needs API key", "note": ""},
                "gospider": {"state": "ok", "label": "Ready", "note": ""},
                "_runner": {"remote_only": True, "online": [], "offline": []}}
        db.set_settings({"gospider_enabled": "0"})
        with mock.patch.object(self.server, "_policy_tool_status", return_value=fake):
            d = self.get()["coverage"]
        cats = {c["key"]: c for c in d["categories"]}
        st = {i["key"]: i["status"] for c in d["categories"] for i in c["items"]}
        self.assertNotIn("naabu", st)                                    # removed from the pipeline: not listed
        self.assertEqual((st["masscan"], st["nmap"], st["httpx"], st["nuclei"], st["virustotal"], st["gospider"]),
                         ("ready", "offline", "fallback", "error", "needs_key", "off"))
        self.assertEqual((cats["discovery"]["ready"], cats["discovery"]["total"]), (1, 1))
        self.assertIn("nmap (service / version)", cats["verify"]["missing"])
        # remote-only console with no scanner registered: one "add a scanner" row, nothing ready
        self.assertEqual([(i["key"], i["chip"]) for i in cats["scanners"]["items"]], [("add", "Not set up")])
        self.assertTrue(d["remote_only"])

    def test_registered_scanners(self):
        c = db.get_conn()
        c.execute("INSERT INTO scanner_nodes(name,token_hash,last_seen_at) VALUES ('laptop','h1',?)", (db.iso(),))
        c.execute("INSERT INTO scanner_nodes(name,token_hash,last_seen_at) VALUES ('old-vm','h2',?)",
                  (db.iso(db.now() - timedelta(days=3)),))
        c.commit()
        items = {i["label"]: i["chip"] for i in
                 {x["key"]: x for x in self.get()["coverage"]["categories"]}["scanners"]["items"]}
        self.assertEqual(items.get("laptop"), "Ready")
        self.assertEqual(items.get("old-vm"), "Offline")
        self.assertNotIn("Remote scanner", items)


if __name__ == "__main__":
    unittest.main()

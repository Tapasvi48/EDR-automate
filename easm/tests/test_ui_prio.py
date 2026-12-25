"""Vulnerability prioritisation on / off (setting vuln_priority_enabled, default off: the owner keeps prioritisation in
VulnManagement). Off: the prioritisation endpoints answer 404 or an empty disabled answer, and finding / asset payloads
carry no priority. On: the old behaviour. Throw-away SQLite only. Run:
    python -m pytest -q easm/tests/test_ui_prio.py
"""
import os
import shutil
import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

from easm import db, server, ui_remed

_TMP = None
_ORIG_DB = None
_TOKEN = "prio-test-token"
IP = "198.18.1.10"


def setUpModule():
    global _TMP, _ORIG_DB
    _TMP = tempfile.mkdtemp(prefix="easm-prio-test-")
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


def _iso(days=0):
    return (datetime.now(timezone.utc) + timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")


REMED_GETS = ["/remed/hub", "/remed/summary", "/remed/unified", "/remed/plans", "/remed/config", "/remed/config/preview"]


class PrioGateTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from fastapi.testclient import TestClient
        cls._token = mock.patch.dict(os.environ, {"EASM_API_TOKEN": _TOKEN, "EASM_API_TOKEN_ROLE": "admin"})
        cls._token.start()
        cls.client = TestClient(server.app, headers={"Authorization": f"Bearer {_TOKEN}"})

    @classmethod
    def tearDownClass(cls):
        cls._token.stop()

    def setUp(self):
        _close_conn()
        db.DB_PATH = os.path.join(_TMP, f"easm-{time.time_ns()}.db")
        db.init_db()
        ui_remed._CACHE.clear()
        c = db.get_conn()
        c.execute("INSERT INTO targets(id, label, kind, value, authorized) VALUES(1,'Core','cidr','198.18.1.0/24',1)")
        c.execute("INSERT INTO hosts(ip, ip_num, target_id, up, risk) VALUES(?,?,1,1,40)", (IP, db.ip_to_num(IP)))
        c.execute("INSERT INTO ports(ip, port, proto, service, state, first_seen, last_seen) VALUES(?,443,'tcp','https','open',?,?)",
                  (IP, _iso(-5), _iso()))
        for vid, sev, cvss, kev, epss, pr in (("CVE-2024-1", "medium", 5.0, 1, 0.9, 90), ("CVE-2024-2", "critical", 9.8, 0, 0.01, 40)):
            c.execute("""INSERT INTO vulns(ip, port, vuln_id, name, severity, cvss, source, status, first_seen, last_seen, kev, epss,
                         confidence, priority) VALUES(?,443,?,?,?,?,'nuclei','open',?,?,?,?,'confirmed',?)""",
                      (IP, vid, vid, sev, cvss, _iso(-5), _iso(), kev, epss, pr))
        c.commit()
        self.vid = db.one("SELECT id FROM vulns WHERE vuln_id='CVE-2024-1'")["id"]

    def get(self, path, **params):
        return self.client.get("/api/easm" + path, params=params)

    def on(self):
        db.set_settings({"vuln_priority_enabled": "1"})

    # -------------------------------------------------- off (the default)
    def test_default_is_off_and_exposed_to_the_ui(self):
        self.assertEqual(db.get_settings()["vuln_priority_enabled"], "0")
        self.assertIs(self.get("/auth/me").json()["vuln_priority"], False)

    def test_off_remed_endpoints_answer_404(self):
        for p in REMED_GETS + ["/remed/solutions/x", "/remed/plans/1"]:
            r = self.get(p)
            self.assertEqual(r.status_code, 404, p)   # the API's 404 handler answers {"detail": "Not found"}
        self.assertEqual(self.client.post("/api/easm/remed/config", json={"threshold": 50}).status_code, 404)
        self.assertEqual(self.client.post("/api/easm/remed/plans", json={"name": "x"}).status_code, 404)
        self.assertEqual(self.client.delete("/api/easm/remed/plans/1").status_code, 404)

    def test_off_priority_endpoints_answer_disabled(self):
        self.assertEqual(self.get("/priorities/rollup").json()["enabled"], False)
        self.assertEqual(self.get("/priorities/rollup").json()["rows"], [])
        self.assertEqual(self.get(f"/vulns/{self.vid}/priority").json()["enabled"], False)
        ai = self.get("/ai/priorities").json()
        self.assertEqual((ai["rows"], ai["enabled"]), ([], False))
        self.assertEqual(self.get("/ai/summary").json()["top_priorities"], [])
        self.assertFalse(any(c["title"] == "Most exploitable asset" for c in self.get("/ai/insights").json()["rows"]))

    def test_off_payloads_carry_no_priority(self):
        rows = self.get("/vulns", evidence="all").json()["rows"]
        self.assertEqual(len(rows), 2)
        for r in rows:
            self.assertNotIn("priority", r)
            self.assertNotIn("priority_band", r)
            for k in ("severity", "cvss", "epss", "kev", "status", "confidence"):   # facts stay
                self.assertIn(k, r)
        # sort=priority and priority_min are ignored: severity order, both rows
        srt = self.get("/vulns", evidence="all", sort="priority", priority_min=80).json()["rows"]
        self.assertEqual([r["vuln_id"] for r in srt], ["CVE-2024-2", "CVE-2024-1"])
        hosts = self.get("/hosts", sort="priority").json()["rows"]
        self.assertEqual(len(hosts), 1)
        self.assertNotIn("priority_max", hosts[0])
        self.assertNotIn("priority_band", hosts[0])
        self.assertIn("risk", hosts[0])
        h = self.get(f"/host/{IP}").json()
        self.assertNotIn("priority", h)
        self.assertTrue(all("priority" not in v for v in h["vulns"]))
        fields = {e["key"]: [f["key"] for f in e["fields"]] for e in self.get("/query/schema").json()["entities"]}
        self.assertNotIn("priority", fields["findings"])
        self.assertIn("cvss", fields["findings"])

    def test_off_change_digest_has_no_priority(self):
        from easm import reports
        d = reports.digest(hours=24 * 30, kind="all")
        self.assertEqual(len(d["new_findings"]), 2)
        self.assertTrue(all("priority" not in f for f in d["new_findings"]))
        self.assertNotIn("<th>Priority</th>", reports.digest_html(d))
        self.assertNotIn("priority", reports.digest_csv(d))
        self.on()
        d = reports.digest(hours=24 * 30, kind="all")
        self.assertEqual(d["new_findings"][0]["priority"], 90)   # highest priority first again
        self.assertIn("Priority", reports.digest_html(d))

    def test_console_loads_the_gate(self):
        html = self.client.get("/").text
        self.assertIn("/static/prio.js", html)

    # -------------------------------------------------- on
    def test_on_restores_the_old_behaviour(self):
        self.on()
        self.assertIs(self.get("/auth/me").json()["vuln_priority"], True)
        for p in REMED_GETS:
            self.assertEqual(self.get(p).status_code, 200, p)
        rows = self.get("/vulns", evidence="all").json()["rows"]
        self.assertTrue(all("priority" in r and "priority_band" in r for r in rows))
        srt = self.get("/vulns", evidence="all", sort="priority").json()["rows"]
        self.assertEqual(srt[0]["priority"], max(r["priority"] for r in srt))
        hosts = self.get("/hosts").json()["rows"]
        self.assertIn("priority_max", hosts[0])
        self.assertIn("priority", self.get(f"/host/{IP}").json())
        self.assertNotEqual(self.get("/priorities/rollup").json().get("enabled"), False)
        self.assertIn("parts", self.get(f"/vulns/{self.vid}/priority").json())
        self.assertIs(self.get("/ai/priorities").json()["enabled"], True)
        fields = {e["key"]: [f["key"] for f in e["fields"]] for e in self.get("/query/schema").json()["entities"]}
        self.assertIn("priority", fields["findings"])

    def test_admin_toggles_through_settings(self):
        r = self.client.put("/api/easm/settings", json={"vuln_priority_enabled": "1"})
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.json()["vuln_priority_enabled"], "1")
        self.assertEqual(self.get("/remed/summary").status_code, 200)
        self.client.put("/api/easm/settings", json={"vuln_priority_enabled": "0"})
        self.assertEqual(self.get("/remed/summary").status_code, 404)
        self.assertEqual(self.client.put("/api/easm/settings", json={"vuln_priority_enabled": "maybe"}).status_code, 400)


if __name__ == "__main__":
    unittest.main()

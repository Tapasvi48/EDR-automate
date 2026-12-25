"""Counts that must agree with the lists they open (round 6, "counts"):
- the Exposure page's "Since last scan" tiles with a seed selected == #changes?target=N (same scans, same kinds);
- /events?target=N and /ops/logbook?target=N keep only that seed's rows;
- every open-findings count on Dashboards == vulnview's count for the same evidence kind;
- the retired #surface inventory and the retired version-match wording are gone.
Run:  python -m pytest -q easm/tests/test_ui_counts.py"""
import os
import re
import unittest
from pathlib import Path
from unittest import mock

from easm import auth, db, vulnview
from easm.tests import test_ui_exposure as tx

PW = tx.PW
STATIC = Path(__file__).resolve().parent.parent / "static"


def setUpModule():
    tx.setUpModule()


def tearDownModule():
    tx.tearDownModule()


def _batch_scan():
    """Scan #5 is a batch scan filed under seed 1 that also covered seed 2's range; seed 2 points at it
    (targets.last_scan_id), so seed 2's tiles count only the scan's changes on seed 2's hosts."""
    x = db.get_conn().execute
    x("INSERT INTO scans(id,target_id,status,started_at,finished_at) VALUES (5,1,'ok','2026-12-04T00:00:00Z','2026-12-04T01:00:00Z')")
    x("UPDATE targets SET last_scan_id=5 WHERE id=2")
    for ip, port, kind in (("10.0.1.1", 8080, "new_port"), ("10.0.1.1", None, "new_vuln"),
                           ("10.0.0.1", 8443, "new_port"), ("10.0.0.2", 25, "closed_port"), ("10.0.0.2", None, "new_host")):
        x("INSERT INTO changes(at,ip,port,kind,severity,detail,scan_id) VALUES (?,?,?,?,'high',?,5)", (db.iso(), ip, port, kind, kind))


class CountsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from fastapi.testclient import TestClient
        from easm import server
        cls.TestClient = TestClient
        cls.app = server.app

    def setUp(self):
        tx._fresh_db()
        auth.reset_rate_limits()
        self._env = mock.patch.dict(os.environ, {"EASM_API_TOKEN": "", "EASM_COOKIE_SECURE": "auto"})
        self._env.start()
        auth.create_user("viewer1", PW, "viewer", must_change=False)

    def tearDown(self):
        self._env.stop()

    def login(self):
        c = self.TestClient(self.app)
        r = c.post("/api/easm/auth/login", json={"username": "viewer1", "password": PW})
        self.assertEqual(r.status_code, 200, r.text)
        return c

    # ---------------------------------------------------------------- item 1: tiles == the list they open
    def test_since_tiles_equal_changes_list_for_a_seed(self):
        tx._seed()
        _batch_scan()
        c = self.login()
        for tid in (1, 2, None):
            d = c.get("/api/easm/exposure" + (f"?target_id={tid}" if tid else "")).json()
            s = d["since"]
            base = {"scan": "|".join(map(str, s["scan_ids"]))}
            if tid:
                base["target"] = tid
            allp = c.get("/api/easm/changes", params={**base, "size": 200}).json()
            self.assertEqual(allp["total"], s["total"], (tid, s))
            for g, kinds in s["kinds"].items():
                r = c.get("/api/easm/changes", params={**base, "kind": "|".join(kinds), "size": 200}).json()
                self.assertEqual(r["total"], s[g], (tid, g))
        # the bug this fixes: seed 2's batch scan has 5 changes, 2 of them on seed 2's hosts
        s2 = c.get("/api/easm/exposure?target_id=2").json()["since"]
        self.assertEqual(s2["scan_ids"], [5])
        self.assertEqual(s2["total"], 2)
        self.assertEqual(c.get("/api/easm/changes?scan=5").json()["total"], 5)
        self.assertEqual(c.get("/api/easm/changes?scan=5&target=2").json()["total"], 2)

    def test_events_and_logbook_seed_filter(self):
        tx._seed()
        _batch_scan()
        c = self.login()
        ev = c.get("/api/easm/events?target=2&size=200").json()
        self.assertTrue(ev["total"] > 0)
        self.assertTrue(all(r["ip"] == "10.0.1.1" for r in ev["rows"]), ev["rows"])
        everything = c.get("/api/easm/events?size=200").json()["total"]
        self.assertLess(ev["total"], everything)
        lb = c.get("/api/easm/ops/logbook?target=2&limit=200").json()
        self.assertTrue(lb["total"] > 0)
        self.assertTrue(all(r["subject"] == "10.0.1.1" for r in lb["rows"]), [r["subject"] for r in lb["rows"]])
        self.assertLess(lb["total"], c.get("/api/easm/ops/logbook?limit=1").json()["total"])
        # a seed that matches nothing lists nothing, not everything
        self.assertEqual(c.get("/api/easm/changes?target=99").json()["total"], 0)

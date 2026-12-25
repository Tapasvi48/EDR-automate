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

    # ---------------------------------------------------------------- item 2: one open-findings definition
    def _findings(self):
        x = db.get_conn().execute
        x("INSERT INTO targets(id,label,kind,value,enabled) VALUES (1,'Core','cidr','10.9.0.0/29',1)")
        for i in range(1, 4):
            x("INSERT INTO hosts(ip,ip_num,target_id,up,risk,open_ports) VALUES (?,?,1,1,50,1)", (f"10.9.0.{i}", 168361984 + i))
        rows = [  # status, source, severity, kev
            ("open", "nuclei", "critical", 1), ("open", "nuclei", "high", 0), ("in-progress", "nuclei", "high", 0),
            ("in-progress", "nuclei", "medium", 1), ("open", "internetdb", "high", 0), ("in-progress", "internetdb", "low", 0),
            ("accepted", "nuclei", "critical", 0), ("fixed", "nuclei", "high", 0), ("retired", "nmap-vulners", "critical", 0),
        ]
        for n, (st, src, sev, kev) in enumerate(rows):
            x("""INSERT INTO vulns(ip,port,vuln_id,name,severity,status,kev,source,first_seen,last_seen)
                 VALUES (?,443,?,?,?,?,?,?,?,?)""", (f"10.9.0.{n % 3 + 1}", f"CVE-2026-{1000 + n}", "x", sev, st, kev, src, db.iso(), db.iso()))
        x("INSERT INTO vulns(ip,port,vuln_id,name,severity,status,source) VALUES ('10.9.0.1',443,'telco-exposure-ss7','t','high','open','nuclei')")

    def test_dashboard_tiles_use_the_vulnview_definition(self):
        self._findings()
        c = self.login()
        expect = {"active": 4, "passive": 2, "all": 6}   # open + in-progress; accepted, fixed, retired, telco left out
        for k in ("active", "passive", "all"):
            want = vulnview.totals()[k]
            self.assertEqual(want, expect[k], k)
            s = c.get(f"/api/easm/dashboards/tabs/summary?evidence={k}").json()
            self.assertEqual(s["kpis"]["open_findings"], want, k)
            self.assertEqual(sum(x["n"] for x in s["findings_by_severity"]), want, k)
            self.assertEqual(s["kpis"]["open_findings_active"], vulnview.totals()["active"])
            self.assertEqual(s["kpis"]["open_findings_all"], vulnview.totals()["all"])
            v = c.get(f"/api/easm/dashboards/tabs/vulns?evidence={k}").json()
            self.assertEqual(v["kpis"]["open"], want, k)
            self.assertEqual(v["totals"], vulnview.totals())
        # a scope narrows both the same way
        s = c.get("/api/easm/dashboards/tabs/summary?evidence=all&target=1").json()
        self.assertEqual(s["kpis"]["open_findings"], s["kpis"]["open_findings_all"])

    # ---------------------------------------------------------------- item 3: retired view and wording
    def test_surface_view_retired_and_no_version_match_wording(self):
        ai = (STATIC / "aifcviews.js").read_text(encoding="utf-8")
        self.assertNotIn("async function surface", ai)
        self.assertNotIn("/hosts?size=600", ai)
        self.assertNotIn("/ports?state=open&size=800", ai)
        app = (STATIC / "app.js").read_text(encoding="utf-8")
        self.assertRegex(app, r'ROUTE_ALIASES = \{[^}]*surface: "assets"')
        self.assertNotIn("A version-based match (nmap-vulners) is inferred", app)
        self.assertNotIn("(vulners)`", app)
        self.assertNotIn("vulners, ssl-heartbleed", (STATIC / "r7views.js").read_text(encoding="utf-8"))
        self.assertNotIn("vulners.mincvss", (STATIC / "tools.js").read_text(encoding="utf-8"))
        # the Changes list honours ?target=N and the Exposure tiles pass it
        self.assertIn("cx.target = _cq.target", app)
        self.assertTrue(re.search(r'if \(seedSel\) q\.push\("target="', (STATIC / "exposure.js").read_text(encoding="utf-8")))

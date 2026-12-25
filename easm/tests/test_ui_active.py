"""Active / Passive / All on every findings endpoint, against easm/vulnview.py (the one classifier).

For each endpoint: the active and passive numbers add up to all, the default (no ?evidence=) is active, and the numbers
match a plain count of the rows (vulnview's Python twin, is_open / is_active, independent of the endpoint's SQL).
Also the /api/easm/findings/modes counts endpoint the switch in every page title shows. Throw-away SQLite only. Run:
    python -m pytest -q easm/tests/test_ui_active.py
"""
import os
import shutil
import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

from easm import db, server, vulnview

_TMP = None
_ORIG_DB = None
_TOKEN = "active-mode-test-token"
KINDS = ("active", "passive", "all")


def setUpModule():
    global _TMP, _ORIG_DB
    _TMP = tempfile.mkdtemp(prefix="easm-active-test-")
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


def _iso(days=0, hours=0):
    return (datetime.now(timezone.utc) + timedelta(days=days, hours=hours)).strftime("%Y-%m-%dT%H:%M:%SZ")


# (source, confidence) -> vulnview class
SOURCES = [
    ("nuclei", None, "active"), ("nmap-nse", None, "active"), ("sslscan", None, "active"), ("zap", None, "active"),
    ("whatweb", None, "active"), ("internetdb+nuclei", None, "active"), ("curl,openssl", None, "active"),
    ("internetdb", "likely", "active"),               # rated likely by the confidence model
    ("internetdb", None, "passive"), ("shodan", None, "passive"), ("", None, "passive"), ("simulated", None, "passive"),
]


class ClassifierTests(unittest.TestCase):
    def test_python_twin(self):
        for src, conf, want in SOURCES:
            self.assertEqual(vulnview.row_kind({"source": src, "confidence": conf}), want, (src, conf))


class ActiveSwitchApiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from fastapi.testclient import TestClient
        cls._token = mock.patch.dict(os.environ, {"EASM_API_TOKEN": _TOKEN})
        cls._token.start()
        cls.client = TestClient(server.app, headers={"Authorization": f"Bearer {_TOKEN}"})

    @classmethod
    def tearDownClass(cls):
        cls._token.stop()

    def setUp(self):
        _close_conn()
        db.DB_PATH = os.path.join(_TMP, f"easm-{time.time_ns()}.db")
        db.init_db()
        self.c = db.get_conn()
        self.c.execute("INSERT INTO targets(id, label, kind, value, authorized) VALUES(1,'Seed','cidr','198.18.0.0/24',1)")
        self.c.execute("INSERT INTO scans(id, target_id, status, started_at, finished_at) VALUES(1,1,'ok',?,?)", (_iso(-9), _iso(-9, 1)))
        self.c.execute("INSERT INTO scans(id, target_id, status, started_at, finished_at) VALUES(2,1,'ok',?,?)", (_iso(-1), _iso(-1, 1)))
        sevs = ("critical", "high", "medium", "low", "info")
        i = 0
        for src, conf, _k in SOURCES:
            for k in range(3):
                i += 1
                ip = f"198.18.0.{1 + i % 6}"
                self.c.execute("INSERT OR IGNORE INTO hosts(ip, ip_num, target_id, up, hostname, asn, last_scan_id) VALUES(?,?,1,1,?,'AS64500',2)",
                               (ip, db.ip_to_num(ip), f"h{i % 6}.example.test"))
                self.c.execute("INSERT OR IGNORE INTO ports(ip, port, proto, service, state, risk, source, first_seen, last_seen) "
                               "VALUES(?,?,'tcp','http','open',50,'nmap',?,?)", (ip, 80 + k, _iso(-9), _iso(0)))
                vid = f"CVE-2024-{1000 + i}" if k != 2 else f"CHECK-{i}"
                self.c.execute("""INSERT INTO vulns(ip, port, vuln_id, name, severity, cvss, source, confidence, status,
                                                    first_seen, last_seen, kev, epss, remediation, last_scan_id, category, baselined)
                                  VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,2,'network',0)""",
                               (ip, 80 + k, vid, f"Finding {i}", sevs[i % 5], 9.8 - (i % 5) * 2, src, conf,
                                "fixed" if i % 11 == 0 else ("in-progress" if i % 13 == 0 else "open"),
                                _iso(-(i % 3)), _iso(0), 1 if i % 4 == 0 else 0, 0.6 if i % 7 == 0 else 0.01,
                                f"Fix {i % 5}"))
        # never counted in any kind: a telecom roll-up row and a retired version-only row
        self.c.execute("INSERT INTO vulns(ip, port, vuln_id, name, severity, source, status, category) "
                       "VALUES('198.18.0.1', 0, 'telco-exposure-x', 'Telco', 'critical', 'nuclei', 'open', 'Telecom exposure')")
        self.c.execute("INSERT INTO vulns(ip, port, vuln_id, name, severity, source, status, last_scan_id) "
                       "VALUES('198.18.0.2', 80, 'CVE-2020-0001', 'Old', 'high', 'nmap-vulners', 'retired', 2)")
        self.c.commit()

    # -------------------------------------------------- helpers
    def get(self, path, ev=None, key="evidence", **params):
        if ev is not None:
            params[key] = ev
        r = self.client.get(path, params=params)
        self.assertEqual(r.status_code, 200, (path, ev, r.text[:300]))
        return r.json()

    def ref(self, kind, where=None):
        """The reference count: every vulns row through vulnview's Python twin (open, then the kind), plus an optional
        Python filter on the row."""
        n = 0
        for r in db.rows("SELECT * FROM vulns"):
            if not vulnview.is_open(r) or (where and not where(r)):
                continue
            if kind == "all" or vulnview.row_kind(r) == kind:
                n += 1
        return n

    def check(self, name, fn, where=None, ref=True):
        """fn(kind) -> number. active + passive == all, default == active, and (ref=True) each equals the reference."""
        got = {k: fn(k) for k in KINDS}
        self.assertEqual(got["active"] + got["passive"], got["all"], (name, got))
        self.assertEqual(fn(None), got["active"], (name, "default"))
        self.assertGreater(got["active"], 0, name)
        self.assertGreater(got["passive"], 0, name)
        if ref:
            for k in KINDS:
                self.assertEqual(got[k], self.ref(k, where), (name, k, got))
        return got

    def three(self, where=None):
        return {k: self.ref(k, where) for k in KINDS}

    # -------------------------------------------------- the reference itself
    def test_sql_equals_python_twin(self):
        for k in KINDS:
            self.assertEqual(db.one(f"SELECT COUNT(*) n FROM vulns v WHERE {vulnview.sql(k, 'v')}")["n"], self.ref(k))
        self.assertEqual(vulnview.totals(), self.three())

    def test_findings_modes_endpoint(self):
        d = self.get("/api/easm/findings/modes")
        for k in KINDS:
            self.assertEqual(d[k], self.ref(k))
            self.assertEqual(sum(s[k] for s in d["severity"].values()), d[k])
        self.assertEqual(sum(d["passive_why"].values()), d["passive"])
        self.assertEqual(d["kev"], self.three(lambda r: r["kev"] == 1))
        self.assertEqual(self.get("/api/easm/findings/modes", status="fixed")["all"],
                         db.one("SELECT COUNT(*) n FROM vulns WHERE status='fixed'")["n"])
        self.assertEqual(self.client.get("/api/easm/findings/modes", params={"status": "nope"}).status_code, 400)

    # -------------------------------------------------- every findings endpoint
    def test_vulns(self):
        self.check("vulns", lambda k: self.get("/api/easm/vulns", k, status="open|in-progress")["total"])
        d = self.get("/api/easm/vulns", "passive", status="open|in-progress", size=200)
        self.assertEqual(d["totals"], self.three())
        self.assertTrue(d["rows"] and all(not vulnview.is_active(r) for r in d["rows"]))

    def test_explore_findings(self):
        self.check("explore", lambda k: self.get("/api/easm/explore/findings", k, status="open|in-progress", facets=0)["total"])
        d = self.get("/api/easm/explore/findings", "all", status="open|in-progress", facets=0)
        self.assertEqual((d["total_active"], d["total_all"]), (self.ref("active"), self.ref("all")))

    def test_overview_insights_home(self):
        self.check("overview", lambda k: self.get("/api/easm/overview", k)["vulns"]["total"])
        v = self.get("/api/easm/overview", "passive")["vulns"]
        self.assertEqual((v["total_active"], v["total_passive"], v["total_all"]), tuple(self.three().values()))
        self.check("insights trend", lambda k: self.get("/api/easm/overview/insights", k)["trend"]["now"]["findings"])
        self.check("home triaged", lambda k: self.get("/api/easm/overview/home", k)["program"]["findings_triaged"]["of"], ref=False)
        self.assertIn("evidence=passive", self.get("/api/easm/overview/home", "passive")["program"]["findings_triaged"]["href"])
        self.assertEqual(self.get("/api/easm/overview/home")["findings_totals"], self.three())

    def test_exposure(self):
        self.check("exposure", lambda k: self.get("/api/easm/exposure", k)["findings"]["total"])
        f = self.get("/api/easm/exposure", "all")["findings"]
        self.assertEqual((f["total_active"], f["total_all"]), (self.ref("active"), self.ref("all")))
        self.check("exposure seed", lambda k: self.get("/api/easm/exposure", k, target_id=1)["findings"]["total"])

    def test_dashboards(self):
        self.check("dashboards kev", lambda k: self.get("/api/easm/dashboards", k)["vuln"]["kev"], lambda r: r["kev"] == 1)
        # the summary tab's findings tiles count status open (its finding_where default), the totals open + in progress
        self.check("tab summary", lambda k: self.get("/api/easm/dashboards/tabs/summary", k)["kpis"]["open_findings"],
                   lambda r: r["status"] == "open")
        s = self.get("/api/easm/dashboards/tabs/summary")["kpis"]
        self.assertEqual((s["open_findings_active"], s["open_findings_all"]), (self.ref("active"), self.ref("all")))
        self.check("tab vulns", lambda k: self.get("/api/easm/dashboards/tabs/vulns", k)["kpis"]["open"], lambda r: r["status"] == "open")
        self.assertEqual(self.get("/api/easm/dashboards/tabs/vulns", "passive")["totals"], self.three())

    def test_risks(self):
        def endpoints(k):
            return sum(x["endpoints"] for x in self.get("/api/easm/risks", k, kind="finding", size=500)["rows"])
        self.check("risks", endpoints)

    def test_hosts_asset_page_and_graph(self):
        ip = "198.18.0.2"
        on_ip = lambda r: r["ip"] == ip  # noqa: E731
        self.check("hosts", lambda k: sum(r["vulns"] for r in self.get("/api/easm/hosts", k, size=50)["rows"]))
        self.check("explore hosts", lambda k: sum(r["vulns"] for r in self.get("/api/easm/explore/hosts", k, facets=0)["rows"]))
        r = next(x for x in self.get("/api/easm/explore/hosts", facets=0)["rows"] if x["ip"] == ip)
        self.assertEqual((r["vulns_active"], r["vulns_all"]), (self.ref("active", on_ip), self.ref("all", on_ip)))
        self.check("host page", lambda k: sum(1 for v in self.get(f"/api/easm/host/{ip}", k)["vulns"] if vulnview.is_open(v)), on_ip)
        self.check("host detail", lambda k: self.get(f"/api/easm/host/{ip}/detail", k)["counts"]["vulns_open"], on_ip)
        d = self.get(f"/api/easm/host/{ip}/detail")["counts"]
        self.assertEqual((d["vulns_open_active"], d["vulns_open_all"]), (self.ref("active", on_ip), self.ref("all", on_ip)))
        self.check("asset graph", lambda k: sum(1 for n in self.get(f"/api/easm/graph/{ip}", k)["nodes"] if n["type"] == "finding"),
                   on_ip)

    def test_services_take_vuln_evidence(self):
        """/explore/services: `evidence` filters the ports by engine, so the finding kind rides on ?vuln_evidence=."""
        def n(k):
            return sum(r.get("findings") or 0 for r in self.get("/api/easm/explore/services", k, key="vuln_evidence", facets=0, size=500)["rows"])
        self.check("services", n)

    def test_exports_and_reports(self):
        self.check("findings report", lambda k: self.get("/api/easm/findings", k)["totals"]["vulns"], ref=False)
        self.check("reports export", lambda k: len(self.get("/api/easm/reports/export/findings", k, format="json")["rows"]))

    def test_query_results_counts_widgets(self):
        self.check("query run", lambda k: self.get("/api/easm/query/run", k, text="type:findings status:[open,in-progress]", size=1)["total"])
        self.check("query counts", lambda k: {e["key"]: e["n"] for e in self.get("/api/easm/query/counts", k)["entities"]}["findings"],
                   ref=False)
        self.check("widget", lambda k: self.get("/api/easm/query/widget-data", k, text="type:findings status:[open,in-progress]",
                                                chart="number")["total"])

    def test_scan_records(self):
        self.check("scan issues", lambda k: sum(g["count"] for g in self.get("/api/easm/ops/scans/2/issues", k, limit=100)["rows"]),
                   lambda r: r["status"] == "open")
        self.check("scan list", lambda k: sum(next(r for r in self.get("/api/easm/ops/scans", k)["rows"] if r["id"] == 2)["severity"].values()),
                   lambda r: r["status"] == "open")
        self.check("scan targets", lambda k: sum(h["findings"] for h in self.get("/api/easm/ops/scans/2/targets", k, limit=200)["rows"]),
                   lambda r: r["status"] == "open")

    def test_fast_on_a_large_surface(self):
        rows = []
        for n in range(6000):
            ip = f"198.19.{n // 250}.{n % 250}"
            src, conf, _k = SOURCES[n % len(SOURCES)]
            rows.append((ip, 443, f"CVE-2025-{n}", "x", "high", src, conf, "open"))
        self.c.executemany("INSERT INTO vulns(ip, port, vuln_id, name, severity, source, confidence, status) VALUES(?,?,?,?,?,?,?,?)", rows)
        self.c.commit()
        for path in ("/api/easm/findings/modes", "/api/easm/vulns", "/api/easm/overview", "/api/easm/exposure"):
            for k in KINDS:
                self.get(path, k)   # warm
                t0 = time.perf_counter()
                self.get(path, k)
                ms = (time.perf_counter() - t0) * 1000
                self.assertLess(ms, 300, f"{path} evidence={k} took {ms:.0f} ms")


if __name__ == "__main__":
    unittest.main()

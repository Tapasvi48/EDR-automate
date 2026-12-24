"""Active / Passive / All findings mode (easm/ui_active.py) on every findings endpoint.

For each endpoint: the active and passive numbers add up to all, the default (no ?mode=) is active, and the numbers
match a plain-SQL count made with the reference predicate (instr() per proving engine). Version-to-CVE matches
(nmap-vulners, cve-match) are passive, even an exact-version "likely" one; a version match later confirmed by an NSE
script is active. Throw-away SQLite only. Run:
    python -m pytest -q easm/tests/test_ui_active.py
"""
import csv
import io
import os
import shutil
import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

from easm import db, server, ui_active

_TMP = None
_ORIG_DB = None
_TOKEN = "active-mode-test-token"
MODES = ("active", "passive", "all")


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


# source -> expected class; the reasons a passive row is passive
SOURCES = {
    "nuclei": "active", "nmap-nse": "active", "sslscan": "active", "zap": "active", "whatweb": "active",
    "nessus": "active", "import": "active", "nmap-udp": "active", "SSLSCAN": "active", "curl,openssl": "active",
    "nmap-vulners+nmap-nse": "active",               # a version match an NSE script later confirmed
    "internetdb+nuclei": "active",                   # a third-party claim one of our probes reproduced
    "nmap-vulners": "passive", "cve-match": "passive", "vulners": "passive",
    "internetdb": "passive", "shodan": "passive", "masscan": "passive", "masscan+internetdb": "passive",
    "": "passive", None: "passive", "unknown": "passive", "simulated": "passive",
}


class ClassifyUnitTests(unittest.TestCase):
    def test_classify_and_reasons(self):
        for src, want in SOURCES.items():
            self.assertEqual(ui_active.classify(src), want, src)
        self.assertEqual(ui_active.passive_reason("nmap-vulners"), "version_match")
        self.assertEqual(ui_active.passive_reason("cve-match+internetdb"), "version_match")
        self.assertEqual(ui_active.passive_reason("internetdb"), "third_party")
        self.assertEqual(ui_active.passive_reason("masscan"), "discovery")
        self.assertEqual(ui_active.passive_reason(""), "no_engine")
        self.assertEqual(ui_active.passive_reason("simulated"), "no_engine")

    def test_norm(self):
        self.assertEqual(ui_active.norm(None), "active")
        self.assertEqual(ui_active.norm("PASSIVE"), "passive")
        self.assertEqual(ui_active.norm("both"), "all")
        self.assertEqual(ui_active.norm("bogus"), "active")

    def test_version_only_engines_never_prove(self):
        for t in ui_active.VERSION_ONLY:
            self.assertNotIn(t, ui_active.PROOF)
            self.assertFalse(ui_active.is_active(t))
        self.assertIn("nmap-nse", ui_active.PROOF)


class ActiveModeApiTests(unittest.TestCase):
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
        for src in SOURCES:
            for k in range(3):
                i += 1
                ip = f"198.18.0.{1 + i % 6}"
                self.c.execute("INSERT OR IGNORE INTO hosts(ip, ip_num, target_id, up, hostname, asn) VALUES(?,?,1,1,?,'AS64500')",
                               (ip, db.ip_to_num(ip), f"h{i % 6}.example.test"))
                self.c.execute("INSERT OR IGNORE INTO ports(ip, port, proto, service, state, risk, source, first_seen, last_seen) "
                               "VALUES(?,?,'tcp','http','open',50,'nmap',?,?)", (ip, 80 + k, _iso(-9), _iso(0)))
                vid = f"CVE-2024-{1000 + i}" if k != 2 else f"CHECK-{i}"
                self.c.execute("""INSERT INTO vulns(ip, port, vuln_id, name, severity, cvss, source, status, first_seen, last_seen,
                                                    kev, epss, remediation, last_scan_id, category, baselined)
                                  VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,2,'network',0)""",
                               (ip, 80 + k, vid, f"Finding {i}", sevs[i % 5], 9.8 - (i % 5) * 2, src,
                                "fixed" if i % 11 == 0 else ("in-progress" if i % 13 == 0 else "open"),
                                _iso(-(i % 3)), _iso(0), 1 if i % 4 == 0 else 0, 0.6 if i % 7 == 0 else 0.01,
                                f"Fix {i % 5}"))
        # a telecom roll-up row is never a finding, in any mode
        self.c.execute("INSERT INTO vulns(ip, port, vuln_id, name, severity, source, status, category) "
                       "VALUES('198.18.0.1', 0, 'telco-exposure-x', 'Telco', 'critical', 'nuclei', 'open', 'Telecom exposure')")
        self.c.commit()

    # -------------------------------------------------- helpers
    def get(self, path, mode=None, **params):
        if mode is not None:
            params["mode"] = mode
        r = self.client.get(path, params=params)
        self.assertEqual(r.status_code, 200, (path, mode, r.text[:300]))
        return r.json()

    def sql(self, mode, where="status='open'", params=()):
        """The reference count: plain SQL with the instr() predicate, independent of the endpoint code."""
        ref = ui_active.active_sql_ref()
        cond = {"active": ref, "passive": f"NOT {ref}", "all": "1=1"}[mode]
        return db.one(f"SELECT COUNT(*) n FROM vulns WHERE {where} AND vuln_id NOT LIKE 'telco-exposure-%' AND {cond}",
                      params)["n"]

    def check(self, name, fn, where="status='open'", params=(), sql=True):
        """fn(mode) -> number. active + passive == all, default == active, and (sql=True) each equals the SQL count."""
        got = {m: fn(m) for m in MODES}
        self.assertEqual(got["active"] + got["passive"], got["all"], (name, got))
        self.assertEqual(fn(None), got["active"], (name, "default"))
        self.assertGreater(got["active"], 0, name)
        self.assertGreater(got["passive"], 0, name)
        if sql:
            for m in MODES:
                self.assertEqual(got[m], self.sql(m, where, params), (name, m, got))
        return got

    # -------------------------------------------------- the reference itself
    def test_fast_predicate_equals_reference_sql(self):
        fast = db.rows(f"SELECT id, {ui_active.active_sql()} a FROM vulns ORDER BY id")
        ref = db.rows(f"SELECT id, {ui_active.active_sql_ref()} a FROM vulns ORDER BY id")
        self.assertEqual([r["a"] for r in fast], [r["a"] for r in ref])
        py = [int(ui_active.is_active(r["source"])) for r in db.rows("SELECT source FROM vulns ORDER BY id")]
        self.assertEqual(py, [r["a"] for r in ref])

    def test_findings_modes_endpoint(self):
        d = self.get("/api/easm/findings/modes")
        for m in MODES:
            self.assertEqual(d[m], self.sql(m))
            self.assertEqual(sum(s[m] for s in d["severity"].values()), d[m])
        self.assertEqual(d["active"] + d["passive"], d["all"])
        self.assertEqual(sum(d["passive_why"].values()), d["passive"])
        self.assertGreater(d["passive_why"]["version_match"], 0)
        self.assertEqual(d["kev"]["active"] + d["kev"]["passive"], d["kev"]["all"])
        d2 = self.get("/api/easm/findings/modes", status="all")
        self.assertEqual(d2["all"], self.sql("all", "1=1"))
        self.assertEqual(self.client.get("/api/easm/findings/modes", params={"status": "nope"}).status_code, 400)

    # -------------------------------------------------- every findings endpoint
    def test_vulns(self):
        self.check("vulns", lambda m: self.get("/api/easm/vulns", m)["total"])
        d = self.get("/api/easm/vulns", "passive", size=200)
        self.assertEqual(d["modes"], {m: self.sql(m) for m in MODES})
        self.assertTrue(d["rows"] and all(r["fmode"] == "passive" for r in d["rows"]))
        self.assertIn("nmap-vulners", {r["source"] for r in d["rows"]})
        a = self.get("/api/easm/vulns", None, size=200)
        self.assertEqual(a["mode"], "active")
        self.assertTrue(all(r["fmode"] == "active" for r in a["rows"]))
        self.assertNotIn("nmap-vulners", {r["source"] for r in a["rows"]})
        # severity tiles follow the switch
        self.assertEqual(sum(a["counts"][k] or 0 for k in ("critical", "high", "medium", "low", "info")), a["total"])
        # the older ?evidence= still works; ?mode= wins over it; a bad mode falls back to active
        self.assertEqual(self.get("/api/easm/vulns", None, evidence="passive")["total"], self.sql("passive"))
        self.assertEqual(self.get("/api/easm/vulns", None, evidence="all")["total"], self.sql("all"))
        self.assertEqual(self.get("/api/easm/vulns", "all", evidence="active")["total"], self.sql("all"))
        self.assertEqual(self.get("/api/easm/vulns", "bogus")["total"], self.sql("active"))
        self.check("vulns status=all", lambda m: self.get("/api/easm/vulns", m, status="all")["total"], "1=1")

    def test_explore_findings(self):
        self.check("explore", lambda m: self.get("/api/easm/explore/findings", m, facets=0)["total"])
        d = self.get("/api/easm/explore/findings", "all", facets=0)
        self.assertEqual(d["modes"], {m: self.sql(m) for m in MODES})
        out = self.client.get("/api/easm/explore/findings", params={"format": "csv", "mode": "passive"})
        rows = list(csv.reader(io.StringIO(out.text.lstrip("\ufeff"))))
        mi = rows[0].index("Mode")
        self.assertEqual(len(rows) - 1, self.sql("passive"))
        self.assertTrue(all(r[mi] == "passive" for r in rows[1:]))

    def test_overview_and_insights_and_home(self):
        self.check("overview", lambda m: self.get("/api/easm/overview", m)["vulns"]["total"])
        ov = self.get("/api/easm/overview", "passive")
        self.assertEqual(ov["finding_modes"], {m: self.sql(m) for m in MODES})
        self.assertEqual(ov["mode"], "passive")
        self.check("insights trend", lambda m: self.get("/api/easm/overview/insights", m)["trend"]["now"]["findings"])
        self.assertEqual(self.get("/api/easm/overview/insights")["finding_modes"]["all"], self.sql("all"))
        self.check("home triaged", lambda m: self.get("/api/easm/overview/home", m)["program"]["findings_triaged"]["of"],
                   "status<>'fixed'")
        self.assertIn("mode=passive", self.get("/api/easm/overview/home", "passive")["program"]["findings_triaged"]["href"])

    def test_exposure(self):
        self.check("exposure", lambda m: self.get("/api/easm/exposure", m)["findings"]["total"])
        f = self.get("/api/easm/exposure", "all")["findings"]
        self.assertEqual((f["active"], f["passive"], f["all"]), (self.sql("active"), self.sql("passive"), self.sql("all")))
        self.check("exposure seed", lambda m: self.get("/api/easm/exposure", m, target_id=1)["findings"]["total"])

    def test_dashboards(self):
        self.check("dashboards kev", lambda m: self.get("/api/easm/dashboards", m)["vuln"]["kev"], "status='open' AND kev=1")
        self.check("dashboards cves", lambda m: self.get("/api/easm/dashboards", m)["vuln"]["total_cves"],
                   "status='open' AND vuln_id LIKE 'CVE-%'")
        self.check("tab summary", lambda m: self.get("/api/easm/dashboards/tabs/summary", m)["kpis"]["open_findings"])
        self.check("tab vulns", lambda m: self.get("/api/easm/dashboards/tabs/vulns", m)["kpis"]["open"])
        self.assertEqual(self.get("/api/easm/dashboards/tabs/vulns", "passive")["modes"], {m: self.sql(m) for m in MODES})

    def test_risks(self):
        unres = "status IN ('open','in-progress')"

        def endpoints(m):
            return sum(x["endpoints"] for x in self.get("/api/easm/risks", m, kind="finding", size=500)["rows"])
        self.check("risks", endpoints, unres)
        self.assertEqual(self.get("/api/easm/risks", "all")["finding_modes"], {m: self.sql(m, unres) for m in MODES})
        vid = db.one("SELECT vuln_id FROM vulns WHERE source='nmap-vulners' AND status='open' LIMIT 1")["vuln_id"]
        self.assertEqual(self.get(f"/api/easm/risks/f:{vid}/assets", "active")["total"], 0)
        self.assertEqual(self.get(f"/api/easm/risks/f:{vid}/assets", "passive")["total"], 1)

    def test_remediation(self):
        unres = "status IN ('open','in-progress')"
        self.check("remed rows", lambda m: self.get("/api/easm/remed/summary", m)["tabs"]["vulnerabilities"], unres)
        got = {m: self.get("/api/easm/remed/summary", m)["unresolved"] for m in MODES}
        self.assertEqual(got["active"] + got["passive"], got["all"])
        self.assertEqual(self.get("/api/easm/remed/summary")["unresolved"], got["active"])
        self.assertEqual(self.get("/api/easm/remed/summary", "passive")["modes"], got)
        self.assertEqual({m: self.get("/api/easm/remed/unified", m)["total"] for m in MODES}, got)
        rows = self.get("/api/easm/remed/unified", "passive", size=500)["rows"]
        self.assertTrue(rows and all(r["fmode"] == "passive" for r in rows))
        hub = {m: self.get("/api/easm/remed/hub", m)["modes"] for m in MODES}
        self.assertEqual(hub["active"], got)

    def test_host_list_page_panel_and_graph(self):
        ip = "198.18.0.2"
        w, prm = "ip=? AND status='open'", (ip,)
        self.check("hosts", lambda m: sum(r["vulns"] for r in self.get("/api/easm/hosts", m, size=50)["rows"]))
        self.check("explore hosts", lambda m: sum(r["vulns"] for r in self.get("/api/easm/explore/hosts", m, facets=0)["rows"]))
        r = self.get("/api/easm/explore/hosts", "passive", facets=0)["rows"][0]
        self.assertEqual(r["vulns_active"] + self.sql("passive", w, (r["ip"],)), r["vulns_all"])
        self.check("host page", lambda m: sum(1 for v in self.get(f"/api/easm/host/{ip}", m)["vulns"] if v["status"] == "open"), w, prm)
        self.assertEqual(self.get(f"/api/easm/host/{ip}")["finding_modes"], {m: self.sql(m, w, prm) for m in MODES})
        self.check("host detail", lambda m: self.get(f"/api/easm/host/{ip}/detail", m)["counts"]["vulns_open"], w, prm)
        # the asset side panel's relationship graph hangs the host's unresolved findings off it
        unres = "ip=? AND status IN ('open','in-progress')"
        self.check("asset graph", lambda m: sum(1 for n in self.get(f"/api/easm/graph/{ip}", m)["nodes"] if n["type"] == "finding"),
                   unres, prm)

    def test_exports_and_findings_report(self):
        def exp(m):
            return self.get("/api/easm/export/vulns", m, fmt="json")["count"]
        self.check("export", exp, "status!='fixed'")
        rows = self.get("/api/easm/export/vulns", "passive", fmt="json")["rows"]
        self.assertTrue(all(r["mode"] == "passive" for r in rows))
        csv_text = self.client.get("/api/easm/export/vulns", params={"mode": "active"}).text
        self.assertIn("mode", csv_text.splitlines()[0])
        self.check("findings report", lambda m: self.get("/api/easm/findings", m)["totals"]["vulns"])
        unres = "status IN ('open','in-progress')"
        self.check("reports export", lambda m: len(self.get("/api/easm/reports/export/findings", m, fmt="json")["rows"]), unres)

    def test_query_results_and_counts(self):
        self.check("query run", lambda m: self.get("/api/easm/query/run", m, text="type:findings", size=1)["total"], "1=1")
        self.check("query counts", lambda m: {e["key"]: e["n"] for e in self.get("/api/easm/query/counts", m)["entities"]}["findings"],
                   "1=1")

    def test_scan_records(self):
        self.check("scan issues", lambda m: sum(g["count"] for g in self.get("/api/easm/ops/scans/2/issues", m, limit=100)["rows"]),
                   "status='open' AND last_scan_id=2")

    def test_consistency_holds_in_every_mode(self):
        for m in MODES:
            d = self.get("/api/easm/logic/consistency", m)
            self.assertTrue(d["ok"], (m, [c for c in d["checks"] if not c["ok"]]))
            self.assertEqual(d["numbers"]["findings_open"], self.sql(m))

    def test_fast_on_a_large_surface(self):
        rows = []
        srcs = list(SOURCES)
        for n in range(6000):
            ip = f"198.19.{n // 250}.{n % 250}"
            rows.append((ip, 443, f"CVE-2025-{n}", "x", "high", srcs[n % len(srcs)], "open"))
        self.c.executemany("INSERT INTO vulns(ip, port, vuln_id, name, severity, source, status) VALUES(?,?,?,?,?,?,?)", rows)
        self.c.commit()
        for path in ("/api/easm/findings/modes", "/api/easm/vulns", "/api/easm/explore/findings?facets=0",
                     "/api/easm/overview", "/api/easm/exposure"):
            for m in MODES:
                self.get(path.split("?")[0], m)   # warm
                t0 = time.perf_counter()
                self.get(path.split("?")[0], m)
                ms = (time.perf_counter() - t0) * 1000
                self.assertLess(ms, 300, f"{path} mode={m} took {ms:.0f} ms")


if __name__ == "__main__":
    unittest.main()

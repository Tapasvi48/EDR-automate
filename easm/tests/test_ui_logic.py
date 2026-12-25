"""Console logic (round 2): every number, status and label the pages show agrees with the database and with each other.
One regression test per fix. Run:  python -m pytest -q easm/tests/test_ui_logic.py"""
import json
import os
import re
import shutil
import tempfile
import time
import unittest
from datetime import timedelta
from unittest import mock

from easm import auth, db

PW = "correct-horse-battery"
_TMP = None
_ORIG_DB = None
STATIC = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "static")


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


def _ago(**kw):
    return db.iso(db.now() - timedelta(**kw))


def _tls(days, days_left=None, **extra):
    t = {"subject": "CN=x", "issuer": "Test CA", "expires": db.iso(db.now() + timedelta(days=days, hours=12))}
    if days_left is not None:
        t["days_left"] = days_left
    t.update(extra)
    return json.dumps(t)


class LogicApiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from fastapi.testclient import TestClient
        from easm import server
        cls.TestClient = TestClient
        cls.server = server
        cls.app = server.app

    def setUp(self):
        _fresh_db()
        auth.reset_rate_limits()
        self.server._OV_CACHE.update(at=0.0, data=None)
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

    def get(self, path):
        self.server._OV_CACHE.update(at=0.0, data=None)
        r = self.login().get("/api/easm/" + path)
        self.assertEqual(r.status_code, 200, r.text)
        return r.json()

    def x(self, sql, prm=()):
        db.get_conn().execute(sql, prm)
        db.get_conn().commit()

    def host(self, ip, up=1, tid=1, hostname="", risk=10):
        self.x("INSERT INTO hosts(ip,ip_num,target_id,up,risk,hostname,first_seen,last_seen) VALUES (?,?,?,?,?,?,?,?)",
               (ip, db.ip_to_num(ip), tid, up, risk, hostname, _ago(days=60), _ago(hours=1)))

    def port(self, ip, port, state="open", risk=10, tls=None, first=None, source="masscan+nmap"):
        self.x("INSERT INTO ports(ip,port,proto,service,risk,state,tls,first_seen,last_seen,source) VALUES (?,?,'tcp','http',?,?,?,?,?,?)",
               (ip, port, risk, state, tls, first or _ago(days=60), _ago(hours=1), source))

    # ------------------------------------------------------------------ certificates
    def test_overview_cert_buckets_use_expiry_date_and_match_certificates_page(self):
        """Overview read the scan-time days_left (stale) and skipped certificates without it: 224 vs 231 on the demo."""
        self.host("10.0.0.1")
        self.port("10.0.0.1", 443, tls=_tls(-2, days_left=5))      # expired since the scan, days_left still says 5
        self.port("10.0.0.1", 8443, tls=_tls(10, days_left=40))    # now inside 30 days
        self.port("10.0.0.1", 9443, tls=json.dumps({"subject": "CN=y", "issuer": "CA"}))   # no expiry stored at all
        self.port("10.0.0.1", 10443, tls=_tls(200))                # only a date, no days_left
        self.x("INSERT INTO web(ip,port,url,tls) VALUES ('10.0.0.1',4443,'https://10.0.0.1:4443/',?)", (_tls(60),))  # web-only TLS
        ov = self.get("overview")["tls_stats"]
        self.assertEqual(ov, {"expired": 1, "month": 1, "quarter": 1, "healthy": 1, "unknown": 1, "total": 5})
        cp = self.get("certificates?size=1")["summary"]
        self.assertEqual(cp["total"], ov["total"])
        self.assertEqual(cp["buckets"]["expired"], ov["expired"])
        self.assertEqual(cp["buckets"]["d7"] + cp["buckets"]["d30"], ov["month"])

    def test_exposure_certs_count_web_tls_and_floor_days(self):
        """Exposure truncated -0.4 days to 0 (an expired certificate counted as '< 7 days') and skipped web-only TLS."""
        self.host("10.0.0.1")
        t = {"subject": "CN=x", "expires": db.iso(db.now() - timedelta(hours=10))}
        self.port("10.0.0.1", 443, tls=json.dumps(t))
        self.x("INSERT INTO web(ip,port,url,tls) VALUES ('10.0.0.1',4443,'https://10.0.0.1:4443/',?)", (_tls(3),))
        c = self.get("exposure")["certs"]
        self.assertEqual((c["total"], c["expired"], c["d7"]), (2, 1, 1))
        cp = self.get("certificates?size=1")["summary"]["buckets"]
        self.assertEqual((cp["expired"], cp["d7"]), (1, 1))

    # ------------------------------------------------------------------ dashboards
    def test_dashboard_trends_end_at_the_tile_total(self):
        """The cumulative trend started at 0 inside the 30-day window and counted closed rows: 955 next to 3,897."""
        self.host("10.0.0.1")
        self.port("10.0.0.1", 80, first=_ago(days=200))      # before the window
        self.port("10.0.0.1", 81, first=_ago(days=3))
        self.port("10.0.0.1", 82, state="closed", first=_ago(days=2))
        self.x("INSERT INTO vulns(ip,port,vuln_id,severity,status,first_seen) VALUES ('10.0.0.1',80,'CVE-1','high','open',?)", (_ago(days=90),))
        self.x("INSERT INTO vulns(ip,port,vuln_id,severity,status,first_seen) VALUES ('10.0.0.1',80,'CVE-2','high','fixed',?)", (_ago(days=1),))
        d = self.get("dashboards")
        tr = d["summary"]["trend_network_services"]["values"]
        self.assertEqual(len(tr), 30)
        self.assertEqual(tr[0], 1)
        self.assertEqual(tr[-1], d["summary"]["network_services"])
        self.assertEqual(d["vuln"]["trend_cves"]["values"][-1], d["vuln"]["total_cves"])

    def test_dashboard_risky_services_use_the_same_threshold_as_the_page_it_opens(self):
        """Tile counted risk >= 75 (928) and linked to #ports?risky=1, which filters risk >= 80 (708)."""
        self.host("10.0.0.1")
        self.port("10.0.0.1", 23, risk=85)
        self.port("10.0.0.1", 3389, risk=77)
        self.port("10.0.0.1", 22, risk=90)
        d = self.get("dashboards")["risky"]
        self.assertEqual(d["total"], 2)
        self.assertEqual(d["non_ssh"], 1)
        self.assertEqual(d["total"], self.get("overview")["risky_ports"])
        self.assertEqual(d["total"], self.get("ports?risky=1&size=1")["total"])
        self.assertEqual(d["trend"]["values"][-1], 2)

    def test_dashboard_non_standard_cves_include_findings_without_a_port_row(self):
        self.host("10.0.0.1")
        self.port("10.0.0.1", 443)
        for vid, port in (("CVE-1", 443), ("CVE-2", 8080), ("CVE-3", 22)):   # 8080 / 22 have no port row
            self.x("INSERT INTO vulns(ip,port,vuln_id,severity,status,source) VALUES ('10.0.0.1',?,?,'high','open','nuclei')", (port, vid))
        self.x("INSERT INTO vulns(ip,port,vuln_id,severity,status,source) VALUES ('10.0.0.1',8443,'CVE-4','high','open','internetdb')")
        v = self.get("dashboards")["vuln"]
        self.assertEqual((v["total_cves"], v["non_std"]), (3, 2))          # active by default: the InternetDB claim is not
        self.assertEqual((v["total_cves_active"], v["total_cves_all"]), (3, 4))
        v = self.get("dashboards?evidence=all")["vuln"]
        self.assertEqual((v["total_cves"], v["non_std"]), (4, 3))

    def test_dashboard_providers_leave_out_hosts_that_are_down(self):
        self.host("10.0.0.1")
        self.host("10.0.0.2", up=0)
        self.x("UPDATE hosts SET asn_holder='NET-A'")
        prov = self.get("dashboards")["applications"]["providers"]
        self.assertEqual(prov, [{"name": "NET-A", "n": 1}])

    # ------------------------------------------------------------------ domains
    def test_domain_count_is_the_domains_page_list(self):
        """Overview/Dashboards said 0 domains, Connectors 642, the Domains page a 500-host sample."""
        self.x("INSERT INTO targets(id,label,kind,value) VALUES (1,'site','host','Example.com')")
        self.x("INSERT INTO targets(id,label,kind,value) VALUES (2,'net','cidr','10.0.0.0/24')")
        self.x("INSERT INTO subdomains(target_id,host,ips) VALUES (1,'www.example.com','[]')")
        self.x("INSERT INTO subdomains(target_id,host,ips) VALUES (1,'example.com','[]')")   # same as the seed
        self.host("10.0.0.1", hostname="WWW.example.com")                                     # same as a sub-domain
        self.host("10.0.0.2", hostname="mail.example.com")
        self.host("10.0.0.3", hostname="old.example.com", up=0)                              # down: not listed
        d = self.get("dashboards")["summary"]
        self.assertEqual((d["domains"], d["subdomains"]), (1, 2))
        self.assertEqual(self.get("overview")["assets"]["domains"], 3)
        names = self.get("domains/names")
        self.assertEqual(sorted(r["hostname"] for r in names["rows"]), ["mail.example.com", "www.example.com"])
        self.assertFalse(names["truncated"])

    # ------------------------------------------------------------------ identities
    def test_identity_totals_are_not_capped_and_privileged_is_counted_by_the_api(self):
        """The Overview counted the 500-row capped list (and its own privileged rule); case duplicates counted twice."""
        c = db.get_conn()
        c.executemany("INSERT INTO identities(target_id,value,type,source,first_seen,last_seen) VALUES (1,?,'email','osint',?,?)",
                      [(f"user{i}@example.com", _ago(days=1), _ago(days=1)) for i in range(520)])
        c.execute("INSERT INTO identities(target_id,value,type,source) VALUES (1,'Admin@example.com','email','osint')")
        c.execute("INSERT INTO identities(target_id,value,type,source) VALUES (1,'admin@example.com','email','web')")
        c.execute("INSERT INTO leaked_creds(account,source,domain) VALUES ('ROOT@example.com','dump','example.com')")
        c.commit()
        d = self.get("identities")
        self.assertEqual(d["total"], 522)
        self.assertEqual(d["privileged"], 2)
        self.assertTrue(d["truncated"])
        self.assertTrue(all(r["privileged"] == (1 if r["name"].split("@")[0].lower() in ("admin", "root") else 0) for r in d["rows"]))
        a = self.get("overview")["assets"]
        self.assertEqual((a["identities"], a["identities_privileged"]), (522, 2))

    # ------------------------------------------------------------------ findings
    def test_overview_severity_split_adds_up_and_kev_confirmed_is_separate(self):
        """Severity outside the five names (NULL, 'none') was in the total but in no bucket."""
        self.host("10.0.0.1")
        rows = [("V1", "critical", "open", 1, "nmap-vulners"), ("V2", None, "open", 0, "zap"), ("V3", "none", "open", 0, "zap"),
                ("V4", "high", "fixed", 1, "zap"), ("V5", "high", "accepted", 0, "zap"), ("V6", "medium", "open", 1, "shodan")]
        for vid, sev, st, kev, src in rows:
            self.x("INSERT INTO vulns(ip,port,vuln_id,severity,status,kev,source) VALUES ('10.0.0.1',80,?,?,?,?,?)", (vid, sev, st, kev, src))
        # active by default: V2 / V3 (zap); V1 is a version-only CVE and V6 a third-party claim; fixed / accepted are
        # not open findings
        v = self.get("overview")["vulns"]
        self.assertEqual(v["total"], 2)
        self.assertEqual((v["total_active"], v["total_all"]), (2, 4))
        self.assertEqual(sum(v[k] or 0 for k in ("critical", "high", "medium", "low", "info")), v["total"])
        self.assertEqual((v["kev"], v["kev_confirmed"]), (0, 0))
        ex = self.get("exposure")["findings"]
        self.assertEqual((ex["total"], ex["info"], ex["kev"]), (v["total"], v["info"], v["kev"]))
        self.assertEqual(self.get("vulns?size=1")["total"], v["total"])
        # every open finding (evidence=all): the same split, the same total on every page
        v = self.get("overview?evidence=all")["vulns"]
        self.assertEqual(v["total"], 4)
        self.assertEqual(sum(v[k] or 0 for k in ("critical", "high", "medium", "low", "info")), v["total"])
        self.assertEqual(v["kev"], 2)
        self.assertEqual(v["kev_confirmed"], 0)   # neither KEV row was measured by us (version match / shodan claim)
        ex = self.get("exposure?evidence=all")["findings"]
        self.assertEqual((ex["total"], ex["info"], ex["kev"]), (v["total"], v["info"], v["kev"]))
        self.assertEqual(self.get("vulns?size=1&evidence=all")["total"], v["total"])

    def test_closed_ports_count_both_change_names(self):
        for kind in ("closed_port", "port_closed", "new_port"):
            self.x("INSERT INTO changes(at,ip,port,kind,severity,scan_id) VALUES (?,?,?,?, 'low', 1)", (db.iso(), "10.0.0.1", 22, kind))
        self.assertEqual(self.get("overview")["delta"]["closed_ports"], 2)

    # ------------------------------------------------------------------ scan console
    def _seeds(self):
        for i, label in ((1, "Core"), (2, "Edge"), (3, "Lab"), (4, "New")):
            self.x("INSERT INTO targets(id,label,kind,value,enabled,last_scan_at,last_scan_id) VALUES (?,?,?,?,1,?,?)",
                   (i, label, "cidr", f"10.0.{i}.0/24", None if i == 4 else _ago(hours=3), None if i == 4 else 1))
        # scan 1 covers every seed (target_id 1); seed 2 then failed; seed 3 has a run in flight
        self.x("INSERT INTO scans(id,target_id,status,started_at,finished_at) VALUES (1,1,'ok',?,?)", (_ago(hours=3), _ago(hours=2)))
        self.x("INSERT INTO scans(id,target_id,status,started_at,finished_at,message) VALUES (2,2,'error',?,NULL,'Interrupted')", (_ago(minutes=14),))
        self.x("INSERT INTO scans(id,target_id,status,started_at,finished_at) VALUES (3,3,'running',?,NULL)", (_ago(minutes=2),))

    def test_scan_console_last_scan_status_and_time_come_from_the_same_run(self):
        """'Never run · 3h ago' (status of a running row, time of an older run) and 'Failed · 3h ago' for a run that
        failed 14 minutes ago."""
        self._seeds()
        q = {t["id"]: t for t in self.get("overview")["scan_queue"]["targets"]}
        self.assertEqual((q[1]["last_scan_status"], q[1]["last_scan_id"]), ("ok", 1))
        self.assertEqual(q[1]["last_run_at"], db.one("SELECT finished_at f FROM scans WHERE id=1")["f"])
        # the failed run: its own status and its own time (no finish time → when it started), last OK run kept apart
        self.assertEqual((q[2]["last_scan_status"], q[2]["last_scan_id"]), ("error", 2))
        self.assertEqual(q[2]["last_run_at"], db.one("SELECT started_at s FROM scans WHERE id=2")["s"])
        self.assertEqual(q[2]["last_ok_at"], q[1]["last_run_at"])
        # the run in flight is not the "last scan": the last ENDED run is (scan 1, which covered this seed)
        self.assertEqual((q[3]["last_scan_status"], q[3]["last_scan_id"]), ("ok", 1))
        self.assertIsNone(q[4]["last_scan_status"])
        self.assertIsNone(q[4]["last_run_at"])
        self.assertEqual(q[4]["status"], "pending")
        t = {r["id"]: r for r in self.get("targets")["rows"]}
        self.assertEqual((t[2]["last_scan_status"], t[3]["last_scan_status"]), ("error", "ok"))
        self.assertEqual(t[2]["last_run_at"], q[2]["last_run_at"])

    def test_scan_console_view_pairs_pill_and_time(self):
        js = open(os.path.join(STATIC, "app.js"), encoding="utf-8").read()
        self.assertIn("lastAt: t.last_run_at || t.last_scan_at", js)
        self.assertIn('${r.lastAt ? rel(r.lastAt) : "—"}', js)
        # an interrupted run (no finish time) shows no duration instead of one that grows until now
        self.assertIn("r.started_at && (r.finished_at || live)", js)

    # ------------------------------------------------------------------ hosts down
    def test_hosts_marked_down_are_counted_nowhere(self):
        self.x("INSERT INTO targets(id,label,kind,value,enabled) VALUES (1,'Core','cidr','10.0.0.0/24',1)")
        self.host("10.0.0.1")
        self.host("10.0.0.2", up=0)
        self.port("10.0.0.1", 80)
        self.port("10.0.0.2", 80, state="closed")
        ov = self.get("overview")
        self.assertEqual(ov["hosts_up"], 1)
        self.assertEqual(ov["surfaces"]["external"]["hosts"], 1)
        self.assertEqual(sum(r["hosts"] for r in ov["by_asn"]), 1)
        self.assertEqual(ov["assets"]["assets"], 1)
        self.assertEqual(self.get("exposure")["totals"]["hosts"], 1)
        self.assertEqual(self.get("dashboards")["summary"]["external_ips"], 1)
        self.assertEqual(self.get("explore/hosts?size=1")["total"], 1)
        self.assertEqual(self.get("targets")["rows"][0]["hosts_up"], 1)

    # ------------------------------------------------------------------ consistency endpoint
    def test_consistency_endpoint_all_pages_agree(self):
        self.x("INSERT INTO targets(id,label,kind,value,enabled) VALUES (1,'Core','cidr','10.0.0.0/24',1)")
        for i in range(1, 6):
            self.host(f"10.0.0.{i}", hostname=f"h{i}.example.com", risk=50 + i * 8)
            self.port(f"10.0.0.{i}", 443, risk=40 + i * 10, tls=_tls(i * 9 - 10, days_left=99))
            self.x("INSERT INTO vulns(ip,port,vuln_id,severity,status,kev,source) VALUES (?,443,'CVE-9','critical','open',?, 'zap')", (f"10.0.0.{i}", i % 2))
        self.host("10.0.0.9", up=0, hostname="down.example.com")
        d = self.get("logic/consistency")
        self.assertTrue(d["ok"], [c for c in d["checks"] if not c["ok"]])
        self.assertEqual(d["numbers"]["hosts_live"], 5)
        self.assertEqual(d["numbers"]["domains"], 5)

    def test_new_endpoints_need_sign_in(self):
        for path in ("/api/easm/domains/names", "/api/easm/logic/consistency"):
            self.assertEqual(self.TestClient(self.app).get(path).status_code, 401, path)


class TimestampParsingTests(unittest.TestCase):
    """Server timestamps are UTC; a zoneless one must not be read as the browser's local time (Asia/Kolkata = +5:30)."""

    def test_tsdate_reads_zoneless_times_as_utc(self):
        import shutil as _sh
        import subprocess
        js = open(os.path.join(STATIC, "app.js"), encoding="utf-8").read()
        m = re.search(r"const tsDate = \(v\) => \{.*?\n\};", js, re.S)
        self.assertIsNotNone(m, "tsDate helper missing from app.js")
        self.assertIn("const d = tsDate(iso)", js)                 # dshort / dform
        self.assertIn("(Date.now() - tsDate(iso))", js)            # rel
        node = _sh.which("node")
        if not node:
            self.skipTest("node is not installed")
        prog = m.group(0) + """
const out = ["2026-12-24T09:03:26Z", "2026-12-24T09:03:26", "2026-12-24 09:03:26", "2026-12-24", "2026-12-24T14:33:26+05:30",
             1766567006, "2026-12-24T09:03:26.5"].map((v) => tsDate(v).toISOString());
console.log(JSON.stringify(out));"""
        r = subprocess.run([node, "-e", prog], capture_output=True, text=True, timeout=30, env={**os.environ, "TZ": "Asia/Kolkata"})
        self.assertEqual(r.returncode, 0, r.stderr)
        out = json.loads(r.stdout)
        self.assertEqual(out[:3], ["2026-12-24T09:03:26.000Z"] * 3)
        self.assertEqual(out[3], "2026-12-24T00:00:00.000Z")
        self.assertEqual(out[4], "2026-12-24T09:03:26.000Z")
        self.assertEqual(out[5], "2025-12-24T09:03:26.000Z")
        self.assertEqual(out[6], "2026-12-24T09:03:26.500Z")

    def test_views_use_tsdate_for_server_times(self):
        r7 = open(os.path.join(STATIC, "r7views.js"), encoding="utf-8").read()
        self.assertNotIn("new Date(s).toLocaleDateString", r7)
        # the old query-builder certificate list (r7certList) was retired with the client-side query console; the
        # Certificates page counts days on the server from the expiry date (ui_certweb.cert_from)
        self.assertNotIn("function r7certList", r7)
        for f in ("scanlive.js", "policy.js"):
            src = open(os.path.join(STATIC, f), encoding="utf-8").read()
            self.assertIn("tsDate(", src, f)
        # aifcviews.js parsed server times only in the retired #surface inventory; it must not start parsing them raw
        ai = open(os.path.join(STATIC, "aifcviews.js"), encoding="utf-8").read()
        self.assertNotIn("new Date(", ai)


class DemoSeedTests(unittest.TestCase):
    def test_demo_rows_carry_engine_sources_and_true_run_totals(self):
        """Demo ports had no source, so every evidence split read 0 measured services; scan #2 said 4,500 ports."""
        _fresh_db()
        from easm.scripts import seed_demo
        seed_demo.main(["--hosts", "60", "--no-running"])
        from easm import evidence
        n_open = db.one("SELECT COUNT(*) n FROM ports WHERE state='open'")["n"]
        act_sql, act_prm = evidence.clause("source", "active")
        # nearly every demo port carries its engines; a few legacy rows have none on purpose (the Overview's
        # "no engine recorded" bucket), and the two together cover every open port
        n_act = db.one(f"SELECT COUNT(*) n FROM ports WHERE state='open' AND {act_sql}", act_prm)["n"]
        n_none = db.one("SELECT COUNT(*) n FROM ports WHERE state='open' AND COALESCE(TRIM(source),'')=''")["n"]
        self.assertGreater(n_act, n_open * .85)
        self.assertEqual(n_act + n_none, n_open)
        s2 = db.one("SELECT ports_found, changes FROM scans WHERE id=2")
        self.assertEqual(s2["ports_found"], n_open)
        self.assertEqual(s2["changes"], db.one("SELECT COUNT(*) n FROM changes WHERE scan_id=2")["n"])


if __name__ == "__main__":
    unittest.main()

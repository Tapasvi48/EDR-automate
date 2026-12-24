"""Remediation Hub, vulnerability funnel, remediation plans and the read-side risk configuration (easm/ui_remed.py).
Throw-away SQLite only. Run:
    python -m pytest -q easm/tests/test_ui_remed.py
"""
import json
import os
import shutil
import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

from easm import ui_active  # noqa: E402
from easm import auth, db, server, ui_remed

_TMP = None
_ORIG_DB = None
_TOKEN = "remed-test-token"


def setUpModule():
    # These tests predate the Active / Passive / All switch (easm/ui_active.py) and check counts over every finding,
    # so they run with the "all" default; test_ui_active.py covers the active default and the three modes.
    global _MODE_PATCH
    _MODE_PATCH = mock.patch.object(ui_active, "DEFAULT", "all")
    _MODE_PATCH.start()
    global _TMP, _ORIG_DB
    _TMP = tempfile.mkdtemp(prefix="easm-remed-test-")
    _ORIG_DB = db.DB_PATH


def tearDownModule():
    _MODE_PATCH.stop()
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


CFG = dict(ui_remed.CFG_DEFAULTS)


class ScoreUnitTests(unittest.TestCase):
    def test_score_weights_kev_floor_and_exposure(self):
        s, p = ui_remed.score(9.8, 0.97, 1, "critical", True, CFG)
        self.assertEqual(s, 1.0)                                   # capped at 1
        self.assertAlmostEqual(p["threat"], 0.6 * 0.98 + 0.4 * 0.97, places=3)
        self.assertEqual(p["context"], 1.2)
        low, p2 = ui_remed.score(5.0, 0.01, 1, "medium", False, CFG)
        self.assertAlmostEqual(low, 0.90)                          # raised to the KEV floor
        self.assertTrue(p2["kev_raised"])
        off, _ = ui_remed.score(5.0, 0.01, 1, "medium", False, {**CFG, "kev_on": False})
        self.assertAlmostEqual(off, 0.6 * 0.5 + 0.4 * 0.01)
        # no CVSS: the severity stands in
        self.assertAlmostEqual(ui_remed.score(None, 0, 0, "high", False, {**CFG, "w_impact": 100})[0], 0.75)
        # all likelihood
        self.assertAlmostEqual(ui_remed.score(10, 0.2, 0, "critical", False, {**CFG, "w_impact": 0})[0], 0.2)

    def test_clean_config_bounds_and_types(self):
        c = ui_remed.clean_config({"w_impact": "250", "threshold": -5, "exposure": 300, "kev_on": "false",
                                   "sd_critical": "9", "kev_floor": "nan", "bogus": 1})
        self.assertEqual((c["w_impact"], c["threshold"], c["exposure"], c["kev_on"], c["sd_critical"], c["kev_floor"]),
                         (100, 0, 150, False, 3.0, CFG["kev_floor"]))
        self.assertNotIn("bogus", c)

    def test_sd_levels(self):
        lvl = ui_remed._levels([100, 100, 100, 100, 1000], CFG)
        self.assertEqual(lvl(1000), "critical")   # mean 280, sd 360 -> z 2.0
        self.assertIn(lvl(100), ("low", "medium"))
        self.assertEqual(ui_remed._levels([5], CFG)(5), "medium")

    def test_upgrade_target_and_versions(self):
        self.assertEqual(ui_remed.upgrade_target("Upgrade OpenSSH to 9.8p1 or later; until then set LoginGraceTime 0."),
                         ("openssh", "OpenSSH", "9.8p1"))
        self.assertEqual(ui_remed.upgrade_target("Upgrade Log4j to 2.17.1 or later in the Jetty application and redeploy.")[1:], ("Log4j", "2.17.1"))
        self.assertIsNone(ui_remed.upgrade_target("Upgrade the web server to a release with the fix"))
        self.assertIsNone(ui_remed.upgrade_target("Disable Telnet"))
        self.assertEqual(ui_remed.max_version(["9.3p2", "9.8p1", "8.9p1"]), "9.8p1")
        self.assertEqual(ui_remed.max_version(["1.1.1n", "3.0.2"]), "3.0.2")

    def test_solution_keys(self):
        k = ui_remed.finding_solution_key
        self.assertEqual(k("REDIS-NOAUTH", "Redis without authentication", "misconfiguration", "Bind Redis", False), "svc:redis")
        self.assertEqual(k("TELNET-OPEN", "Telnet exposed", "misconfiguration", "", True), "svc:telnet")
        self.assertEqual(k("TLS-EXPIRED", "Certificate expired", "certificate", "Renew", False), "cert:expired")
        self.assertEqual(k("HTTP-MISSING-HSTS", "Strict-Transport-Security header missing", "web", "Send HSTS", False), "web:headers")
        self.assertEqual(k("CVE-2024-6387", "regreSSHion", "vulnerability", "Upgrade OpenSSH to 9.8p1 or later", False), "up:openssh")
        self.assertEqual(k("CVE-2021-1", "x", "vulnerability", "", True, "Apache httpd"), "up:apache httpd")
        self.assertEqual(k("CVE-2021-2", "x", "vulnerability", "", True), "f:CVE-2021-2")
        self.assertTrue(k("X-1", "Weird thing", "misconfiguration", "Turn it off.", False).startswith("fix:"))
        self.assertEqual(ui_remed.exposure_solution_key("web:hdr:content-security-policy"), "web:headers")
        self.assertEqual(ui_remed._first_clause("Disable the IOS XE HTTP/HTTPS server (no ip http server / no ip http secure-server) and apply Cisco's fixed release."),
                         "Disable the IOS XE HTTP/HTTPS server and apply Cisco's fixed release")


class RemedApiTests(unittest.TestCase):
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
        self.c = db.get_conn()
        self.scan_start = _iso(hours=-3)
        self.c.execute("INSERT INTO targets(id, label, kind, value, authorized, last_scan_id) VALUES(1,'Core','cidr','198.18.1.0/24',1,11)")
        self.c.execute("INSERT INTO scans(id, target_id, status, started_at, finished_at) VALUES(11,1,'ok',?,?)", (self.scan_start, _iso(hours=-2)))
        self.c.commit()

    # -------------------------------------------------- data helpers
    def host(self, ip, hostname=""):
        self.c.execute("INSERT OR IGNORE INTO hosts(ip, ip_num, target_id, up, hostname) VALUES(?,?,1,1,?)", (ip, db.ip_to_num(ip), hostname))

    def vuln(self, ip, port, vid, sev="high", status="open", first=None, kev=0, epss=0.1, cvss=7.5, name=None, remediation="", source="nmap-vulners"):
        self.host(ip)
        self.c.execute("""INSERT INTO vulns(ip, port, vuln_id, name, severity, cvss, source, status, first_seen, last_seen, kev, epss, remediation)
                          VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                       (ip, port, vid, name or vid, sev, cvss, source, status, first or _iso(-20), _iso(0), kev, epss, remediation))

    def port(self, ip, port, service="", product="", version="", state="open"):
        self.host(ip)
        self.c.execute("INSERT INTO ports(ip, port, proto, service, product, version, state, first_seen, last_seen) VALUES(?,?,'tcp',?,?,?,?,?,?)",
                       (ip, port, service, product, version, state, _iso(-20), _iso(0)))

    def get(self, path, **params):
        r = self.client.get("/api/easm" + path, params=params)
        self.assertEqual(r.status_code, 200, r.text)
        return r.json()

    def post(self, path, body, code=200):
        r = self.client.post("/api/easm" + path, json=body)
        self.assertEqual(r.status_code, code, r.text)
        return r.json()

    def seed_mix(self):
        # two OpenSSH CVEs on the same product -> one "Upgrade OpenSSH" solution
        self.vuln("198.18.1.1", 22, "CVE-2024-6387", "critical", cvss=8.1, epss=0.5, remediation="Upgrade OpenSSH to 9.8p1 or later; until then set LoginGraceTime 0.")
        self.vuln("198.18.1.2", 22, "CVE-2023-38408", "critical", cvss=9.8, epss=0.1, remediation="Upgrade OpenSSH to 9.3p2 or later and disable agent forwarding.",
                  source="whatweb")
        self.vuln("198.18.1.2", 2222, "CVE-2023-38408", "critical", cvss=9.8, epss=0.1, remediation="Upgrade OpenSSH to 9.3p2 or later.", source="zap")
        # a KEV CVE first seen in the latest scan -> emergent threat
        self.vuln("198.18.1.3", 8080, "CVE-2021-44228", "critical", kev=1, cvss=10, epss=0.9, first=_iso(hours=-1),
                  remediation="Upgrade Log4j to 2.17.1 or later in the Jetty application.")
        # a Redis finding joins the Redis exposure from the ports table
        self.vuln("198.18.1.4", 6379, "REDIS-NOAUTH", "critical", cvss=9.8, epss=0.7, name="Redis without authentication", remediation="Bind Redis internally.")
        self.port("198.18.1.4", 6379, "redis", "Redis", "6.0.9")
        self.port("198.18.1.5", 6379, "redis", "Redis", "6.0.9")
        self.port("198.18.1.1", 22, "ssh", "OpenSSH", "8.9p1")
        # fixed and accepted findings stay out; telecom roll-ups stay out
        self.vuln("198.18.1.6", 443, "CVE-2022-0778", "high", status="fixed", remediation="Upgrade OpenSSL to 3.0.2 or later.")
        self.vuln("198.18.1.7", 443, "CVE-2022-0778", "high", status="accepted", remediation="Upgrade OpenSSL to 3.0.2 or later.")
        self.vuln("198.18.1.8", 2123, "telco-exposure-gtp", "critical")
        self.c.commit()

    def sol(self, d, prefix):
        hit = [r for r in d["rows"] if r["title"].startswith(prefix)]
        self.assertTrue(hit, [r["title"] for r in d["rows"]])
        return hit[0]

    # -------------------------------------------------- tests
    def test_requires_sign_in_and_admin_writes(self):
        from fastapi.testclient import TestClient
        anon = TestClient(server.app)
        for p in ("/remed/hub", "/remed/summary", "/remed/unified", "/remed/plans", "/remed/config"):
            self.assertEqual(anon.get("/api/easm" + p).status_code, 401, p)
        for m, p in (("POST", "/api/easm/remed/plans"), ("POST", "/api/easm/remed/plans/1"), ("DELETE", "/api/easm/remed/plans/1"),
                     ("POST", "/api/easm/remed/config")):
            self.assertEqual(auth.required_role(m, p), "admin", p)
        self.assertEqual(auth.required_role("GET", "/api/easm/remed/hub"), "viewer")
        with mock.patch.dict(os.environ, {"EASM_API_TOKEN_ROLE": "viewer"}):
            self.assertEqual(self.client.post("/api/easm/remed/plans", json={"name": "x"}).status_code, 403)
            self.assertEqual(self.client.post("/api/easm/remed/config", json={"threshold": 10}).status_code, 403)
            self.assertEqual(self.client.get("/api/easm/remed/hub").status_code, 200)

    def test_empty_database(self):
        d = self.get("/remed/hub")
        self.assertEqual((d["rows"], d["total"], d["kpis"]["total"]["risk"], d["emergent"]), ([], 0, 0, []))
        s = self.get("/remed/summary")
        self.assertEqual((s["unresolved"], s["overall_score"], s["funnel"]["total"], s["active_plans"]), (0, 0.0, 0, 0))
        self.assertEqual(self.get("/remed/unified")["rows"], [])
        self.assertEqual(self.get("/remed/plans")["rows"], [])

    def test_solutions_grouping_and_counts(self):
        self.seed_mix()
        d = self.get("/remed/hub")
        ssh = self.sol(d, "Upgrade OpenSSH to 9.8p1")
        self.assertEqual((ssh["assets"], ssh["services"], ssh["cves"], ssh["findings"], ssh["type"]), (2, 3, 2, 2, "network"))
        self.assertEqual(sorted(ssh["members"]), ["f:CVE-2023-38408", "f:CVE-2024-6387"])
        redis = self.sol(d, "Close Redis to the internet")
        self.assertEqual(sorted(redis["members"]), ["f:REDIS-NOAUTH", "svc:redis"])
        self.assertEqual(redis["assets"], 2)
        self.assertFalse(any("OpenSSL" in r["title"] for r in d["rows"]))     # fixed / accepted only
        self.assertFalse(any("telco" in " ".join(r["members"]) for r in d["rows"]))
        risks = [r["risk"] for r in d["rows"]]
        self.assertEqual(risks, sorted(risks, reverse=True))
        self.assertTrue(all(r["priority"] in ("critical", "high", "medium", "low") for r in d["rows"]))
        # KPIs add up; network + web = total
        k = d["kpis"]
        self.assertEqual(k["network"]["risk"] + k["web"]["risk"], k["total"]["risk"])
        self.assertEqual(k["total"]["risk"], sum(r["risk"] for r in d["rows"]))
        # emergent threat: the KEV CVE first seen after the latest scan started
        self.assertEqual([e["vuln_id"] for e in d["emergent"]], ["CVE-2021-44228"])
        self.assertEqual(d["emergent"][0]["sid"], self.sol(d, "Upgrade Log4j")["sid"])

    def test_hub_filters_sort_paging_csv(self):
        self.seed_mix()
        self.assertEqual({r["type"] for r in self.get("/remed/hub", type="network")["rows"]}, {"network"})
        self.assertEqual([r["title"][:13] for r in self.get("/remed/hub", kev="1")["rows"]], ["Upgrade Log4j"])
        self.assertEqual(self.get("/remed/hub", q="CVE-2024-6387")["total"], 1)
        self.assertEqual(self.get("/remed/hub", new="1")["total"], 1)
        by_name = self.get("/remed/hub", sort="title")["rows"]
        self.assertEqual([r["title"] for r in by_name], sorted(r["title"] for r in by_name))
        p = self.get("/remed/hub", size=1, page=2)
        self.assertEqual((len(p["rows"]), p["page"]), (1, 2))
        r = self.client.get("/api/easm/remed/hub", params={"format": "csv"})
        self.assertEqual(r.status_code, 200)
        self.assertIn("text/csv", r.headers["content-type"])
        self.assertIn("Upgrade OpenSSH", r.text)

    def test_solution_detail_assets_proof_and_owner(self):
        self.seed_mix()
        ssh = self.sol(self.get("/remed/hub"), "Upgrade OpenSSH")
        d = self.get(f"/remed/solutions/{ssh['sid']}")
        self.assertIn("2 CVEs", d["summary"])
        self.assertEqual(len(d["steps"]), 2)
        self.assertEqual({m["vuln_id"] for m in d["members_detail"]}, {"CVE-2024-6387", "CVE-2023-38408"})
        a = d["assets_page"]
        self.assertEqual(a["total"], 3)                     # one row per endpoint
        self.assertTrue(all(r["proof"] for r in a["rows"]))
        self.assertEqual(self.get(f"/remed/solutions/{ssh['sid']}", q="2222")["assets_page"]["total"], 1)
        r = self.client.get(f"/api/easm/remed/solutions/{ssh['sid']}", params={"format": "csv"})
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.text.count("\n"), 4)
        self.assertEqual(self.client.get("/api/easm/remed/solutions/nope").status_code, 404)
        # owner / status through the existing remediation hub write
        self.post(f"/remediation/sol-{ssh['sid']}", {"owner": "core-ops", "status": "in-progress"})
        again = self.sol(self.get("/remed/hub"), "Upgrade OpenSSH")
        self.assertEqual((again["owner"], again["status"]), ("core-ops", "in-progress"))
        self.assertEqual(self.get("/remed/hub", owner="core-ops")["total"], 1)

    def test_summary_funnel_and_unified(self):
        self.seed_mix()
        s = self.get("/remed/summary")
        # 5 active rows (telco out) from three engines; (198.18.1.2, CVE-2023-38408) is reported twice -> 4 unified
        self.assertEqual(s["funnel"]["rows"], 5)
        self.assertEqual({x["source"]: x["count"] for x in s["funnel"]["sources"]}, {"nmap-vulners": 3, "whatweb": 1, "zap": 1})
        self.assertEqual(s["unresolved"], 4)
        self.assertEqual(s["tabs"], {"vulnerabilities": 5, "unified": 4, "prioritized": s["funnel"]["prioritized"], "plans": 0})
        self.assertGreater(s["overall_score"], 0)
        u = self.get("/remed/unified")
        dup = [r for r in u["rows"] if r["vuln_id"] == "CVE-2023-38408"][0]
        self.assertEqual((dup["rows"], dup["ports"], sorted(dup["sources"])), (2, [22, 2222], ["whatweb", "zap"]))
        scores = [r["score"] for r in u["rows"]]
        self.assertEqual(scores, sorted(scores, reverse=True))
        pri = self.get("/remed/unified", prioritized="1")
        self.assertEqual(pri["total"], s["funnel"]["prioritized"])
        self.assertTrue(all(r["prioritized"] for r in pri["rows"]))
        redis = [r for r in u["rows"] if r["vuln_id"] == "REDIS-NOAUTH"][0]
        self.assertTrue(redis["exposed"])                   # on an exposed Redis port
        self.assertEqual(self.get("/remed/unified", source="zap")["total"], 1)
        self.assertEqual(self.get("/remed/unified", kev="1")["total"], 1)
        self.assertEqual(len(self.get("/remed/unified", keys="1")["items"]), 4)

    def test_plans_lifecycle(self):
        self.seed_mix()
        ssh = self.sol(self.get("/remed/hub"), "Upgrade OpenSSH")
        self.post("/remed/plans", {"name": ""}, 400)
        self.post("/remed/plans", {"name": "x", "due_at": "tomorrow"}, 400)
        self.post("/remed/plans", {"name": "x", "solution": "nope"}, 404)
        r = self.post("/remed/plans", {"name": "Patch OpenSSH", "owner": "core-ops", "due_at": "2020-01-01", "solution": ssh["sid"]})
        self.assertEqual(r["items"], 2)
        pid = r["id"]
        vid = self.c.execute("SELECT id FROM vulns WHERE vuln_id='CVE-2021-44228'").fetchone()[0]
        r2 = self.post("/remed/plans", {"name": "Log4Shell", "vuln_ids": [vid], "items": [{"ip": "198.18.1.4", "vuln_id": "REDIS-NOAUTH"}]})
        self.assertEqual(r2["items"], 2)
        lst = self.get("/remed/plans")
        self.assertEqual(lst["total"], 2)
        p = [x for x in lst["rows"] if x["id"] == pid][0]
        self.assertEqual((p["items"], p["open"], p["cves"], p["overdue"], p["progress"]), (2, 2, 2, True, 0))
        self.assertGreater(p["risk_reduction"], 0)
        # summary / unified know about plans
        s = self.get("/remed/summary")
        self.assertEqual(s["active_plans"], 2)
        self.assertEqual(self.get("/remed/unified", plan=str(pid))["total"], 2)
        self.assertEqual(self.get("/remed/unified", plan="none")["total"], 0)
        # fixing a finding counts as progress
        self.c.execute("UPDATE vulns SET status='fixed' WHERE vuln_id='CVE-2024-6387'")
        self.c.commit()
        d = self.get(f"/remed/plans/{pid}")
        self.assertEqual((d["open"], d["resolved"], d["progress"]), (1, 1, 50))
        self.assertEqual({x["state"] for x in d["item_rows"]}, {"open", "resolved"})
        self.assertIn("1 of 2 resolved", d["summary"])
        # edit, add, remove, validation
        self.post(f"/remed/plans/{pid}", {"status": "bogus"}, 400)
        self.post(f"/remed/plans/{pid}", {"status": "in-progress", "owner": "noc", "due_at": ""})
        out = self.post(f"/remed/plans/{pid}", {"add": [{"ip": "198.18.1.3", "vuln_id": "CVE-2021-44228"}], "remove": [{"ip": "198.18.1.1", "vuln_id": "CVE-2024-6387"}]})
        self.assertEqual((out["added"], out["removed"]), (1, 1))
        d = self.get(f"/remed/plans/{pid}")
        self.assertEqual((d["status"], d["owner"], d["due_at"], d["items"]), ("in-progress", "noc", "", 2))
        self.assertEqual(self.get("/remed/plans", status="in-progress")["total"], 1)
        self.post(f"/remed/plans/{pid}", {"status": "done"})
        self.assertEqual(self.get("/remed/summary")["active_plans"], 1)
        self.assertEqual(self.client.delete(f"/api/easm/remed/plans/{pid}").status_code, 200)
        self.assertEqual(self.client.delete(f"/api/easm/remed/plans/{pid}").status_code, 404)
        self.assertEqual(self.client.get(f"/api/easm/remed/plans/{pid}").status_code, 404)
        self.assertEqual(self.c.execute("SELECT COUNT(*) FROM remed_plan_items WHERE plan_id=?", (pid,)).fetchone()[0], 0)

    def test_config_preview_save_reset_read_path_only(self):
        self.seed_mix()
        before = self.c.execute("SELECT GROUP_CONCAT(COALESCE(priority,'')) FROM vulns").fetchone()[0]
        c = self.get("/remed/config")
        self.assertEqual(c["config"], ui_remed.CFG_DEFAULTS)
        self.assertTrue(c["ordered"])
        self.assertEqual(c["preview"]["unified"], 4)
        everything = self.get("/remed/config/preview", threshold="0")
        self.assertEqual(everything["preview"]["prioritized"], 4)
        self.assertEqual(self.get("/remed/config")["config"]["threshold"], 60)       # preview saves nothing
        self.post("/remed/config", {"sd_critical": -1, "sd_high": 0}, 400)          # out of order
        self.post("/remed/config", {"threshold": 0, "w_impact": 30})
        self.assertEqual(self.get("/remed/summary")["funnel"]["prioritized"], 4)
        self.assertEqual(self.get("/remed/config")["config"]["w_impact"], 30)
        self.post("/remed/config", {"threshold": 100, "kev_on": False})
        self.assertEqual(self.get("/remed/unified", prioritized="1")["total"], 0)
        self.post("/remed/config", {"reset": True})
        self.assertEqual(self.get("/remed/config")["config"], ui_remed.CFG_DEFAULTS)
        # the scanner's own priority column is never written
        self.assertEqual(self.c.execute("SELECT GROUP_CONCAT(COALESCE(priority,'')) FROM vulns").fetchone()[0], before)

    def test_speed_on_2000_hosts(self):
        rows, ports = [], []
        ids = ["CVE-2024-6387", "CVE-2023-38408", "CVE-2021-44228", "REDIS-NOAUTH", "TELNET-OPEN", "CVE-2022-0778"]
        for i in range(2000):
            ip = f"198.18.{i // 250}.{i % 250 + 1}"
            self.host(ip)
            for j in range(3):
                vid = ids[(i + j) % len(ids)]
                rows.append((ip, 22 + j, vid, vid, "high", 7.5, "nmap-vulners", "open", _iso(-10), _iso(0), 0, 0.2, f"Upgrade thing{j} to 1.{j}"))
                ports.append((ip, [22, 6379, 23][j], "tcp", ["ssh", "redis", "telnet"][j], "open", _iso(-10), _iso(0)))
        self.c.executemany("""INSERT OR IGNORE INTO vulns(ip, port, vuln_id, name, severity, cvss, source, status, first_seen, last_seen, kev, epss, remediation)
                              VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)""", rows)
        self.c.executemany("INSERT OR IGNORE INTO ports(ip, port, proto, service, state, first_seen, last_seen) VALUES(?,?,?,?,?,?,?)", ports)
        self.c.commit()
        t = time.perf_counter()
        d = self.get("/remed/hub")
        cold = time.perf_counter() - t
        self.assertGreater(d["total"], 0)
        t = time.perf_counter()
        for p in ("/remed/hub", "/remed/summary", "/remed/unified", "/remed/plans"):
            self.get(p)
        warm = time.perf_counter() - t
        self.assertLess(cold, 3.0)
        self.assertLess(warm, 1.5)


if __name__ == "__main__":
    unittest.main()

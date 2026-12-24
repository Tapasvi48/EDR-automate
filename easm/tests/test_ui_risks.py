"""Risks endpoints (easm/ui_risks.py): findings grouped by vuln_id with the right status counts, exposures derived
from ports / certificates / web services / takeover candidates, "new since last scan" against each seed's latest
finished scan, filters, sorting, the affected-assets list (paging, ids for bulk triage, CSV) and speed on a
2,000-host surface. Throw-away SQLite only. Run:
    python -m pytest -q easm/tests/test_ui_risks.py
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
from easm import db, server, ui_risks

_TMP = None
_ORIG_DB = None
_TOKEN = "risks-test-token"


def setUpModule():
    # These tests predate the Active / Passive / All switch (easm/ui_active.py) and check counts over every finding,
    # so they run with the "all" default; test_ui_active.py covers the active default and the three modes.
    global _MODE_PATCH
    _MODE_PATCH = mock.patch.object(ui_active, "DEFAULT", "all")
    _MODE_PATCH.start()
    global _TMP, _ORIG_DB
    _TMP = tempfile.mkdtemp(prefix="easm-risks-test-")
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


def _iso(days=0, hours=0, minutes=0):
    return (datetime.now(timezone.utc) + timedelta(days=days, hours=hours, minutes=minutes)).strftime("%Y-%m-%dT%H:%M:%SZ")


class RiskUnitTests(unittest.TestCase):
    def test_finding_category(self):
        self.assertEqual(ui_risks.finding_category("CVE-2024-6387", "OpenSSH regreSSHion"), "vulnerability")
        self.assertEqual(ui_risks.finding_category("TLS-EXPIRED", "Certificate expired"), "certificate")
        self.assertEqual(ui_risks.finding_category("SSL-WEAK-CIPHERS", "Weak TLS cipher suites offered"), "tls")
        self.assertEqual(ui_risks.finding_category("HTTP-MISSING-HSTS", "Strict-Transport-Security header missing"), "web")
        self.assertEqual(ui_risks.finding_category("REDIS-NOAUTH", "Redis without authentication"), "misconfiguration")

    def test_web_keys(self):
        k = ui_risks._web_keys
        # HSTS only counts on HTTPS; a redirect or an error page has no headers to judge
        self.assertNotIn("web:hdr:strict-transport-security",
                         k({"scheme": "http", "status": 200, "title": "", "missing_headers": '["strict-transport-security"]'}))
        self.assertIn("web:hdr:strict-transport-security",
                      k({"scheme": "https", "status": 200, "title": "", "missing_headers": '["Strict-Transport-Security "]'}))
        self.assertEqual(k({"scheme": "https", "status": 301, "title": "", "missing_headers": '["content-security-policy"]'}), [])
        self.assertEqual(k({"scheme": "https", "status": 403, "title": "", "missing_headers": '["content-security-policy"]'}), [])
        # a login page on plain HTTP is both a panel and a cleartext login; once it redirects to HTTPS it is neither
        got = k({"scheme": "http", "status": 200, "title": "Router admin", "missing_headers": "not json"})
        self.assertTrue({"web:panel", "web:cleartext_login", "web:cleartext"} <= set(got))
        self.assertEqual(k({"scheme": "http", "status": 302, "title": "", "missing_headers": None}), [])
        self.assertIn("web:default_page", k({"scheme": "https", "status": 200, "title": "Welcome to nginx!", "missing_headers": "[]"}))
        self.assertIn("web:dir_listing", k({"scheme": "https", "status": 200, "title": "Index of /backup", "missing_headers": "[]"}))

    def test_catalogue_keys_are_unique_and_complete(self):
        slugs = [s[0] for s in ui_risks.SERVICES]
        self.assertEqual(len(slugs), len(set(slugs)))
        for s in ui_risks.SERVICES:
            self.assertIn(s[2], ui_risks.SEV_RANK)
            self.assertTrue(s[5] and s[6], s[0])
        for table in (ui_risks.CERT_CHECKS, ui_risks.WEB_CHECKS, ui_risks.DNS_CHECKS):
            for key, (name, sev, cat, why, fix) in table.items():
                self.assertIn(sev, ui_risks.SEV_RANK, key)
                self.assertIn(cat, ui_risks.CAT_LABEL, key)
                self.assertTrue(name and why and fix, key)


class RisksApiTests(unittest.TestCase):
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
        self.scan_start = _iso(hours=-3)
        for tid, label in ((1, "Mobile"), (2, "Broadband")):
            self.c.execute("INSERT INTO targets(id, label, kind, value, authorized, last_scan_id) VALUES(?,?,'cidr',?,1,?)",
                           (tid, label, f"198.18.{tid}.0/24", 10 + tid))
        # seed 1: an old scan and the latest one 3 h ago; seed 2: one scan 10 days ago; a running scan never counts
        self.c.execute("INSERT INTO scans(id, target_id, status, started_at, finished_at) VALUES(5,1,'ok',?,?)", (_iso(-5), _iso(-5, 1)))
        self.c.execute("INSERT INTO scans(id, target_id, status, started_at, finished_at) VALUES(11,1,'ok',?,?)", (self.scan_start, _iso(hours=-2)))
        self.c.execute("INSERT INTO scans(id, target_id, status, started_at, finished_at) VALUES(12,2,'ok',?,?)", (_iso(-10), _iso(-10, 1)))
        self.c.execute("INSERT INTO scans(id, target_id, status, started_at) VALUES(13,1,'running',?)", (_iso(minutes=-5),))
        self.c.commit()

    # -------------------------------------------------- data helpers
    def host(self, ip, tid=1, hostname=""):
        self.c.execute("INSERT OR IGNORE INTO hosts(ip, ip_num, target_id, up, hostname, asn) VALUES(?,?,?,1,?,'AS64500')",
                       (ip, db.ip_to_num(ip), tid, hostname))

    def vuln(self, ip, port, vid, sev="high", status="open", first=None, kev=0, epss=0.0, name=None, remediation="", tid=1):
        self.host(ip, tid)
        self.c.execute("""INSERT INTO vulns(ip, port, vuln_id, name, severity, cvss, source, status, first_seen, last_seen, kev, epss, remediation)
                          VALUES(?,?,?,?,?,7.5,'nmap',?,?,?,?,?,?)""",
                       (ip, port, vid, name or vid, sev, status, first or _iso(-20), _iso(0), kev, epss, remediation))

    def port(self, ip, port, service="", state="open", first=None, tls=None, tid=1):
        self.host(ip, tid)
        self.c.execute("INSERT INTO ports(ip, port, proto, service, state, tls, first_seen, last_seen) VALUES(?,?,'tcp',?,?,?,?,?)",
                       (ip, port, service, state, json.dumps(tls) if tls else None, first or _iso(-20), _iso(0)))

    def web(self, ip, port, scheme="https", status=200, title="", missing=None, tid=1):
        self.host(ip, tid)
        self.c.execute("""INSERT INTO web(ip, port, scheme, url, status, title, missing_headers, first_seen, last_seen)
                          VALUES(?,?,?,?,?,?,?,?,?)""", (ip, port, scheme, f"{scheme}://{ip}:{port}/", status, title,
                                                         json.dumps(missing or []), _iso(-20), _iso(0)))

    def get(self, path, **params):
        r = self.client.get(path, params=params)
        self.assertEqual(r.status_code, 200, r.text)
        return r.json()

    def byk(self, d):
        return {x["key"]: x for x in d["rows"]}

    # -------------------------------------------------- tests
    def test_requires_sign_in(self):
        from fastapi.testclient import TestClient
        anon = TestClient(server.app)
        self.assertEqual(anon.get("/api/easm/risks").status_code, 401)
        self.assertEqual(anon.get("/api/easm/risks/svc:rdp/assets").status_code, 401)

    def test_empty_database(self):
        d = self.get("/api/easm/risks")
        self.assertEqual(d["rows"], [])
        self.assertEqual(d["summary"]["risks"], 0)
        self.assertEqual(d["summary"]["assets"], 0)

    def test_findings_grouped_by_vuln_id_with_status_counts(self):
        self.vuln("198.18.1.1", 443, "CVE-2021-44228", "critical", kev=1, epss=0.4)
        self.vuln("198.18.1.1", 8443, "CVE-2021-44228", "critical", epss=0.9)     # same host, second port
        self.vuln("198.18.1.2", 443, "CVE-2021-44228", "critical", status="in-progress")
        self.vuln("198.18.1.3", 443, "CVE-2021-44228", "critical", status="accepted")
        self.vuln("198.18.1.4", 443, "CVE-2021-44228", "high", status="fixed")
        self.vuln("198.18.1.5", 22, "REDIS-NOAUTH", "medium", remediation="Enable requirepass")
        self.vuln("198.18.1.6", 2123, "telco-exposure-gtp", "critical")              # roll-up rows never show
        self.c.commit()
        rows = self.byk(self.get("/api/easm/risks"))
        self.assertNotIn("f:telco-exposure-gtp", rows)
        r = rows["f:CVE-2021-44228"]
        self.assertEqual((r["affected"], r["endpoints"], r["open"], r["in_progress"], r["accepted"], r["fixed"]), (2, 3, 2, 1, 1, 1))
        self.assertEqual((r["severity"], r["category"], r["kind"], r["kev"], r["epss"]), ("critical", "vulnerability", "finding", 1, 0.9))
        self.assertTrue(r["triage"])
        self.assertTrue(r["remediation_generic"])
        self.assertIn("CVE-2021-44228", r["remediation"])
        self.assertEqual(rows["f:REDIS-NOAUTH"]["remediation"], "Enable requirepass")
        self.assertFalse(rows["f:REDIS-NOAUTH"]["remediation_generic"])

    def test_new_since_each_seeds_latest_finished_scan(self):
        self.vuln("198.18.1.1", 443, "CVE-2024-6387", first=_iso(hours=-1))         # after seed 1's latest scan started
        self.vuln("198.18.1.2", 443, "CVE-2024-6387", first=_iso(-1))               # before it
        self.vuln("198.18.2.1", 443, "CVE-2024-6387", first=_iso(-2), tid=2)        # seed 2's last scan was 10 days ago
        self.vuln("198.18.1.3", 443, "CVE-2024-6387", first=_iso(hours=-1), status="fixed")   # fixed: not a new risk
        self.port("198.18.1.9", 3389, "ms-wbt-server", first=_iso(hours=-1))
        self.c.commit()
        d = self.get("/api/easm/risks")
        rows = self.byk(d)
        self.assertEqual(rows["f:CVE-2024-6387"]["new"], 2)
        self.assertEqual(rows["svc:rdp"]["new"], 1)
        self.assertEqual(d["since"], self.scan_start)
        self.assertEqual({x["key"] for x in self.get("/api/easm/risks", new="1")["rows"]}, {"f:CVE-2024-6387", "svc:rdp"})

    def test_service_exposures_from_ports(self):
        self.port("198.18.1.1", 3389, "ms-wbt-server")
        self.port("198.18.1.2", 3390, "ms-wbt-server")            # RDP on another port, matched by service name
        self.port("198.18.1.3", 3389, "ms-wbt-server", state="closed")
        self.port("198.18.1.4", 6379, "redis")
        self.port("198.18.1.4", 22, "ssh")                        # not a risky service
        self.port("198.18.1.5", 9200, "http")                     # Elasticsearch by its port
        self.c.commit()
        rows = self.byk(self.get("/api/easm/risks"))
        rdp = rows["svc:rdp"]
        self.assertEqual((rdp["affected"], rdp["open"], rdp["fixed"], rdp["kind"], rdp["category"]), (2, 2, 1, "exposure", "service"))
        self.assertEqual(rdp["ports"], [3389, 3390])
        self.assertFalse(rdp["triage"])
        self.assertIn("svc:redis", rows)
        self.assertIn("svc:elasticsearch", rows)
        self.assertFalse(any(k.startswith("svc:ssh") for k in rows))
        # the closed port is the fixed one
        a = self.get("/api/easm/risks/svc:rdp/assets", status="fixed")
        self.assertEqual([(x["ip"], x["status"]) for x in a["rows"]], [("198.18.1.3", "fixed")])
        self.assertEqual(self.get("/api/easm/risks/svc:rdp/assets")["total"], 2)
        self.assertEqual(self.get("/api/easm/risks/svc:rdp/assets", status="all")["total"], 3)

    def test_certificate_and_tls_risks(self):
        self.port("198.18.1.1", 443, "https", tls={"subject": "CN=a.example", "issuer": "R11", "expires": _iso(-3)})
        self.port("198.18.1.2", 443, "https", tls={"subject": "CN=b.example", "issuer": "R11", "expires": _iso(12)})
        self.port("198.18.1.3", 443, "https", tls={"subject": "CN=c.example", "self_signed": True, "expires": _iso(300),
                                                   "protocols": ["TLSv1.2", "TLSv1.0"], "grade": "F", "sig_algo": "sha1-with-rsa",
                                                   "key": "RSA 1024"})
        self.port("198.18.1.4", 443, "https", tls={"subject": "CN=d.example", "issuer": "R11", "expires": _iso(200),
                                                   "sig_algo": "sha256-with-rsa", "key": "RSA 2048"})
        self.c.commit()
        rows = self.byk(self.get("/api/easm/risks"))
        for k in ("cert:expired", "cert:expiring", "cert:self_signed", "tls:weak_protocol", "tls:grade_f", "cert:weak_signature", "cert:weak_key"):
            self.assertIn(k, rows)
            self.assertEqual(rows[k]["affected"], 1, k)
        a = self.get("/api/easm/risks/cert:expired/assets")
        self.assertEqual(a["rows"][0]["ip"], "198.18.1.1")
        self.assertIn("expired", a["rows"][0]["detail"])
        self.assertIn("TLSv1.0", self.get("/api/easm/risks/tls:weak_protocol/assets")["rows"][0]["detail"])

    def test_web_risks_and_takeovers(self):
        self.web("198.18.1.1", 80, "http", 200, "Router admin")
        self.web("198.18.1.2", 443, "https", 200, "Login", missing=["content-security-policy"])
        self.web("198.18.1.3", 80, "http", 301, "")
        for i, (conf, state) in enumerate((("confirmed", "open"), ("confirmed", "acknowledged"), ("confirmed", "resolved"),
                                          ("potential", "ignored"))):
            self.c.execute("""INSERT INTO takeovers(target_id, host, cname, service, severity, confidence, state, first_seen, last_seen)
                              VALUES(1,?,?,'Heroku','high',?,?,?,?)""", (f"t{i}.example", f"x{i}.herokuapp.com", conf, state, _iso(-9), _iso(0)))
        self.c.commit()
        rows = self.byk(self.get("/api/easm/risks", status="all"))
        self.assertEqual(rows["web:panel"]["affected"], 2)
        self.assertEqual(rows["web:cleartext_login"]["affected"], 1)
        self.assertEqual(rows["web:hdr:content-security-policy"]["affected"], 1)
        t = rows["dns:takeover"]
        self.assertEqual((t["open"], t["in_progress"], t["fixed"], t["affected"]), (1, 1, 1, 2))
        self.assertEqual(rows["dns:takeover_potential"]["accepted"], 1)
        # default status is open: the potential one is only accepted, so it drops out
        self.assertNotIn("dns:takeover_potential", self.byk(self.get("/api/easm/risks")))
        a = self.get("/api/easm/risks/dns:takeover/assets")
        self.assertEqual(sorted(x["asset"] for x in a["rows"]), ["t0.example", "t1.example"])
        self.assertEqual(self.get("/api/easm/risks/web:cleartext_login/assets")["rows"][0]["url"], "http://198.18.1.1:80/")

    def test_filters_sort_and_summary(self):
        self.vuln("198.18.1.1", 443, "CVE-2021-44228", "critical", kev=1)
        self.vuln("198.18.1.2", 443, "SSL-WEAK-CIPHERS", "medium")
        self.vuln("198.18.2.1", 443, "TELNET-OPEN", "high", tid=2)
        self.vuln("198.18.1.3", 443, "HTTP-MISSING-HSTS", "low", status="fixed")
        self.port("198.18.1.4", 23, "telnet")
        self.port("198.18.2.2", 23, "telnet", tid=2)
        self.c.commit()
        d = self.get("/api/easm/risks")
        keys = [x["key"] for x in d["rows"]]
        self.assertEqual(keys[0], "f:CVE-2021-44228")                       # severity first
        self.assertNotIn("f:HTTP-MISSING-HSTS", keys)                        # fixed only
        self.assertIn("f:HTTP-MISSING-HSTS", [x["key"] for x in self.get("/api/easm/risks", status="fixed")["rows"]])
        self.assertEqual([x["key"] for x in self.get("/api/easm/risks", severity="medium|low")["rows"]], ["f:SSL-WEAK-CIPHERS"])
        self.assertEqual([x["key"] for x in self.get("/api/easm/risks", kev="1")["rows"]], ["f:CVE-2021-44228"])
        self.assertEqual({x["key"] for x in self.get("/api/easm/risks", kind="exposure")["rows"]}, {"svc:telnet"})
        self.assertEqual({x["key"] for x in self.get("/api/easm/risks", category="service")["rows"]}, {"svc:telnet"})
        self.assertEqual({x["key"] for x in self.get("/api/easm/risks", q="telnet")["rows"]}, {"f:TELNET-OPEN", "svc:telnet"})
        self.assertEqual({x["key"] for x in self.get("/api/easm/risks", q="23")["rows"]}, {"svc:telnet"})   # by port
        t2 = self.byk(self.get("/api/easm/risks", target="2"))
        self.assertEqual(set(t2), {"f:TELNET-OPEN", "svc:telnet"})
        self.assertEqual(t2["svc:telnet"]["affected"], 1)
        names = [x["name"] for x in self.get("/api/easm/risks", sort="name")["rows"]]
        self.assertEqual(names, sorted(names, key=str.lower))
        # severity facet ignores the severity filter, so every tile still shows its count
        s = self.get("/api/easm/risks", severity="critical")["summary"]
        self.assertEqual(s["severity"]["high"]["risks"], 2)
        self.assertEqual(s["risks"], 1)
        self.assertEqual(d["summary"]["assets"], 5)
        self.assertEqual(d["summary"]["kev"], 1)

    def test_assets_paging_ids_and_csv(self):
        for i in range(30):
            self.vuln(f"198.18.1.{i + 1}", 443, "CVE-2023-44487", "high", status="fixed" if i % 10 == 0 else "open")
        self.c.commit()
        a = self.get("/api/easm/risks/f:CVE-2023-44487/assets", size=10, page=2)
        self.assertEqual((a["total"], a["page"], len(a["rows"])), (27, 2, 10))
        self.assertTrue(all("id" in r and r["status"] == "open" for r in a["rows"]))
        ids = self.get("/api/easm/risks/f:CVE-2023-44487/assets", ids="1")["ids"]
        self.assertEqual(len(ids), 27)
        # the ids feed the existing bulk endpoint, and the risk's counts move with it
        r = self.client.post("/api/easm/vulns/bulk", json={"ids": ids[:5], "status": "accepted"})
        self.assertEqual(r.json()["updated"], 5)
        row = self.byk(self.get("/api/easm/risks"))["f:CVE-2023-44487"]
        self.assertEqual((row["open"], row["accepted"], row["fixed"]), (22, 5, 3))
        csv = self.client.get("/api/easm/risks/f:CVE-2023-44487/assets", params={"format": "csv", "status": "all"})
        self.assertEqual(csv.status_code, 200)
        self.assertIn("text/csv", csv.headers["content-type"])
        self.assertEqual(len(csv.text.strip().splitlines()), 31)
        lst = self.client.get("/api/easm/risks", params={"format": "csv"})
        self.assertTrue(lst.text.lstrip("\ufeff").startswith("Risk key,Risk,Severity"))

    def test_unknown_keys_and_bad_status(self):
        for k in ("svc:nothing", "cert:nothing", "web:nothing", "dns:nothing", "f:NOPE-1", "zzz"):
            self.assertEqual(self.client.get(f"/api/easm/risks/{k}/assets").status_code, 404, k)
        self.vuln("198.18.1.1", 443, "CVE-2023-44487")
        self.c.commit()
        self.assertEqual(self.client.get("/api/easm/risks/f:CVE-2023-44487/assets", params={"status": "bogus"}).status_code, 400)

    def test_vuln_id_with_a_slash(self):
        self.vuln("198.18.1.1", 443, "http/misconfig/open-redirect", "medium")
        self.c.commit()
        self.assertIn("f:http/misconfig/open-redirect", self.byk(self.get("/api/easm/risks")))
        a = self.get("/api/easm/risks/f%3Ahttp%2Fmisconfig%2Fopen-redirect/assets")
        self.assertEqual(a["total"], 1)

    def test_csv_cells_never_start_a_formula(self):
        self.vuln("198.18.1.1", 443, "X-1", "low", name="=HYPERLINK(\"x\")")
        self.c.commit()
        text = self.client.get("/api/easm/risks", params={"format": "csv"}).text
        self.assertIn("'=HYPERLINK", text)

    def test_fast_on_a_large_surface(self):
        import random
        rnd = random.Random(3)
        svcs = [(3389, "ms-wbt-server"), (23, "telnet"), (443, "https"), (80, "http"), (6379, "redis"), (22, "ssh")]
        vids = [f"CVE-2024-{1000 + i}" for i in range(60)]
        for n in range(2000):
            ip = f"198.18.{4 + n // 250}.{n % 250 + 1}"
            self.host(ip, 1)
            for port, svc in rnd.sample(svcs, 3):
                tls = {"subject": "CN=x", "expires": _iso(rnd.randint(-30, 300)), "protocols": ["TLSv1.2"]} if port == 443 else None
                self.c.execute("INSERT INTO ports(ip, port, proto, service, state, tls, first_seen, last_seen) VALUES(?,?,'tcp',?,'open',?,?,?)",
                               (ip, port, svc, json.dumps(tls) if tls else None, _iso(-20), _iso(0)))
                if port in (80, 443):
                    self.c.execute("INSERT INTO web(ip, port, scheme, url, status, title, missing_headers, first_seen, last_seen) VALUES(?,?,?,?,200,?,?,?,?)",
                                   (ip, port, "https" if port == 443 else "http", f"x://{ip}", rnd.choice(["Login", "Portal"]),
                                    '["content-security-policy"]', _iso(-20), _iso(0)))
            for vid in rnd.sample(vids, 3):
                self.c.execute("INSERT INTO vulns(ip, port, vuln_id, name, severity, status, first_seen, last_seen) VALUES(?,443,?,?,?,'open',?,?)",
                               (ip, vid, vid, rnd.choice(["critical", "high", "medium"]), _iso(-20), _iso(0)))
        self.c.commit()
        self.get("/api/easm/risks")   # warm
        t0 = time.perf_counter()
        d = self.get("/api/easm/risks")
        took = time.perf_counter() - t0
        self.assertGreater(len(d["rows"]), 60)
        self.assertLess(took, 1.0, f"/risks took {took:.3f}s")   # generous for slow CI; ~0.1 s on a laptop
        t0 = time.perf_counter()
        self.get("/api/easm/risks/svc:rdp/assets")
        self.get("/api/easm/risks/cert:expired/assets")
        self.assertLess(time.perf_counter() - t0, 1.0)


if __name__ == "__main__":
    unittest.main()

"""Operations pages (easm/ui_ops.py): Scan Records, the Activity Logbook, Rules & alerts and Domain security.
Throw-away SQLite only. Run:
    python -m pytest -q easm/tests/test_ui_ops.py
"""
import json
import os
import shutil
import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

from easm import db, server, ui_ops

_TMP = None
_ORIG_DB = None
_TOKEN = "ops-test-token"


def setUpModule():
    global _TMP, _ORIG_DB
    _TMP = tempfile.mkdtemp(prefix="easm-ops-test-")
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


def _iso(days=0, hours=0, minutes=0):
    return (datetime.now(timezone.utc) + timedelta(days=days, hours=hours, minutes=minutes)).strftime("%Y-%m-%dT%H:%M:%SZ")


class DomainCheckUnitTests(unittest.TestCase):
    def test_spf(self):
        det, _ = ui_ops.spf_check(["v=spf1 +all"], [], True)
        self.assertEqual((det["status"], det["severity"]), ("fail", "high"))
        det, _ = ui_ops.spf_check(["v=spf1 ip4:192.0.2.0/24 all"], [], True)   # no qualifier = +all
        self.assertEqual(det["status"], "fail")
        self.assertEqual(ui_ops.spf_check(["v=spf1 mx -all"], ["10 mx.example.com"], True)[0]["status"], "pass")
        self.assertEqual(ui_ops.spf_check(['"v=spf1 mx ~all"'], [], True)[0]["severity"], "low")
        self.assertEqual(ui_ops.spf_check(["v=spf1 a ?all"], [], True)[0]["severity"], "medium")
        self.assertIn("Multiple", ui_ops.spf_check(["v=spf1 -all", "v=spf1 mx -all"], [], True)[0]["title"])
        many = "v=spf1 " + " ".join(f"include:s{i}.example" for i in range(11)) + " -all"
        self.assertIn("lookups", ui_ops.spf_check([many], [], True)[0]["title"])
        # no SPF: worse when the name receives mail
        self.assertEqual(ui_ops.spf_check(["other"], ["10 mx.example.com"], True)[0]["severity"], "high")
        self.assertEqual(ui_ops.spf_check([], [], True)[0]["severity"], "medium")
        self.assertEqual(ui_ops.spf_check([], [], False)[0]["status"], "unknown")

    def test_dmarc(self):
        self.assertEqual(ui_ops.dmarc_check([], False)[0]["status"], "unknown")       # _dmarc never recorded
        self.assertEqual(ui_ops.dmarc_check([], True)[0]["status"], "fail")
        self.assertEqual(ui_ops.dmarc_check(["v=DMARC1; p=none; rua=mailto:a@x"], True)[0]["severity"], "medium")
        self.assertEqual(ui_ops.dmarc_check(["v=DMARC1; p=reject; pct=50; rua=mailto:a@x"], True)[0]["severity"], "low")
        self.assertIn("aggregate", ui_ops.dmarc_check(["v=DMARC1; p=quarantine"], True)[0]["title"])
        ok = ui_ops.dmarc_check(["v=DMARC1; p=reject; rua=mailto:a@x"], True, "example.com")[0]
        self.assertEqual(ok["status"], "pass")
        self.assertIn("inherited from example.com", ok["description"])

    def test_mx_caa_dnssec(self):
        self.assertEqual(ui_ops.mx_check(["0 ."], True, True)[0]["status"], "pass")
        self.assertEqual(ui_ops.mx_check([], True, True)[0]["status"], "warn")
        self.assertEqual(ui_ops.mx_check(["10 192.0.2.1"], True, True)[0]["status"], "fail")
        self.assertEqual(ui_ops.mx_check(["10 a.example", "20 b.example"], True, True)[0]["status"], "pass")
        self.assertEqual(ui_ops.caa_check([], False)[0]["status"], "unknown")
        self.assertEqual(ui_ops.caa_check([], True)[0]["status"], "warn")
        self.assertEqual(ui_ops.caa_check(['0 issue "letsencrypt.org"'], True)[0]["status"], "pass")
        self.assertEqual(ui_ops.dnssec_check([], False)[0]["status"], "unknown")


class OpsApiTests(unittest.TestCase):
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
        c = self.c = db.get_conn()
        c.execute("INSERT INTO targets(id, label, kind, value, authorized, created_at) VALUES(1,'Core','cidr','198.18.1.0/24',1,?)", (_iso(-30),))
        c.execute("INSERT INTO targets(id, label, kind, value, authorized, created_at) VALUES(2,'Corp domain','host','example.test',1,?)", (_iso(-20),))
        c.execute("""INSERT INTO scans(id, target_id, scope, kind, profile, scan_profile, status, started_at, finished_at, ips_total, ips_up,
                     ports_found, vulns_found, trigger) VALUES(10,1,'198.18.1.0/24','full','standard','fast','ok',?,?,256,3,5,4,'manual')""",
                  (_iso(hours=-3), _iso(hours=-2)))
        c.execute("""INSERT INTO scans(id, target_id, scope, status, started_at, finished_at, ips_total, ips_up, trigger)
                     VALUES(11,1,'198.18.1.0/24','cancelled',?,?,256,1,'schedule')""", (_iso(-2), _iso(-2, 1)))
        c.execute("INSERT INTO scans(id, target_id, scope, status, started_at, ips_total) VALUES(12,2,'example.test','running',?,1)", (_iso(minutes=-5),))
        for ip, n in (("198.18.1.1", 1), ("198.18.1.2", 2), ("198.18.1.3", 3)):
            c.execute("INSERT INTO hosts(ip, ip_num, target_id, up, hostname, last_scan_id, open_ports, risk, first_seen, last_seen) VALUES(?,?,1,1,?,10,2,?,?,?)",
                      (ip, db.ip_to_num(ip), f"h{n}.example.test", 10 * n, _iso(-10), _iso(hours=-2)))
        tls = json.dumps({"subject": "CN=www.example.test", "issuer": "Test CA", "expires": _iso(-1), "days_left": -1})
        c.execute("INSERT INTO ports(ip, port, proto, service, product, version, state, tls, first_seen, last_seen, last_scan_id) VALUES('198.18.1.1',443,'tcp','https','nginx','1.24',?,?,?,?,10)",
                  ("open", tls, _iso(-9), _iso(hours=-2)))
        c.execute("INSERT INTO ports(ip, port, proto, service, state, first_seen, last_seen, last_scan_id) VALUES('198.18.1.2',22,'tcp','ssh','open',?,?,10)", (_iso(-9), _iso(hours=-2)))
        for vid, ip, port, sev, src, status in (("CVE-2024-6387", "198.18.1.2", 22, "critical", "nmap-nse", "open"),
                                                ("CVE-2024-6387", "198.18.1.3", 22, "critical", "nmap-nse", "open"),
                                                ("HTTP-MISSING-HSTS", "198.18.1.1", 443, "low", "curl", "open"),
                                                ("SSL-WEAK", "198.18.1.1", 443, "medium", "sslscan", "fixed")):
            c.execute("""INSERT INTO vulns(ip, port, vuln_id, name, severity, cvss, source, status, first_seen, last_seen, last_scan_id)
                         VALUES(?,?,?,?,?,9.8,?,?,?,?,10)""", (ip, port, vid, vid + " name", sev, src, status, _iso(-5), _iso(hours=-2)))
        art = "INSERT INTO scan_artifacts(scan_id, ip, phase, tool, command, exit_code, duration_ms, timed_out, output, created_at) VALUES(?,?,?,?,?,?,?,?,?,?)"
        c.execute(art, (10, "198.18.1.2", "service scan", "nmap", "nmap -sV -p 22 198.18.1.2", 0, 9000, 0, "22/tcp open ssh OpenSSH 8.9 vulners CVE-2024-6387", _iso(hours=-2)))
        c.execute(art, (10, "198.18.1.1", "tls", "sslscan", "sslscan 198.18.1.1:443", None, 90000, 1, "", _iso(hours=-2)))
        c.execute(art, (10, "198.18.1.1", "web", "curl", "curl -sk https://198.18.1.1/", 7, 120, 0, "connection refused", _iso(hours=-2)))
        c.execute(art, (11, "198.18.1.1", "web", "curl", "curl -sk https://198.18.1.1/", 0, 120, 0, "ok", _iso(-2)))
        c.execute("INSERT INTO scan_engine_failures(scan_id, target_id, ip, engine, error, status, created_at, updated_at) VALUES(10,1,'198.18.1.3','nuclei','timed out','failed',?,?)",
                  (_iso(hours=-2), _iso(hours=-2)))
        chg = "INSERT INTO changes(at, ip, port, kind, severity, detail, scan_id) VALUES(?,?,?,?,?,?,?)"
        c.execute(chg, (_iso(hours=-2), "198.18.1.3", None, "host_down", "low", "Host did not answer", 10))
        cid = c.execute(chg, (_iso(hours=-2), "198.18.1.2", 22, "new_port", "high", "22/tcp open", 10)).lastrowid
        c.execute(chg, (_iso(hours=-2), "198.18.1.1", 443, "cert_change", "low", "cert change", 10))
        c.execute(chg, (_iso(hours=-2), "198.18.1.2", 22, "new_vuln", "high", "CVE-2024-6387: x", 10))   # logged by the finding row instead
        aid = c.execute("INSERT INTO alerts(at, kind, severity, ip, port, title, detail, status, change_id) VALUES(?,?,?,?,?,?,?,'open',?)",
                        (_iso(hours=-2), "new_port", "high", "198.18.1.2", 22, "Port 22 opened on 198.18.1.2", "22/tcp open", cid)).lastrowid
        c.execute("INSERT INTO alert_delivery(alert_id, channel, status, detail, updated_at) VALUES(?,?,?,?,?)", (aid, "webhook", "sent", "HTTP 200", _iso(hours=-2)))
        c.execute("""INSERT INTO web(ip, port, scheme, url, status, title, server, tech, screenshot, missing_headers, first_seen, last_seen, last_scan_id)
                     VALUES('198.18.1.1',443,'https','https://198.18.1.1:443/',200,'Portal','nginx','["nginx","jQuery"]','shot1.png','[]',?,?,10)""",
                  (_iso(hours=-2), _iso(hours=-2)))
        c.execute("INSERT INTO page_shots(url, ip, port, file, title, status, first_seen, last_seen, last_scan_id) VALUES('https://198.18.1.1:443/login',?,?,?,?,200,?,?,10)",
                  ("198.18.1.1", 443, "shot2.png", "Login", _iso(hours=-2), _iso(hours=-2)))
        c.execute("INSERT INTO subdomains(target_id, host, ips, source, first_seen, last_seen) VALUES(2,'mail.example.test','198.18.1.1','crtsh',?,?)", (_iso(-8), _iso(-1)))
        c.execute("INSERT INTO subdomains(target_id, host, ips, source, first_seen, last_seen) VALUES(2,'www.example.test','198.18.1.1','crtsh',?,?)", (_iso(-8), _iso(-1)))
        dns = "INSERT INTO dns_records(target_id, host, type, value, first_seen, last_seen) VALUES(2,?,?,?,?,?)"
        for host, typ, val in (("example.test", "A", "198.18.1.1"), ("example.test", "MX", "10 mx1.example.test"), ("example.test", "MX", "20 mx2.example.test"),
                               ("example.test", "NS", "ns1.example.test"), ("example.test", "TXT", "v=spf1 mx -all"),
                               ("_dmarc.example.test", "TXT", "v=DMARC1; p=none; rua=mailto:d@example.test"),
                               ("mail.example.test", "MX", "10 mail.example.test"), ("mail.example.test", "TXT", "v=spf1 +all"),
                               ("www.example.test", "A", "198.18.1.1")):
            c.execute(dns, (host, typ, val, _iso(-7), _iso(-1)))
        c.commit()

    def get(self, path, **params):
        r = self.client.get(path, params=params)
        self.assertEqual(r.status_code, 200, r.text)
        return r.json()

    # -------------------------------------------------- auth
    def test_requires_sign_in(self):
        from fastapi.testclient import TestClient
        anon = TestClient(server.app)
        for path in ("/api/easm/ops/scans", "/api/easm/ops/scans/10", "/api/easm/ops/logbook", "/api/easm/ops/rules",
                     "/api/easm/ops/channels", "/api/easm/ops/domain-security", "/api/easm/ops/changes-card"):
            self.assertEqual(anon.get(path).status_code, 401, path)

    # -------------------------------------------------- scan records
    def test_scan_list(self):
        d = self.get("/api/easm/ops/scans")
        self.assertEqual(d["counts"], {"all": 3, "completed": 1, "running": 1, "failed": 1})
        self.assertEqual([r["id"] for r in d["rows"]], [12, 11, 10])
        r = next(x for x in d["rows"] if x["id"] == 10)
        self.assertEqual(r["severity"]["critical"], 2)
        self.assertEqual(r["severity"]["low"], 1)
        self.assertEqual(r["issues"], 4)            # vulns_found counts the closed one too
        self.assertEqual(r["result"], "issues")
        self.assertTrue(r["incomplete"])
        self.assertEqual((r["profile"], r["profile_label"]), ("fast", "Fast"))
        self.assertEqual((r["answered"], r["addresses"]), (3, 256))
        self.assertEqual(r["duration_s"], 3600)
        self.assertEqual(self.get("/api/easm/ops/scans", status="failed")["rows"][0]["result"], "cancelled")
        self.assertEqual([x["id"] for x in self.get("/api/easm/ops/scans", status="completed")["rows"]], [10])
        self.assertEqual([x["id"] for x in self.get("/api/easm/ops/scans", result="incomplete")["rows"]], [11, 10])
        self.assertEqual([x["id"] for x in self.get("/api/easm/ops/scans", profile="fast")["rows"]], [10])
        self.assertEqual([x["id"] for x in self.get("/api/easm/ops/scans", q="example")["rows"]], [12])

    def test_scan_detail_coverage(self):
        d = self.get("/api/easm/ops/scans/10")
        kinds = {c["kind"] for c in d["coverage"]}
        self.assertEqual(kinds, {"hosts_down", "engine", "timeout", "error"})
        self.assertEqual((d["commands"], d["timed_out"], d["errors"], d["engine_failures"], d["hosts_down"]), (3, 1, 1, 1, 1))
        self.assertEqual(d["screenshots"], 2)
        self.assertEqual(d["closed_since"], 1)
        self.assertEqual(self.client.get("/api/easm/ops/scans/999").status_code, 404)
        self.assertEqual(self.get("/api/easm/ops/scans/11")["coverage"][0]["kind"], "status")

    def test_scan_issues_and_evidence(self):
        d = self.get("/api/easm/ops/scans/10/issues")
        self.assertEqual(d["total"], 2)
        top = d["rows"][0]
        self.assertEqual((top["vuln_id"], top["severity"], top["count"]), ("CVE-2024-6387", "critical", 2))
        self.assertEqual(len(top["occurrences"]), 2)
        self.assertEqual(self.get("/api/easm/ops/scans/10/issues", severity="low")["rows"][0]["vuln_id"], "HTTP-MISSING-HSTS")
        self.assertEqual(self.get("/api/easm/ops/scans/10/issues", ip="198.18.1.3")["rows"][0]["count"], 1)
        one = self.get("/api/easm/ops/scans/10/issue", id=top["occurrences"][0]["id"])
        self.assertEqual(one["evidence"]["tool"], "nmap")
        self.assertIn("CVE-2024-6387", one["evidence"]["output"])
        self.assertTrue(one["evidence"]["exact"])

    def test_issue_evidence_from_another_tool_is_marked(self):
        """A finding whose own tool kept no command in the scan falls back to the last command on the address; the
        page must not show that as the finding's scanner output (it read "(the command printed nothing)" of nuclei
        under a whatweb finding)."""
        vid = self.c.execute("""INSERT INTO vulns(ip, port, vuln_id, name, severity, source, status, first_seen, last_seen, last_scan_id)
                                VALUES('198.18.1.1',443,'WW-1','WhatWeb thing','low','whatweb','open',?,?,10)""",
                             (_iso(-1), _iso(hours=-2))).lastrowid
        self.c.commit()
        one = self.get("/api/easm/ops/scans/10/issue", id=vid)
        self.assertIsNotNone(one["evidence"])
        self.assertFalse(one["evidence"]["exact"])
        hsts = self.c.execute("SELECT id FROM vulns WHERE vuln_id='HTTP-MISSING-HSTS'").fetchone()[0]
        self.assertTrue(self.get("/api/easm/ops/scans/10/issue", id=hsts)["evidence"]["exact"])   # curl reported it, curl ran

    def test_interruption_time_is_readable(self):
        self.c.execute("UPDATE scans SET interrupted_at='2026-12-25T08:47:49Z' WHERE id=11")
        self.c.commit()
        cov = [c for c in self.get("/api/easm/ops/scans/11")["coverage"] if c["kind"] == "interrupted"][0]
        self.assertIn("2026-12-25 08:47 UTC", cov["text"])
        self.assertNotIn("T08:47:49Z", cov["text"])
        self.assertEqual(cov["at"], "2026-12-25T08:47:49Z")

    def test_scan_targets_urls_shots_evidence(self):
        t = self.get("/api/easm/ops/scans/10/targets")
        self.assertEqual(t["seeds"][0]["up"], 3)
        self.assertEqual((t["total"], t["down"], t["failed"]), (3, 1, 1))
        down = self.get("/api/easm/ops/scans/10/targets", state="down")
        self.assertEqual([h["ip"] for h in down["rows"]], ["198.18.1.3"])
        self.assertTrue(down["rows"][0]["not_answered"])
        self.assertEqual(down["rows"][0]["failures"][0]["engine"], "nuclei")
        u = self.get("/api/easm/ops/scans/10/urls")
        self.assertEqual((u["total"], u["rows"][0]["pages"]), (1, 1))
        sh = self.get("/api/easm/ops/scans/10/shots")
        self.assertEqual({s["file"] for s in sh["rows"]}, {"shot1.png", "shot2.png"})
        self.assertEqual(sh["rows"][0]["label"], "443/tcp/https")
        ev = self.get("/api/easm/ops/scans/10/evidence", only="timeout")
        self.assertEqual([r["tool"] for r in ev["rows"]], ["sslscan"])
        self.assertEqual(self.get("/api/easm/ops/scans/10/evidence", only="error")["rows"][0]["exit_code"], 7)
        aid = self.get("/api/easm/ops/scans/11/evidence")["rows"][0]["id"]
        self.assertEqual(self.client.get(f"/api/easm/ops/scans/10/evidence/{aid}").status_code, 404)   # another scan's command
        self.assertEqual(self.get(f"/api/easm/ops/scans/11/evidence/{aid}")["output"], "ok")

    # -------------------------------------------------- logbook
    def test_logbook(self):
        d = self.get("/api/easm/ops/logbook", limit=200)
        counts = {t["key"]: t for t in d["types"]}
        self.assertEqual(counts["vulnerability"]["added"], 4)
        self.assertEqual(counts["vulnerability"]["removed"], 1)
        self.assertEqual(counts["port"]["added"], 1)
        self.assertEqual(counts["host"]["removed"], 1)
        self.assertEqual(counts["host_cert"]["total"], 1)
        self.assertEqual(counts["host_risk"]["total"], 1)
        self.assertEqual(counts["certificate"]["changed"], 1)        # the expired certificate
        self.assertGreaterEqual(counts["domain"]["total"], 2 + 9)    # two sub-domains and nine DNS records
        self.assertEqual(counts["general"]["total"], 3)              # the three scans; new_vuln changes are not logged twice
        texts = [r["text"] for r in d["rows"]]
        self.assertIn("SSL-WEAK removed from 198.18.1.1", texts)
        self.assertIn("Port 22 opened on 198.18.1.2", texts)
        self.assertIn("Mail exchange server added to mail.example.test", texts)
        # newest first
        ats = [r["at"] for r in d["rows"]]
        self.assertEqual(ats, sorted(ats, reverse=True))
        v = self.get("/api/easm/ops/logbook", types="vulnerability", actions="removed")
        self.assertEqual(v["total"], 1)
        self.assertEqual(v["rows"][0]["diff"]["new"], None)
        self.assertIn("SSL-WEAK", v["rows"][0]["diff"]["old"])
        self.assertTrue(all(r["subject"] == "198.18.1.2" for r in self.get("/api/easm/ops/logbook", ip="198.18.1.2")["rows"]))
        dom = self.get("/api/easm/ops/logbook", domain="example.test")
        self.assertTrue(dom["rows"])
        self.assertTrue(all(r["subject"].endswith("example.test") for r in dom["rows"]))
        self.assertIn("general", {r["cat"] for r in dom["rows"]})   # the scan of the domain seed belongs to its activity
        # counts ignore the type filter so the tree keeps showing every type
        self.assertEqual({t["key"]: t["total"] for t in v["types"]}, {t["key"]: t["total"] for t in d["types"]})

    def test_changes_card_and_domain_activity(self):
        cc = self.get("/api/easm/ops/changes-card")
        self.assertEqual(cc["ports"][0]["title"], "22")
        self.assertEqual(cc["ports"][0]["sub"], "Opened on 1 host")
        self.assertEqual({t["title"] for t in cc["techs"]}, {"nginx", "jQuery"})
        self.assertEqual(len(cc["latest"]), 4)
        a = self.get("/api/easm/ops/domain-activity", domain="example.test")
        self.assertEqual(a["seed"]["id"], 2)
        self.assertEqual(a["overview"]["name_servers"], ["ns1.example.test"])
        self.assertEqual(a["subdomains"], 2)
        self.assertEqual(a["discovery"]["path"][0]["tag"], "Seed")
        s = self.get("/api/easm/ops/domain-activity", domain="mail.example.test")
        self.assertEqual(s["discovery"]["path"][1]["seed_id"], 2)
        self.assertIn("crtsh", s["discovery"]["reason"])
        self.assertEqual(self.client.get("/api/easm/ops/domain-activity", params={"domain": "nope.invalid"}).status_code, 404)
        self.assertEqual(self.client.get("/api/easm/ops/domain-activity", params={"domain": "not a domain"}).status_code, 400)

    # -------------------------------------------------- rules & channels
    def test_rules_follow_settings(self):
        d = self.get("/api/easm/ops/rules")
        r = {x["key"]: x for x in d["rows"]}
        self.assertTrue(r["new_port"]["enabled"])
        self.assertEqual((r["new_port"]["findings"], r["new_port"]["open"], r["new_port"]["evaluation"]), (1, 1, "alerting"))
        self.assertEqual(r["new_vuln"]["severity"], "medium")
        self.assertEqual(r["digest"]["evaluation"], "off")
        self.assertEqual(r["new_port"]["last_evaluated"], db.one("SELECT finished_at FROM scans WHERE id=10")["finished_at"])
        # the switch is the existing setting: turning it off through PUT /settings shows here
        res = self.client.put("/api/easm/settings", json={"alert_new_port": "0", "alert_min_vuln_severity": "high"})
        self.assertEqual(res.status_code, 200, res.text)
        r = {x["key"]: x for x in self.get("/api/easm/ops/rules")["rows"]}
        self.assertFalse(r["new_port"]["enabled"])
        self.assertEqual(r["new_port"]["evaluation"], "off")
        self.assertEqual(r["new_vuln"]["severity"], "high")
        self.assertEqual(r["new_vuln"]["threshold"]["value"], "high")
        self.assertEqual([x["key"] for x in self.get("/api/easm/ops/rules", tag="Certificates")["rows"]], ["cert_expiring"])

    def test_rule_detail(self):
        d = self.get("/api/easm/ops/rules/new_port", days=7)
        self.assertEqual(len(d["daily"]), 7)
        self.assertEqual(sum(x["n"] for x in d["daily"]), 1)
        ev = {e["scan_id"]: e for e in d["evaluations"]}
        self.assertEqual((ev[10]["matched"], ev[10]["alerted"], ev[10]["ok"]), (1, 1, True))
        self.assertFalse(ev[11]["ok"])
        self.assertEqual(d["recent"][0]["delivery"][0]["status"], "sent")
        self.assertEqual(self.client.get("/api/easm/ops/rules/nope").status_code, 404)

    def test_channels_never_leak_secrets(self):
        db.set_settings({"teams_webhook_url": "https://outlook.example/webhook/SECRET-123", "splunk_hec_token": "TOKEN-456",
                         "splunk_hec_url": "https://splunk.example:8088"})
        raw = self.client.get("/api/easm/ops/channels").text
        self.assertNotIn("SECRET-123", raw)
        self.assertNotIn("TOKEN-456", raw)
        d = json.loads(raw)
        st = {c["key"]: c["state"] for c in d["channels"]}
        self.assertEqual(st, {"webhook": "not_configured", "teams": "ready", "splunk": "ready"})
        port_row = next(r for g in d["matrix"] for r in g["rows"] if r["key"] == "new_port")
        self.assertEqual(port_row["cells"], {"app": "on", "webhook": "not_configured", "teams": "on", "splunk": "on"})

    # -------------------------------------------------- domain security
    def test_domain_security(self):
        d = self.get("/api/easm/ops/domain-security", status="")
        rows = {r["id"]: r for r in d["rows"]}
        self.assertEqual(rows["SPF:example.test"]["status"], "pass")
        self.assertEqual(rows["SPF:mail.example.test"]["severity"], "high")          # +all
        self.assertEqual(rows["DMARC:example.test"]["status"], "warn")              # p=none
        self.assertEqual(rows["DMARC:mail.example.test"]["identifier"], "_dmarc.example.test")   # inherited
        self.assertEqual(rows["CAA:example.test"]["status"], "unknown")             # CAA is not collected
        self.assertEqual(rows["DNSSEC:example.test"]["status"], "unknown")
        self.assertNotIn("SPF:www.example.test", rows)                              # no mail records: not judged
        self.assertEqual(rows["SPF:mail.example.test"]["evidence"][0]["value"], "v=spf1 +all")
        sm = d["summary"]
        self.assertEqual(sm["findings"], sm["by_status"]["fail"] + sm["by_status"]["warn"])
        f = self.get("/api/easm/ops/domain-security")                                # default: every check
        self.assertEqual(f["total"], d["total"])
        only = self.get("/api/easm/ops/domain-security", status="findings", check="spf")
        self.assertEqual([r["name"] for r in only["rows"]], ["mail.example.test"])
        # once CAA records are collected anywhere, a domain without one is a finding
        self.c.execute("INSERT INTO dns_records(target_id, host, type, value, first_seen, last_seen) VALUES(2,'other.test','CAA','0 issue \"x\"',?,?)", (_iso(), _iso()))
        self.c.commit()
        rows = {r["id"]: r for r in self.get("/api/easm/ops/domain-security", status="")["rows"]}
        self.assertEqual(rows["CAA:example.test"]["status"], "warn")

    # -------------------------------------------------- speed on a large surface
    def test_speed_large_surface(self):
        c = self.c
        hosts, ports, vulns = [], [], []
        for i in range(2000):
            ip = f"10.{i // 250}.{i % 250}.1"
            hosts.append((ip, db.ip_to_num(ip), 1, 1, 10, _iso(-30), _iso(hours=-2)))
            for p in (22, 80, 443):
                ports.append((ip, p, "tcp", "http", "nginx", "1.2", "open", _iso(-20), _iso(hours=-2), 10))
            if i % 3 == 0:
                vulns.append((ip, 443, f"CVE-2024-{i % 40:04d}", "x", ["critical", "high", "medium", "low"][i % 4], "nmap", "open", _iso(-10), _iso(hours=-2), 10))
        c.executemany("INSERT INTO hosts(ip, ip_num, target_id, up, last_scan_id, first_seen, last_seen) VALUES(?,?,?,?,?,?,?)", hosts)
        c.executemany("INSERT INTO ports(ip, port, proto, service, product, version, state, first_seen, last_seen, last_scan_id) VALUES(?,?,?,?,?,?,?,?,?,?)", ports)
        c.executemany("INSERT INTO vulns(ip, port, vuln_id, name, severity, source, status, first_seen, last_seen, last_scan_id) VALUES(?,?,?,?,?,?,?,?,?,?)", vulns)
        c.executemany("INSERT INTO scan_artifacts(scan_id, ip, tool, command, exit_code, duration_ms, output, created_at) VALUES(10,?,?,?,0,10,'x',?)",
                      [(h[0], "nmap", "nmap " + h[0], _iso(hours=-2)) for h in hosts])
        c.commit()
        for path in ("/api/easm/ops/scans", "/api/easm/ops/scans/10", "/api/easm/ops/scans/10/issues", "/api/easm/ops/scans/10/targets",
                     "/api/easm/ops/scans/10/evidence", "/api/easm/ops/logbook", "/api/easm/ops/changes-card", "/api/easm/ops/rules",
                     "/api/easm/ops/domain-security"):
            t = time.perf_counter()
            self.get(path)
            self.assertLess(time.perf_counter() - t, 1.5, path)


if __name__ == "__main__":
    unittest.main()

"""Operator features: change digest, executive summary, filtered exports, certificate inventory and expiry alerts,
finding workflow (status / assignee / SLA), bulk seed import and the scan budget (easm/opsapi.py over reports.py,
workflow.py, seedimport.py). Throw-away SQLite; notify.dispatch is mocked, so nothing leaves the process.
    python -m pytest easm/tests/test_ops_reports.py -q
"""
import csv
import io
import json
import os
import shutil
import tempfile
import time
import unittest
from datetime import timedelta
from unittest import mock

from easm import db, notify, reports, scanner, seedimport, server, workflow

_TMP = None
_ORIG_DB = None
_TOKEN = "ops-test-token"


def setUpModule():
    global _TMP, _ORIG_DB
    _TMP = tempfile.mkdtemp(prefix="easm-ops-test-")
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


def ago(**kw):
    return db.iso(db.now() - timedelta(**kw))


def ahead(**kw):
    return db.iso(db.now() + timedelta(**kw))


class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from fastapi.testclient import TestClient
        cls._env = mock.patch.dict(os.environ, {"EASM_API_TOKEN": _TOKEN})
        cls._env.start()
        cls.client = TestClient(server.app, headers={"Authorization": f"Bearer {_TOKEN}"})   # no `with`: no scheduler

    @classmethod
    def tearDownClass(cls):
        cls._env.stop()

    def setUp(self):
        _close()
        db.DB_PATH = os.path.join(_TMP, f"easm-{time.time_ns()}.db")
        db._FERNET["checked"] = False
        db.init_db()
        reports.ensure()
        self.c = db.get_conn()
        self.sent = []
        self._notify = mock.patch.object(notify, "dispatch", side_effect=self._dispatch)
        self._notify.start()

    def tearDown(self):
        self._notify.stop()

    def _dispatch(self, kind, severity, ip, port, title, detail, at=None):
        self.sent.append({"kind": kind, "severity": severity, "ip": ip, "port": port, "title": title, "detail": detail})
        return {"webhook": (True, "HTTP 200")}

    # ---- fixtures
    def target(self, value, **kw):
        cur = self.c.execute("""INSERT INTO targets(label, kind, value, enabled, schedule_minutes, max_ips, created_at, last_scan_at)
                                VALUES (?,?,?,?,?,1024,?,?)""",
                             (kw.get("label", value), db.parse_scope(value)[0], value, kw.get("enabled", 1),
                              kw.get("schedule_minutes", 1440), db.iso(), kw.get("last_scan_at")))
        return cur.lastrowid

    def host(self, ip, tid=None, first=None, **kw):
        self.c.execute("""INSERT INTO hosts(ip, ip_num, target_id, hostname, up, first_seen, last_seen, open_ports, risk, owner)
                          VALUES (?,?,?,?,?,?,?,?,?,?)""",
                       (ip, db.ip_to_num(ip), tid, kw.get("hostname", ""), kw.get("up", 1), first or ago(days=30), db.iso(),
                        kw.get("open_ports", 1), kw.get("risk", 10), kw.get("owner", "")))

    def port(self, ip, port, first=None, tls=None, **kw):
        self.c.execute("""INSERT INTO ports(ip, port, proto, service, product, version, state, tls, risk, first_seen, last_seen, source)
                          VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
                       (ip, port, "tcp", kw.get("service", "https"), kw.get("product", ""), kw.get("version", ""),
                        kw.get("state", "open"), json.dumps(tls) if tls is not None else None, kw.get("risk", 20),
                        first or ago(days=30), db.iso(), kw.get("source", "nmap")))

    def vuln(self, ip, vid, sev="high", first=None, **kw):
        cur = self.c.execute("""INSERT INTO vulns(ip, port, vuln_id, name, severity, cvss, source, status, first_seen, last_seen, kev)
                                VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
                             (ip, kw.get("port", 443), vid, kw.get("name", f"Test {vid}"), sev, kw.get("cvss", 7.5),
                              kw.get("source", "nuclei"), kw.get("status", "open"), first or ago(days=30), db.iso(), kw.get("kev", 0)))
        return cur.lastrowid

    def change(self, ip, kind, port=None, at=None, detail="", sev="info"):
        self.c.execute("INSERT INTO changes(at, ip, port, kind, severity, detail) VALUES (?,?,?,?,?,?)",
                       (at or ago(hours=1), ip, port, kind, sev, detail or kind))

    def ok(self, r):
        self.assertEqual(r.status_code, 200, r.text)
        return r

    def surface(self):
        """Two seeds. Seed A (203.0.113.0/24) changed in the last day; seed B (198.51.100.7) only long ago."""
        self.ta = self.target("203.0.113.0/24", label="Edge A")
        self.tb = self.target("198.51.100.7", label="Edge B")
        self.host("203.0.113.5", self.ta, first=ago(hours=3), hostname="new.example.com", risk=80)
        self.host("203.0.113.6", self.ta, first=ago(days=40))
        self.host("198.51.100.7", self.tb, first=ago(days=40))
        self.port("203.0.113.5", 443, first=ago(hours=3), risk=40,
                  tls={"subject": "new.example.com", "issuer": "R3", "expires": ahead(days=10), "days_left": 99})
        self.port("203.0.113.5", 3389, first=ago(hours=2), risk=90, service="ms-wbt-server")
        self.port("203.0.113.6", 22, first=ago(days=40), service="ssh")
        self.port("198.51.100.7", 8443, first=ago(days=40),
                  tls={"subject": "old.example.org", "issuer": "Corp CA", "expires": ago(days=3), "days_left": 5})
        self.v_kev = self.vuln("203.0.113.5", "CVE-2024-3400", "critical", first=ago(hours=2), kev=1, cvss=10.0)
        self.v_new = self.vuln("203.0.113.5", "ssl-weak-cipher", "medium", first=ago(hours=2), name="<script>alert(1)</script>")
        self.v_old = self.vuln("198.51.100.7", "CVE-2019-0001", "high", first=ago(days=40))
        self.v_passive = self.vuln("203.0.113.6", "CVE-2023-9999", "high", first=ago(hours=5), source="internetdb")
        self.change("203.0.113.6", "closed_port", 8080, detail="Port 8080/tcp no longer open")
        self.change("203.0.113.6", "vuln_fixed", 443, detail="CVE-2020-1111 no longer detected (2 consecutive scans): old")
        self.change("198.51.100.7", "host_down", None, detail="Host 198.51.100.7 did not answer")
        self.change("198.51.100.7", "closed_port", 21, at=ago(days=5), detail="Port 21 closed")   # outside 24 h, inside a week


# ------------------------------------------------------------------ digest
class DigestTests(Base):
    def test_daily_digest_counts_what_changed_in_the_last_24_hours(self):
        self.surface()
        d = self.ok(self.client.get("/api/easm/reports/digest?period=daily")).json()
        sm = d["summary"]
        self.assertEqual(sm["new_hosts"], 1)
        self.assertEqual({(p["ip"], p["port"]) for p in d["new_ports"]}, {("203.0.113.5", 443), ("203.0.113.5", 3389)})
        self.assertEqual(sm["closed_ports"], 1, "the 5-day-old closure is outside a daily window")
        self.assertEqual(sm["hosts_down"], 1)
        self.assertEqual(sm["fixed_findings"], 1)
        self.assertEqual(sm["new_findings"], 2, "active by default: the InternetDB claim is not listed")
        self.assertEqual((sm["new_findings_active"], sm["new_findings_all"]), (2, 3))
        self.assertEqual(sm["new_findings_confirmed"], 2, "the InternetDB claim is not counted as confirmed")
        d_all = self.ok(self.client.get("/api/easm/reports/digest?period=daily&evidence=all")).json()
        self.assertEqual(d_all["summary"]["new_findings"], 3)
        self.assertIn("CVE-2023-9999", {f["vuln_id"] for f in d_all["new_findings"]})
        self.assertEqual(sm["new_kev"], 1)
        self.assertEqual(d["new_kev"][0]["vuln_id"], "CVE-2024-3400")
        self.assertEqual(sm["new_cves"], 1)   # active: the InternetDB CVE is not counted
        self.assertEqual(sm["certs_expired"], 1)
        self.assertEqual(sm["certs_expiring"], 1)
        self.assertIn("CVE-2024-3400", d["text"])

    def test_weekly_window_and_since(self):
        self.surface()
        d = self.ok(self.client.get("/api/easm/reports/digest?period=weekly")).json()
        self.assertEqual(d["summary"]["closed_ports"], 2)
        d = self.ok(self.client.get("/api/easm/reports/digest", params={"since": ago(days=60)})).json()
        self.assertEqual(d["summary"]["new_hosts"], 3)
        self.assertEqual(self.client.get("/api/easm/reports/digest?since=yesterday").status_code, 400)
        self.assertEqual(self.client.get("/api/easm/reports/digest?period=monthly").status_code, 400)

    def test_seed_filter_limits_the_digest(self):
        self.surface()
        d = self.ok(self.client.get(f"/api/easm/reports/digest?period=weekly&seed={self.tb}")).json()
        self.assertEqual(d["seed"]["id"], self.tb)
        self.assertEqual(d["summary"]["new_hosts"], 0)
        self.assertEqual(d["summary"]["closed_ports"], 1)
        self.assertEqual({c["ip"] for c in d["certificates"]}, {"198.51.100.7"})
        self.assertEqual(self.client.get("/api/easm/reports/digest?seed=999").status_code, 404)
        self.assertEqual(self.client.get("/api/easm/reports/digest?seed=abc").status_code, 400)

    def test_last_scan_window_starts_at_the_latest_scan(self):
        self.surface()
        self.c.execute("INSERT INTO scans(target_id, status, started_at, finished_at) VALUES (?, 'ok', ?, ?)", (self.ta, ago(days=9), ago(days=9)))
        self.c.execute("INSERT INTO scans(target_id, status, started_at, finished_at) VALUES (?, 'ok', ?, ?)", (self.ta, ago(hours=4), ago(hours=3)))
        d = self.ok(self.client.get(f"/api/easm/reports/digest?period=last-scan&seed={self.ta}")).json()
        self.assertEqual(d["window"], "since the latest scan")
        self.assertTrue(d["since"] >= ago(hours=4, minutes=1))
        self.assertEqual(d["summary"]["scans"], 1)

    def test_batch_scans_count_for_their_seeds(self):
        """A seed scanned only in batch scans (scans.target_id NULL, its id in target_ids): the last-scan window
        starts at that batch, not at the seed's own scan of 9 days ago, and the seed's digest lists the batch."""
        self.surface()
        self.c.execute("INSERT INTO scans(target_id, status, started_at, finished_at) VALUES (?, 'ok', ?, ?)",
                       (self.ta, ago(days=9), ago(days=9)))
        bid = self.c.execute("""INSERT INTO scans(target_id, scope, status, started_at, finished_at, target_ids)
                                VALUES (NULL, '2 seeds · Edge A, Edge B', 'ok', ?, ?, ?)""",
                             (ago(hours=4), ago(hours=3), json.dumps(sorted([self.ta, self.tb])))).lastrowid
        d = self.ok(self.client.get(f"/api/easm/reports/digest?period=last-scan&seed={self.ta}")).json()
        self.assertTrue(d["since"] >= ago(hours=4, minutes=1), d["since"])
        self.assertEqual([x["id"] for x in d["scans"]], [bid])
        self.assertEqual(d["scans"][0]["label"], "2 seeds · Edge A, Edge B")
        d = self.ok(self.client.get("/api/easm/reports/digest?period=last-scan")).json()
        self.assertTrue(d["since"] >= ago(hours=4, minutes=1), d["since"])
        # the seed list and the scan queue show the batch as the seed's latest scan
        self.c.execute("UPDATE targets SET last_attempt_scan_id=? WHERE id IN (?, ?)", (bid, self.ta, self.tb))
        rows = {r["id"]: r for r in self.ok(self.client.get("/api/easm/targets")).json()["rows"]}
        self.assertEqual(rows[self.tb]["last_scan_status"], "ok")
        self.assertEqual(rows[self.tb]["last_scan_finished"][:13], ago(hours=3)[:13])

    def test_a_passive_claim_confirmed_in_the_window_is_new(self):
        """An InternetDB CVE first seen weeks ago that an active engine reproduced today: the vuln_confirmed change
        ('<id> confirmed by nmap ...', no colon after the id) puts it in the digest."""
        self.host("203.0.113.30")
        self.vuln("203.0.113.30", "CVE-2022-0001", "high", first=ago(days=30), source="internetdb+nuclei")
        self.change("203.0.113.30", "vuln_confirmed", 443,
                    detail="CVE-2022-0001 confirmed by nuclei (was a passive claim): x (high)")
        d = reports.digest(period="daily")
        self.assertEqual([f["vuln_id"] for f in d["new_findings"]], ["CVE-2022-0001"])

    def test_csv_and_html_formats(self):
        self.surface()
        r = self.ok(self.client.get("/api/easm/reports/digest?period=daily&format=csv"))
        self.assertIn("attachment", r.headers["content-disposition"])
        rows = list(csv.DictReader(io.StringIO(r.text)))
        sections = {x["section"] for x in rows}
        self.assertTrue({"new_host", "new_port", "new_finding_kev", "certificate", "fixed_finding"} <= sections, sections)
        r = self.ok(self.client.get("/api/easm/reports/digest?period=daily&format=html"))
        self.assertIn("text/html", r.headers["content-type"])
        self.assertIn("CVE-2024-3400", r.text)
        self.assertNotIn("<script>alert(1)</script>", r.text, "page text from a scan must be escaped")
        self.assertIn("&lt;script&gt;", r.text)
        self.assertNotIn("src=\"http", r.text)
        self.assertEqual(self.client.get("/api/easm/reports/digest?format=xml").status_code, 400)

    def test_send_digest_uses_configured_channels_only(self):
        self.surface()
        r = self.ok(self.client.post("/api/easm/reports/digest/send", json={"period": "daily"})).json()
        self.assertFalse(r["ok"])
        self.assertIn("No delivery channel", r["detail"])
        self.assertEqual(self.sent, [])
        db.set_settings({"webhook_url": "https://hooks.example.invalid/x"})
        r = self.ok(self.client.post("/api/easm/reports/digest/send", json={"period": "daily"})).json()
        self.assertTrue(r["ok"], r)
        self.assertEqual(len(self.sent), 1)
        self.assertEqual(self.sent[0]["kind"], "digest")
        self.assertEqual(self.sent[0]["severity"], "critical", "a new KEV finding makes the digest critical")
        self.assertIn("KEV", self.sent[0]["detail"])

    def test_scheduled_digest_runs_once_per_interval_and_skips_empty(self):
        db.set_settings({"webhook_url": "https://hooks.example.invalid/x", "digest_enabled": "1", "digest_hours": "24"})
        ran = reports.tick()
        self.assertIn("digest", ran)
        self.assertIn("not sent", ran["digest"]["detail"], "nothing changed: skipped")
        self.assertEqual([x for x in self.sent if x["kind"] == "digest"], [])
        self.surface()
        self.assertNotIn("digest", reports.tick(), "not due again within digest_hours")
        reports._set_state("last_digest", ago(hours=25))
        ran = reports.tick()
        self.assertTrue(ran["digest"]["ok"], ran)
        self.assertEqual(len([x for x in self.sent if x["kind"] == "digest"]), 1)
        st = self.ok(self.client.get("/api/easm/reports/status")).json()
        self.assertTrue(st["digest"]["enabled"])
        self.assertTrue(st["digest"]["last"]["ok"])


# ------------------------------------------------------------------ executive summary
class ExecutiveTests(Base):
    def test_html_page_is_self_contained_and_printable(self):
        self.surface()
        r = self.ok(self.client.get("/api/easm/reports/executive"))
        self.assertIn("executive summary", r.text)
        self.assertIn("@media print", r.text)
        for bad in ("<script", "<link", "src=\"http", "url(http"):
            self.assertNotIn(bad, r.text)
        self.assertIn("default-src 'none'", r.headers["content-security-policy"])
        self.assertIn("CVE-2024-3400", r.text)
        r = self.ok(self.client.get("/api/easm/reports/executive?download=1"))
        self.assertIn("attachment", r.headers["content-disposition"])

    def test_json_and_seed_scope(self):
        self.surface()
        x = self.ok(self.client.get("/api/easm/reports/executive?format=json")).json()
        self.assertEqual(x["kpi"]["hosts_up"], 3)
        self.assertEqual(x["kpi"]["kev_open"], 1)
        self.assertEqual(x["kpi"]["by_severity"]["critical"], 1)
        self.assertEqual(x["kpi"]["open_findings"], 3, "the passive claim is not counted")
        x = self.ok(self.client.get(f"/api/easm/reports/executive?format=json&seed={self.tb}")).json()
        self.assertEqual(x["kpi"]["hosts_up"], 1)
        self.assertEqual(x["kpi"]["kev_open"], 0)
        self.assertEqual(x["kpi"]["certs_expired"], 1)
        self.assertEqual(self.client.get("/api/easm/reports/executive?format=pdf").status_code, 400)


# ------------------------------------------------------------------ exports
class ExportTests(Base):
    def test_each_kind_as_csv_and_json(self):
        self.surface()
        # findings: the active ones by default (the InternetDB claim needs evidence=all)
        for kind, n in (("hosts", 3), ("ports", 4), ("findings", 3), ("certificates", 2)):
            r = self.ok(self.client.get(f"/api/easm/reports/export/{kind}?fmt=csv"))
            rows = list(csv.DictReader(io.StringIO(r.text)))
            self.assertEqual(len(rows), n, kind)
            self.assertEqual(list(rows[0].keys()), reports.EXPORT_COLS[kind])
            j = self.ok(self.client.get(f"/api/easm/reports/export/{kind}?fmt=json")).json()
            self.assertEqual(j["count"], n)
        self.assertEqual(self.ok(self.client.get("/api/easm/reports/export/findings?fmt=json&evidence=all")).json()["count"], 4)
        self.assertEqual(self.client.get("/api/easm/reports/export/secrets").status_code, 404)
        self.assertEqual(self.client.get("/api/easm/reports/export/hosts?fmt=xls").status_code, 400)

    def test_filters(self):
        self.surface()
        get = lambda q: self.ok(self.client.get("/api/easm/reports/export/" + q)).json()["rows"]  # noqa: E731
        self.assertEqual({r["vuln_id"] for r in get("findings?fmt=json&kev=1")}, {"CVE-2024-3400"})
        self.assertEqual({r["vuln_id"] for r in get("findings?fmt=json&severity=critical|medium")}, {"CVE-2024-3400", "ssl-weak-cipher"})
        self.assertEqual({r["vuln_id"] for r in get("findings?fmt=json&evidence=passive")}, {"CVE-2023-9999"})
        self.assertEqual({r["vuln_id"] for r in get(f"findings?fmt=json&seed={self.tb}")}, {"CVE-2019-0001"})
        self.assertEqual({r["vuln_id"] for r in get("findings?fmt=json&since_days=1")}, {"CVE-2024-3400", "ssl-weak-cipher"})
        self.assertEqual({r["vuln_id"] for r in get("findings?fmt=json&since_days=1&evidence=all")},
                         {"CVE-2024-3400", "ssl-weak-cipher", "CVE-2023-9999"})
        self.assertEqual({(r["ip"], r["port"]) for r in get("ports?fmt=json&port=22,3389")}, {("203.0.113.5", 3389), ("203.0.113.6", 22)})
        self.assertEqual({r["port"] for r in get("ports?fmt=json&min_risk=80")}, {3389})
        self.assertEqual({r["ip"] for r in get(f"hosts?fmt=json&seed={self.ta}")}, {"203.0.113.5", "203.0.113.6"})
        self.assertEqual({r["ip"] for r in get("hosts?fmt=json&min_risk=50")}, {"203.0.113.5"})
        self.assertEqual({r["ip"] for r in get("certificates?fmt=json&status=expired")}, {"198.51.100.7"})
        self.assertEqual(self.client.get("/api/easm/reports/export/ports?state=bogus").status_code, 400)
        self.assertEqual(self.client.get("/api/easm/reports/export/findings?status=nope").status_code, 400)
        self.assertEqual(self.client.get("/api/easm/reports/export/findings?min_cvss=x").status_code, 400)

    def test_csv_cells_cannot_run_as_formulas(self):
        self.host("203.0.113.9", hostname="=HYPERLINK(\"http://x\")")
        r = self.ok(self.client.get("/api/easm/reports/export/hosts?fmt=csv"))
        row = next(csv.DictReader(io.StringIO(r.text)))
        self.assertTrue(row["hostname"].startswith("'="), row["hostname"])
        self.assertEqual(reports.safe_cell(-5), -5, "numbers are left alone")
        self.assertEqual(reports.safe_cell("@SUM(1)"), "'@SUM(1)")


# ------------------------------------------------------------------ certificates
class CertificateTests(Base):
    def certs(self):
        self.host("203.0.113.20")
        self.port("203.0.113.20", 443, tls={"subject": "a.example", "issuer": "R3", "expires": ahead(days=5), "days_left": 300})
        self.port("203.0.113.20", 8443, tls={"subject": "b.example", "issuer": "R3", "expires": ahead(days=60)})
        self.port("203.0.113.20", 9443, tls={"subject": "c.example", "issuer": "R3", "expires": ahead(days=400)})
        self.port("203.0.113.20", 10443, tls={"subject": "d.example", "issuer": "Self", "expires": ago(days=1), "self_signed": True})
        self.port("203.0.113.20", 11443, tls={"intercepted": "Zscaler", "issuer": "Zscaler Root CA"})
        self.port("203.0.113.20", 12443, state="closed", tls={"subject": "gone", "expires": ahead(days=1)})

    def test_inventory_recomputes_days_left_and_buckets(self):
        self.certs()
        out = self.ok(self.client.get("/api/easm/reports/certificates")).json()
        self.assertEqual(out["total"], 4, "intercepted reads and closed ports are left out")
        by = {r["port"]: r for r in out["rows"]}
        self.assertIn(by[443]["days_left"], (4, 5), "days left comes from the expiry date, not the stale scan-time number")
        self.assertEqual(by[443]["status"], "expiring")
        self.assertEqual(by[8443]["status"], "soon")
        self.assertEqual(by[9443]["status"], "ok")
        self.assertEqual(by[10443]["status"], "expired")
        self.assertEqual(out["counts"], {"expired": 1, "expiring": 1, "soon": 1, "ok": 1, "unknown": 0})
        self.assertEqual(out["rows"][0]["port"], 10443, "soonest first")
        out = self.ok(self.client.get("/api/easm/reports/certificates?within_days=30")).json()
        self.assertEqual({r["port"] for r in out["rows"]}, {443, 10443})
        out = self.ok(self.client.get("/api/easm/reports/certificates?self_signed=1")).json()
        self.assertEqual({r["port"] for r in out["rows"]}, {10443})
        out = self.ok(self.client.get("/api/easm/reports/certificates?q=b.example")).json()
        self.assertEqual({r["port"] for r in out["rows"]}, {8443})

    def test_expiry_alert_once_per_certificate_and_again_after_renewal(self):
        self.certs()
        r = self.ok(self.client.post("/api/easm/reports/certificates/check")).json()
        self.assertEqual(r, {"raised": 2, "notified": "individual"})
        alerts = db.rows("SELECT * FROM alerts WHERE kind='cert_expiring' ORDER BY port")
        self.assertEqual([(a["port"], a["severity"]) for a in alerts], [(443, "high"), (10443, "high")])
        self.assertEqual(len(self.sent), 2)
        self.assertTrue(db.rows("SELECT * FROM alert_delivery WHERE alert_id=?", (alerts[0]["id"],)))
        self.assertEqual(reports.cert_alert_tick()["raised"], 0, "already alerted")
        # renewed certificate on 443, now expiring again later -> new expiry date -> a fresh alert when it is due
        self.c.execute("UPDATE ports SET tls=? WHERE port=443", (json.dumps({"subject": "a.example", "expires": ahead(days=20)}),))
        self.assertEqual(reports.cert_alert_tick()["raised"], 1)

    def test_many_certificates_go_out_as_one_summary(self):
        self.host("203.0.113.30")
        for i in range(8):
            self.port("203.0.113.30", 1000 + i, tls={"subject": f"s{i}", "expires": ahead(days=3)})
        r = reports.cert_alert_tick()
        self.assertEqual(r, {"raised": 8, "notified": "summary"})
        self.assertEqual(len(self.sent), 1)
        self.assertIn("8 TLS certificates", self.sent[0]["title"])
        self.assertEqual(db.one("SELECT COUNT(*) n FROM alerts WHERE kind='cert_expiring'")["n"], 8)

    def test_switch_off(self):
        self.certs()
        db.set_settings({"cert_alert_enabled": "0"})
        self.assertEqual(reports.cert_alert_tick()["raised"], 0)
        self.assertEqual(self.sent, [])

    def test_settings_api_knows_the_new_keys(self):
        r = self.client.put("/api/easm/settings", json={"cert_alert_enabled": "maybe"})
        self.assertEqual(r.status_code, 400)
        r = self.client.put("/api/easm/settings", json={"digest_hours": "0"})
        self.assertEqual(r.status_code, 400)
        r = self.client.put("/api/easm/settings", json={"sla_days_critical": "abc"})
        self.assertEqual(r.status_code, 400)
        s = self.ok(self.client.put("/api/easm/settings", json={"digest_enabled": "on", "digest_hours": "168",
                                                               "sla_days_critical": "3"})).json()
        self.assertEqual((s["digest_enabled"], s["digest_hours"], s["sla_days_critical"]), ("1", "168", "3"))


# ------------------------------------------------------------------ finding workflow
class WorkflowTests(Base):
    def test_sla_due_dates_and_overdue(self):
        self.host("203.0.113.40")
        crit = self.vuln("203.0.113.40", "CVE-2024-0001", "critical", first=ago(days=10))
        high = self.vuln("203.0.113.40", "CVE-2024-0002", "high", first=ago(days=3))
        info = self.vuln("203.0.113.40", "info-banner", "info", first=ago(days=300))
        rows = {r["id"]: r for r in self.ok(self.client.get("/api/easm/workflow/findings")).json()["rows"]}
        self.assertTrue(rows[crit]["overdue"])
        self.assertEqual(rows[crit]["due_source"], "sla")
        self.assertFalse(rows[high]["overdue"])
        self.assertEqual(rows[info]["due_at"], "", "info has no SLA by default")
        over = self.ok(self.client.get("/api/easm/workflow/findings?overdue=1")).json()
        self.assertEqual([r["id"] for r in over["rows"]], [crit])
        # an explicit due date replaces the SLA
        self.ok(self.client.put(f"/api/easm/workflow/findings/{crit}", json={"due_at": ahead(days=5)[:10]}))
        over = self.ok(self.client.get("/api/easm/workflow/findings?overdue=1")).json()
        self.assertEqual(over["total"], 0)
        sla = self.ok(self.client.get("/api/easm/workflow/sla")).json()
        crit_b = next(b for b in sla["by_severity"] if b["severity"] == "critical")
        self.assertEqual((crit_b["open"], crit_b["overdue"], crit_b["due_7d"]), (1, 0, 1))
        self.assertEqual(sla["open"], 3)

    def test_status_assignee_note_and_history(self):
        self.host("203.0.113.41")
        vid = self.vuln("203.0.113.41", "CVE-2024-0003", "high", first=ago(hours=1))
        self.assertEqual(reports.digest(period="daily")["summary"]["new_findings"], 1)
        r = self.ok(self.client.put(f"/api/easm/workflow/findings/{vid}",
                                    json={"status": "false positive", "assignee": "netops", "note": "WAF answers, not the app"})).json()
        self.assertEqual(r["finding"]["workflow_status"], "false_positive")
        self.assertEqual(db.one("SELECT status, remark FROM vulns WHERE id=?", (vid,)),
                         {"status": "accepted", "remark": "WAF answers, not the app"})
        rows = self.ok(self.client.get("/api/easm/workflow/findings?status=false_positive&assignee=netops")).json()["rows"]
        self.assertEqual([x["id"] for x in rows], [vid])
        self.assertEqual(self.ok(self.client.get("/api/easm/workflow/findings?assignee=-")).json()["total"], 0)
        listed = self.ok(self.client.get("/api/easm/vulns?status=all")).json()["rows"]
        self.assertEqual([(x["workflow_status"], x["assignee"]) for x in listed if x["id"] == vid], [("false_positive", "netops")],
                         "the Vulnerabilities list carries the workflow fields too")
        self.assertEqual(reports.digest(period="daily")["summary"]["new_findings"], 0, "a false positive is not news")
        hist = self.ok(self.client.get(f"/api/easm/workflow/findings/{vid}/history")).json()["rows"]
        self.assertEqual({h["field"] for h in hist}, {"status", "assignee", "note"})
        self.assertTrue(hist[0]["actor"])
        self.assertEqual(self.client.put(f"/api/easm/workflow/findings/{vid}", json={"status": "wontfix"}).status_code, 400)
        self.assertEqual(self.client.put(f"/api/easm/workflow/findings/{vid}", json={"due_at": "soon"}).status_code, 400)
        self.assertEqual(self.client.put(f"/api/easm/workflow/findings/{vid}", json={}).status_code, 400)
        self.assertEqual(self.client.put("/api/easm/workflow/findings/99999", json={"status": "fixed"}).status_code, 404)
        self.assertEqual(self.client.get("/api/easm/workflow/findings/99999/history").status_code, 404)

    def test_bulk_update(self):
        self.host("203.0.113.42")
        ids = [self.vuln("203.0.113.42", f"CVE-2024-10{i}", "medium") for i in range(3)]
        r = self.ok(self.client.post("/api/easm/workflow/findings/bulk", json={"ids": ids, "status": "in-progress", "assignee": "web team"})).json()
        self.assertEqual(r["updated"], 3)
        rows = self.ok(self.client.get("/api/easm/workflow/findings?assignee=web%20team")).json()["rows"]
        self.assertEqual({x["workflow_status"] for x in rows}, {"in-progress"})
        self.assertEqual(self.client.post("/api/easm/workflow/findings/bulk", json={"ids": []}).status_code, 400)

    def test_a_false_positive_survives_the_next_scan(self):
        """The scanner keeps 'accepted' findings as they are: seeing it again neither re-opens it nor changes it."""
        self.target("203.0.113.43")
        self.host("203.0.113.43", 1)
        vid = self.vuln("203.0.113.43", "CVE-2024-0004", "high", port=80)
        workflow.update([vid], {"status": "false_positive"})
        s = db.get_settings()
        with mock.patch.object(scanner.notify, "dispatch", return_value={}):
            rec = {"ports": [{"port": 80, "proto": "tcp", "service": "http", "product": "", "version": "", "source": "nmap"}],
                   "vulns": [{"port": 80, "vuln_id": "CVE-2024-0004", "name": "x", "severity": "high", "source": "nuclei"}],
                   "web": [], "hostname": ""}
            scanner._apply_host(5, "203.0.113.43", rec, s, False, target_id=1)
        row = workflow.decorate([db.one("SELECT * FROM vulns WHERE id=?", (vid,))])[0]
        self.assertEqual(row["workflow_status"], "false_positive")

    def test_risk_acceptance_ends_and_reopens(self):
        self.host("203.0.113.44")
        vid = self.vuln("203.0.113.44", "CVE-2024-0005", "high")
        self.ok(self.client.put(f"/api/easm/workflow/findings/{vid}", json={"status": "accepted_risk", "accept_until": ahead(days=30)[:10]}))
        self.assertEqual(workflow.expire_acceptances(), [])
        self.c.execute("UPDATE finding_workflow SET accept_until=? WHERE vid=?", (ago(minutes=1), vid))
        self.assertEqual(workflow.expire_acceptances(), [vid])
        self.assertEqual(db.one("SELECT status FROM vulns WHERE id=?", (vid,))["status"], "open")
        self.assertEqual(db.one("SELECT COUNT(*) n FROM changes WHERE kind='risk_acceptance_expired'")["n"], 1)
        d = reports.digest(period="daily")
        self.assertEqual(d["summary"]["reopened_findings"], 1)
        # moving away from accepted clears the end date
        workflow.update([vid], {"status": "accepted_risk", "accept_until": ahead(days=3)[:10]})
        workflow.update([vid], {"status": "in-progress"})
        self.assertEqual(db.one("SELECT accept_until FROM finding_workflow WHERE vid=?", (vid,))["accept_until"], "")

    def test_vulnerabilities_page_triage_goes_through_the_workflow(self):
        """The Vulnerabilities page's own status endpoints: a false positive re-opened there and later accepted
        there is an accepted risk (not still a false positive), and an old acceptance end date is gone."""
        self.host("203.0.113.46")
        vid = self.vuln("203.0.113.46", "CVE-2024-0007", "high", first=ago(hours=1))
        workflow.update([vid], {"status": "false_positive"})
        self.ok(self.client.put(f"/api/easm/vulns/{vid}", json={"status": "open"}))
        self.ok(self.client.post("/api/easm/vulns/bulk", json={"ids": [vid], "status": "accepted"}))
        row = workflow.decorate([db.one("SELECT * FROM vulns WHERE id=?", (vid,))])[0]
        self.assertEqual(row["workflow_status"], "accepted_risk")
        self.assertEqual(reports.digest(period="daily")["summary"]["new_findings"], 1, "an accepted risk is still news")
        # re-saving 'accepted' keeps a false positive a false positive
        workflow.update([vid], {"status": "false_positive"})
        self.ok(self.client.put(f"/api/easm/vulns/{vid}", json={"status": "accepted", "remark": "still FP"}))
        row = workflow.decorate([db.one("SELECT * FROM vulns WHERE id=?", (vid,))])[0]
        self.assertEqual((row["workflow_status"], db.one("SELECT remark FROM vulns WHERE id=?", (vid,))["remark"]),
                         ("false_positive", "still FP"))
        workflow.update([vid], {"status": "accepted_risk", "accept_until": ahead(days=2)[:10]})
        self.ok(self.client.put(f"/api/easm/vulns/{vid}", json={"status": "in-progress"}))
        self.assertEqual(db.one("SELECT accept_until FROM finding_workflow WHERE vid=?", (vid,))["accept_until"], "")
        self.assertIn("in-progress", [h["new"] for h in workflow.history(vid)])

    def test_triage_re_scores_the_host(self):
        self.host("203.0.113.47", risk=0)
        vid = self.vuln("203.0.113.47", "CVE-2024-0008", "critical", cvss=9.8, kev=1)
        workflow.update([vid], {"status": "in-progress"})
        high = db.one("SELECT risk FROM hosts WHERE ip='203.0.113.47'")["risk"]
        self.assertGreater(high, 50)
        workflow.update([vid], {"status": "false_positive"})
        self.assertLess(db.one("SELECT risk FROM hosts WHERE ip='203.0.113.47'")["risk"], high)

    def test_manual_fix_shows_in_the_digest(self):
        self.host("203.0.113.45")
        vid = self.vuln("203.0.113.45", "CVE-2024-0006", "high")
        workflow.update([vid], {"status": "fixed"}, actor="alice")
        d = reports.digest(period="daily")
        self.assertEqual(d["summary"]["fixed_findings"], 1)
        self.assertEqual(d["fixed_findings"][0]["by"], "alice")


# ------------------------------------------------------------------ bulk seed import
class SeedImportTests(Base):
    def test_dry_run_classifies_every_entry(self):
        self.target("192.0.2.0/24", label="Existing")
        text = "\n".join([
            "# telco edge list",
            "198.51.100.0/25, 198.51.100.10",   # the /32 sits inside the /25 of this same import
            "203.0.113.77",
            "203.0.113.0/24",                     # wider entry later in the import covers the line above
            "192.0.2.5",                           # inside an existing seed
            "Example.COM", "example.com",          # duplicate after normalising
            "10.0.0.0/8",                          # private on an external seed
            "AS9498", "not_a_host!!", "198.51.100.300",
            "203.0.113.10-203.0.113.20",           # inside the /24 too
            "192.0.0.0/16",                        # contains the existing seed
        ])
        r = self.ok(self.client.post("/api/easm/seeds/import", json={"text": text, "dry_run": True})).json()
        st = {x["input"]: x["status"] for x in r["rows"]}
        self.assertEqual(st["198.51.100.0/25"], "would_add")
        self.assertEqual(st["198.51.100.10"], "covered")
        self.assertEqual(st["203.0.113.77"], "covered")
        self.assertEqual(st["203.0.113.0/24"], "would_add")
        self.assertEqual(st["192.0.2.5"], "covered")
        self.assertEqual(st["Example.COM"], "would_add")
        self.assertEqual(st["example.com"], "duplicate")
        self.assertEqual(st["10.0.0.0/8"], "rejected")
        self.assertEqual(st["AS9498"], "rejected")
        self.assertEqual(st["not_a_host!!"], "rejected")
        self.assertEqual(st["198.51.100.300"], "rejected")
        self.assertEqual(st["203.0.113.10-203.0.113.20"], "covered")
        self.assertEqual(st["192.0.0.0/16"], "overlaps")
        self.assertEqual(r["counts"]["would_add"], 3)
        self.assertEqual(r["added"], 0)
        self.assertEqual(db.one("SELECT COUNT(*) n FROM targets")["n"], 1, "a dry run adds nothing")

    def test_import_adds_and_is_idempotent(self):
        text = "203.0.113.0/24\n198.51.100.7\nedge.example.net\n203.0.113.9/24\n"
        r = self.ok(self.client.post("/api/easm/seeds/import", json={"text": text, "owner": "noc", "tags": "telco",
                                                                      "schedule_minutes": 1440})).json()
        self.assertEqual(r["added"], 3, r)
        self.assertEqual(next(x for x in r["rows"] if x["input"] == "203.0.113.9/24")["status"], "duplicate",
                         "a host address in CIDR form normalises to the same network")
        rows = db.rows("SELECT value, kind, owner, tags, schedule_minutes, created_by FROM targets ORDER BY id")
        self.assertEqual([x["value"] for x in rows], ["203.0.113.0/24", "198.51.100.7", "edge.example.net"])
        self.assertEqual({(x["owner"], x["tags"], x["schedule_minutes"], x["created_by"]) for x in rows}, {("noc", "telco", 1440, "api-token")})
        r = self.ok(self.client.post("/api/easm/seeds/import", json={"text": text})).json()
        self.assertEqual(r["added"], 0)
        self.assertEqual(r["counts"].get("covered"), 3)

    def test_csv_with_header_and_overlap_confirmation(self):
        self.target("203.0.113.64/26")
        text = "value,label,owner,lob\n203.0.113.0/24,Edge,noc,Mobile\n198.51.100.1,Probe,,Enterprise\n"
        r = self.ok(self.client.post("/api/easm/seeds/import", json={"text": text})).json()
        self.assertEqual({x["input"]: x["status"] for x in r["rows"]}, {"203.0.113.0/24": "overlaps", "198.51.100.1": "added"})
        r = self.ok(self.client.post("/api/easm/seeds/import", json={"text": text, "confirm_overlap": True})).json()
        self.assertEqual(r["added"], 1)
        t = db.one("SELECT label, owner, lob FROM targets WHERE value='203.0.113.0/24'")
        self.assertEqual(t, {"label": "Edge", "owner": "noc", "lob": "Mobile"})

    def test_limits_and_bad_input(self):
        self.assertEqual(self.client.post("/api/easm/seeds/import", json={"text": "  "}).status_code, 400)
        self.assertEqual(self.client.post("/api/easm/seeds/import", json={}).status_code, 400)
        self.assertEqual(self.client.post("/api/easm/seeds/import", json={"text": "# only a comment"}).status_code, 400)
        db.set_settings({"max_scope": "256"})
        r = self.ok(self.client.post("/api/easm/seeds/import", json={"text": "203.0.112.0/23", "dry_run": True})).json()
        self.assertEqual(r["rows"][0]["status"], "rejected")
        r = self.ok(self.client.post("/api/easm/seeds/import", json={"text": "10.1.0.0/24", "surface": "internal", "dry_run": True})).json()
        self.assertEqual(r["rows"][0]["status"], "would_add")
        r = self.ok(self.client.post("/api/easm/seeds/import", json={"values": ["203.0.113.1", "203.0.113.2"], "dry_run": True})).json()
        self.assertEqual(r["counts"], {"would_add": 2})

    def test_two_thousand_addresses_import_quickly(self):
        text = "\n".join(f"198.51.{i // 250}.{i % 250 + 1}" for i in range(2000))
        t0 = time.time()
        r = self.ok(self.client.post("/api/easm/seeds/import", json={"text": text, "allow_private": True})).json()
        self.assertEqual(r["added"], 2000)
        self.assertLess(time.time() - t0, 20)


# ------------------------------------------------------------------ scan budget
class BudgetTests(Base):
    def test_due_now_window_per_day_and_estimate(self):
        self.target("203.0.113.0/24", schedule_minutes=1440, last_scan_at=ago(hours=30))      # overdue
        self.target("198.51.100.0/28", schedule_minutes=1440, last_scan_at=ago(hours=12))     # due in 12 h
        self.target("198.51.100.64/28", schedule_minutes=10080, last_scan_at=ago(days=1))     # due in 6 days
        self.target("192.0.2.1", schedule_minutes=1440)                                        # never scanned
        self.target("192.0.2.2", schedule_minutes=0)                                           # no schedule
        self.target("192.0.2.3", schedule_minutes=60, enabled=0)                               # disabled
        self.c.execute("INSERT INTO scans(target_id, status, started_at, finished_at, ips_total) VALUES (6,'ok',?,?,256)",
                       (ago(minutes=30), ago(minutes=4)))   # 26 min for 256 addresses
        b = self.ok(self.client.get("/api/easm/seeds/budget?hours=24")).json()
        self.assertEqual(b["due_now"], {"seeds": 2, "addresses": 257})
        self.assertEqual(b["due_in_window"], {"seeds": 3, "addresses": 273})
        self.assertEqual(b["never_scanned"], 1)
        self.assertEqual(b["unscheduled"], {"seeds": 1, "addresses": 1})
        self.assertEqual(b["seeds_total"], 4)
        self.assertEqual(b["seeds"][0]["value"], "203.0.113.0/24", "most overdue first")
        # daily seeds run 7 times in 7 days, the weekly one once; a seed due later today can land its 7th run just past
        # the last day bucket, depending on the time of day the test runs
        self.assertIn(sum(d["seeds"] for d in b["per_day"]), (7 + 7 + 1 + 7 - 1, 7 + 7 + 1 + 7))
        self.assertAlmostEqual(b["seconds_per_address"], 26 * 60 / 256, places=1)
        self.assertIsNotNone(b["estimated_hours"])
        self.assertTrue(b["fits_in_window"])

    def test_weekly_policy_schedules_unscheduled_seeds(self):
        self.target("192.0.2.2", schedule_minutes=0)
        db.set_settings({"weekly_scan_enabled": "1"})
        b = seedimport.budget(24)
        self.assertEqual(b["unscheduled"]["seeds"], 0)
        self.assertEqual(b["due_now"]["seeds"], 1)
        self.assertTrue(b["weekly_scan"])


    def test_a_batch_attempt_counts_like_the_scheduler(self):
        """scanner.due_targets counts targets.last_attempt_at (a batch scan's start); the budget must agree."""
        tid = self.target("192.0.2.9", schedule_minutes=1440)
        self.c.execute("UPDATE targets SET last_attempt_at=? WHERE id=?", (ago(hours=2), tid))
        self.assertEqual([t["id"] for t in scanner.due_targets()], [])
        self.assertEqual(seedimport.budget(24)["due_now"]["seeds"], 0)

# ------------------------------------------------------------------ UI page wiring
class PageTests(Base):
    def test_reports_page_is_served_and_registered(self):
        page = self.ok(self.client.get("/static/reports.js")).text
        self.assertIn("Object.assign(VIEWS, { reports: view })", page)
        for path in ("/reports/digest", "/reports/executive", "/reports/export/", "/reports/certificates", "/workflow/sla",
                     "/workflow/findings", "/seeds/import", "/seeds/budget"):
            self.assertIn(path, page)
        self.assertIn('<script src="/static/reports.js"></script>', self.ok(self.client.get("/")).text)
        self.assertIn('["reports", "Reports & SLA"', self.ok(self.client.get("/static/app.js")).text)


if __name__ == "__main__":
    unittest.main()

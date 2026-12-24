"""Certificates and web-exposure endpoints (easm/ui_certweb.py): every certificate is listed (not the first 500 rows),
expiry buckets are right at their edges, days left come from the expiry date when days_left is missing, malformed
TLS / header JSON never breaks a page, and the web summary counts what the drill-down list returns.
Throw-away SQLite only. Run:
    python -m pytest -q easm/tests/test_ui_certweb.py
"""
import json
import os
import shutil
import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

from easm import db, server, ui_certweb

_TMP = None
_ORIG_DB = None
_TOKEN = "certweb-test-token"


def setUpModule():
    global _TMP, _ORIG_DB
    _TMP = tempfile.mkdtemp(prefix="easm-certweb-test-")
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


def _iso(days, hours=0):
    return (datetime.now(timezone.utc) + timedelta(days=days, hours=hours)).strftime("%Y-%m-%dT%H:%M:%SZ")


class CertBucketUnitTests(unittest.TestCase):
    def test_bucket_edges(self):
        self.assertEqual(ui_certweb.bucket_of(-1), "expired")
        self.assertEqual(ui_certweb.bucket_of(0), "d7")
        self.assertEqual(ui_certweb.bucket_of(6), "d7")
        self.assertEqual(ui_certweb.bucket_of(7), "d30")
        self.assertEqual(ui_certweb.bucket_of(29), "d30")
        self.assertEqual(ui_certweb.bucket_of(30), "d90")
        self.assertEqual(ui_certweb.bucket_of(89), "d90")
        self.assertEqual(ui_certweb.bucket_of(90), "later")
        self.assertEqual(ui_certweb.bucket_of(None), "unknown")

    def test_expires_wins_over_a_stale_days_left(self):
        # days_left was written at scan time 40 days ago; the date says it expired yesterday
        c = ui_certweb.cert_from(json.dumps({"subject": "CN=a.example", "expires": _iso(-1), "days_left": 39}), "1.2.3.4", 443)
        self.assertEqual(c["bucket"], "expired")
        self.assertLess(c["days"], 0)

    def test_missing_days_left_but_expires_present(self):
        c = ui_certweb.cert_from(json.dumps({"subject": "CN=b.example", "expires": _iso(20, 1)}), "1.2.3.4", 443)
        self.assertEqual(c["days"], 20)
        self.assertEqual(c["bucket"], "d30")

    def test_days_left_only_and_no_date(self):
        self.assertEqual(ui_certweb.cert_from(json.dumps({"subject": "CN=c", "days_left": 3}), "h", 1)["bucket"], "d7")
        c = ui_certweb.cert_from(json.dumps({"subject": "CN=d", "issuer": "X"}), "h", 1)
        self.assertIsNone(c["days"])
        self.assertEqual(c["bucket"], "unknown")

    def test_openssl_date_format_and_garbage_date(self):
        exp = (datetime.now(timezone.utc) + timedelta(days=100, hours=2)).strftime("%b %d %H:%M:%S %Y GMT")
        self.assertEqual(ui_certweb.cert_from(json.dumps({"subject": "CN=e", "not_after": exp}), "h", 1)["bucket"], "later")
        c = ui_certweb.cert_from(json.dumps({"subject": "CN=f", "expires": "soon", "days_left": "x"}), "h", 1)
        self.assertEqual(c["bucket"], "unknown")

    def test_malformed_and_empty_blobs_are_not_certificates(self):
        for raw in ("{not json", "", None, "[]", "{}", "null", '"text"', json.dumps({"intercepted": "Zscaler", "issuer": "Zscaler"})):
            self.assertIsNone(ui_certweb.cert_from(raw, "h", 1), raw)

    def test_flags(self):
        c = ui_certweb.cert_from(json.dumps({"subject": "CN=*.x.example,O=X", "issuer": "R11", "self_signed": True,
                                             "protocols": ["TLS 1.2", "TLS 1.0"], "expires": _iso(50)}), "h", 1)
        self.assertEqual(c["cn"], "*.x.example")
        self.assertTrue(c["wild"] and c["self_signed"] and c["weak"])
        self.assertEqual(c["issuer"], "Self-signed")
        c = ui_certweb.cert_from(json.dumps({"subject": "CN=y", "protocols": ["TLSv1.3", "TLSv1.2"]}), "h", 1)
        self.assertFalse(c["weak"] or c["wild"])
        self.assertTrue(ui_certweb.cert_from(json.dumps({"subject": "CN=z", "protocols": ["SSLv3"]}), "h", 1)["weak"])

    def test_tech_names_lose_their_version(self):
        self.assertEqual(ui_certweb._tech_name("WordPress 6.2"), "WordPress")
        self.assertEqual(ui_certweb._tech_name("PHP:8.1.2"), "PHP")
        self.assertEqual(ui_certweb._tech_name("Microsoft IIS 10.0"), "Microsoft IIS")
        self.assertEqual(ui_certweb._tech_name("nginx/1.24.0"), "nginx")
        self.assertEqual(ui_certweb._tech_name("React"), "React")


class CertWebApiTests(unittest.TestCase):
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

    def port(self, ip, port, tls, state="open"):
        self.c.execute("INSERT INTO hosts(ip, up, asn) VALUES(?,1,'AS64500') ON CONFLICT(ip) DO NOTHING", (ip,))
        self.c.execute("INSERT INTO ports(ip, port, proto, service, state, tls, first_seen, last_seen) VALUES(?,?,'tcp','https',?,?,?,?)",
                       (ip, port, state, tls if isinstance(tls, str) or tls is None else json.dumps(tls), _iso(-30), _iso(0)))

    def web(self, ip, port, scheme="https", status=200, title="", server="", tech=None, missing=None, grade="", tls=None):
        self.c.execute("""INSERT INTO web(ip, port, scheme, url, status, title, server, tech, missing_headers, tls_grade, tls, last_seen)
                          VALUES(?,?,?,?,?,?,?,?,?,?,?,?)""",
                       (ip, port, scheme, f"{scheme}://{ip}:{port}/", status, title, server,
                        tech if isinstance(tech, str) else json.dumps(tech or []),
                        missing if isinstance(missing, str) else json.dumps(missing or []), grade,
                        json.dumps(tls) if tls else None, _iso(0)))

    def test_requires_sign_in(self):
        from fastapi.testclient import TestClient
        anon = TestClient(server.app)
        self.assertEqual(anon.get("/api/easm/certificates").status_code, 401)
        self.assertEqual(anon.get("/api/easm/web/summary").status_code, 401)

    def test_lists_every_certificate_past_500(self):
        for i in range(620):
            self.port(f"10.0.{i // 250}.{i % 250}", 443, {"subject": f"CN=h{i}.example", "issuer": "R11", "expires": _iso(i - 10, 1), "serial": f"s{i}"})
        self.c.commit()
        d = self.client.get("/api/easm/certificates?size=50").json()
        self.assertEqual(d["total"], 620)
        self.assertEqual(d["summary"]["total"], 620)
        self.assertEqual(len(d["rows"]), 50)
        self.assertLess(d["rows"][0]["days"], d["rows"][-1]["days"])   # soonest expiry first
        last = self.client.get("/api/easm/certificates?size=50&page=13").json()
        self.assertEqual(len(last["rows"]), 20)
        b = d["summary"]["buckets"]
        self.assertEqual(sum(b.values()), 620)
        self.assertEqual(b["expired"], 10)

    def test_filters_summary_and_shared(self):
        self.port("10.0.0.1", 443, {"subject": "CN=*.a.example", "issuer": "DigiCert", "serial": "AA", "expires": _iso(-2)})
        self.port("10.0.0.2", 443, {"subject": "CN=*.a.example", "issuer": "DigiCert", "serial": "AA", "expires": _iso(-2)})
        self.port("10.0.0.3", 8443, {"subject": "CN=b.example", "self_signed": True, "expires": _iso(5, 1), "protocols": ["TLSv1.0"], "grade": "F"})
        self.port("10.0.0.4", 443, {"subject": "CN=c.example", "issuer": "R11", "days_left": 45})
        self.port("10.0.0.5", 443, "{broken json")                       # malformed: skipped, no 500
        self.port("10.0.0.6", 443, {"subject": "CN=gone"}, state="closed")  # closed port: not listed
        self.web("10.0.0.7", 443, tls={"subject": "CN=web-only.example", "issuer": "R11", "expires": _iso(200)})
        self.web("10.0.0.1", 443, tls={"subject": "CN=dup"})              # the port already carries this certificate
        self.c.commit()
        d = self.client.get("/api/easm/certificates").json()
        s = d["summary"]
        self.assertEqual(s["total"], 5)
        self.assertEqual(s["buckets"], {"expired": 2, "d7": 1, "d30": 0, "d90": 1, "later": 1, "unknown": 0})
        self.assertEqual((s["self_signed"], s["wildcard"], s["weak"]), (1, 2, 1))
        self.assertEqual(s["shared_certs"], 1)
        self.assertEqual(s["shared"][0]["n"], 2)
        self.assertEqual({i["name"] for i in s["issuers"]}, {"DigiCert", "Self-signed", "R11"})
        q = lambda qs: self.client.get("/api/easm/certificates?" + qs).json()   # noqa: E731
        self.assertEqual(q("bucket=expired")["total"], 2)
        self.assertEqual(q("bucket=d7|d30")["total"], 1)
        self.assertEqual(q("self_signed=1")["rows"][0]["ip"], "10.0.0.3")
        self.assertEqual(q("weak=1")["total"], 1)
        self.assertEqual(q("wildcard=1&shared=1")["total"], 2)
        self.assertEqual(q("serial=aa")["total"], 2)
        self.assertEqual(q("issuer=r11")["total"], 2)
        self.assertEqual(q("grade=F")["total"], 1)
        self.assertEqual(q("q=web-only")["rows"][0]["ip"], "10.0.0.7")
        self.assertEqual(q("ips=10.0.0.1,10.0.0.4")["summary"]["total"], 2)
        self.assertEqual(q("bucket=expired")["summary"]["total"], 5)   # tiles describe the scope, not the filter
        self.assertEqual(q("sort=days&dir=desc")["rows"][0]["ip"], "10.0.0.7")
        self.assertEqual([r["ip"] for r in q("sort=ip")["rows"]][0], "10.0.0.1")
        self.assertEqual(self.client.get("/api/easm/certificates?page=abc&size=-4&sort=nope").status_code, 200)

    def test_web_summary_and_drilldown_agree(self):
        self.web("10.0.1.1", 443, title="Router admin", server="nginx/1.24", tech=["WordPress 6.2", "PHP:8.1"],
                 missing=["Content-Security-Policy"], grade="F")
        self.web("10.0.1.2", 80, scheme="http", status=200, title="Login", tech=["WordPress 6.4"],
                 missing=["content-security-policy", "X-Frame-Options"])
        self.web("10.0.1.3", 80, scheme="http", status=301, title="Moved", missing="{bad json", tech="also bad")
        self.web("10.0.1.4", 8443, status=403, title="403 Forbidden", grade="")
        self.c.commit()
        s = self.client.get("/api/easm/web/summary").json()
        self.assertEqual((s["total"], s["https"], s["http"]), (4, 2, 2))
        self.assertEqual(s["status_classes"], {"2xx": 2, "3xx": 1, "4xx": 1})
        hdr = {h["key"]: h["n"] for h in s["missing_headers"]}
        self.assertEqual(hdr, {"content-security-policy": 2, "x-frame-options": 1})
        self.assertEqual(s["tls_grades"], [{"grade": "F", "n": 1}])
        self.assertEqual(s["https_ungraded"], 1)
        self.assertEqual(s["top_tech"][0], {"name": "WordPress", "n": 2})
        self.assertEqual(s["top_servers"][0]["name"], "nginx")
        self.assertEqual((s["panels"], s["panel_hosts"]), (2, 2))
        self.assertEqual((s["http_redirect"], s["http_cleartext"]), (1, 1))
        x = lambda qs: self.client.get("/api/easm/web/exposure?" + qs).json()   # noqa: E731
        self.assertEqual(x("header=content-security-policy")["total"], 2)
        self.assertEqual(x("status=3xx")["rows"][0]["ip"], "10.0.1.3")
        self.assertEqual(x("status=200|403")["total"], 3)
        self.assertEqual(x("grade=F")["total"], 1)
        self.assertEqual(x("grade=none")["rows"][0]["ip"], "10.0.1.4")
        self.assertEqual(x("panel=1")["total"], s["panels"])
        self.assertEqual(x("tech=wordpress")["total"], 2)
        self.assertEqual(x("title=Login")["total"], 1)
        self.assertEqual(x("cleartext=1")["rows"][0]["ip"], "10.0.1.2")
        bad = x("q=10.0.1.3")["rows"][0]
        self.assertEqual((bad["missing_headers"], bad["tech"]), ([], []))

    def test_empty_database(self):
        self.assertEqual(self.client.get("/api/easm/certificates").json()["total"], 0)
        s = self.client.get("/api/easm/web/summary").json()
        self.assertEqual((s["total"], s["panels"]), (0, 0))
        self.assertEqual(self.client.get("/api/easm/web/exposure").json()["total"], 0)


if __name__ == "__main__":
    unittest.main()

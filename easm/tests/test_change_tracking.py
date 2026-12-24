"""Change tracking: every meaningful change recorded once with a clear kind (service / version, certificate replaced
or renewed, new technology), compared against the state the scan started from, and carried into the digest."""
import os
import shutil
import tempfile
import time
import unittest
from unittest import mock

from easm import db, reports, scanner

_TMP = None
_ORIG = None


def setUpModule():
    global _TMP, _ORIG
    _TMP = tempfile.mkdtemp(prefix="easm-changes-")
    _ORIG = db.DB_PATH


def tearDownModule():
    _close()
    db.DB_PATH = _ORIG
    shutil.rmtree(_TMP, ignore_errors=True)


def _close():
    c = getattr(db._local, "conn", None)
    if c is not None:
        c.close()
        db._local.conn = None


CERT_A = {"subject": "www.example.com", "issuer": "R3", "sans": ["www.example.com", "example.com"],
          "expires": "2027-01-10T00:00:00Z", "days_left": 400}


class CertChangeTests(unittest.TestCase):
    def test_kinds(self):
        self.assertIsNone(scanner.cert_change(CERT_A, dict(CERT_A)))
        k, d = scanner.cert_change(CERT_A, {**CERT_A, "expires": "2027-04-10T00:00:00Z"})
        self.assertEqual(k, "cert_renewed")
        self.assertIn("2027-04-10", d)
        k, d = scanner.cert_change(CERT_A, {**CERT_A, "sans": ["www.example.com", "example.com", "shop.example.com"]})
        self.assertEqual(k, "cert_changed")
        self.assertIn("shop.example.com", d)
        self.assertEqual(scanner.cert_change(CERT_A, {**CERT_A, "issuer": "DigiCert"})[0], "cert_changed")
        # a thin record (nmap's ssl-cert with no names) is not a change
        self.assertIsNone(scanner.cert_change(CERT_A, {"subject": "", "issuer": ""}))

    def test_tech_name_ignores_versions(self):
        self.assertEqual(scanner._tech_name("nginx:1.18.0"), "nginx")
        self.assertEqual(scanner._tech_name("PHP/7.4.3"), "php")
        self.assertEqual(scanner._tech_name("WordPress 6.1"), "wordpress")


class ApplyChangeTests(unittest.TestCase):
    IP = "203.0.113.20"

    def setUp(self):
        _close()
        db.DB_PATH = os.path.join(_TMP, f"easm-{time.time_ns()}.db")
        db._FERNET["checked"] = False
        db.init_db()
        self.s = db.get_settings()
        self.n = mock.patch.object(scanner.notify, "dispatch", return_value={})
        self.n.start()

    def tearDown(self):
        self.n.stop()

    def apply(self, sid, ports=(), web=(), first=False, partial=False):
        rec = {"ports": [dict(p) for p in ports], "vulns": [], "web": [dict(w) for w in web], "hostname": ""}
        scanner._apply_host(sid, self.IP, rec, self.s, first, partial=partial, target_id=1)

    def kinds(self, kind):
        return db.rows("SELECT * FROM changes WHERE kind=? ORDER BY id", (kind,))

    def p443(self, tls=None, version="1.18.0", source="nmap"):
        return {"port": 443, "proto": "tcp", "service": "ssl/http", "product": "nginx", "version": version,
                "source": source, "tls": tls}

    def test_service_change_once_and_not_on_blank_or_passive(self):
        self.apply(1, [self.p443()], first=True)
        self.apply(2, [self.p443(version="")])                       # an engine printed no version: no change
        self.apply(3, [self.p443(version="1.25.3", source="internetdb")])   # a third-party claim: no change
        self.assertEqual(self.kinds("service_change"), [])
        self.apply(4, [self.p443(version="1.25.3")], partial=True)
        self.apply(4, [self.p443(version="1.25.3")])
        ch = self.kinds("service_change")
        self.assertEqual(len(ch), 1)
        self.assertIn("nginx 1.18.0 -> nginx 1.25.3", ch[0]["detail"])

    def test_certificate_change_against_the_pre_scan_record(self):
        self.apply(1, [self.p443(CERT_A)], first=True)
        # scan 2: nmap's bare ssl-cert lands first (partial), the TLS probe's full renewed record at the end
        self.apply(2, [self.p443({"subject": "", "issuer": "", "raw": "x"})], partial=True)
        renewed = {**CERT_A, "expires": "2027-04-10T00:00:00Z", "days_left": 480}
        self.apply(2, [self.p443(renewed)])
        self.assertEqual([c["kind"] for c in self.kinds("cert_renewed")], ["cert_renewed"])
        self.apply(3, [self.p443(renewed)])                           # same certificate again: nothing
        self.assertEqual(len(self.kinds("cert_renewed")), 1)
        self.apply(4, [self.p443({**renewed, "sans": ["other.example.org"], "subject": "other.example.org"})])
        self.assertEqual(len(self.kinds("cert_changed")), 1)

    def test_renewal_answers_the_expiry_warning(self):
        old = {**CERT_A, "days_left": 5}
        self.apply(1, [self.p443(CERT_A)], first=True)
        self.apply(2, [self.p443(old)])
        self.assertEqual(len(self.kinds("cert_expiring")), 1)
        self.apply(3, [self.p443({**CERT_A, "expires": "2028-01-01T00:00:00Z", "days_left": 700})])
        self.assertEqual(db.one("SELECT acknowledged FROM changes WHERE kind='cert_expiring'")["acknowledged"], 1)

    def test_new_technology_once_per_scan_at_the_final_apply(self):
        w = {"port": 443, "scheme": "https", "status": 200, "title": "x", "source": "curl"}
        self.apply(1, [self.p443()], [{**w, "tech": ["nginx:1.18.0"]}], first=True)
        self.apply(2, [self.p443()], [{**w, "tech": ["nginx:1.18.0", "PHP/8.1"]}], partial=True)
        self.apply(2, [self.p443()], [{**w, "tech": ["nginx:1.18.0", "PHP/8.1", "WordPress 6.4"]}])
        ch = self.kinds("new_tech")
        self.assertEqual(len(ch), 1)
        self.assertIn("php", ch[0]["detail"])
        self.assertIn("wordpress", ch[0]["detail"])
        self.apply(3, [self.p443()], [{**w, "tech": ["nginx:1.25.0", "PHP/8.2", "WordPress 6.5"]}])   # versions only
        self.assertEqual(len(self.kinds("new_tech")), 1)

    def test_digest_carries_the_new_kinds(self):
        self.apply(1, [self.p443(CERT_A)], first=True)
        self.apply(2, [self.p443({**CERT_A, "issuer": "DigiCert"}, version="1.25.3")])
        d = reports.digest(hours=24)
        self.assertEqual(d["summary"]["cert_changes"], 1)
        self.assertEqual(d["summary"]["service_changes"], 1)
        self.assertGreaterEqual(d["summary"]["total_changes"], 2)
        self.assertIn("cert_changes", reports.digest_csv(d))
        self.assertIn("Certificates replaced or renewed", reports.digest_html(d))
        self.assertIn("Certificates changed / renewed: 1", reports.digest_text(d))


if __name__ == "__main__":
    unittest.main()

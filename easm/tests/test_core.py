"""Core logic tests. Standard library only: run with
    python -m unittest discover -s easm/tests -t .
from the repository root (or inside the container with `python -m unittest easm.tests.test_core`)."""
import unittest
from datetime import timedelta

from easm import db, enrich, evidence, scanner


class ScopeTests(unittest.TestCase):
    def test_accepts_ip_cidr_host(self):
        self.assertEqual(db.parse_scope("45.33.32.156")[0], "ip")
        self.assertEqual(db.parse_scope("10.0.0.0/24")[0], "cidr")
        self.assertEqual(db.parse_scope("scanme.nmap.org")[0], "host")

    def test_rejects_option_and_shell_injection(self):
        for bad in ["-oN /tmp/x", "--script=evil", "a b.com", "$(id).example.com", "203.0.113.1; rm -rf /"]:
            self.assertIsNone(db.parse_scope(bad)[0], bad)


class EvidenceTests(unittest.TestCase):
    def test_active_engine_is_confirmed(self):
        self.assertEqual(evidence.classify("nmap+internetdb"), "active")

    def test_passive_only_is_not_confirmed(self):
        self.assertEqual(evidence.classify("internetdb"), "passive")

    def test_discovery_only_is_unverified_bucket_not_confirmed(self):
        self.assertNotEqual(evidence.classify("masscan"), "passive")

    def test_tokens_are_deduplicated(self):
        self.assertEqual(evidence.tokens("internetdb+internetdb+nmap"), ["internetdb", "nmap"])

    def test_counted_sql_is_valid_sql(self):
        db.init_db()          # get_conn opens the file but does not create the schema
        conn = db.get_conn()
        conn.execute("SELECT COUNT(*) FROM vulns WHERE " + evidence.counted_sql("source")).fetchone()


class HashAndUrlTests(unittest.TestCase):
    def test_murmur3_reference_vectors(self):
        self.assertEqual(enrich._murmur3_32(b""), 0)
        self.assertEqual(enrich._murmur3_32(b"hello"), 613153351)

    def test_norm_url_drops_default_port_and_trailing_slash(self):
        self.assertEqual(enrich._norm_url("http://Example.com:80/a/"), "http://example.com/a")
        self.assertEqual(enrich._norm_url("https://example.com:443/"), "https://example.com/")

    def test_link_extraction_finds_hrefs_and_srcs(self):
        html = '<a href="/about">x</a><img src="logo.png"><a href="#top">t</a>'
        found = [m.group(1) for m in enrich._LINK_RE.finditer(html)]
        self.assertIn("/about", found)
        self.assertIn("logo.png", found)


class NiktoParsingTests(unittest.TestCase):
    """Nikto writes its own failures into the same array as its findings."""

    def test_engine_failure_is_not_a_finding(self):
        data = [{"vulnerabilities": [
            {"id": "FAIL", "msg": "Unable to connect to 45.33.32.156:80."},
            {"id": "20016", "msg": "Could not retrieve a favicon for the site"},
            {"id": "-1", "msg": "Connection refused to 45.33.32.156:80."},
            {"id": "20005", "msg": "X-Frame-Options header is not included"},
            {"id": "9999", "msg": "Suggested security header missing - Content-Security-Policy"},
            {"id": "8002", "msg": "OSVDB-8002: /server-status: Apache server-status interface is enabled"},
        ]}]
        msgs = [v["msg"] for v in enrich.nikto_items(data)]
        self.assertEqual(len(msgs), 2, msgs)                     # the two real findings
        self.assertTrue(any("server-status" in m for m in msgs))

    def test_single_object_and_empty_msg(self):
        self.assertEqual([v["msg"] for v in enrich.nikto_items({"vulnerabilities": [{"id": "1", "msg": "  "}]})], [])
        self.assertEqual(len(enrich.nikto_items([{"vulnerabilities": [{"id": "7", "msg": "Admin console found"}]}])), 1)


class ScanLogicTests(unittest.TestCase):
    def test_os_keeps_the_stronger_claim(self):
        self.assertEqual(db.better_os("Linux 3.13 on Ubuntu 14.04", "nessus", "Ubuntu", "banner"),
                         ("Linux 3.13 on Ubuntu 14.04", "nessus"))
        self.assertEqual(db.better_os("Ubuntu", "banner", "Ubuntu 14.04", "nmap"), ("Ubuntu 14.04", "nmap"))

    def test_discovery_only_port_is_unverified(self):
        self.assertEqual(scanner._port_state("masscan"), "unverified")
        self.assertEqual(scanner._port_state("masscan+nmap"), "open")

    def test_sweep_age(self):
        s = {"full_sweep_days": "30"}
        fresh = db.iso(db.now() - timedelta(days=1))
        stale = db.iso(db.now() - timedelta(days=40))
        self.assertTrue(scanner._fresh(fresh, s))
        self.assertFalse(scanner._fresh(stale, s))
        self.assertFalse(scanner._fresh(None, s))

    def test_top_ports_contain_common_ports(self):
        top = scanner.top_tcp_ports(1000)
        self.assertIn(80, top)
        self.assertIn(22, top)
        self.assertLessEqual(len(top), 1000)


class SecretTests(unittest.TestCase):
    def test_seal_and_open_round_trip(self):
        sealed = db._seal("api-key-123")
        self.assertTrue(sealed.startswith("enc:"))
        self.assertNotIn("api-key-123", sealed)
        self.assertEqual(db._open(sealed), "api-key-123")

    def test_plain_legacy_value_is_read_as_is(self):
        self.assertEqual(db._open("plain"), "plain")


if __name__ == "__main__":
    unittest.main()

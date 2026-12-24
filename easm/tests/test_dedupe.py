"""One row per real issue: a certificate weakness on several ports that serve the same certificate, an exposure
finding next to the probe-proven issue on the same port, and the alias table against the ids the engines emit on
the recorded fixtures."""
import json
import os
import re
import shutil
import tempfile
import time
import unittest
from unittest import mock

from easm import db, enrich, findings, scanner

FIX = os.path.join(os.path.dirname(__file__), "fixtures", "findings")
_TMP = None
_ORIG = None


def setUpModule():
    global _TMP, _ORIG
    _TMP = tempfile.mkdtemp(prefix="easm-dedupe-")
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


def _fresh():
    _close()
    db.DB_PATH = os.path.join(_TMP, f"easm-{time.time_ns()}.db")
    db._FERNET["checked"] = False
    db.init_db()


CERT = {"subject": "www.example.com", "issuer": "R3", "sans": ["www.example.com"], "expires": "2025-01-01T00:00:00Z",
        "days_left": -10}


def tls_port(port, tls=CERT):
    return {"port": port, "proto": "tcp", "service": "ssl/http", "product": "nginx", "version": "1.18.0",
            "source": "nmap", "tls": dict(tls)}


def expired(port, source="openssl"):
    return {"port": port, "vuln_id": "tls-expired-cert", "name": "TLS certificate has expired", "severity": "high",
            "cvss": 7.0, "source": source, "category": "Misconfiguration", "info": {"days_left": -10}}


class FixtureAliasTests(unittest.TestCase):
    """VULN_ALIASES against the ids the engines emit on the recorded fixtures."""

    def emitted(self):
        with open(os.path.join(FIX, "nmap_exposure.xml")) as fh:
            recs = scanner._parse_nmap(fh.read())
        ids = set()
        for rec in recs.values():
            ids |= {v["vuln_id"] for v in rec["vulns"]}
            ids |= {v["vuln_id"] for v in findings.exposure_findings(rec["ports"])}
        outs = [open(os.path.join(FIX, n)).read() for n in ("s_client_weak.txt", "x509_weak.txt")]
        with mock.patch.object(enrich, "_run", side_effect=lambda *a, **k: outs.pop(0)), \
                mock.patch("shutil.which", return_value="/usr/bin/openssl"):
            t = enrich.tlsx_probe("127.0.0.1", 18443)
        with mock.patch.object(enrich.sources, "tool_exe", return_value="/usr/bin/sslscan"), \
                mock.patch.object(enrich, "_run", return_value=open(os.path.join(FIX, "sslscan_weak.xml")).read()):
            ss = enrich.sslscan_probe("127.0.0.1", 18443)
        v, _ = enrich.tls_findings(18443, t, ss, verify_name="www.example.com")
        ids |= {x["vuln_id"] for x in v}
        return ids

    def test_emitted_ids_are_canonical(self):
        ids = self.emitted()
        self.assertIn("tls-self-signed", ids)
        self.assertIn("redis-unauthenticated", ids)
        for vid in ids:
            self.assertEqual(scanner._norm_vuln_id(vid), vid, f"{vid} is emitted under an alias")

    def test_alias_targets_are_canonical_house_ids(self):
        house = set(enrich.META) | {r[0] for r in findings.EXPOSURE_RULES} | {"smbv1-enabled", "smb-signing-not-required",
                                                                               "nse-ssl-dh-params"}
        house |= {"ssh-weak-mac-algo", "ssh-weakkey-exchange-algo", "ssh-weak-algo-supported"}   # nuclei-era ids kept
        for alias, target in scanner.VULN_ALIASES.items():
            self.assertNotIn(target.lower(), scanner.VULN_ALIASES, f"{alias} -> {target} is itself an alias")
            if not re.match(r"CVE-\d{4}-\d+$", target):
                self.assertIn(target, house, f"{alias} -> {target}: no engine emits {target}")

    def test_testssl_rows_land_on_house_ids(self):
        rows = [{"id": "TLS1", "severity": "LOW", "finding": "offered (deprecated)"},
                {"id": "cert_expirationStatus", "severity": "MEDIUM", "finding": "expires < 60 days (21)"},
                {"id": "cert_trust", "severity": "HIGH", "finding": "certificate does not match supplied URI"},
                {"id": "LOGJAM-common_primes", "severity": "LOW", "finding": "RFC2409/Oakley Group 2 (1024 bits)"}]
        got = {scanner._norm_vuln_id(x["vuln_id"]) for x in enrich.testssl_items(rows, "www.example.com", 443)}
        self.assertEqual(got, {"ssl-proto-tls10", "tls-cert-expiring", "tls-hostname-mismatch", "nse-ssl-dh-params"})

    def test_nessus_plugins_without_cve_meet_our_ids(self):
        self.assertEqual(scanner._norm_vuln_id("nessus-57582"), "tls-self-signed")
        self.assertEqual(scanner._norm_vuln_id("nessus-104743"), "ssl-proto-tls10")


class FoldTests(unittest.TestCase):
    IP = "192.0.2.30"

    def setUp(self):
        _fresh()
        self.s = db.get_settings()
        self.n = mock.patch.object(scanner.notify, "dispatch", return_value={})
        self.n.start()

    def tearDown(self):
        self.n.stop()

    def apply(self, sid, ports, vulns, first=False, partial=False):
        rec = {"ports": [dict(p) for p in ports], "vulns": [dict(v) for v in vulns], "web": [], "hostname": ""}
        scanner._apply_host(sid, self.IP, rec, self.s, first, partial=partial, target_id=1)

    def rows(self, vid):
        return db.rows("SELECT * FROM vulns WHERE vuln_id=? ORDER BY port", (vid,))

    def test_same_certificate_on_two_ports_is_one_finding(self):
        self.apply(1, [tls_port(443), tls_port(8443)], [expired(443), expired(8443, "sslscan")])
        rows = self.rows("tls-expired-cert")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["port"], 443)
        self.assertEqual(json.loads(rows[0]["info"])["locations"], [443, 8443])
        self.assertEqual(set(rows[0]["source"].split("+")), {"openssl", "sslscan"})
        self.assertEqual(db.one("SELECT COUNT(*) n FROM changes WHERE kind='new_vuln'")["n"], 1)
        # the next scan keeps the same row and fixes nothing
        self.apply(2, [tls_port(443), tls_port(8443)], [expired(443), expired(8443)])
        self.apply(3, [tls_port(443), tls_port(8443)], [expired(443), expired(8443)])
        self.assertEqual(len(self.rows("tls-expired-cert")), 1)
        self.assertEqual(db.one("SELECT COUNT(*) n FROM changes WHERE kind='vuln_fixed'")["n"], 0)

    def test_different_certificates_stay_apart(self):
        other = {**CERT, "subject": "mail.example.com", "sans": ["mail.example.com"]}
        self.apply(1, [tls_port(443), tls_port(993, other)], [expired(443), expired(993)])
        self.assertEqual([r["port"] for r in self.rows("tls-expired-cert")], [443, 993])

    def test_per_port_rows_from_an_earlier_apply_join_the_kept_row(self):
        thin = {"subject": "", "issuer": ""}
        self.apply(1, [tls_port(443, thin), tls_port(8443, thin)], [expired(443), expired(8443)], partial=True)
        self.assertEqual(len(self.rows("tls-expired-cert")), 2)
        self.apply(1, [tls_port(443), tls_port(8443)], [expired(443), expired(8443)])
        self.assertEqual(len(self.rows("tls-expired-cert")), 1)

    def test_startup_merge_folds_stored_certificate_copies(self):
        c = db.get_conn()
        for port in (443, 8443):
            c.execute("INSERT INTO ports(ip, port, proto, state, tls) VALUES (?,?, 'tcp', 'open', ?)", (self.IP, port, json.dumps(CERT)))
            c.execute("INSERT INTO vulns(ip, port, vuln_id, source, status, severity, first_seen, last_seen) "
                      "VALUES (?,?,?,?, 'open', 'high', ?, ?)", (self.IP, port, "tls-expired-cert", "openssl", db.iso(), db.iso()))
        c.commit()
        self.assertGreaterEqual(scanner.merge_duplicate_findings(), 1)
        rows = self.rows("tls-expired-cert")
        self.assertEqual(len(rows), 1)
        self.assertEqual(json.loads(rows[0]["info"])["locations"], [443, 8443])

    def test_exposure_folds_into_the_proven_issue(self):
        redis = {"port": 6379, "proto": "tcp", "service": "redis", "product": "Redis key-value store", "version": "5.0.7", "source": "nmap"}
        # first scan: only the exposure (no script output yet), then the probe proves the missing authentication
        self.apply(1, [redis], [])
        self.assertEqual(len(self.rows("exposed-database-nosql")), 1)
        unauth = findings.nse_exposure("redis-info", "Version: 5.0.7\nOperating System: Linux", 6379)
        self.apply(2, [redis], [unauth])
        self.assertEqual(self.rows("exposed-database-nosql"), [])
        row = self.rows("redis-unauthenticated")[0]
        self.assertEqual(set(row["source"].split("+")), {"nmap", "nmap-nse"})
        self.apply(3, [redis], [unauth])
        self.assertEqual(self.rows("exposed-database-nosql"), [])
        self.assertEqual(db.one("SELECT COUNT(*) n FROM changes WHERE kind='vuln_fixed'")["n"], 0)

    def test_exposure_findings_skip_what_a_probe_proved(self):
        ports = [{"port": 21, "service": "ftp", "product": "vsftpd", "state": "open"}]
        self.assertEqual([v["vuln_id"] for v in findings.exposure_findings(ports)], ["exposed-ftp"])
        self.assertEqual(findings.exposure_findings(ports, {("ftp-anonymous-login", 21)}), [])
        snmp = [{"port": 161, "service": "snmp", "extrainfo": "SNMPv1 server; public", "state": "open"}]
        self.assertEqual([v["vuln_id"] for v in findings.exposure_findings(snmp)], ["snmp-public-community"])


if __name__ == "__main__":
    unittest.main()

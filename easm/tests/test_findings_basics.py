"""Finding logic on recorded tool output: TLS basics (openssl / sslscan), web basics (curl), service exposure (nmap),
risk scoring and cross-tool de-duplication. Recorded against a local python TLS server with a 1024-bit SHA-1 self-signed
certificate that offers TLS 1.0 / 1.1 and only static-RSA suites (tests/fixtures/findings)."""
import os
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

from easm import enrich, findings, scanner

FIX = os.path.join(os.path.dirname(__file__), "fixtures", "findings")


def _fix(name):
    with open(os.path.join(FIX, name)) as fh:
        return fh.read()


def _ids(vulns):
    return {v["vuln_id"]: v for v in vulns}


class TlsParseTests(unittest.TestCase):
    def test_openssl_reads_key_and_signature(self):
        outs = [_fix("s_client_weak.txt"), _fix("x509_weak.txt")]
        with mock.patch.object(enrich, "_run", side_effect=lambda *a, **k: outs.pop(0)), \
             mock.patch("shutil.which", return_value="/usr/bin/openssl"):
            t = enrich.tlsx_probe("127.0.0.1", 18443)
        self.assertEqual(t["key_type"], "RSA")
        self.assertEqual(t["key_bits"], 1024)
        self.assertEqual(t["sig_algo"], "sha1WithRSAEncryption")
        self.assertTrue(t["self_signed"])
        self.assertEqual(t["tls_version"], "tls12")
        self.assertEqual(t["cipher"], "AES128-SHA")

    def test_sslscan_reads_ciphers_key_and_protocols(self):
        with mock.patch.object(enrich.sources, "tool_exe", return_value="/usr/bin/sslscan"), \
             mock.patch.object(enrich, "_run", return_value=_fix("sslscan_weak.xml")):
            ss = enrich.sslscan_probe("127.0.0.1", 18443)
        self.assertTrue(ss["protocols"]["tls 1.0"])
        self.assertFalse(ss["protocols"]["tls 1.3"])
        self.assertEqual(ss["key_bits"], 1024)
        self.assertIn("AES128-SHA", ss["ciphers"])


class TlsFindingTests(unittest.TestCase):
    NOW = datetime(2026, 12, 24, tzinfo=timezone.utc)

    def _t(self, **kw):
        t = {"not_after": "2027-06-01T00:00:00Z", "expired": False, "self_signed": False, "subject_cn": "www.example.com",
             "subject_an": ["www.example.com", "*.api.example.com"], "tls_version": "tls12",
             "cipher": "ECDHE-RSA-AES128-GCM-SHA256", "sig_algo": "sha256WithRSAEncryption", "key_type": "RSA", "key_bits": 2048}
        t.update(kw)
        return t

    def test_a_good_certificate_has_no_findings(self):
        v, f = enrich.tls_findings(443, self._t(), None, verify_name="www.example.com", now=self.NOW)
        self.assertEqual(v, [])
        self.assertFalse(f["expired"])

    def test_recorded_weak_server_with_sslscan(self):
        with mock.patch.object(enrich.sources, "tool_exe", return_value="/usr/bin/sslscan"), \
             mock.patch.object(enrich, "_run", return_value=_fix("sslscan_weak.xml")):
            ss = enrich.sslscan_probe("127.0.0.1", 18443)
        t = self._t(self_signed=True, sig_algo="sha1WithRSAEncryption", key_bits=1024, cipher="AES128-SHA",
                    subject_cn="weak.example.test", subject_an=[])
        v = _ids(enrich.tls_findings(18443, t, ss, verify_name="www.example.com", now=self.NOW)[0])
        self.assertEqual(v["tls-self-signed"]["severity"], "medium")
        self.assertEqual(v["tls-weak-key"]["severity"], "medium")
        self.assertEqual(v["ssl-proto-tls10"]["info"]["protocols"], ["TLS 1.0", "TLS 1.1"])
        self.assertIn("tls-no-forward-secrecy", v)
        self.assertIn("tls-hostname-mismatch", v)
        self.assertNotIn("tls-weak-signature", v)   # self-signed: the SHA-1 signature adds nothing
        self.assertNotIn("ssl-weak-cipher", v)

    def test_expiry_bands(self):
        exp = enrich.tls_findings(443, self._t(not_after="2026-12-01T00:00:00Z"), None, now=self.NOW)[0]
        self.assertEqual([x["vuln_id"] for x in exp], ["tls-expired-cert"])
        soon = _ids(enrich.tls_findings(443, self._t(not_after="2026-12-29T00:00:00Z"), None, now=self.NOW)[0])
        self.assertEqual(soon["tls-cert-expiring"]["severity"], "medium")
        later = _ids(enrich.tls_findings(443, self._t(not_after="2027-01-15T00:00:00Z"), None, now=self.NOW)[0])
        self.assertEqual(later["tls-cert-expiring"]["severity"], "low")
        far = enrich.tls_findings(443, self._t(not_after="2027-01-15T00:00:00Z"), None, warn_days=14, now=self.NOW)[0]
        self.assertEqual(far, [])

    def test_weak_signature_and_short_keys(self):
        v = _ids(enrich.tls_findings(443, self._t(sig_algo="sha1WithRSAEncryption"), None, now=self.NOW)[0])
        self.assertEqual(v["tls-weak-signature"]["severity"], "medium")
        v = _ids(enrich.tls_findings(443, self._t(sig_algo="md5WithRSAEncryption"), None, now=self.NOW)[0])
        self.assertEqual(v["tls-weak-signature"]["severity"], "high")
        v = _ids(enrich.tls_findings(443, self._t(key_bits=512), None, now=self.NOW)[0])
        self.assertEqual(v["tls-weak-key"]["severity"], "high")
        self.assertGreaterEqual(v["tls-weak-key"]["cvss"], 7)
        self.assertEqual(enrich.tls_findings(443, self._t(key_type="EC", key_bits=256), None, now=self.NOW)[0], [])

    def test_hostname_matching(self):
        m = enrich._cert_name_matches
        self.assertTrue(m("www.example.com", ["www.example.com"]))
        self.assertTrue(m("v1.api.example.com", ["*.api.example.com"]))
        self.assertFalse(m("a.v1.api.example.com", ["*.api.example.com"]))   # a wildcard covers one label
        self.assertFalse(m("api.example.com", ["*.api.example.com"]))
        self.assertTrue(m("example.com", [], cn="example.com"))
        self.assertFalse(m("example.com", ["www.example.com"], cn="example.com"))   # SANs present: CN ignored
        self.assertTrue(m("192.0.2.1", [], ip_sans=["192.0.2.1"]))

    def test_cipher_classes(self):
        for weak, sev in ((["NULL-SHA (TLSv1.2)"], "high"), (["EXP-RC4-MD5 (SSLv3)"], "high"), (["ADH-AES128-SHA (TLSv1.2)"], "high"),
                          (["RC4-SHA (TLSv1.2)"], "medium"), (["DES-CBC3-SHA (TLSv1.2)"], "medium"), (["IDEA-CBC-SHA (TLSv1)"], "low")):
            v = _ids(enrich.tls_findings(443, self._t(), {"weak": weak, "protocols": {"tls 1.2": True}}, now=self.NOW)[0])
            self.assertEqual(v["ssl-weak-cipher"]["severity"], sev, weak)

    def test_forward_secrecy(self):
        ss = {"protocols": {"tls 1.2": True, "tls 1.3": False}, "ciphers": ["AES256-GCM-SHA384", "ECDHE-RSA-AES128-GCM-SHA256"]}
        self.assertNotIn("tls-no-forward-secrecy", _ids(enrich.tls_findings(443, self._t(), ss, now=self.NOW)[0]))
        ss["ciphers"] = ["AES256-GCM-SHA384", "ECDH-RSA-AES128-SHA"]   # static ECDH is not forward secret
        self.assertIn("tls-no-forward-secrecy", _ids(enrich.tls_findings(443, self._t(), ss, now=self.NOW)[0]))
        ss["protocols"]["tls 1.3"] = True
        self.assertNotIn("tls-no-forward-secrecy", _ids(enrich.tls_findings(443, self._t(), ss, now=self.NOW)[0]))

    def test_legacy_handshakes_without_sslscan(self):
        v = _ids(enrich.tls_findings(443, self._t(), None, {"tls10": True, "tls11": False, "weak_cipher": "DES-CBC3-SHA"},
                                     now=self.NOW)[0])
        self.assertEqual(v["ssl-proto-tls10"]["info"]["protocols"], ["TLS 1.0"])
        self.assertEqual(v["ssl-weak-cipher"]["severity"], "medium")
        self.assertEqual(v["ssl-proto-tls10"]["source"], "openssl")

    def test_legacy_probe_reads_openssl(self):
        ok = "New, TLSv1, Cipher is AES128-SHA\n"
        no = "New, (NONE), Cipher is (NONE)\n    Protocol  : TLSv1\n"
        outs = [ok, no, no]
        with mock.patch.object(enrich, "_which_openssl", return_value="/usr/bin/openssl"), \
             mock.patch.object(enrich, "_run", side_effect=lambda *a, **k: outs.pop(0)) as run:
            r = enrich.legacy_tls_probe("192.0.2.1", 443)
        self.assertEqual(r, {"tls10": True, "tls11": False, "weak_cipher": ""})
        self.assertIn("-tls1", run.call_args_list[0][0][0])

    def test_tls_probe_runs_legacy_only_without_sslscan(self):
        t = self._t()
        with mock.patch.object(enrich, "tlsx_probe", return_value=t), \
             mock.patch.object(enrich, "sslscan_probe", return_value=None) as ss, \
             mock.patch.object(enrich, "legacy_tls_probe", return_value={"tls10": True}) as lg:
            tls, v = enrich.tls_probe("192.0.2.1", 443, use_sslscan=False, legacy_probe=True)
        ss.assert_not_called()
        lg.assert_called_once()
        self.assertIn("TLS 1.0", tls["protocols"])
        self.assertIn("TLS 1.2", tls["protocols"])
        self.assertEqual(tls["grade"], "B")
        self.assertIn("ssl-proto-tls10", _ids(v))


class WebFindingTests(unittest.TestCase):
    def test_landing_page_checks(self):
        h = {"server": "Apache/2.4.29 (Ubuntu)", "x-powered-by": "PHP/7.2.24",
             "set-cookie": "PHPSESSID=abc; path=/\ntheme=dark; path=/",
             "access-control-allow-origin": "*", "access-control-allow-credentials": "true"}
        body = b"<html><title>Index of /backup</title><h1>Index of /backup</h1></html>"
        v = _ids(enrich.web_findings(80, "http", 200, h, body, "Index of /backup", "http://192.0.2.1:80/"))
        self.assertIn("PHP/7.2.24", v["http-server-version"]["name"])
        self.assertEqual(v["http-directory-listing"]["severity"], "medium")
        self.assertEqual(v["http-cookie-flags"]["info"]["cookies"], ["PHPSESSID: no HttpOnly"])   # theme is no session
        self.assertIn("http-cors-misconfig", v)

    def test_quiet_page_has_no_findings(self):
        h = {"server": "nginx", "set-cookie": "sid=1; Secure; HttpOnly; SameSite=Lax"}
        self.assertEqual(enrich.web_findings(443, "https", 200, h, b"<title>Shop</title>", "Shop", "https://x/"), [])

    def test_default_pages_admin_panels_and_cleartext_logins(self):
        v = _ids(enrich.web_findings(80, "http", 200, {}, b"<title>Welcome to nginx!</title>", "Welcome to nginx!"))
        self.assertEqual(v["http-default-page"]["name"], "nginx default page")
        v = _ids(enrich.web_findings(8080, "http", 200, {}, b'<form><input type="password" name="p"></form>',
                                     "Dashboard [Jenkins]", "http://192.0.2.1:8080/login"))
        self.assertEqual(v["http-admin-interface"]["severity"], "medium")
        self.assertIn("Jenkins", v["http-admin-interface"]["name"])
        self.assertIn("http-cleartext-password", v)
        self.assertEqual(enrich.web_findings(443, "https", 200, {}, b"<title>Huawei - Building a Fully Connected World</title>",
                                             "Huawei - Building a Fully Connected World", "https://x/"), [])
        v = _ids(enrich.web_findings(443, "https", 200, {}, b"<form><input type=password></form>", "Huawei", "https://x/"))
        self.assertEqual(v["http-admin-interface"]["severity"], "medium")
        self.assertEqual(enrich.web_findings(443, "https", 200, {}, b"<input type=password>", "GlobalProtect Portal", "https://x/"), [])
        v = _ids(enrich.web_findings(443, "https", 200, {}, b"<input type=password>", "Router Login", "https://x/"))
        self.assertEqual(v["http-admin-interface"]["severity"], "medium")
        v = _ids(enrich.web_findings(443, "https", 200, {}, b'<input type=password>', "Admin Login", "https://x/"))
        self.assertEqual(v["http-admin-interface"]["severity"], "low")
        self.assertNotIn("http-cleartext-password", v)

    def test_unauthenticated_services_on_http(self):
        es = b'{"name":"n1","cluster_name":"prod","version":{"number":"7.10.2"},"tagline" : "You Know, for Search"}'
        v = _ids(enrich.web_findings(9200, "http", 200, {}, es, ""))
        self.assertEqual(v["elasticsearch-unauthenticated"]["info"]["cluster"], "prod")
        v = _ids(enrich.web_findings(2375, "http", 404, {"server": "Docker/24.0.7 (linux)", "api-version": "1.43"},
                                     b'{"message":"page not found"}', ""))
        self.assertEqual(v["docker-api-unauthenticated"]["severity"], "critical")

    def test_exposure_paths_need_proof_in_the_content(self):
        answers = {"/.git/HEAD": (200, {}, b"ref: refs/heads/main\n", ""),
                   "/.env": (200, {}, b"<html>soft 404 page</html>", ""),       # 200 for everything: no finding
                   "/.DS_Store": (404, {}, b"", ""),
                   "/server-status": (200, {}, b"<h1>Apache Server Status for x</h1>", ""),
                   "/phpinfo.php": (200, {}, b"<title>Home</title>", "")}
        calls = []

        def fake(url, timeout=None, follow=True, max_bytes=0):
            calls.append((url, follow))
            return answers[url.split(":8080", 1)[1]]
        with mock.patch.object(enrich, "_curl_one", side_effect=fake):
            v = _ids(enrich.exposure_findings("http://192.0.2.1:8080", 8080, enrich.exposure_paths({})))
        self.assertEqual(set(v), {"http-git-exposed", "http-server-status-exposed"})
        self.assertTrue(all(not follow for _u, follow in calls))   # never follows a redirect
        self.assertEqual(len(calls), 5)

    def test_env_with_secrets_is_critical(self):
        self.assertEqual(enrich._env_check(b"APP_ENV=prod\nDB_PASSWORD=x\n")["severity"], "critical")
        self.assertEqual(enrich._env_check(b"APP_ENV=prod\nDEBUG=0\n")["severity"], "high")
        self.assertIsNone(enrich._env_check(b"<html>APP=1\nB=2</html>"))

    def test_exposure_paths_setting(self):
        self.assertEqual(enrich.exposure_paths({"web_exposure_checks": "0"}), [])
        self.assertEqual(enrich.exposure_paths({"web_exposure_paths": "/.env, /etc/passwd"}), ["/.env"])

    def test_probe_flags_http_without_redirect_when_https_answers(self):
        def fake(url, timeout=None, follow=True, max_bytes=0):
            if url.endswith(("/.git/HEAD", "/.env", "/.DS_Store", "/server-status", "/phpinfo.php")):
                return (404, {}, b"", url)
            return (200, {"strict-transport-security": "max-age=1", "content-security-policy": "x", "x-frame-options": "DENY"},
                    b"<title>t</title>", url)
        with mock.patch.object(enrich, "_curl_one", side_effect=fake):
            web, v = enrich.httpx_probe("192.0.2.1", [(80, "http"), (443, "https")], s={"whatweb_tech": "0"})
        self.assertEqual([(x["vuln_id"], x["port"]) for x in v], [("http-no-https-redirect", 80)])


class NmapExposureTests(unittest.TestCase):
    def test_recorded_nmap_run(self):
        """nmap 7.94 with the exposure scripts against local fake redis / memcached / vnc / ftp services."""
        rec = scanner._parse_nmap(_fix("nmap_exposure.xml"))["127.0.0.1"]
        got = {(v["port"], v["vuln_id"]): v for v in rec["vulns"]}
        self.assertEqual(got[(6379, "redis-unauthenticated")]["severity"], "critical")
        self.assertEqual(got[(11211, "memcached-unauthenticated")]["severity"], "high")
        self.assertEqual(got[(5900, "vnc-no-auth")]["severity"], "critical")
        self.assertEqual(got[(21, "ftp-anonymous-login")]["severity"], "medium")
        exp = {(v["port"], v["vuln_id"]) for v in findings.exposure_findings(rec["ports"])}
        self.assertTrue({(6379, "exposed-database-nosql"), (11211, "exposed-database-nosql"), (5900, "exposed-vnc"),
                         (21, "exposed-ftp")} <= exp)
        self.assertFalse(any(p in (18080, 18443, 18444) for p, _ in exp))   # plain web services are not "exposures"

    def test_auth_required_is_not_a_finding(self):
        self.assertIsNone(findings.nse_exposure("redis-info", "ERROR: Authentication required", 6379))
        self.assertIsNone(findings.nse_exposure("mongodb-databases",
                                                "errmsg = command listDatabases requires authentication\n  code = 13", 27017))
        self.assertIsNone(findings.nse_exposure("vnc-info", "Protocol version: 3.8\n  Security types: \n    VNC Authentication (2)", 5900))
        self.assertIsNone(findings.nse_exposure("smb2-security-mode", "3:1:1: \n    Message signing enabled and required", 445))
        v = findings.nse_exposure("smb2-security-mode", "3:1:1: \n    Message signing enabled but not required", 445)
        self.assertEqual(v["vuln_id"], "smb-signing-not-required")
        v = findings.nse_exposure("ftp-anon", "Anonymous FTP login allowed (FTP code 230)\ndrwxrwxrwx 2 0 0 6 pub [NSE: writeable]", 21)
        self.assertEqual(v["severity"], "high")
        v = findings.nse_exposure("nfs-showmount", "\n  /srv/share *\n", 111)
        self.assertEqual(v["severity"], "high")
        self.assertIsNone(findings.nse_exposure("nfs-showmount", "", 111))

    def test_exposure_rules(self):
        ports = [{"port": 3389, "service": "ms-wbt-server", "product": "Microsoft Terminal Services"},
                 {"port": 445, "service": "microsoft-ds"}, {"port": 23, "service": "telnet"},
                 {"port": 2375, "service": "docker", "product": "Docker"}, {"port": 2376, "service": "docker"},
                 {"port": 3306, "service": "mysql", "product": "MySQL", "version": "8.0.36"},
                 {"port": 9200, "service": "http", "product": "Elasticsearch REST API"},
                 {"port": 502, "service": "modbus"}, {"port": 22, "service": "ssh"}, {"port": 443, "service": "https"},
                 {"port": 161, "proto": "udp", "service": "snmp", "extrainfo": "SNMPv1 server; net-snmp SNMPv3 server (public)"},
                 {"port": 3389, "service": "ms-wbt-server", "state": "claimed"}]
        got = {(v["port"], v["vuln_id"]): v for v in findings.exposure_findings(ports)}
        self.assertEqual(got[(3389, "exposed-rdp")]["severity"], "high")
        self.assertEqual(got[(2375, "exposed-docker-api")]["severity"], "critical")
        self.assertNotIn((2376, "exposed-docker-api"), got)
        self.assertEqual(got[(3306, "exposed-database")]["name"], "Database server exposed to the internet (MySQL 8.0.36)")
        self.assertIn((9200, "exposed-database-nosql"), got)
        self.assertEqual(got[(502, "exposed-ics")]["severity"], "critical")
        self.assertEqual(got[(161, "snmp-public-community")]["severity"], "high")
        self.assertFalse({k for k in got if k[0] in (22, 443)})
        self.assertEqual(len([k for k in got if k[0] == 3389]), 1)
        # already recorded: not added twice
        self.assertEqual(findings.exposure_findings([ports[2]], {("exposed-telnet", 23)}), [])


class RiskTests(unittest.TestCase):
    def test_finding_scores(self):
        fs = findings.finding_score
        self.assertEqual(fs({"severity": "high", "cvss": 7.5, "kev": 1}), 95)
        self.assertGreater(fs({"severity": "high", "cvss": 7.5, "epss": 0.7, "source": "nmap"}),
                           fs({"severity": "high", "cvss": 7.5, "epss": 0.01, "source": "nmap"}))
        self.assertLess(fs({"severity": "high", "cvss": 7.5, "source": "cve-match"}),
                        fs({"severity": "high", "cvss": 7.5, "source": "nmap-nse"}))
        self.assertEqual(fs({"severity": "info"}), 0)

    def test_host_risk(self):
        hr = findings.host_risk
        self.assertEqual(hr([15], []), 15)                          # a web server with nothing found
        self.assertEqual(hr([95], []), 95)                          # SMB on the internet is bad by itself
        one = hr([15], [{"severity": "critical", "cvss": 9.8, "source": "nmap-nse"}])
        two = hr([15], [{"severity": "critical", "cvss": 9.8, "source": "nmap-nse"}, {"severity": "high", "cvss": 8.1}])
        self.assertGreater(two, one)
        self.assertLess(hr([15], [{"severity": "low", "cvss": 3.1}] * 30), 40)   # many lows never reach "elevated"
        self.assertEqual(hr([100], [{"severity": "critical", "kev": 1}] * 5), 100)


class ApplyHostTests(unittest.TestCase):
    """Exposure findings and host risk through the real _apply_host on a throw-away database."""
    def setUp(self):
        import tempfile
        from easm import db
        self.db, self.tmp = db, tempfile.mkdtemp(prefix="easm-find-")
        self._orig = db.DB_PATH
        c = getattr(db._local, "conn", None)
        if c is not None:
            c.close()
            db._local.conn = None
        db.DB_PATH = os.path.join(self.tmp, "t.db")
        db._FERNET["checked"] = False
        db.init_db()
        self.s = db.get_settings()
        self._n = mock.patch.object(scanner.notify, "dispatch", return_value={})
        self._n.start()

    def tearDown(self):
        import shutil
        self._n.stop()
        c = getattr(self.db._local, "conn", None)
        if c is not None:
            c.close()
            self.db._local.conn = None
        self.db.DB_PATH = self._orig
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_exposure_only_for_confirmed_ports_and_risk_follows_findings(self):
        ip = "192.0.2.10"
        rec = {"ports": [{"port": 3389, "proto": "tcp", "service": "ms-wbt-server", "source": "masscan+nmap"},
                         {"port": 6379, "proto": "tcp", "service": "redis", "source": "internetdb"},
                         {"port": 80, "proto": "tcp", "service": "http", "source": "nmap"}],
               "vulns": [], "web": []}
        scanner._apply_host(1, ip, rec, self.s, True, target_id=1)
        ids = {(r["port"], r["vuln_id"]) for r in self.db.rows("SELECT port, vuln_id FROM vulns WHERE ip=?", (ip,))}
        self.assertIn((3389, "exposed-rdp"), ids)
        self.assertNotIn((6379, "exposed-database-nosql"), ids)   # only a third-party claim
        base = self.db.one("SELECT risk FROM hosts WHERE ip=?", (ip,))["risk"]
        rec["vulns"].append({"port": 80, "vuln_id": "CVE-2021-41773", "name": "Apache path traversal", "severity": "critical",
                             "cvss": 9.8, "source": "nmap-nse", "kev": 1, "epss": 0.97})
        scanner._apply_host(2, ip, rec, self.s, False, target_id=1)
        self.assertGreater(self.db.one("SELECT risk FROM hosts WHERE ip=?", (ip,))["risk"], base)
        self.assertGreaterEqual(self.db.one("SELECT risk FROM hosts WHERE ip=?", (ip,))["risk"], 95)

    def test_backfill_and_recompute(self):
        from easm import sources
        ip = "192.0.2.11"
        rec = {"ports": [{"port": 80, "proto": "tcp", "service": "http", "source": "nmap"}],
               "vulns": [{"port": 80, "vuln_id": "CVE-2021-41773", "name": "x", "severity": "high", "cvss": 7.5,
                          "source": "cve-match", "kev": 0, "epss": 0}], "web": []}
        scanner._apply_host(1, ip, rec, self.s, True, target_id=1)
        before = self.db.one("SELECT risk FROM hosts WHERE ip=?", (ip,))["risk"]
        with mock.patch.object(sources, "kev_epss", return_value={"CVE-2021-41773": {"kev": 1, "epss": 0.97}}):
            self.assertEqual(sources.backfill_kev_epss(self.s), 1)
        row = self.db.one("SELECT kev, epss FROM vulns WHERE ip=?", (ip,))
        self.assertEqual((row["kev"], row["epss"]), (1, 0.97))
        self.assertEqual(scanner.recompute_host_risks(), 1)
        self.assertGreater(self.db.one("SELECT risk FROM hosts WHERE ip=?", (ip,))["risk"], before)
        self.assertEqual(scanner.recompute_host_risks(), 0)


class KevEpssTests(unittest.TestCase):
    def test_version_matched_cves_get_kev_and_epss(self):
        from easm import cvematch
        port = {"port": 80, "proto": "tcp", "product": "Apache httpd", "version": "2.4.49",
                "cpe": ["cpe:/a:apache:http_server:2.4.49"]}
        data = {"by": "vulners", "cves": [["CVE-2021-41773", 7.5], ["CVE-2021-0001", 5.0]]}
        enr = {"CVE-2021-41773": {"kev": 1, "epss": 0.97}, "CVE-2021-0001": {"kev": 0, "epss": 0.02}}
        with mock.patch.object(cvematch, "_lookup", return_value=(data, None)), \
             mock.patch.object(cvematch.sources, "kev_epss", return_value=enr) as ke, \
             mock.patch.dict(os.environ, {"EASM_OFFLINE": "0"}):
            out = {f["vuln_id"]: f for f in cvematch.match_ports([port], {})}
        ke.assert_called_once()
        self.assertEqual((out["CVE-2021-41773"]["kev"], out["CVE-2021-41773"]["epss"]), (1, 0.97))
        self.assertEqual(out["CVE-2021-0001"]["epss"], 0.02)
        self.assertEqual(out["CVE-2021-0001"]["severity"], "medium")
        with mock.patch.object(cvematch, "_lookup", return_value=(data, None)), \
             mock.patch.object(cvematch.sources, "kev_epss") as ke, mock.patch.dict(os.environ, {"EASM_OFFLINE": "1"}):
            cvematch.match_ports([port], {})
        ke.assert_not_called()   # an offline console never reaches out

    def test_kev_raises_a_low_score_to_high(self):
        from easm import cvematch
        f = [{"vuln_id": "CVE-2020-1", "severity": "medium", "kev": 0, "epss": 0, "info": {}}]
        with mock.patch.object(cvematch.sources, "kev_epss", return_value={"CVE-2020-1": {"kev": 1, "epss": 0.5}}), \
             mock.patch.dict(os.environ, {"EASM_OFFLINE": "0"}):
            cvematch._kev_epss(f, {})
        self.assertEqual(f[0]["severity"], "high")

    def test_kev_epss_batches_and_caches(self):
        from easm import sources
        with mock.patch.object(sources, "_kev_feed", return_value={"CVE-2021-44228"}), \
             mock.patch.object(sources, "peek", side_effect=lambda ns, k: None), \
             mock.patch.object(sources, "cached_call") as cc, \
             mock.patch.object(sources, "_epss_batch", return_value={"CVE-2021-44228": 0.97}) as eb:
            got = sources.kev_epss(["cve-2021-44228", "CVE-2021-44228", "not-a-cve"], {})
        eb.assert_called_once_with(["CVE-2021-44228"])
        self.assertEqual(list(got), ["CVE-2021-44228"])
        self.assertEqual(got["CVE-2021-44228"]["kev"], 1)
        cc.assert_called_once()

    def test_kev_feed_failure_is_not_retried_per_host(self):
        from easm import sources
        saved = dict(sources._KEV_CACHE)
        try:
            sources._KEV_CACHE.update(at=0.0, data=None)
            sess = mock.Mock()
            sess.get.side_effect = OSError("blocked")
            with mock.patch.object(sources, "_session", return_value=sess):
                self.assertEqual(sources._kev_feed({}), set())
                self.assertEqual(sources._kev_feed({}), set())
            self.assertEqual(sess.get.call_count, 1)
        finally:
            sources._KEV_CACHE.update(at=saved["at"], data=saved["data"])


    def test_epss_failure_pauses_requests_and_unknown_cves_score_zero(self):
        from easm import sources
        saved = dict(sources._EPSS_DOWN)
        try:
            sources._EPSS_DOWN["until"] = 0.0
            with mock.patch("requests.get", side_effect=OSError("blocked")) as g:
                self.assertEqual(sources._epss_batch(["CVE-2021-1"] * 1 + [f"CVE-2021-{i}" for i in range(2, 250)]), {})
                self.assertEqual(sources._epss_batch(["CVE-2021-1"]), {})
            self.assertEqual(g.call_count, 1, "one failed request, not one per chunk and per host")
            sources._EPSS_DOWN["until"] = 0.0
            ok = mock.Mock(status_code=200, json=lambda: {"data": [{"cve": "CVE-2021-1", "epss": "0.5"}]})
            with mock.patch("requests.get", return_value=ok):
                self.assertEqual(sources._epss_batch(["CVE-2021-1", "CVE-2021-2"]), {"CVE-2021-1": 0.5, "CVE-2021-2": 0.0})
        finally:
            sources._EPSS_DOWN.update(saved)

class DedupTests(unittest.TestCase):
    def test_same_weakness_from_three_tls_engines_is_one_finding(self):
        dst = {"ports": [], "vulns": [], "web": []}
        scanner._merge_rec(dst, {"ports": [], "vulns": [
            {"port": 443, "vuln_id": "ssl-proto-tls10", "severity": "medium", "cvss": 5.0, "source": "sslscan"},
            {"port": 443, "vuln_id": "testssl-tls1", "severity": "low", "cvss": 0, "source": "testssl"},
            {"port": 443, "vuln_id": "testssl-tls1-1", "severity": "low", "cvss": 0, "source": "testssl"},
            {"port": 443, "vuln_id": "testssl-poodle-ssl", "severity": "high", "cvss": 0, "source": "testssl"},
            {"port": 443, "vuln_id": "CVE-2014-3566", "severity": "medium", "cvss": 4.3, "source": "nmap-nse"}]})
        got = {v["vuln_id"]: v for v in dst["vulns"]}
        self.assertEqual(set(got), {"ssl-proto-tls10", "CVE-2014-3566"})
        self.assertEqual(got["ssl-proto-tls10"]["severity"], "medium")          # the worse grade is kept
        self.assertEqual(set(got["ssl-proto-tls10"]["source"].split("+")), {"sslscan", "testssl"})
        self.assertEqual(got["CVE-2014-3566"]["severity"], "high")
        self.assertEqual(got["CVE-2014-3566"]["cvss"], 4.3)

    def test_web_header_findings_from_curl_nmap_and_zap(self):
        dst = {"ports": [], "vulns": [], "web": []}
        for rec in ({"vulns": [{"port": 80, "vuln_id": "http-cookie-flags", "severity": "low", "source": "curl"},
                               {"port": 80, "vuln_id": "http-server-version", "severity": "low", "source": "curl"}]},
                    {"vulns": [{"port": 80, "vuln_id": "http-cookie-flags", "severity": "low", "source": "nmap-nse"}]},
                    {"vulns": [{"port": 80, "vuln_id": "zap-10010", "severity": "low", "source": "zap"},
                               {"port": 80, "vuln_id": "zap-10036", "severity": "low", "source": "zap"},
                               {"port": 80, "vuln_id": "zap-90022", "severity": "medium", "source": "zap"}]}):
            scanner._merge_rec(dst, {"ports": [], **rec})
        ids = sorted(v["vuln_id"] for v in dst["vulns"])
        self.assertEqual(ids, ["http-cookie-flags", "http-server-version", "zap-90022"])
        cookie = next(v for v in dst["vulns"] if v["vuln_id"] == "http-cookie-flags")
        self.assertEqual(set(cookie["source"].split("+")), {"curl", "nmap-nse", "zap"})

    def test_vulners_and_cve_match_same_cve_on_same_port(self):
        dst = {"ports": [], "vulns": [], "web": []}
        scanner._merge_rec(dst, {"ports": [], "vulns": [
            {"port": 22, "vuln_id": "CVE-2023-38408", "severity": "critical", "cvss": 9.8, "source": "nmap-vulners", "kev": 0},
            {"port": 22, "vuln_id": "cve-2023-38408", "severity": "critical", "cvss": 9.8, "source": "cve-match", "kev": 0,
             "epss": 0.4}]})
        self.assertEqual(len(dst["vulns"]), 1)
        self.assertEqual(dst["vulns"][0]["epss"], 0.4)


if __name__ == "__main__":
    unittest.main()

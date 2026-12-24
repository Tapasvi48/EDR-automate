"""Finding logic on recorded tool output: TLS basics (openssl / sslscan), web basics (curl), service exposure (nmap),
risk scoring and cross-tool de-duplication. Recorded against a local python TLS server with a 1024-bit SHA-1 self-signed
certificate that offers TLS 1.0 / 1.1 and only static-RSA suites (tests/fixtures/findings)."""
import os
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

from easm import enrich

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


if __name__ == "__main__":
    unittest.main()

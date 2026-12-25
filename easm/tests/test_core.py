"""Core logic tests. Standard library only: run with
    python -m unittest discover -s easm/tests -t .
from the repository root (or inside the container with `python -m unittest easm.tests.test_core`)."""
import subprocess
import json
import unittest
from datetime import timedelta
from unittest import mock

from easm import db, enrich, evidence, scanner, sources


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


class EngineFailureAccountingTests(unittest.TestCase):
    """`_run` returns "" both for "looked and found nothing" and for "never answered". The scanner closes an old
    finding only on the first, so an engine that died has to be named — including when it dies inside the per-host
    thread pool, where a plain module global would land the failure on whichever host owns that worker."""

    IP = "45.33.32.156"

    def _rec(self):
        return {"ports": [{"port": 80, "proto": "tcp", "service": "http", "product": "", "version": ""}]}

    def test_a_timeout_names_the_engine_that_died(self):
        sink = set()
        enrich._engine_sink.set(sink)
        with mock.patch.object(enrich.procutil, "run_bounded", side_effect=subprocess.TimeoutExpired(cmd="x", timeout=1)):
            self.assertEqual(enrich._run(["/opt/sslscan/sslscan", "--xml=-", f"{self.IP}:443"]), "")
        enrich._engine_sink.set(None)
        self.assertEqual(sink, {"sslscan"})

    def test_an_unparsable_binary_names_no_engine(self):
        sink = set()
        enrich._engine_sink.set(sink)
        with mock.patch.object(enrich.procutil, "run_bounded", side_effect=OSError("no such file")):
            self.assertEqual(enrich._run(["/usr/bin/some-helper", "http://x"]), "")
        enrich._engine_sink.set(None)
        self.assertEqual(sink, set())

    def test_an_installed_binary_maps_to_its_engine_token(self):
        self.assertEqual(enrich._engine_token("/usr/local/bin/testssl.sh"), "testssl")
        self.assertEqual(enrich._engine_token("/opt/nikto/program/nikto.pl"), "nikto")
        self.assertIsNone(enrich._engine_token("/usr/bin/some-helper"))

    def test_a_pooled_probe_that_times_out_is_recorded_for_its_host(self):
        def timeout_nikto(ip, port, scheme):
            enrich._run(["/opt/nikto/program/nikto.pl", "-h", f"{scheme}://{ip}:{port}"])
            return []
        with mock.patch.object(enrich, "httpx_probe", return_value=([{"port": 80, "scheme": "http", "status": 200}], [])), \
             mock.patch.object(enrich, "nikto_probe", side_effect=timeout_nikto), \
             mock.patch.object(enrich.sources, "tool_exe", return_value=None), \
             mock.patch.object(enrich.procutil, "run_bounded", side_effect=subprocess.TimeoutExpired(cmd="x", timeout=1)):
            out = enrich.enrich_host(self.IP, self._rec(), {"nikto_enabled": "1"}, "", allow_shot=False)
        self.assertEqual(out["failed"], {"nikto"})

    def test_a_pooled_probe_that_crashes_names_every_engine_of_its_job(self):
        with mock.patch.object(enrich, "httpx_probe", return_value=([{"port": 80, "scheme": "http", "status": 200}], [])), \
             mock.patch.object(enrich, "nikto_probe", side_effect=RuntimeError("boom")), \
             mock.patch.object(enrich.sources, "tool_exe", return_value=None):
            out = enrich.enrich_host(self.IP, self._rec(), {"nikto_enabled": "1"}, "", allow_shot=False)
        self.assertEqual(out["failed"], {"nikto"})
        with mock.patch.object(enrich, "tls_probe", side_effect=RuntimeError("boom")):
            rec = {"ports": [{"port": 443, "proto": "tcp", "service": "https", "product": "", "version": ""}]}
            out = enrich.enrich_host(self.IP, rec, {"tlsx_enabled": "1", "nikto_enabled": "0", "httpx_enabled": "0"}, "", allow_shot=False)
        self.assertEqual(out["failed"], {"openssl", "tlsx", "sslscan", "testssl"})

    def test_a_host_with_answering_engines_reports_no_failure(self):
        with mock.patch.object(enrich, "httpx_probe", return_value=([{"port": 80, "scheme": "http", "status": 200}], [])), \
             mock.patch.object(enrich, "nikto_probe", return_value=[]), \
             mock.patch.object(enrich.sources, "tool_exe", return_value=None):
            out = enrich.enrich_host(self.IP, self._rec(), {}, "", allow_shot=False)
        self.assertEqual(out["failed"], set())


class NiktoProbeTests(unittest.TestCase):
    STDOUT = ("- Nikto v2.6.1\n+ Target IP:          10.0.0.5\n+ Server: No banner retrieved\n"
              "+ [000287] /: Retrieved x-powered-by header: PHP/7.4.3.\n"
              "+ [013587] /: Suggested security header missing: referrer-policy. See: https://developer.mozilla.org/x\n"
              "+ [006609] /.git/HEAD: Git HEAD file found. Full repo details may be present.\n")

    def setUp(self):
        self.sink, self.notes = set(), []
        self.t1, self.t2 = enrich._engine_sink.set(self.sink), enrich._note_sink.set(self.notes)

    def tearDown(self):
        enrich._engine_sink.reset(self.t1)
        enrich._note_sink.reset(self.t2)

    def _probe(self, fake_run, scheme="http", maxtime=40):
        with mock.patch.object(enrich.sources, "tool_exe", return_value="/usr/local/bin/nikto"), \
             mock.patch.object(enrich, "_run", side_effect=fake_run):
            return enrich.nikto_probe("10.0.0.5", 8443 if scheme == "https" else 80, scheme, maxtime=maxtime)

    def test_the_command_is_bounded_and_names_the_scheme(self):
        cmd = enrich.nikto_command("nikto", "10.0.0.5", 8443, "https", 40, "/tmp/r.json")
        self.assertEqual(cmd[1:4], ["-h", "https://10.0.0.5:8443", "-ssl"])
        for a, b in (("-maxtime", "40s"), ("-timeout", "5"), ("-Tuning", "123bde"), ("-ask", "no"), ("-o", "/tmp/r.json")):
            self.assertEqual(cmd[cmd.index(a) + 1], b)
        for flag in ("-nointeractive", "-nocheck", "-nolookup"):
            self.assertIn(flag, cmd)
        self.assertNotIn("-port", cmd)   # nikto refuses -port beside a full URI
        self.assertIn("-nossl", enrich.nikto_command("nikto", "10.0.0.5", 80, "http", 40, "/tmp/r.json"))
        self.assertEqual(enrich.nikto_command("nikto", "2001:db8::5", 80, "http", 40, "x")[2], "http://[2001:db8::5]:80")

    def test_a_run_that_was_ended_keeps_what_it_printed(self):
        def ended(cmd, timeout=None, engine=None, partial=False, **kw):
            self.assertTrue(partial)
            self.assertEqual(timeout, 40 + 25)
            enrich._engine_sink.get().add("nikto")   # what _run records on a timeout
            return self.STDOUT
        rows = self._probe(ended)
        self.assertEqual(len(rows), 2)   # the missing-header note is dropped as before
        self.assertTrue(all(r["vuln_id"].startswith(("nikto-000287-", "nikto-006609-")) for r in rows))
        self.assertEqual(self.sink, {"nikto"})
        self.assertIn("2 item(s) kept from its output", self.notes[0]["text"])

    def test_stdout_and_json_give_the_same_ids(self):
        msgs = [v for h in enrich.nikto_stdout_items(self.STDOUT) for v in h["vulnerabilities"]]
        self.assertEqual(msgs[1], {"id": "013587", "url": "/", "msg": "Suggested security header missing: referrer-policy.",
                                   "references": "https://developer.mozilla.org/x"})
        js = [{"vulnerabilities": [{"id": "000287", "url": "/", "msg": "Retrieved x-powered-by header: PHP/7.4.3."}]}]

        def finished(cmd, timeout=None, engine=None, partial=False, **kw):
            with open(cmd[cmd.index("-o") + 1], "w") as fh:
                json.dump(js, fh)
            return "+ [000287] /: Retrieved x-powered-by header: PHP/7.4.3.\n"
        from_json = self._probe(finished)
        self.assertEqual(self.notes, [])
        self.assertEqual(self.sink, set())
        from_stdout = self._probe(lambda cmd, **kw: self.STDOUT)   # no report written: read from stdout
        self.assertEqual(from_json[0]["vuln_id"], from_stdout[0]["vuln_id"])

    def test_a_port_nikto_could_not_connect_to_proves_nothing(self):
        def failed(cmd, timeout=None, engine=None, partial=False, **kw):
            with open(cmd[cmd.index("-o") + 1], "w") as fh:
                json.dump([{"vulnerabilities": [{"id": "FAIL", "msg": "Unable to connect to 10.0.0.5:80."}]}], fh)
            return "+ [FAIL] Unable to connect to 10.0.0.5:80.\n"
        self.assertEqual(self._probe(failed), [])
        self.assertEqual(self.sink, {"nikto"})
        self.assertIn("could not connect", self.notes[0]["text"])

    def test_a_run_that_used_its_maxtime_says_so(self):
        def capped(cmd, timeout=None, engine=None, partial=False, **kw):
            with open(cmd[cmd.index("-o") + 1], "w") as fh:
                json.dump([{"vulnerabilities": [{"id": "000287", "msg": "Retrieved x-powered-by header: PHP/7.4.3."}]}], fh)
            return "+ [000287] /: Retrieved x-powered-by header: PHP/7.4.3.\n+ Scan terminated: 0 errors and 1 item reported\n"
        self.assertEqual(len(self._probe(capped)), 1)
        self.assertEqual(self.sink, set())   # a bounded run is a measurement, as before
        self.assertIn("used its full 40 s", self.notes[0]["text"])

    def test_an_option_error_is_a_failure(self):
        self.assertEqual(self._probe(lambda cmd, **kw: "- ERROR: The -port option cannot be used with a full URI\n"), [])
        self.assertEqual(self.sink, {"nikto"})
        self.assertIn("nikto failed on http://10.0.0.5:80: The -port option", self.notes[0]["text"])


class ToolNotesTests(unittest.TestCase):
    def test_one_note_per_engine(self):
        got = scanner.tool_notes_summary({"testssl": ["testssl stopped on a", "testssl stopped on b", "testssl stopped on a"],
                                          "zap": ["ZAP spider could not reach x"], "nikto": []})
        self.assertEqual(got, ["testssl stopped on a (+1 more)", "ZAP spider could not reach x"])


class TestsslParsingTests(unittest.TestCase):
    """testssl.sh writes its own failures into the same JSON array as its findings, and grades them with its own
    words rather than low/medium/high/critical."""

    def test_engine_failure_and_negative_results_are_not_findings(self):
        data = [{"id": "scanProblem", "severity": "FATAL", "finding": "Can't connect to '45.33.32.156:443' ..."},
                {"id": "sni", "severity": "OK", "finding": "Service available"},
                {"id": "header_csp", "severity": "MISSING (NOT Gratuity)", "finding": ""},
                {"id": "P219", "severity": "HIGH", "finding": "Heartbleed (CVE-2014-0160) vulnerable"},
                {"id": "P077", "severity": "FPR", "finding": "Possible downgrade to export-strong cipher"},
                {"id": "P001", "severity": "WARN", "finding": "SSLv3 enabled"},
                {"id": "P004", "severity": "MEDIUM", "finding": "service is NOT vulnerable to 1.2.3"},
                "junk", None]
        rows = enrich.testssl_items(data, "45.33.32.156", 443)
        self.assertEqual([r["vuln_id"] for r in rows], ["testssl-p219", "testssl-p077", "testssl-p001"])
        self.assertEqual([r["severity"] for r in rows], ["high", "info", "info"])
        self.assertEqual(rows[1]["name"], "Possible downgrade to export-strong cipher")

    def test_a_timeout_is_recorded_as_an_engine_that_never_answered(self):
        sink = set()
        enrich._engine_sink.set(sink)
        with mock.patch.object(enrich.sources, "tool_exe", return_value="/opt/testssl/testssl.sh"), \
             mock.patch.object(enrich.procutil, "run_bounded", side_effect=subprocess.TimeoutExpired(cmd="x", timeout=1)):
            self.assertEqual(enrich.testssl_probe("45.33.32.156", 443), [])
        enrich._engine_sink.set(None)
        self.assertEqual(sink, {"testssl"})


class TestsslShapesTests(unittest.TestCase):
    """testssl.sh --jsonfile-pretty nests the check rows under one record per target; read as flat it gave nothing."""
    PRETTY = {"Invocation": "testssl ...", "scanResult": [{
        "targetHost": "127.0.77.11", "ip": "127.0.77.11", "port": "8443", "service": "HTTP",
        "protocols": [{"id": "SSLv3", "severity": "OK", "finding": "not offered"},
                      {"id": "TLS1", "severity": "LOW", "finding": "offered (deprecated)"}],
        "serverDefaults": [{"id": "cert_keySize", "severity": "MEDIUM", "finding": "RSA 1024 bits"},
                           {"id": "cert_expirationStatus", "severity": "OK", "finding": ">= 60 days"}],
        "vulnerabilities": [{"id": "SWEET32", "cve": "CVE-2016-2183", "severity": "LOW",
                             "finding": "uses 64 bit block ciphers"},
                            {"id": "heartbleed", "severity": "OK", "finding": "not vulnerable, no heartbeat extension"}],
        "rating": [{"id": "overall_grade", "severity": "CRITICAL", "finding": "T"}]}]}

    def test_pretty_and_flat_shapes_give_the_same_findings(self):
        flat = [r for t in self.PRETTY["scanResult"] for k, v in t.items() if isinstance(v, list) for r in v]
        a = enrich.testssl_items(self.PRETTY, "127.0.77.11", 8443)
        b = enrich.testssl_items(flat, "127.0.77.11", 8443)
        self.assertEqual([r["vuln_id"] for r in a], [r["vuln_id"] for r in b])
        self.assertIn("tls-weak-key", [r["vuln_id"] for r in a])
        self.assertIn("testssl-sweet32", [r["vuln_id"] for r in a])
        self.assertNotIn("testssl-heartbleed", [r["vuln_id"] for r in a])

    def test_certificate_rows_take_the_house_finding_and_grade(self):
        rows = [{"id": "cert_chain_of_trust", "severity": "CRITICAL", "finding": "failed (self signed)."},
                {"id": "cert_expirationStatus", "severity": "CRITICAL", "finding": "expired"},
                {"id": "cert_notAfter", "severity": "CRITICAL", "finding": "2021-01-01 00:00"},
                {"id": "cert_trust", "severity": "HIGH", "finding": "certificate does not match supplied URI"},
                {"id": "cert_revocation", "severity": "HIGH", "finding": "Neither CRL nor OCSP URI provided"},
                {"id": "cipherlist_aNULL", "severity": "CRITICAL", "finding": "offered"},
                {"id": "TLS1", "severity": "LOW", "finding": "offered (deprecated)"},
                {"id": "TLS1_1", "severity": "LOW", "finding": "offered (deprecated)"},
                {"id": "BEAST_CBC_TLS1", "severity": "MEDIUM", "finding": "AES128-SHA"},
                {"id": "BEAST", "severity": "LOW", "finding": "VULNERABLE -- but also supports higher protocols"}]
        got = {r["vuln_id"]: r["severity"] for r in enrich.testssl_items(rows, "127.0.77.11", 443)}
        self.assertEqual(got, {"tls-self-signed": "medium", "tls-expired-cert": "high", "testssl-cert-revocation": "low",
                               "ssl-weak-cipher": "medium", "ssl-proto-tls10": "medium", "testssl-beast": "low"})

    def test_probe_runs_the_finding_sections_into_a_flat_file(self):
        seen = {}

        def fake_run(cmd, timeout=None, engine=None, **kw):
            seen["cmd"] = cmd
            path = cmd[cmd.index("--jsonfile") + 1]
            with open(path, "w") as fh:
                json.dump([{"id": "TLS1", "severity": "LOW", "finding": "offered (deprecated)"}], fh)
            return subprocess.CompletedProcess(cmd, 0, "", "")
        with mock.patch.object(enrich.sources, "tool_exe", return_value="/usr/bin/testssl"), \
             mock.patch.object(enrich, "_run", side_effect=fake_run):
            rows = enrich.testssl_probe("127.0.77.11", 8443)
        self.assertEqual([r["vuln_id"] for r in rows], ["ssl-proto-tls10"])
        cmd = seen["cmd"]
        self.assertNotIn("--fast", cmd)
        self.assertNotIn("--jsonfile-pretty", cmd)
        for flag in ("-p", "-s", "-S", "-H", "-I", "-T", "-W", "-L", "--overwrite", "--sneaky"):
            self.assertIn(flag, cmd)
        for slow in ("-c", "-f", "-U", "--BB", "--robot", "--WS"):   # client simulation, FS sig-algs, ROBOT: read by nothing
            self.assertNotIn(slow, cmd)
        self.assertEqual(cmd[cmd.index("--nodns") + 1], "none")
        self.assertEqual(cmd[-1], "127.0.77.11:8443")
        self.assertNotIn("--ip", cmd)

    def test_a_given_name_is_sent_as_sni_pinned_to_the_address(self):
        seen = {}

        def fake_run(cmd, timeout=None, engine=None, **kw):
            seen["cmd"] = cmd
            return ""
        with mock.patch.object(enrich.sources, "tool_exe", return_value="/usr/bin/testssl"), \
             mock.patch.object(enrich, "_run", side_effect=fake_run):
            enrich.testssl_probe("127.0.77.11", 8443, sni="shop.example.com")
            self.assertEqual(seen["cmd"][-1], "shop.example.com:8443")
            self.assertEqual(seen["cmd"][seen["cmd"].index("--ip") + 1], "127.0.77.11")
            enrich.testssl_probe("127.0.77.11", 8443, sni="127.0.77.11")   # an address is no name
            self.assertNotIn("--ip", seen["cmd"])

    def _cut_run(self, body):
        """A testssl run the time limit ended: `body` is what it had written to its --jsonfile by then."""
        def fake_run(cmd, timeout=None, engine=None, **kw):
            with open(cmd[cmd.index("--jsonfile") + 1], "w") as fh:
                fh.write(body)
            sink = enrich._engine_sink.get()
            sink.add("testssl")   # what _run records on a timeout
            return ""
        sink, notes = set(), []
        enrich._engine_sink.set(sink)
        enrich._note_sink.set(notes)
        try:
            with mock.patch.object(enrich.sources, "tool_exe", return_value="/usr/bin/testssl"), \
                 mock.patch.object(enrich, "_run", side_effect=fake_run):
                rows = enrich.testssl_probe("127.0.77.11", 8443, timeout=90)
        finally:
            enrich._engine_sink.set(None)
            enrich._note_sink.set(None)
        return rows, sink, notes

    ROWS = [{"id": "TLS1", "severity": "LOW", "finding": "offered (deprecated)"},
            {"id": "cert_keySize", "severity": "MEDIUM", "finding": "RSA 1024 bits"},
            {"id": "heartbleed", "severity": "OK", "finding": "not vulnerable"},
            {"id": "CCS", "severity": "OK", "finding": "not vulnerable"}]

    def test_a_run_stopped_by_sigterm_keeps_its_findings_and_says_where_it_stopped(self):
        body = json.dumps(self.ROWS + [{"id": "scanTime", "severity": "WARN", "finding": "Scan interrupted"}])
        rows, sink, notes = self._cut_run(body)
        self.assertEqual([r["vuln_id"] for r in rows], ["ssl-proto-tls10", "tls-weak-key"])   # no "Scan interrupted" finding
        self.assertEqual(sink, {"testssl"})   # the checks it never reached prove nothing
        self.assertEqual(len(notes), 1)
        self.assertIn("vulnerability checks (last finished check: CCS)", notes[0]["text"])
        self.assertIn("4 check(s) kept", notes[0]["text"])

    def test_a_run_killed_mid_write_keeps_every_complete_row(self):
        body = "[\n" + ",\n".join(json.dumps(r) for r in self.ROWS[:2]) + ',\n{"id": "cipherlist_NULL", "sever'
        rows, sink, notes = self._cut_run(body)
        self.assertEqual([r["vuln_id"] for r in rows], ["ssl-proto-tls10", "tls-weak-key"])
        self.assertIn("server defaults / certificate (last finished check: cert_keySize)", notes[0]["text"])

    def test_a_finished_run_leaves_no_note(self):
        rows, _sink, notes = self._cut_run(json.dumps(self.ROWS + [{"id": "scanTime", "severity": "INFO", "finding": "62"}]))
        self.assertEqual(len(rows), 2)
        self.assertEqual(notes, [])

    def test_partial_json_reader(self):
        self.assertEqual(enrich.read_partial_json_array('[{"a": 1}, {"b": 2}]'), ([{"a": 1}, {"b": 2}], True))
        self.assertEqual(enrich.read_partial_json_array('[\n {"a": 1}\n,  {"b": {"c": 2}}\n, {"d"'), ([{"a": 1}, {"b": {"c": 2}}], False))
        self.assertEqual(enrich.read_partial_json_array(""), ([], False))
        self.assertEqual(enrich.read_partial_json_array("garbage"), ([], False))


class LeakIXParsingTests(unittest.TestCase):
    def test_a_row_without_a_leak_type_is_not_a_finding(self):
        leaks = [{"port": 3306, "leak": {}},
                 {"port": 6379, "leak": {"severity": "high"}},
                 {"port": 9200, "leak": {"type": "elasticsearch_dump", "severity": "critical", "dataset": "es"}}]
        rows = sources._leakix_leaks("203.0.113.5", leaks)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["severity"], "critical")
        self.assertEqual(rows[0]["vuln_id"], "LEAKIX-elasticsearch_dump-9200")
        self.assertEqual(evidence.classify(rows[0]["source"]), "passive")

    def test_an_unmodelled_severity_is_unknown_not_medium(self):
        rows = sources._leakix_leaks("203.0.113.5", [{"port": "abc", "leak": {"type": "exposed_config", "severity": "potentially-bad"}}])
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["severity"], "unknown")
        self.assertEqual(rows[0]["port"], 0)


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

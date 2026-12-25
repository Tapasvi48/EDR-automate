"""OWASP ZAP passive baseline (the `zap` web tool, Complete profile only): the automation plan, the report parsing,
the command line (no call-outs) and what a run that never answered leaves behind."""
import json
import os
import subprocess
import tempfile
import unittest
from unittest import mock

import yaml

from easm import egress, enrich, policy, scanner, sources

REPORT = {
    "@programName": "ZAP", "@version": "2.16.1",
    "site": [{
        "@name": "https://10.0.0.5:443", "@host": "10.0.0.5", "@port": "443", "@ssl": "true",
        "alerts": [
            {"pluginid": "10202", "alertRef": "10202", "alert": "Absence of Anti-CSRF Tokens", "riskcode": "2",
             "confidence": "1", "solution": "<p>Use a vetted library or framework</p><p>that prevents CSRF.</p>",
             "cweid": "352", "wascid": "9", "count": "3",
             "instances": [{"uri": "https://10.0.0.5:443/login", "method": "GET", "evidence": "<form action=\"/login\">"},
                           {"uri": "https://10.0.0.5:443/a"}, {"uri": "https://10.0.0.5:443/b"}]},
            {"pluginid": "10054", "alertRef": "10054-1", "alert": "Cookie without SameSite Attribute", "riskcode": "1",
             "confidence": "2", "solution": "<p>Set SameSite to Lax or Strict.</p>", "cweid": "1275", "wascid": "13",
             "count": "1", "instances": [{"uri": "https://10.0.0.5:443/", "evidence": "Set-Cookie: sid"}]},
            {"pluginid": "10054", "alertRef": "10054-2", "alert": "Cookie with SameSite Attribute None", "riskcode": "2",
             "solution": "<p>Set SameSite.</p>", "count": "2", "instances": [{"uri": "https://10.0.0.5:443/x"}]},
            {"pluginid": "10038", "alert": "Content Security Policy (CSP) Header Not Set", "riskcode": "2",
             "instances": [{"uri": "https://10.0.0.5:443/"}]},   # the web probe already reports this one
            {"pluginid": "10109", "alert": "Modern Web Application", "riskcode": "0", "count": "1",
             "instances": [{"uri": "https://10.0.0.5:443/"}]},
            {"pluginid": "90022", "alert": "Application Error Disclosure", "riskcode": "x"},   # not a risk code
        ],
    }],
}


class PlanTests(unittest.TestCase):
    def test_plan_is_passive_only_and_bounded(self):
        plan = yaml.safe_load(enrich.zap_plan("https://10.0.0.5:443", "/tmp/w", "zap-report.json"))
        kinds = [j["type"] for j in plan["jobs"]]
        self.assertEqual(kinds, ["passiveScan-config", "spider", "passiveScan-wait", "report"])
        self.assertNotIn("activeScan", kinds)
        spider = plan["jobs"][1]["parameters"]
        self.assertEqual(spider["url"], "https://10.0.0.5:443")
        self.assertEqual(spider["maxDuration"], 1)
        self.assertFalse(spider["postForm"])
        self.assertFalse(spider["processForm"])
        self.assertEqual(plan["jobs"][2]["parameters"]["maxDuration"], 1)
        rep = plan["jobs"][3]
        self.assertEqual(rep["parameters"]["template"], "traditional-json")
        self.assertEqual((rep["parameters"]["reportDir"], rep["parameters"]["reportFile"]), ("/tmp/w", "zap-report.json"))
        self.assertNotIn("info", rep["risks"])
        ctx = plan["env"]["contexts"][0]
        self.assertEqual(ctx["urls"], ["https://10.0.0.5:443"])
        self.assertEqual(ctx["includePaths"], [r"https://10\.0\.0\.5:443.*"])   # same site only
        self.assertFalse(plan["env"]["parameters"]["failOnError"])

    def test_a_partial_report_follows_the_spider_when_asked(self):
        plan = yaml.safe_load(enrich.zap_plan("http://10.0.0.5:80", "/tmp/w", "zap-report.json",
                                              partial_file="zap-report-spider.json"))
        kinds = [j["type"] for j in plan["jobs"]]
        self.assertEqual(kinds, ["passiveScan-config", "spider", "report", "passiveScan-wait", "report"])
        self.assertEqual(plan["jobs"][2]["parameters"]["reportFile"], "zap-report-spider.json")
        self.assertEqual(plan["jobs"][-1]["parameters"]["reportFile"], "zap-report.json")
        self.assertEqual(plan["jobs"][2]["risks"], plan["jobs"][-1]["risks"])
        self.assertNotIn("spiderAjax", kinds)
        self.assertNotIn("activeScan", kinds)

    def test_bounded_page_sizes_and_request_timeout(self):
        plan = yaml.safe_load(enrich.zap_plan("http://10.0.0.5:80", "/tmp/w", "r.json"))
        self.assertEqual(plan["jobs"][0]["parameters"]["maxBodySizeInBytesToScan"], 1048576)
        spider = plan["jobs"][1]["parameters"]
        self.assertEqual(spider["maxParseSizeBytes"], 1048576)
        self.assertEqual((spider["maxDepth"], spider["maxChildren"], spider["threadCount"]), (3, 50, 4))
        self.assertIn(f"network.connection.timeoutInSecs={enrich.ZAP_REQUEST_TIMEOUT}", enrich.ZAP_CONFIG)

    def test_the_minimum_time_limit_holds_the_spider_phase(self):
        """JVM start + the one-minute spider + one request timeout + the report and exit fit in the floor."""
        self.assertGreaterEqual(enrich.ZAP_MIN_TIMEOUT, enrich.ZAP_STARTUP_SECS + enrich.ZAP_SPIDER_MINUTES * 60
                                + enrich.ZAP_REQUEST_TIMEOUT)
        self.assertLessEqual(enrich.ZAP_MIN_TIMEOUT, 180)   # the default zap_timeout stays valid

    def test_info_alerts_are_reported_only_when_asked(self):
        plan = yaml.safe_load(enrich.zap_plan("http://10.0.0.5:80", "/tmp/w", "r.json", include_info=True))
        self.assertIn("info", plan["jobs"][-1]["risks"])

    def test_odd_characters_stay_inside_the_yaml_strings(self):
        plan = yaml.safe_load(enrich.zap_plan("http://10.0.0.5:80", '/tmp/a "b"\nc', "r.json"))
        self.assertEqual(plan["jobs"][-1]["parameters"]["reportDir"], '/tmp/a "b"\nc')


class ParseTests(unittest.TestCase):
    def test_alerts_become_findings(self):
        got = {v["vuln_id"]: v for v in enrich.zap_items(REPORT, 443)}
        self.assertEqual(set(got), {"zap-10202", "zap-10054"})   # info, the duplicate header alert and junk left out
        csrf = got["zap-10202"]
        self.assertEqual((csrf["name"], csrf["severity"], csrf["source"], csrf["port"]),
                         ("Absence of Anti-CSRF Tokens", "medium", "zap", 443))
        self.assertEqual(csrf["category"], "Web finding (ZAP passive)")
        self.assertEqual(csrf["remediation"], "Use a vetted library or framework that prevents CSRF.")
        self.assertEqual(csrf["info"]["url"], "https://10.0.0.5:443/login")
        self.assertEqual(csrf["info"]["evidence"], '<form action="/login">')
        self.assertEqual((csrf["info"]["cweid"], csrf["info"]["wascid"], csrf["info"]["instances"]), ("352", "9", 3))
        # two alerts of one plugin: one finding, the higher risk, every instance counted
        ck = got["zap-10054"]
        self.assertEqual((ck["severity"], ck["name"], ck["info"]["instances"]), ("medium", "Cookie with SameSite Attribute None", 3))
        self.assertNotIn("_risk", ck)

    def test_risk_codes_map_to_severities(self):
        rep = {"site": [{"alerts": [{"pluginid": str(i), "alert": f"a{i}", "riskcode": str(i)} for i in range(4)]}]}
        sev = {v["vuln_id"]: v["severity"] for v in enrich.zap_items(rep, 80, include_info=True)}
        self.assertEqual(sev, {"zap-3": "high", "zap-2": "medium", "zap-1": "low", "zap-0": "info"})
        self.assertNotIn("zap-0", {v["vuln_id"] for v in enrich.zap_items(rep, 80)})

    def test_include_info(self):
        ids = {v["vuln_id"] for v in enrich.zap_items(REPORT, 443, include_info=True)}
        self.assertIn("zap-10109", ids)

    def test_empty_or_odd_reports(self):
        self.assertEqual(enrich.zap_items({}, 80), [])
        self.assertEqual(enrich.zap_items(None, 80), [])
        self.assertEqual(enrich.zap_items([], 80), [])
        self.assertEqual(len(enrich.zap_items({"site": {"alerts": [{"pluginid": "1", "riskcode": "3"}]}}, 80)), 1)

    def test_version_only_cve_alerts_are_not_findings(self):
        rep = {"site": [{"alerts": [
            {"pluginid": "20020", "alert": "Apache HTTP Server Version with Known Vulnerabilities", "riskcode": "3"},
            {"pluginid": "10036", "alert": "Server Leaks Version Information", "riskcode": "1"}]}]}
        self.assertEqual([v["vuln_id"] for v in enrich.zap_items(rep, 80)], ["zap-10036"])

    def test_long_solution_is_cut(self):
        rep = {"site": [{"alerts": [{"pluginid": "7", "alert": "x", "riskcode": "3", "solution": "<p>" + "word " * 200 + "</p>"}]}]}
        self.assertLessEqual(len(enrich.zap_items(rep, 80)[0]["remediation"]), 300)


class CommandTests(unittest.TestCase):
    def test_jar_run_has_heap_limit_and_no_call_outs(self):
        with tempfile.TemporaryDirectory() as d:
            sh = os.path.join(d, "zap.sh")
            open(sh, "w").close()
            open(os.path.join(d, "zap-2.16.1.jar"), "w").close()
            with mock.patch("shutil.which", return_value="/usr/bin/java"):
                cmd, cwd, env = enrich.zap_command(sh, "/tmp/plan.yaml", "/tmp/home", port=40123)
        self.assertEqual(cmd[:4], ["/usr/bin/java", "-Xmx512m", "-jar", os.path.join(d, "zap-2.16.1.jar")])
        self.assertEqual(cwd, d)
        self.assertEqual(env["ZAP_SILENT"], "1")
        for flag in ("-cmd", "-silent", "-notel", "-autorun"):
            self.assertIn(flag, cmd)
        self.assertNotIn("-addonupdate", cmd)   # that flag downloads add-on updates
        self.assertEqual(cmd[cmd.index("-dir") + 1], "/tmp/home")
        self.assertEqual(cmd[cmd.index("-host") + 1], "127.0.0.1")
        self.assertEqual(cmd[cmd.index("-port") + 1], "40123")
        self.assertEqual(cmd[-2:], ["-autorun", "/tmp/plan.yaml"])
        configs = [cmd[i + 1] for i, c in enumerate(cmd) if c == "-config"]
        self.assertIn("start.checkForUpdates=false", configs)
        self.assertIn("start.checkAddonUpdates=false", configs)
        self.assertIn("callhome.tel.enabled=false", configs)   # the call-home add-on stays (mandatory), its telemetry off
        self.assertFalse(egress.banned(cmd[0]))

    def test_wrapper_only_install_keeps_the_heap_limit_in_the_environment(self):
        with tempfile.TemporaryDirectory() as d:
            sh = os.path.join(d, "zap.sh")
            open(sh, "w").close()
            cmd, _cwd, env = enrich.zap_command(sh, "/tmp/plan.yaml", "/tmp/home", port=1)
        self.assertEqual(cmd[0], sh)
        self.assertEqual(env["_JAVA_OPTIONS"], "-Xmx512m")

    def test_artifacts_name_the_tool_zap(self):
        cmd = ["/usr/bin/java", "-Xmx512m", "-jar", "/opt/zap/zap-2.16.1.jar", "-cmd", "-host", "127.0.0.1", "-autorun", "/tmp/p.yaml"]
        self.assertEqual(scanner._artifact_tool(cmd), "zap")
        self.assertEqual(scanner._artifact_tool(["/usr/local/bin/zap.sh", "-cmd"]), "zap")
        self.assertEqual(scanner._artifact_tool(["/usr/bin/java", "-version"]), "java")
        self.assertEqual(scanner._artifact_ip(cmd), "")   # ZAP's own listen address is not the target

    def test_the_stale_install_warning_is_not_shown(self):
        err = ("Found Java version 21.0.5\nThis ZAP installation is over a year old - its probably very out of date\n"
               "Job spider found 6 URLs\n")
        with mock.patch("easm.jobctx.current", return_value={"phase": "web"}), \
                mock.patch.object(scanner, "_record_artifact") as rec:
            enrich._artifact(["/usr/bin/java", "-jar", "/opt/zap/zap-2.17.1.jar"], 0.0, 0, "out\n", err)
        _cmd, _started, _code, out, kept = rec.call_args.args[:5]
        self.assertEqual(out, "out\n")
        self.assertNotIn("over a year old", kept)
        self.assertIn("Found Java version 21.0.5\nJob spider found 6 URLs", kept)

    def test_version_is_read_from_the_jar(self):
        with tempfile.TemporaryDirectory() as d:
            sh = os.path.join(d, "zap.sh")
            open(sh, "w").close()
            for v in ("2.9.0", "2.16.1"):
                open(os.path.join(d, f"zap-{v}.jar"), "w").close()
            self.assertEqual(sources._zap_jar_version(sh), "ZAP 2.16.1")
            self.assertEqual(sources._zap_jar_version(os.path.join(d, "nope", "zap.sh")), "")


class ProbeTests(unittest.TestCase):
    def setUp(self):
        self.sink = set()
        self.tok = enrich._engine_sink.set(self.sink)
        self.exe = mock.patch.object(sources, "tool_exe", return_value="/opt/zap/zap.sh")
        self.exe.start()
        self.cmdp = mock.patch.object(enrich, "zap_command", side_effect=lambda exe, plan, home, port=None:
                                      (["/usr/bin/java", "-jar", "/opt/zap/zap-2.16.1.jar", "-autorun", plan], "/opt/zap", None))
        self.cmdp.start()

    def tearDown(self):
        self.exe.stop()
        self.cmdp.stop()
        enrich._engine_sink.reset(self.tok)

    @staticmethod
    def _writes_report(report, stdout="Job spider found 7 URLs\n"):
        def fake_run(cmd, timeout=120, engine=None, cwd=None, env=None, **_):
            plan = yaml.safe_load(open(cmd[-1]))
            rep = plan["jobs"][-1]["parameters"]
            with open(os.path.join(rep["reportDir"], rep["reportFile"]), "w") as fh:
                json.dump(report, fh)
            fake_run.calls.append({"timeout": timeout, "engine": engine, "cwd": cwd, "plan": plan})
            return stdout
        fake_run.calls = []
        return fake_run

    def test_a_run_returns_findings_and_cleans_up(self):
        fake = self._writes_report(REPORT)
        with mock.patch.object(enrich, "_run", side_effect=fake):
            got = enrich.zap_probe("10.0.0.5", 443, "https", timeout=150, include_info=False)
        self.assertEqual({v["vuln_id"] for v in got}, {"zap-10202", "zap-10054"})
        call = fake.calls[0]
        self.assertEqual((call["timeout"], call["engine"], call["cwd"]), (150, "zap", "/opt/zap"))
        self.assertEqual(call["plan"]["jobs"][1]["parameters"]["url"], "https://10.0.0.5:443")
        self.assertFalse(os.path.exists(call["plan"]["jobs"][-1]["parameters"]["reportDir"]))   # temp dir removed
        self.assertEqual(self.sink, set())

    def test_timeout_marks_the_engine_as_not_answering(self):
        """_run itself records a timeout in the sink; with no report the probe returns nothing and keeps the mark."""
        def timed_out(cmd, timeout=120, engine=None, **_):
            raise subprocess.TimeoutExpired(cmd, timeout)
        with mock.patch.object(enrich.procutil, "run_bounded", side_effect=timed_out), \
                mock.patch.object(enrich, "_artifact"):
            got = enrich.zap_probe("10.0.0.5", 80, "http", timeout=5, include_info=False)
        self.assertEqual(got, [])
        self.assertEqual(self.sink, {"zap"})

    def test_no_report_marks_the_engine(self):
        with mock.patch.object(enrich, "_run", return_value=""):
            self.assertEqual(enrich.zap_probe("10.0.0.5", 80, "http", timeout=5, include_info=False), [])
        self.assertEqual(self.sink, {"zap"})

    def test_a_site_that_never_answered_proves_nothing(self):
        fake = self._writes_report({"site": []}, stdout="Job spider found 0 URLs\n")
        with mock.patch.object(enrich, "_run", side_effect=fake):
            self.assertEqual(enrich.zap_probe("10.0.0.5", 80, "http", timeout=5, include_info=False), [])
        self.assertEqual(self.sink, {"zap"})

    def test_a_short_time_limit_is_raised_to_the_floor(self):
        fake = self._writes_report(REPORT)
        with mock.patch.object(enrich, "_run", side_effect=fake):
            enrich.zap_probe("10.0.0.5", 443, "https", timeout=30, include_info=False)
        self.assertEqual(fake.calls[0]["timeout"], enrich.ZAP_MIN_TIMEOUT)
        self.assertEqual([j["type"] for j in fake.calls[0]["plan"]["jobs"]].count("report"), 2)

    def test_a_run_cut_during_the_passive_wait_keeps_the_spider_report(self):
        """Only the report after the spider exists (the limit ended ZAP in the passive wait): its alerts are kept,
        the engine counts as not having answered (nothing is closed by it) and a note says so."""
        def cut(cmd, timeout=120, engine=None, cwd=None, env=None, **_):
            plan = yaml.safe_load(open(cmd[-1]))
            rep = plan["jobs"][2]["parameters"]
            with open(os.path.join(rep["reportDir"], rep["reportFile"]), "w") as fh:
                json.dump(REPORT, fh)
            self.sink.add("zap")   # what _run does on a timeout
            return "Job spider found 9 URLs\n"
        notes = []
        tok = enrich._note_sink.set(notes)
        try:
            with mock.patch.object(enrich, "_run", side_effect=cut):
                got = enrich.zap_probe("10.0.0.5", 443, "https", timeout=150, include_info=False)
        finally:
            enrich._note_sink.reset(tok)
        self.assertEqual({v["vuln_id"] for v in got}, {"zap-10202", "zap-10054"})
        self.assertEqual(self.sink, {"zap"})
        self.assertEqual(len(notes), 1)
        self.assertIn("during the passive wait: 2 alerts kept", notes[0]["text"])

    def test_the_final_report_wins_over_the_spider_report(self):
        def both(cmd, timeout=120, engine=None, cwd=None, env=None, **_):
            plan = yaml.safe_load(open(cmd[-1]))
            for job, rep in ((plan["jobs"][2], {"site": []}), (plan["jobs"][-1], REPORT)):
                p = job["parameters"]
                with open(os.path.join(p["reportDir"], p["reportFile"]), "w") as fh:
                    json.dump(rep, fh)
            return "Job spider found 9 URLs\n"
        with mock.patch.object(enrich, "_run", side_effect=both):
            got = enrich.zap_probe("10.0.0.5", 443, "https", timeout=150, include_info=False)
        self.assertEqual({v["vuln_id"] for v in got}, {"zap-10202", "zap-10054"})
        self.assertEqual(self.sink, set())

    def test_run_asks_for_partial_output(self):
        fake = self._writes_report(REPORT)
        with mock.patch.object(enrich, "_run", side_effect=fake) as run:
            enrich.zap_probe("10.0.0.5", 443, "https", timeout=150, include_info=False)
        self.assertTrue(run.call_args.kwargs.get("partial"))

    def test_not_installed_runs_nothing(self):
        with mock.patch.object(sources, "tool_exe", return_value=None), mock.patch.object(enrich, "_run") as run:
            self.assertEqual(enrich.zap_probe("10.0.0.5", 80, "http"), [])
        run.assert_not_called()

    def test_a_spider_that_could_not_reach_the_site_is_a_note_not_a_measurement(self):
        """The owner's laptop log: http://h:80 redirected to https://h:443, which timed out; the run 'succeeded'."""
        notes = []
        tok = enrich._note_sink.set(notes)
        try:
            fake = self._writes_report(REPORT, stdout=(
                "Job spider found 6 URLs\nAutomation plan failures:\n\tJob spider failed to access URL "
                "http://10.0.0.5:80 : Connect to https://10.0.0.5:443 [/10.0.0.5] failed: Connect timed out\n"))
            with mock.patch.object(enrich, "_run", side_effect=fake):
                got = enrich.zap_probe("10.0.0.5", 80, "http", timeout=150, include_info=False)
        finally:
            enrich._note_sink.reset(tok)
        self.assertTrue(got)              # what the passive rules saw on the redirect itself is kept
        self.assertEqual(self.sink, {"zap"})   # but it proves nothing about the site
        self.assertEqual(len(notes), 1)
        self.assertIn("ZAP spider could not reach http://10.0.0.5:80: Connect to https://10.0.0.5:443", notes[0]["text"])

    def test_host_runs_at_most_two_services(self):
        with mock.patch.object(enrich, "zap_probe", return_value=[]) as zp:
            enrich._zap_host("10.0.0.5", [(80, "http"), (443, "https"), (8080, "http")])
        self.assertEqual([c.args[1] for c in zp.call_args_list], [80, 443])


class TargetTests(unittest.TestCase):
    """nikto and ZAP go to the web services that answered, with the scheme that answered."""
    IP = "10.0.0.5"

    def test_only_answering_services_with_their_scheme_redirects_last(self):
        web = [{"port": 80, "scheme": "http", "status": 301, "_final": "https://10.0.0.5:443/"},
               {"port": 443, "scheme": "https", "status": 200, "_final": "https://10.0.0.5:443/"},
               {"port": 8443, "scheme": "https", "status": 200, "_final": "https://10.0.0.5:8443/login"}]
        guessed = [(80, "http"), (443, "https"), (8080, "http"), (8443, "http")]
        got = enrich.deep_web_targets(self.IP, web, guessed, probed=True)
        self.assertEqual(got, [(443, "https", None), (8443, "https", None), (80, "http", "https://10.0.0.5:443/")])
        self.assertEqual(enrich.deep_web_targets(self.IP, [], guessed, probed=False),
                         [(80, "http", None), (443, "https", None), (8080, "http", None), (8443, "http", None)])
        self.assertEqual(enrich.deep_web_targets(self.IP, [], guessed, probed=True), [])

    def _host(self, web, ports):
        rec = {"ports": [{"port": p, "proto": "tcp", "service": svc} for p, svc in ports]}
        s = {"screenshot_enabled": "0", "tlsx_enabled": "0", "sslscan_enabled": "0", "testssl_enabled": "0",
             "nikto_enabled": "1", "zap_enabled": "1", "wafw00f_enabled": "0", "whatweb_enabled": "0"}
        with mock.patch.object(enrich, "httpx_probe", return_value=(web, [])), \
                mock.patch.object(sources, "tool_exe", return_value="/opt/zap/zap.sh"), \
                mock.patch.object(enrich, "nikto_probe", return_value=[]) as nk, \
                mock.patch.object(enrich, "_zap_host", return_value=[]) as zh:
            out = enrich.enrich_host(self.IP, rec, s, "complete", allow_shot=False)
        return out, [c.args[1:3] for c in nk.call_args_list], (zh.call_args.args[1] if zh.called else None)

    def test_a_redirect_to_a_port_that_did_not_answer_is_skipped_by_zap_with_a_note(self):
        web = [{"port": 80, "scheme": "http", "status": 301, "_final": "https://10.0.0.5:443/"}]
        out, nikto, zap = self._host(web, [(80, "http"), (443, "https")])
        self.assertEqual(nikto, [(80, "http")])
        self.assertIsNone(zap)
        self.assertEqual([n["engine"] for n in out["tool_notes"]], ["zap"])
        self.assertIn("only redirects to https://10.0.0.5:443/", out["tool_notes"][0]["text"])
        self.assertEqual(out["failed"], {"nikto", "zap"})   # 443 never answered: neither engine measured it
        self.assertNotIn("_final", out["web"][0])

    def test_a_redirect_to_an_answering_service_is_left_to_that_service(self):
        web = [{"port": 80, "scheme": "http", "status": 301, "_final": "https://10.0.0.5/"},
               {"port": 443, "scheme": "https", "status": 200, "_final": "https://10.0.0.5:443/"}]
        out, nikto, zap = self._host(web, [(80, "http"), (443, "http")])   # 443 guessed http: the probe knows better
        self.assertEqual(nikto, [(443, "https"), (80, "http")])
        self.assertEqual(zap, [(443, "https")])
        self.assertNotIn("tool_notes", out)
        self.assertEqual(out["failed"], set())


class WiringTests(unittest.TestCase):
    def test_registered_everywhere(self):
        self.assertIn("zap", {t["key"] for t in sources.TOOLS})
        self.assertEqual(next(t for t in sources.TOOLS if t["key"] == "zap")["bins"], ["zap.sh"])
        self.assertIn("zap", policy.WEB_TOOLS)
        self.assertEqual(policy.WEB_LABEL["zap"], "OWASP ZAP baseline")
        self.assertIn("zap", policy.DEFAULT_WEB_TOOLS)
        self.assertNotIn("zap", policy.STANDARD_WEB_TOOLS)
        self.assertIn("zap", policy.PROFILES["complete"]["web"])
        self.assertNotIn("zap", policy.PROFILES["standard"]["web"])
        self.assertIn("zap", enrich._ENGINE_TOKENS)
        self.assertEqual(enrich._JOB_ENGINES["zap"], ("zap",))
        self.assertIn("zap", scanner._ENRICH_ENGINES)
        self.assertFalse(egress.banned("zap.sh"))
        self.assertTrue(egress.is_blocked("cfu.zaproxy.org"))   # ZAP's call-home hosts are filtered too

    def test_the_policy_gates_zap(self):
        s = {"zap_enabled": "1"}
        self.assertEqual(policy.effective_settings(s, policy.PROFILES["standard"])["zap_enabled"], "0")
        self.assertEqual(policy.effective_settings({}, policy.PROFILES["complete"])["zap_enabled"], "1")

    def test_enrich_host_runs_zap_only_when_switched_on(self):
        rec = {"ports": [{"port": 80, "proto": "tcp", "service": "http"}]}
        base = {k: "0" for k in ("httpx_enabled", "screenshot_enabled", "tlsx_enabled", "sslscan_enabled",
                                 "testssl_enabled", "nikto_enabled")}
        finding = {"port": 80, "vuln_id": "zap-1", "severity": "low", "source": "zap"}
        with mock.patch.object(sources, "tool_exe", return_value="/opt/zap/zap.sh"), \
                mock.patch.object(enrich, "_zap_host", return_value=[finding]) as zh:
            off = enrich.enrich_host("10.0.0.5", rec, dict(base, zap_enabled="0"), "standard")
            on = enrich.enrich_host("10.0.0.5", rec, dict(base, zap_enabled="1"), "complete")
        self.assertEqual(off["vulns"], [])
        self.assertEqual(on["vulns"], [finding])
        self.assertEqual(zh.call_count, 1)

    def test_a_stored_complete_policy_from_before_zap_reads_as_complete(self):
        from easm import db
        old = dict(policy.PROFILES["complete"], web=[t for t in policy.PROFILES["complete"]["web"] if t != "zap"])
        with mock.patch.object(db, "rows", return_value=[{"cadence": "weekly", "steps": json.dumps(old)}]):
            got = policy.get_all()
        self.assertEqual(got["weekly"], policy.PROFILES["complete"])
        self.assertEqual(got["ondemand"], policy.PROFILES["standard"])


if __name__ == "__main__":
    unittest.main()

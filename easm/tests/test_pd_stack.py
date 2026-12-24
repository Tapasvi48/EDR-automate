"""The ProjectDiscovery fast stack (nuclei, httpx, tlsx, dnsx, subfinder, katana) with every callback path closed
(the user's rule of Dec 24): the egress guards, the template stripping, the tool command lines and their parsers, the
fallbacks to the standard tools, and the policy steps."""
import json
import os
import tempfile
import unittest
from unittest import mock

os.environ.setdefault("EASM_DB_PATH", os.path.join(tempfile.mkdtemp(prefix="easm-pd-"), "t.db"))

from easm import egress, enrich, policy, procutil, scanner, sources  # noqa: E402


class GuardTests(unittest.TestCase):
    def test_pd_tools_are_not_banned_but_callback_tools_are(self):
        for t in ("nuclei", "httpx", "tlsx", "dnsx", "subfinder", "katana", "/usr/local/bin/nuclei"):
            self.assertFalse(egress.banned(t), t)
        for t in ("interactsh-client", "interactsh-server", "bbot", "amass", "notify", "naabu", "rustscan", "pdtm", "chaos"):
            self.assertTrue(egress.banned(t), t)
        self.assertIn("OAST", egress.banned_reason("interactsh-client"))
        self.assertIn("masscan + nmap", egress.banned_reason("naabu"))

    def test_guard_adds_ni_and_duc(self):
        cmd = egress.guard_argv(["nuclei", "-u", "http://x"])
        self.assertIn("-ni", cmd)
        self.assertIn("-duc", cmd)
        self.assertEqual(cmd.count("-duc"), 1)
        self.assertEqual(egress.guard_argv(["nuclei", "-duc", "-ni", "-u", "x"]), ["nuclei", "-duc", "-ni", "-u", "x"])
        for t in ("httpx", "tlsx", "dnsx", "subfinder", "katana"):
            self.assertIn("-duc", egress.guard_argv([t, "-silent"]))
            self.assertNotIn("-ni", egress.guard_argv([t, "-silent"]))
        self.assertEqual(egress.guard_argv(["curl", "-s", "x"]), ["curl", "-s", "x"])   # not a PD tool: untouched

    def test_guard_refuses_callback_update_and_cloud_switches(self):
        for bad in (["nuclei", "-iserver", "oast.fun"], ["nuclei", "-interactsh-server=x"], ["nuclei", "-itoken", "t"],
                    ["nuclei", "-ut"], ["nuclei", "-update-templates"], ["nuclei", "-cloud-upload"], ["nuclei", "-dashboard"],
                    ["httpx", "-up"], ["katana", "-update"], ["interactsh-client", "-v"], ["/opt/x/naabu", "-host", "x"]):
            with self.assertRaises(egress.Banned, msg=bad):
                egress.guard_argv(bad)

    def test_process_runner_refuses_and_scrubs(self):
        with self.assertRaises(egress.Banned):
            procutil.run_bounded(["nuclei", "-iserver", "x"], 5)
        with mock.patch.dict(os.environ, {"PDCP_API_KEY": "secret", "ENABLE_CLOUD_UPLOAD": "true"}):
            p = procutil.run_bounded(["sh", "-c", "echo ${PDCP_API_KEY:-none} ${ENABLE_CLOUD_UPLOAD:-off} $DISABLE_CLOUD_UPLOAD"], 10)
        self.assertEqual(p.stdout.split(), ["none", "off", "true"])

    def test_block_list_covers_interactsh_and_the_tools_call_home(self):
        for d in ("oast.pro", "oast.live", "oast.site", "oast.online", "oast.fun", "oast.me", "interact.sh", "interactsh.com",
                  "abc.oast.fun", "api.pdtm.sh", "cloud.projectdiscovery.io", "cfu.zaproxy.org", "tel.zaproxy.org"):
            self.assertTrue(egress.is_blocked(d), d)
        self.assertFalse(egress.is_blocked("example.com"))
        self.assertEqual(egress.selftest(), 0)


class TemplateStripTests(unittest.TestCase):
    TEMPLATES = {
        "http/a/uses-interactsh.yaml": "id: a\ninfo:\n  tags: ssrf\nhttp:\n  - raw:\n    - GET /?u=http://{{interactsh-url}} HTTP/1.1\n",
        "http/a/matcher.yaml": "id: b\nhttp:\n  - matchers:\n    - part: interactsh_protocol\n",
        "http/a/tag-only.yaml": "id: c\ninfo:\n  tags: oast,rce\n",
        "http/a/open-redirect.yaml": "id: d\nhttp:\n  - path:\n    - '{{BaseURL}}/r?to=%2F%2Foast.pro'\n",
        "http/a/escaped.yaml": "id: e\nmatchers:\n  - regex: ['Location: .*oast\\.me']\n",
        "http/a/webhook.yaml": "id: f\npath: ['{{BaseURL}}/?cb=https://x.webhook.site/']\n",
        "http/token-spray/api-x.yaml": "id: g\nself-contained: true\nhttp:\n  - path: ['https://api.example.org/me']\n",
        "http/ok/plain.yaml": "id: h\ninfo:\n  name: Toast admin panel\n  description: interactive console\n  tags: panel\n",
        "http/ok/boast.yaml": "id: i\nhttp:\n  - path: ['{{BaseURL}}/boast.php']\n",
    }

    def _tree(self):
        d = tempfile.mkdtemp(prefix="tpl-")
        for rel, body in self.TEMPLATES.items():
            os.makedirs(os.path.join(d, os.path.dirname(rel)), exist_ok=True)
            with open(os.path.join(d, rel), "w") as fh:
                fh.write(body)
        return d

    def test_strip_deletes_every_template_that_calls_out_and_keeps_the_rest(self):
        d = self._tree()
        n, left = egress.strip_templates(d)
        self.assertEqual((n, left), (7, 2))
        kept = sorted(os.path.relpath(os.path.join(r, f), d) for r, _ds, fs in os.walk(d) for f in fs if f.endswith(".yaml"))
        self.assertEqual(kept, ["http/ok/boast.yaml", "http/ok/plain.yaml"])
        self.assertEqual(egress.calling_templates(d), [])
        self.assertEqual(egress.stripped_count(d), 7)
        self.assertEqual(egress._main(["check-templates", d]), 0)

    def test_check_fails_while_one_is_left(self):
        d = self._tree()
        self.assertEqual(egress._main(["check-templates", d]), 1)

    def test_ensure_clean_runs_again_only_when_the_tree_changed(self):
        d = self._tree()
        self.assertEqual(egress.ensure_clean_templates(d), 7)
        self.assertEqual(egress.ensure_clean_templates(d), 0)
        # a template refresh brings one back: the next check deletes it
        os.makedirs(os.path.join(d, "http", "new"), exist_ok=True)
        with open(os.path.join(d, "http", "new", "x.yaml"), "w") as fh:
            fh.write("id: x\nhttp:\n  - path: ['{{BaseURL}}/?u={{interactsh-url}}']\n")
        self.assertEqual(egress.ensure_clean_templates(d), 1)
        self.assertFalse(os.path.exists(os.path.join(d, "http", "new", "x.yaml")))

    def test_run_nuclei_cleans_the_tree_before_the_run(self):
        d = self._tree()
        seen = []
        with mock.patch.object(scanner, "have", return_value=True), \
                mock.patch.object(sources, "nuclei_templates", return_value=d), \
                mock.patch.object(scanner, "_nuclei_pass", side_effect=lambda *a, **k: seen.append(egress.calling_templates(d)) or []):
            phases = []
            scanner._run_nuclei("192.0.2.1", [{"port": 80, "proto": "tcp", "service": "http", "source": "nmap"}],
                                phases.append, s={})
        self.assertEqual(seen, [[]])
        self.assertTrue(any("deleted 7 templates" in p for p in phases), phases)


class NucleiCommandTests(unittest.TestCase):
    def test_command_has_every_guard(self):
        with mock.patch.object(sources, "nuclei_templates", return_value="/root/nuclei-templates"):
            cmd = scanner.nuclei_cmd("/tmp/l", "/tmp/o", "web", {"nuclei_system_resolvers": "0"})
        for f in ("-ni", "-duc"):
            self.assertIn(f, cmd)
        tags = cmd[cmd.index("-exclude-tags") + 1].split(",")
        for t in ("oast", "interactsh", "token-spray", "creds-stuffing", "dos", "intrusive"):
            self.assertIn(t, tags)
        self.assertEqual(cmd[cmd.index("-t") + 1], "/root/nuclei-templates")
        for f in ("-iserver", "-itoken", "-ut", "-update-templates", "-cloud-upload", "-dashboard", "-pd"):
            self.assertNotIn(f, cmd)
        self.assertEqual(egress.guard_argv(cmd), cmd)   # the runner has nothing to add

    def test_template_refresh_is_off_by_default(self):
        from easm import db
        self.assertEqual(db.DEFAULTS.get("nuclei_template_update") if hasattr(db, "DEFAULTS") else "0", "0")


HTTPX_LINES = [
    {"port": "8443", "url": "https://192.0.2.5:8443", "input": "http://192.0.2.5:8443", "title": "Shop", "scheme": "https",
     "webserver": "Apache/2.4.49", "body": "<html><title>Shop</title><form><input type=password></form></html>",
     "raw_header": "HTTP/1.1 200 OK\r\nServer: Apache/2.4.49\r\nSet-Cookie: PHPSESSID=1\r\nSet-Cookie: b=2; Secure; HttpOnly\r\n\r\n",
     "tech": ["Apache HTTP Server:2.4.49", "PHP:7.4.3"], "status_code": 200, "cdn_name": "cloudflare", "cdn_type": "waf",
     "failed": False},
    {"port": "8080", "url": "http://192.0.2.5:8080", "input": "http://192.0.2.5:8080", "scheme": "http", "status_code": 200,
     "title": "Hi", "body": "<title>Hi</title>", "raw_header": "HTTP/1.1 200 OK\r\nServer: nginx\r\n\r\n", "tech": ["Nginx"]},
]


class HttpxTests(unittest.TestCase):
    def test_command(self):
        cmd = enrich.httpx_cmd("httpx", {"curl_timeout": "8"})
        for f in ("-duc", "-json", "-irh", "-irr", "-td", "-cdn", "-fhr", "-silent"):
            self.assertIn(f, cmd)
        self.assertNotIn("-fr", cmd)          # redirects followed on the same host only
        self.assertNotIn("-ss", cmd)          # screenshots: local Chromium, background services off

    def test_httpx_rows_and_findings(self):
        out = "\n".join(json.dumps(x) for x in HTTPX_LINES)
        with mock.patch.object(sources, "tool_exe", side_effect=lambda k: "/usr/bin/httpx" if k == "httpx" else None), \
                mock.patch.object(enrich, "_run", return_value=out), \
                mock.patch.object(enrich, "_curl_one", side_effect=AssertionError("curl must not run")), \
                mock.patch.object(enrich, "exposure_paths", return_value=[]):
            web, vulns = enrich.httpx_probe("192.0.2.5", [(8443, "http"), (8080, "http")], s={})
        by = {w["port"]: w for w in web}
        self.assertEqual(by[8443]["scheme"], "https")   # httpx fell back to https on a TLS port
        self.assertEqual(by[8443]["source"], "httpx")
        self.assertEqual(by[8443]["tech"], ["Apache HTTP Server:2.4.49", "PHP:7.4.3"])
        self.assertEqual((by[8443]["cdn"], by[8443]["waf"]), ("cloudflare", "cloudflare"))
        ids = {(v["vuln_id"], v["port"], v["source"]) for v in vulns}
        self.assertIn(("http-missing-hsts", 8443, "httpx"), ids)
        self.assertIn(("http-server-version", 8443, "httpx"), ids)
        self.assertIn(("http-cookie-flags", 8443, "httpx"), ids)      # PHPSESSID has neither flag (two Set-Cookie lines kept)
        self.assertIn(("http-no-https-redirect", 8080, "httpx"), ids)

    def test_ports_httpx_did_not_answer_go_to_curl(self):
        out = json.dumps(HTTPX_LINES[1])
        curl = (200, {"server": "lighttpd"}, b"<title>Other</title>", "http://192.0.2.5:81/")
        with mock.patch.object(sources, "tool_exe", side_effect=lambda k: "/usr/bin/httpx" if k == "httpx" else None), \
                mock.patch.object(enrich, "_run", return_value=out), \
                mock.patch.object(enrich, "_curl_one", return_value=curl) as c, \
                mock.patch.object(enrich, "_whatweb_tech", return_value={}), \
                mock.patch.object(enrich, "exposure_paths", return_value=[]):
            web, _v = enrich.httpx_probe("192.0.2.5", [(8080, "http"), (81, "http")], s={})
        self.assertEqual({w["port"]: w["source"] for w in web}, {8080: "httpx", 81: "curl"})
        self.assertEqual(c.call_count, 1)

    def test_no_httpx_means_curl(self):
        curl = (200, {"server": "nginx"}, b"<title>X</title>", "http://192.0.2.5:80/")
        with mock.patch.object(sources, "tool_exe", return_value=None), \
                mock.patch.object(enrich, "_curl_one", return_value=curl), \
                mock.patch.object(enrich, "_whatweb_tech", return_value={}), \
                mock.patch.object(enrich, "exposure_paths", return_value=[]):
            web, _v = enrich.httpx_probe("192.0.2.5", [(80, "http")], s={})
        self.assertEqual(web[0]["source"], "curl")


TLSX_LINE = {"host": "192.0.2.5", "port": "443", "probe_status": True, "tls_version": "tls12", "cipher": "ECDHE-RSA-AES128",
             "self_signed": False, "not_after": "2020-01-01T00:00:00Z", "subject_dn": "CN=a.example.com",
             "subject_cn": "a.example.com", "subject_an": ["a.example.com"], "issuer_dn": "CN=R3, O=Let's Encrypt",
             "issuer_cn": "R3", "certificate": "-----BEGIN CERTIFICATE-----\nAA\n-----END CERTIFICATE-----"}


class TlsxTests(unittest.TestCase):
    def test_command(self):
        cmd = enrich.tlsx_cmd("tlsx", "192.0.2.5", 443, "a.example.com")
        for f in ("-duc", "-json", "-tv", "-cipher", "-cert"):
            self.assertIn(f, cmd)
        self.assertEqual(cmd[cmd.index("-sni") + 1], "a.example.com")
        for f in ("-re", "-revoked", "-ctl", "-ct-logs"):   # revocation / CT lookups go to third parties
            self.assertNotIn(f, cmd)

    def test_tlsx_answer_with_local_key_facts(self):
        def run(cmd, **kw):
            if os.path.basename(cmd[0]) == "tlsx":
                return json.dumps(TLSX_LINE)
            return "Signature Algorithm: sha1WithRSAEncryption\nPublic Key Algorithm: rsaEncryption\nPublic-Key: (1024 bit)\n"
        with mock.patch.object(sources, "tool_exe", side_effect=lambda k: "/usr/bin/tlsx" if k == "tlsx" else None), \
                mock.patch.object(enrich, "_run", side_effect=run), \
                mock.patch("shutil.which", return_value="/usr/bin/openssl"):
            t = enrich.tlsx_probe("192.0.2.5", 443)
        self.assertTrue(t["expired"])
        self.assertEqual((t["key_bits"], t["key_type"], t["sig_algo"]), (1024, "RSA", "sha1WithRSAEncryption"))
        self.assertNotIn("certificate", t)
        vulns, _f = enrich.tls_findings(443, t, None)
        ids = {(v["vuln_id"], v["source"]) for v in vulns}
        self.assertIn(("tls-expired-cert", "tlsx"), ids)
        self.assertIn(("tls-weak-key", "tlsx"), ids)

    def test_no_tlsx_answer_falls_back_to_openssl(self):
        with mock.patch.object(sources, "tool_exe", side_effect=lambda k: "/usr/bin/tlsx" if k == "tlsx" else None), \
                mock.patch.object(enrich, "_run", return_value=""), \
                mock.patch.object(enrich, "_openssl_probe", return_value={"subject_cn": "x"}) as o:
            self.assertEqual(enrich.tlsx_probe("192.0.2.5", 443), {"subject_cn": "x"})
        o.assert_called_once()


class ReconTests(unittest.TestCase):
    def test_dnsx_records(self):
        out = "\n".join([json.dumps({"host": "a.example.com", "a": ["192.0.2.1"], "cname": ["b.example.net."]}),
                         json.dumps({"host": "other.org", "a": ["192.0.2.9"]})])
        with mock.patch.object(sources, "tool_exe", side_effect=lambda k: "/usr/bin/dnsx" if k == "dnsx" else None), \
                mock.patch.object(enrich, "_run", return_value=out) as r, \
                mock.patch.object(enrich, "pd_resolvers", return_value="/tmp/r.txt"):
            recs = enrich.dns_records(["a.example.com"], {})
        self.assertEqual(recs, [{"host": "a.example.com", "type": "A", "value": "192.0.2.1"},
                                {"host": "a.example.com", "type": "CNAME", "value": "b.example.net"}])
        cmd = r.call_args[0][0]
        self.assertIn("-duc", cmd)
        self.assertEqual(cmd[cmd.index("-r") + 1], "/tmp/r.txt")   # this machine's resolver (the DNS filter)

    def test_subfinder_excludes_chaos(self):
        cmd = enrich.subfinder_cmd("subfinder", "example.com")
        self.assertIn("-duc", cmd)
        self.assertEqual(cmd[cmd.index("-es") + 1], "chaos")

    def test_katana_is_preferred_and_hakrawler_is_the_fallback(self):
        calls = []
        with mock.patch.object(sources, "tool_exe", side_effect=lambda k: f"/usr/bin/{k}" if k in ("katana", "hakrawler") else None), \
                mock.patch.object(enrich, "_katana", side_effect=lambda *a: calls.append("katana") or ["http://192.0.2.1:80/a"]), \
                mock.patch.object(enrich, "_hakrawler", side_effect=lambda *a: calls.append("hakrawler") or []):
            urls = enrich.katana_crawl(["http://192.0.2.1:80"], {"katana_enabled": "1"})
        self.assertEqual(calls, ["katana"])
        self.assertEqual(urls, ["http://192.0.2.1:80/a"])
        cmd = enrich.katana_cmd("katana", "/tmp/l", 90)
        for f in ("-duc", "-jc"):
            self.assertIn(f, cmd)
        self.assertEqual(cmd[cmd.index("-fs") + 1], "fqdn")
        self.assertNotIn("-headless", cmd)


class PolicyTests(unittest.TestCase):
    def test_nuclei_is_a_step_again(self):
        self.assertNotIn("nuclei", policy.REMOVED_STEPS)
        self.assertIn("bbot", policy.REMOVED_STEPS)
        self.assertTrue(policy.PROFILES["standard"]["nuclei"])
        self.assertTrue(policy.PROFILES["complete"]["nuclei"])
        self.assertIn("httpx", policy.PROFILES["basic"]["web"])
        ok, errs = policy.validate(dict(policy.PROFILES["standard"]))
        self.assertEqual(errs, [])
        self.assertTrue(ok["nuclei"])
        self.assertEqual(policy.effective_settings({}, ok)["nuclei_enabled"], "1")
        self.assertEqual(policy.WEB_LABEL["httpx"], "httpx")
        self.assertEqual({"naabu", "chaos"}, policy.REMOVED_TOKENS)

    def test_a_standard_policy_saved_while_nuclei_was_removed_reads_as_standard(self):
        from easm import db
        db.init_db() if hasattr(db, "init_db") else None
        c = db.get_conn()
        policy.init_schema(c)
        c.execute("DELETE FROM scan_policies")
        c.execute("INSERT INTO scan_policies(cadence, steps) VALUES ('weekly', ?)",
                  (json.dumps(dict(policy.PROFILES["standard"], nuclei=False)),))
        c.commit()
        try:
            self.assertTrue(policy.get("weekly")["nuclei"])
            self.assertEqual(policy.profile_of(policy.get("weekly")), "standard")
        finally:
            c.execute("DELETE FROM scan_policies")
            c.commit()

    def test_preview_shows_the_pd_commands(self):
        with mock.patch.object(enrich, "pd_resolvers", return_value=None):
            prev = scanner.command_preview(policy.PROFILES["standard"], {})
        tools = {c["tool"] for step in prev.values() for c in step}
        for t in ("nuclei", "httpx", "tlsx", "katana", "subfinder", "dnsx"):
            self.assertIn(t, tools)
        for step in prev.values():
            for c in step:
                if c["tool"] == "nuclei":
                    self.assertIn("-ni", c["cmd"].split())


if __name__ == "__main__":
    unittest.main()

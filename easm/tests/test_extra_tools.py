"""The tools added in Dec 2026, none able to call a callback service: the local CDN / cloud-edge check from the
providers' published IP range lists (replaced cdncheck), findomain (passive sub-domains), gospider (crawler) and
xnLinkFinder (endpoints from the crawled HTML / JS). Network and subprocesses are mocked.
    python -m pytest easm/tests/test_extra_tools.py
"""
import json
import os
import re
import shutil
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from easm import cdnranges, db, egress, enrich, osint, policy, scanner, sources

ROOT = Path(__file__).resolve().parents[2]
_TMP = None


def setUpModule():
    global _TMP
    _TMP = tempfile.mkdtemp(prefix="easm-extra-")


def tearDownModule():
    shutil.rmtree(_TMP, ignore_errors=True)


def _no_tset():
    return mock.patch.object(enrich, "_tset", side_effect=lambda k, d: d)


def _tools(**paths):
    return mock.patch.object(sources, "tool_exe", side_effect=lambda k: paths.get(k))


class _Calls:
    """A stand-in for procutil.run_bounded that answers per tool and records every command."""

    def __init__(self, answers):
        self.answers, self.calls = answers, []

    def __call__(self, cmd, timeout, input=None, cancel_event=None, **kw):   # noqa: A002
        self.calls.append({"cmd": list(cmd), "input": input, "kw": kw, "timeout": timeout})
        ans = self.answers.get(os.path.basename(cmd[0]), "")
        if callable(ans):
            ans = ans(cmd, kw)
        if isinstance(ans, BaseException):
            raise ans
        return subprocess.CompletedProcess(cmd, 0, ans, "")

    def of(self, tool):
        return [c for c in self.calls if os.path.basename(c["cmd"][0]) == tool]


# ------------------------------------------------------------------ CDN / cloud-edge ranges
class CdnRangesTests(unittest.TestCase):
    def setUp(self):
        self.rt = os.path.join(_TMP, f"rt-{time.time_ns()}.json")
        self._env = mock.patch.dict(os.environ, {"EASM_CDN_RANGES_PATH": self.rt})
        self._env.start()
        cdnranges._STATE.update(index=None, key=None, refreshing=False, attempt=0.0)

    def tearDown(self):
        self._env.stop()
        cdnranges._STATE.update(index=None, key=None, refreshing=False, attempt=0.0)

    def test_shipped_seed_classifies_every_provider_offline(self):
        data = json.load(open(cdnranges.SHIPPED))
        self.assertTrue({"cloudflare", "fastly", "cloudfront", "google", "akamai"} <= set(data["providers"]))
        got = cdnranges.classify(["104.16.1.1", "151.101.65.140", "13.33.1.1", "142.250.1.1", "23.1.2.3",
                                  "2606:4700::6810:1", "198.51.100.7", "45.33.32.156"])
        self.assertEqual(got, {"104.16.1.1": "cloudflare", "151.101.65.140": "fastly", "13.33.1.1": "cloudfront",
                               "142.250.1.1": "google", "23.1.2.3": "akamai", "2606:4700::6810:1": "cloudflare"})
        self.assertIsNone(cdnranges.provider_of("not-an-ip"))

    def test_the_seed_is_old_so_the_first_online_scanner_refreshes(self):
        self.assertTrue(cdnranges.refresh_due({}))

    def test_longest_prefix_and_google_cloud_exclusion(self):
        idx = cdnranges.Index({"providers": {
            "google": {"ranges": ["34.0.0.0/8"], "exclude": ["34.64.0.0/10"]},
            "fastly": {"ranges": ["10.0.0.0/8"]}, "cloudflare": {"ranges": ["10.1.0.0/16", "bad"]}}})
        self.assertEqual(idx.lookup("34.1.2.3"), "google")
        self.assertIsNone(idx.lookup("34.64.1.1"))           # a Google Cloud tenant is not a shared edge
        self.assertEqual(idx.lookup("10.1.2.3"), "cloudflare")   # the more specific range wins
        self.assertEqual(idx.lookup("10.2.2.3"), "fastly")
        self.assertEqual(idx.lookup("::ffff:10.1.2.3"), "cloudflare")

    def _fake_get(self, answers):
        def get(url, timeout=12, headers=None, auth=None, retries=3):
            for k, v in answers.items():
                if k in url:
                    return (None, v) if isinstance(v, str) else (v, None)
            return None, "timed out"
        return get

    def test_refresh_merges_good_answers_and_keeps_failed_providers(self):
        cf = {"result": {"ipv4_cidrs": [f"104.{i}.0.0/16" for i in range(16, 24)], "ipv6_cidrs": ["2606:4700::/32"]}}
        aws = {"prefixes": [{"ip_prefix": f"54.{i}.0.0/16", "service": "CLOUDFRONT"} for i in range(12)]
               + [{"ip_prefix": "3.0.0.0/15", "service": "EC2"}],
               "ipv6_prefixes": [{"ipv6_prefix": "2600:9000::/28", "service": "CLOUDFRONT"}]}
        goog = {"prefixes": [{"ipv4Prefix": f"{i}.0.0.0/8"} for i in range(30, 45)] + [{"ipv6Prefix": "2001:4860::/32"}]}
        cloud = {"prefixes": [{"ipv4Prefix": "34.64.0.0/10"}]}
        fastly = {"addresses": ["1.2.3.0/24"], "ipv6_addresses": []}     # too few: must not wipe the seed
        answers = {"api.cloudflare.com": cf, "ip-ranges.amazonaws.com": aws, "goog.json": goog, "cloud.json": cloud,
                   "api.fastly.com": fastly, "stat.ripe.net": "HTTP 503"}
        with mock.patch.object(sources, "_get", side_effect=self._fake_get(answers)):
            data, report = cdnranges.refresh(out=self.rt, timeout=5)
        self.assertEqual(report["cloudflare"], 9)
        self.assertEqual(report["cloudfront"], 13)
        self.assertTrue(str(report["fastly"]).startswith("error"))
        self.assertTrue(str(report["akamai"]).startswith("error"))
        on_disk = json.load(open(self.rt))
        self.assertNotIn("3.0.0.0/15", on_disk["providers"]["cloudfront"]["ranges"])   # the rest of AWS is not CDN
        self.assertEqual(on_disk["providers"]["google"]["exclude"], ["34.64.0.0/10"])
        self.assertTrue(on_disk["providers"]["fastly"]["seed"])     # kept from the seed
        self.assertIn("151.101.0.0/16", on_disk["providers"]["fastly"]["ranges"])
        # the newer runtime copy is the one in use now
        self.assertEqual(cdnranges.provider_of("104.20.1.1"), "cloudflare")
        self.assertEqual(cdnranges.provider_of("54.3.1.1"), "cloudfront")
        self.assertIsNone(cdnranges.provider_of("34.65.0.1"))
        self.assertEqual(cdnranges.provider_of("151.101.1.1"), "fastly")
        self.assertFalse(cdnranges.refresh_due({}))       # just refreshed: not due for a week

    def test_cloudflare_falls_back_to_the_plain_text_lists(self):
        class R:
            status_code = 200

            def __init__(self, text):
                self.text = text
        texts = {"ips-v4": "\n".join(f"173.{i}.0.0/16" for i in range(6)) + "\n", "ips-v6": "2400:cb00::/32\n"}
        sess = mock.Mock()
        sess.get.side_effect = lambda url, timeout=None: R(next(v for k, v in texts.items() if k in url))
        with mock.patch.object(sources, "_get", return_value=(None, "HTTP 403")), \
                mock.patch.object(sources, "_session", return_value=sess):
            res = cdnranges.fetch_cloudflare(5)
        self.assertEqual(len(res["ranges"]), 7)

    def test_akamai_comes_from_its_announced_prefixes(self):
        seen = []

        def get(url, **kw):
            seen.append(url)
            return {"data": {"prefixes": [{"prefix": "23.0.0.0/12"}, {"prefix": "2a02:26f0::/29"}]}}, None
        with mock.patch.object(sources, "_get", side_effect=get):
            res = cdnranges.fetch_akamai(5)
        self.assertTrue(all("stat.ripe.net" in u for u in seen))
        self.assertTrue(any("AS20940" in u for u in seen))
        self.assertFalse(any("AS63949" in u for u in seen))    # Linode servers are rented, not an edge
        self.assertIn("23.0.0.0/12", res["ranges"])

    def test_no_refresh_offline_when_switched_off_or_too_soon(self):
        with mock.patch.dict(os.environ, {"EASM_OFFLINE": "1"}):
            self.assertFalse(cdnranges.refresh_due({}))
            with mock.patch.object(cdnranges, "refresh") as r:
                self.assertFalse(cdnranges.maybe_refresh({}, background=False))
                r.assert_not_called()
        with mock.patch.dict(os.environ, {"EASM_OFFLINE": "0"}):
            self.assertFalse(cdnranges.refresh_due({"cdn_ranges_refresh_days": "0"}))
            self.assertFalse(cdnranges.refresh_due({"cdncheck_enabled": "0"}))
            with mock.patch.object(cdnranges, "refresh", return_value=({}, {})) as r:
                self.assertTrue(cdnranges.maybe_refresh({"cdn_ranges_timeout": "7"}, background=False))
                r.assert_called_once_with(timeout=7)
                # a failed attempt is not repeated on every scan
                self.assertFalse(cdnranges.maybe_refresh({}, background=False))

    def test_scanner_cdn_classify_uses_the_local_lists(self):
        with mock.patch.object(cdnranges, "maybe_refresh") as mr:
            got = scanner.cdn_classify(["104.16.1.1", "198.51.100.7", "104.16.1.1"], {})
        self.assertEqual(got, {"104.16.1.1": "cloudflare"})
        mr.assert_called_once()
        self.assertEqual(scanner.cdn_classify(["104.16.1.1"], {"cdncheck_enabled": "0"}), {})
        self.assertEqual(scanner.cdn_classify(["104.16.1.1"], {"cdn_skip_full_sweep": "0"}), {})
        with mock.patch.object(cdnranges, "maybe_refresh", side_effect=RuntimeError("x")), \
                mock.patch.object(cdnranges, "classify", side_effect=ValueError("broken list")):
            self.assertEqual(scanner.cdn_classify(["104.16.1.1"], {}), {})

    def test_cli_refresh_exit_code(self):
        with mock.patch.object(cdnranges, "refresh", return_value=({}, {"cloudflare": "error: x"})):
            self.assertEqual(cdnranges._main(["refresh", "--out", self.rt]), 1)
        with mock.patch.object(cdnranges, "refresh", return_value=({}, {"cloudflare": 15})):
            self.assertEqual(cdnranges._main(["refresh", "--out", self.rt]), 0)


# ------------------------------------------------------------------ findomain
class FindomainTests(unittest.TestCase):
    def test_runs_passive_only_with_a_scrubbed_environment(self):
        fake = _Calls({"findomain": "a.example.com\nwww.example.com\nevil.other.org\n*.b.example.com\n"})
        env = {"findomain_discord_webhook": "https://discord.invalid/x", "FINDOMAIN_VIRUSTOTAL_TOKEN": "t",
               "PATH": os.environ.get("PATH", "")}
        with _tools(findomain="/usr/local/bin/findomain"), _no_tset(), mock.patch.dict(os.environ, env), \
                mock.patch.object(enrich.procutil, "run_bounded", side_effect=fake):
            got = osint.findomain("example.com")
        self.assertEqual(got, {"a.example.com", "www.example.com", "b.example.com"})
        call = fake.of("findomain")[0]
        self.assertEqual(call["cmd"][1:], ["-t", "example.com", "-q"])
        for flag in ("-m", "--monitoring-flag", "--external-subdomains", "-r", "--pscan", "-c"):
            self.assertNotIn(flag, call["cmd"])
        self.assertFalse([k for k in call["kw"]["env"] if "findomain" in k.lower()])
        self.assertEqual(call["kw"]["env"]["HOME"], call["kw"]["cwd"])
        self.assertEqual(call["timeout"], 60)

    def test_partial_output_is_kept_on_timeout_and_bad_domains_are_refused(self):
        boom = subprocess.TimeoutExpired(["findomain"], 60, output="x.example.com\n")
        fake = _Calls({"findomain": boom})
        with _tools(findomain="/usr/local/bin/findomain"), _no_tset(), \
                mock.patch.object(enrich.procutil, "run_bounded", side_effect=fake):
            self.assertEqual(osint.findomain("example.com"), {"x.example.com"})
            self.assertEqual(osint.findomain("-rf; example"), set())
        self.assertEqual(len(fake.calls), 1)

    def test_gathered_beside_gau_when_switched_on(self):
        with _tools(findomain="/usr/local/bin/findomain"), \
                mock.patch.object(osint, "findomain", return_value={"f.example.com"}) as fd, \
                mock.patch.object(osint, "cached_call", side_effect=lambda ns, k, ttl, fn: fn()):
            got = osint.gather_subdomains("example.com", {k: "0" for k in (
                "osint_hackertarget", "osint_wayback", "osint_certspotter", "osint_rapiddns", "osint_anubis",
                "osint_alienvault", "gau_enabled")})
            self.assertEqual(got, {"f.example.com": "findomain"})
            fd.reset_mock()
            off = {k: "0" for k in ("osint_hackertarget", "osint_wayback", "osint_certspotter", "osint_rapiddns",
                                    "osint_anubis", "osint_alienvault", "gau_enabled", "findomain_enabled")}
            self.assertEqual(osint.gather_subdomains("example.com", off), {})
            fd.assert_not_called()

    def test_on_in_both_profiles_and_stored_profile_lists_gain_it(self):
        for prof in ("standard", "complete"):
            pol = policy.PROFILES[prof]
            self.assertIn("findomain", pol["osint_sources"])
            self.assertEqual(policy.effective_settings({}, pol)["findomain_enabled"], "1")
        no = dict(policy.PROFILES["standard"], osint_sources=[t for t in policy.FAST_OSINT if t != "findomain"])
        self.assertEqual(policy.effective_settings({}, no)["findomain_enabled"], "0")
        old_fast = [t for t in policy.FAST_OSINT if t != "findomain"]
        self.assertIn("findomain", policy._migrate({"osint_sources": old_fast})["osint_sources"])
        custom = ["hackertarget", "anubis"]
        self.assertEqual(policy._migrate({"osint_sources": custom})["osint_sources"], custom)   # an edited list stays
        migrated, errs = policy.validate({**policy.PROFILES["standard"], **policy._migrate({"osint_sources": old_fast})})
        self.assertFalse(errs)
        self.assertEqual(policy.profile_of(migrated), "standard")


# ------------------------------------------------------------------ gospider + xnLinkFinder in the crawl step
class _Resp:
    def __init__(self, body, ctype="text/html"):
        self.status_code = 200
        self.headers = {"content-type": ctype}
        self.raw = mock.Mock()
        self.raw.read.return_value = body

    def close(self):
        pass


class CrawlTests(unittest.TestCase):
    BASES = ["http://198.51.100.7:80", "https://198.51.100.7:443"]

    def test_gospider_is_off_by_default_and_hakrawler_still_runs(self):
        fake = _Calls({"hakrawler": "http://198.51.100.7:80/a\nhttp://elsewhere.example/x\n"})
        with _tools(hakrawler="/usr/local/bin/hakrawler", gospider="/usr/local/bin/gospider",
                    xnlinkfinder="/usr/local/bin/xnLinkFinder"), _no_tset(), \
                mock.patch.object(enrich.procutil, "run_bounded", side_effect=fake):
            urls = enrich.katana_crawl(self.BASES, {"katana_enabled": "1"})
        self.assertEqual(urls, ["http://198.51.100.7:80/a"])   # off-site output is dropped
        self.assertEqual([os.path.basename(c["cmd"][0]) for c in fake.calls], ["hakrawler"])
        self.assertEqual(db.DEFAULT_SETTINGS["gospider_enabled"], "0")
        self.assertEqual(db.DEFAULT_SETTINGS["xnlinkfinder_enabled"], "0")

    def test_gospider_beside_hakrawler_stays_on_the_site(self):
        fake = _Calls({
            "hakrawler": "http://198.51.100.7:80/a\n",
            "gospider": ("[href] - http://198.51.100.7:80/b\nhttps://198.51.100.7:443/c.js\n"
                         "[subdomains] - http://cdn.thirdparty.example/lib.js\nhttp://198.51.100.7:80/a\n"),
        })
        with _tools(hakrawler="/usr/local/bin/hakrawler", gospider="/usr/local/bin/gospider"), _no_tset(), \
                mock.patch.object(enrich.procutil, "run_bounded", side_effect=fake):
            urls = enrich.katana_crawl(self.BASES, {"katana_enabled": "1", "gospider_enabled": "1",
                                                    "gospider_timeout": "33"})
        self.assertEqual(sorted(urls), ["http://198.51.100.7:80/a", "http://198.51.100.7:80/b",
                                        "https://198.51.100.7:443/c.js"])
        g = fake.of("gospider")[0]
        for flag in ("-a", "--other-source", "-w", "--include-subs", "--subs", "-r", "--include-other-source"):
            self.assertNotIn(flag, g["cmd"])
        self.assertIn("--no-redirect", g["cmd"])
        self.assertEqual(g["cmd"][g["cmd"].index("--whitelist-domain") + 1], "198.51.100.7")
        self.assertEqual(g["timeout"], 33)

    def test_gospider_alone_runs_the_crawl_step(self):
        s = {"katana_enabled": "1", "gospider_enabled": "1"}
        with _tools(gospider="/usr/local/bin/gospider"):
            self.assertTrue(enrich.crawl_ready(s))
            self.assertFalse(enrich.crawl_ready({"katana_enabled": "1"}))
            self.assertFalse(enrich.crawl_ready({**s, "katana_enabled": "0"}))

    def test_gospider_partial_output_survives_its_time_limit(self):
        boom = subprocess.TimeoutExpired(["gospider"], 60, output="http://198.51.100.7:80/late\n")
        fake = _Calls({"gospider": boom})
        with _tools(gospider="/usr/local/bin/gospider"), _no_tset(), \
                mock.patch.object(enrich.procutil, "run_bounded", side_effect=fake):
            self.assertEqual(enrich.gospider_crawl(self.BASES[:1]), ["http://198.51.100.7:80/late"])

    def test_xnlinkfinder_reads_fetched_files_and_keeps_same_host_links(self):
        pages = {"http://198.51.100.7:80/": _Resp(b"<a href='/api/v1/users'>x</a>"),
                 "http://198.51.100.7:80/app.js": _Resp(b"fetch('/api/v2/orders')", "application/javascript")}
        fetched = []

        def get_same_host(url, timeout=8, max_redirects=5):
            fetched.append(url)
            return pages.get(url)
        seen = {}

        def xnl(cmd, kw):
            folder = cmd[cmd.index("-i") + 1]
            seen["files"] = sorted(os.listdir(folder))
            seen["cmd"] = cmd
            return ("/api/v1/users\nhttp://198.51.100.7:80/api/v2/orders\nhttps://evil.example/collect\n"
                    "//198.51.100.7:80/proto-rel\nrelative/thing\n/logo.png\nnot a link\n")
        fake = _Calls({"hakrawler": "http://198.51.100.7:80/app.js\nhttp://198.51.100.7:80/style.css\n",
                       "xnLinkFinder": xnl})
        with _tools(hakrawler="/usr/local/bin/hakrawler", xnlinkfinder="/usr/local/bin/xnLinkFinder"), _no_tset(), \
                mock.patch.object(enrich, "_get_same_host", side_effect=get_same_host), \
                mock.patch.object(enrich.procutil, "run_bounded", side_effect=fake):
            urls = enrich.katana_crawl(["http://198.51.100.7:80/"], {"katana_enabled": "1", "xnlinkfinder_enabled": "1"})
        self.assertNotIn("http://198.51.100.7:80/style.css", fetched)     # no point reading a stylesheet
        self.assertEqual(seen["files"], ["p0000.html", "p0001.js"])
        cmd = seen["cmd"]
        self.assertTrue(os.path.isabs(cmd[cmd.index("-i") + 1]))          # a folder of files: xnLinkFinder fetches nothing
        self.assertEqual(cmd[cmd.index("-sp") + 1], "http://198.51.100.7:80")
        self.assertEqual(cmd[cmd.index("-sf") + 1], "198.51.100.7")
        self.assertIn("-o", cmd)
        self.assertIn("http://198.51.100.7:80/api/v1/users", urls)
        self.assertIn("http://198.51.100.7:80/api/v2/orders", urls)
        self.assertIn("http://198.51.100.7:80/proto-rel", urls)
        self.assertFalse([u for u in urls if "evil.example" in u or u.endswith(".png") or "relative" in u])

    def test_xnlinkfinder_skipped_when_no_page_could_be_fetched(self):
        fake = _Calls({})
        with _tools(xnlinkfinder="/usr/local/bin/xnLinkFinder"), _no_tset(), \
                mock.patch.object(enrich, "_get_same_host", return_value=None), \
                mock.patch.object(enrich.procutil, "run_bounded", side_effect=fake):
            self.assertEqual(enrich.xnlinkfinder_links(["http://198.51.100.7/"]), [])
        self.assertEqual(fake.calls, [])


# ------------------------------------------------------------------ wiring: registry, settings, image, UI
class WiringTests(unittest.TestCase):
    NEW = ("findomain", "gospider", "xnlinkfinder")

    def test_registered_and_not_banned(self):
        keys = {t["key"]: t for t in sources.TOOLS}
        for k in self.NEW:
            self.assertIn(k, keys)
            self.assertFalse(egress.banned(k))
            for b in keys[k]["bins"]:
                self.assertFalse(egress.banned(b))
        self.assertTrue(egress.banned("cdncheck"))     # still refused: the local lists replaced it
        self.assertEqual(enrich._engine_token("/usr/local/bin/xnLinkFinder"), "xnlinkfinder")

    def test_each_tool_has_a_switch_and_a_time_limit(self):
        d = db.DEFAULT_SETTINGS
        for k in ("findomain_timeout", "gospider_timeout", "xnlinkfinder_timeout", "cdn_ranges_timeout",
                  "cdn_ranges_refresh_days", "findomain_enabled", "gospider_enabled", "xnlinkfinder_enabled"):
            self.assertIn(k, d)
        from easm import server
        for k in ("findomain_timeout", "gospider_timeout", "xnlinkfinder_timeout", "cdn_ranges_timeout"):
            self.assertIn(k, server._NUM_SETTINGS)
        for k in self.NEW:
            self.assertEqual(server.ENGINE_SWITCH[k], f"{k}_enabled")

    def test_connectors_page_fields(self):
        js = (ROOT / "easm" / "static" / "r7views.js").read_text()
        order = re.search(r"R7_ENGINE_ORDER = \[([^\]]*)\]", js).group(1)
        for k in self.NEW:
            self.assertIn(f'"{k}"', order)
            self.assertRegex(js, rf'{k}: {{ sw: "{k}_enabled".*r7f\("{k}_timeout"')
        self.assertIn('r7f("cdn_ranges_timeout"', js)

    def test_image_installs_and_smoke_tests_them(self):
        df = (ROOT / "easm" / "Dockerfile").read_text()
        self.assertIn("github.com/jaeles-project/gospider@", df)
        self.assertIn("pip install --no-cache-dir --timeout 120 --retries 5 xnLinkFinder", df)
        self.assertIn("Findomain/Findomain/releases/latest/download/", df)
        self.assertIn("python -m easm.cdnranges refresh", df)
        self.assertIn("COPY easm/ranges/ easm/ranges/", df)
        self.assertIn("easm/cdnranges.py", df)
        wf = (ROOT / ".github" / "workflows" / "aether-scan-image.yml").read_text()
        required = re.search(r"for t in (nmap [^;]*);", wf).group(1).split()
        self.assertIn("gospider", required)
        self.assertNotIn("findomain", required)
        self.assertIn("for t in findomain xnLinkFinder", wf)

    def test_shipped_list_is_tracked_not_in_the_ignored_data_folder(self):
        self.assertTrue(os.path.isfile(cdnranges.SHIPPED))
        self.assertNotIn(os.sep + "data" + os.sep, cdnranges.SHIPPED)


class RunPartialTests(unittest.TestCase):
    def test_partial_returns_what_was_printed_and_still_marks_no_answer(self):
        boom = subprocess.TimeoutExpired(["gospider"], 1, output="http://x/1\n")
        sink = set()
        tok = enrich._engine_sink.set(sink)
        try:
            with mock.patch.object(enrich.procutil, "run_bounded", side_effect=boom):
                self.assertEqual(enrich._run(["/usr/bin/gospider"], timeout=1, partial=True), "http://x/1\n")
                self.assertEqual(enrich._run(["/usr/bin/gospider"], timeout=1), "")
        finally:
            enrich._engine_sink.reset(tok)
        self.assertIn("gospider", sink)


if __name__ == "__main__":
    unittest.main()

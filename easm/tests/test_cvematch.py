"""cvematch tests: HTTP and cache are mocked, no network."""
import unittest
from concurrent.futures import Future
from unittest import mock

from easm import cvematch


def passthrough(namespace, key, ttl, fn, neg_ttl=0):
    return fn()


def vulners_ok(items):
    return {"result": "OK", "data": {"search": [{"_source": i} for i in items]}}


class _Serial:
    """Executor stand-in that runs each job at submit time, in order."""
    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def submit(self, fn, *a):
        f = Future()
        f.set_result(fn(*a))
        return f


APACHE = {"port": 80, "proto": "tcp", "product": "Apache httpd", "version": "2.4.7",
          "cpe": ["cpe:/a:apache:http_server:2.4.7"]}


class Base(unittest.TestCase):
    def setUp(self):
        self.get = mock.patch.object(cvematch.sources, "_get").start()
        self.cache = mock.patch.object(cvematch.sources, "cached_call", side_effect=passthrough).start()
        self.sleep = mock.patch.object(cvematch.time, "sleep").start()
        self.kev = mock.patch.object(cvematch.sources, "kev_epss", return_value={}).start()   # no KEV / EPSS download
        self.addCleanup(mock.patch.stopall)


class CpeTests(unittest.TestCase):
    def test_22_to_23(self):
        self.assertEqual(cvematch.to_cpe23("cpe:/a:apache:http_server:2.4.7"),
                         "cpe:2.3:a:apache:http_server:2.4.7:*:*:*:*:*:*:*")
        self.assertEqual(cvematch.to_cpe23("cpe:/a:OpenBSD:OpenSSH:6.6.1p1"),
                         "cpe:2.3:a:openbsd:openssh:6.6.1p1:*:*:*:*:*:*:*")
        self.assertEqual(cvematch.to_cpe23("cpe:/a:x:y%21z:1.0"), "cpe:2.3:a:x:y\\!z:1.0:*:*:*:*:*:*:*")
        self.assertEqual(cvematch.cpe_version("cpe:/o:linux:linux_kernel"), "")

    def test_cpes_of(self):
        self.assertEqual(cvematch.cpes_of(APACHE), ["cpe:/a:apache:http_server:2.4.7"])
        self.assertEqual(cvematch.cpes_of({"port": 22, "product": "OpenSSH", "version": "6.6.1p1 Ubuntu 2ubuntu2.13"}),
                         ["cpe:/a:openbsd:openssh:6.6.1p1"])
        self.assertEqual(cvematch.cpes_of({"port": 80, "cpe": "cpe:/a:nginx:nginx", "version": "1.18.0"}),
                         ["cpe:/a:nginx:nginx:1.18.0"])
        self.assertEqual(cvematch.cpes_of({"port": 80, "product": "nginx", "cpe": "cpe:/a:nginx:nginx"}), [])
        self.assertEqual(cvematch.cpes_of({"port": 9, "product": "Unknown thing", "version": "1.0"}), [])


class MatchTests(Base):
    def test_vulners_parse_filter_cap_severity(self):
        items = [
            {"id": "CVE-2017-15715", "type": "cve", "cvss": {"score": 8.1}},
            {"id": "CVE-2021-1", "type": "cve", "cvss": {"score": 9.8}},
            {"id": "CVE-2021-2", "type": "cve", "cvss": {"score": 5.0}},
            {"id": "CVE-2021-3", "type": "cve", "cvss": {"score": 2.0}},       # below min CVSS
            {"id": "CVE-2021-4", "type": "cve", "cvss": {}},                   # unknown CVSS kept
            {"id": "EDB-ID:1", "type": "exploitdb", "cvss": {"score": 10}},    # not a CVE
        ]
        self.get.return_value = (vulners_ok(items), None)
        out = cvematch.match_ports([APACHE], {"cve_match_max_per_port": "3"})
        self.assertEqual([f["vuln_id"] for f in out], ["CVE-2021-1", "CVE-2017-15715", "CVE-2021-2"])
        f = out[1]
        self.assertEqual(f, {
            "port": 80, "vuln_id": "CVE-2017-15715", "name": "Apache httpd 2.4.7: CVE-2017-15715",
            "severity": "high", "cvss": 8.1, "source": "cve-match", "category": "Known CVE (version match)",
            "kev": 0, "epss": 0, "remediation": "Upgrade Apache httpd past 2.4.7 (vendor fix for CVE-2017-15715).",
            "info": {"cpe": "cpe:2.3:a:apache:http_server:2.4.7:*:*:*:*:*:*:*", "matched_by": "vulners",
                     "version_match": True}})
        self.assertEqual(out[0]["severity"], "critical")
        self.assertEqual(out[2]["severity"], "medium")
        url = self.get.call_args[0][0]
        self.assertTrue(url.startswith("https://vulners.com/api/v3/burp/software/?software=cpe%3A%2Fa%3Aapache"))
        self.assertIn("version=2.4.7&type=cpe", url)
        # unknown CVSS is kept, sorted last
        out = cvematch.match_ports([APACHE], {})
        self.assertEqual(out[-1]["vuln_id"], "CVE-2021-4")
        self.assertEqual(out[-1]["severity"], "unknown")
        self.assertNotIn("CVE-2021-3", [f["vuln_id"] for f in out])

    def test_fallback_to_nvd(self):
        nvd = {"vulnerabilities": [{"cve": {"id": "CVE-2014-0226", "metrics": {
            "cvssMetricV2": [{"cvssData": {"baseScore": 6.8}}]}}}, {"cve": {"id": "CVE-2022-22720", "metrics": {
            "cvssMetricV31": [{"cvssData": {"baseScore": 9.8}}], "cvssMetricV2": [{"cvssData": {"baseScore": 7.5}}]}}}]}
        self.get.side_effect = [(None, "connection refused"), (nvd, None)]
        out = cvematch.match_ports([APACHE], {"nvd_api_key": "k"})
        self.assertEqual([(f["vuln_id"], f["cvss"]) for f in out], [("CVE-2022-22720", 9.8), ("CVE-2014-0226", 6.8)])
        self.assertEqual(out[0]["info"]["matched_by"], "nvd")
        url, kw = self.get.call_args[0][0], self.get.call_args[1]
        self.assertTrue(url.startswith("https://services.nvd.nist.gov/rest/json/cves/2.0?virtualMatchString=cpe:2.3:a:apache"))
        self.assertEqual(kw["headers"], {"apiKey": "k"})
        self.assertEqual(cvematch.last_errors, {})

    def test_both_fail_records_error(self):
        self.get.return_value = (None, "timed out")
        self.assertEqual(cvematch.match_ports([APACHE], {}), [])
        self.assertIn("cpe:/a:apache:http_server:2.4.7", cvematch.last_errors)
        self.assertIsNone(self.get.call_args_list[-1][1]["headers"])   # no key -> no apiKey header

    def test_port_without_version_skipped(self):
        out = cvematch.match_ports([{"port": 443, "product": "nginx", "cpe": ["cpe:/a:nginx:nginx"]}], {})
        self.assertEqual(out, [])
        self.get.assert_not_called()

    def test_dedupe(self):
        self.get.return_value = (vulners_ok([{"id": "CVE-2017-15715", "type": "cve", "cvss": {"score": 8.1}}]), None)
        p = dict(APACHE, cpe=["cpe:/a:apache:http_server:2.4.7", "cpe:/a:apache:http_server:2.4.7"])
        out = cvematch.match_ports([p, dict(APACHE), dict(APACHE, port=8080)], {})
        self.assertEqual(sorted((f["port"], f["vuln_id"]) for f in out),
                         [(80, "CVE-2017-15715"), (8080, "CVE-2017-15715")])
        self.assertEqual(self.get.call_count, 1)          # one lookup per distinct CPE

    def test_budget_stop(self):
        out = cvematch.match_ports([APACHE], {"cve_match_budget": "0.0000001"})
        self.assertEqual(out, [])
        self.get.assert_not_called()
        self.assertEqual(cvematch.last_errors["cpe:/a:apache:http_server:2.4.7"], "time budget")

    def test_budget_stops_later_lookups(self):
        clock = [1000.0]
        mock.patch.object(cvematch.time, "monotonic", side_effect=lambda: clock[0]).start()

        def slow_get(url, **kw):
            clock[0] += 50   # each lookup "takes" 50 s of a 60 s budget
            return vulners_ok([{"id": "CVE-2020-1", "type": "cve", "cvss": {"score": 7}}]), None
        self.get.side_effect = slow_get
        ports = [dict(APACHE, port=80 + i, cpe=[f"cpe:/a:apache:http_server:2.4.{i}"]) for i in range(6)]
        # run serially so the fake clock is deterministic
        with mock.patch.object(cvematch, "ThreadPoolExecutor", lambda max_workers: _Serial()):
            out = cvematch.match_ports(ports, {"cve_match_budget": "60"})
        self.assertEqual(self.get.call_count, 2)
        self.assertEqual(len(out), 2)
        self.assertEqual(sum(v == "time budget" for v in cvematch.last_errors.values()), 4)

    def test_errors_are_per_thread(self):
        """Two hosts' calls on two verify threads: one host's error list is neither cleared by nor mixed into the
        other's (a shared dict raised 'changed size during iteration' and lost a host's nmap result)."""
        import threading
        self.get.return_value = (None, "timed out")
        gate_a, gate_b = threading.Event(), threading.Event()
        seen = {}

        def host_a():
            cvematch.match_ports([APACHE], {})
            gate_a.set()
            gate_b.wait(5)                 # host B's call runs (and starts with an empty list) in between
            seen["a"] = dict(cvematch.last_errors)

        def host_b():
            gate_a.wait(5)
            cvematch.match_ports([{"port": 22, "product": "OpenSSH", "version": "1.0"}], {})
            seen["b"] = dict(cvematch.last_errors)
            gate_b.set()
        ts = [threading.Thread(target=host_a), threading.Thread(target=host_b)]
        for t in ts:
            t.start()
        for t in ts:
            t.join(10)
        self.assertEqual(list(seen["a"]), ["cpe:/a:apache:http_server:2.4.7"])
        self.assertEqual(list(seen["b"]), ["cpe:/a:openbsd:openssh:1.0"])
        self.assertEqual(dict(cvematch.last_errors), {})   # this (test) thread made no call

    def test_cache_used_and_list_value_accepted(self):
        self.cache.side_effect = lambda ns, key, ttl, fn, neg_ttl=0: [
            {"by": "vulners", "cves": [["CVE-2017-15715", 8.1]]}, None]
        out = cvematch.match_ports([APACHE], {})
        self.assertEqual([f["vuln_id"] for f in out], ["CVE-2017-15715"])
        ns, key, ttl = self.cache.call_args[0][:3]
        self.assertEqual((ns, key, ttl), ("cvematch", "cpe:2.3:a:apache:http_server:2.4.7:*:*:*:*:*:*:*", 7 * 86400))
        self.get.assert_not_called()


class ConcurrencyAndBackoffTests(Base):
    def tearDown(self):
        from easm import outside
        outside.reset()
        super().tearDown()

    def test_each_call_reports_its_own_errors_when_hosts_run_side_by_side(self):
        import threading
        gate = threading.Barrier(2)

        def get(url, **kw):
            gate.wait(timeout=5)   # both hosts' lookups are in flight at once
            return (None, "refused for " + ("2.4.7" if "2.4.7" in url else "1.14.0"))
        self.get.side_effect = get
        nginx = {"port": 80, "proto": "tcp", "product": "nginx", "version": "1.14.0", "cpe": ["cpe:/a:nginx:nginx:1.14.0"]}
        res = {}

        def run(name, port):
            errs = {}
            cvematch.match_ports([port], {"nvd_api_key": "k"}, errors=errs)
            res[name] = errs
        ts = [threading.Thread(target=run, args=("apache", APACHE)), threading.Thread(target=run, args=("nginx", nginx))]
        for t in ts:
            t.start()
        for t in ts:
            t.join(10)
        self.assertEqual(list(res["apache"]), ["cpe:/a:apache:http_server:2.4.7"])
        self.assertEqual(list(res["nginx"]), ["cpe:/a:nginx:nginx:1.14.0"])
        self.assertIn("2.4.7", res["apache"]["cpe:/a:apache:http_server:2.4.7"])

    def test_nvd_backing_off_costs_no_request_and_no_spacing(self):
        from easm import outside
        outside.trip("services.nvd.nist.gov", "the network proxy refused the connection")
        cvematch._nvd_last[0] = cvematch.time.monotonic()   # a request "just" went out: spacing would wait 6 s
        self.get.side_effect = None
        self.get.return_value = (None, "the network proxy refused the connection")   # vulners
        errs = {}
        self.assertEqual(cvematch.match_ports([APACHE], {}, errors=errs), [])
        self.assertEqual(self.get.call_count, 1)      # vulners only; NVD skipped while it backs off
        self.sleep.assert_not_called()                # and nobody waited out NVD's 6 s spacing for it
        self.assertIn("services.nvd.nist.gov", errs["cpe:/a:apache:http_server:2.4.7"])


if __name__ == "__main__":
    unittest.main()

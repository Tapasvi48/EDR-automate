"""Regression tests for two approved fixes:

1. No outside lookup (RDAP / whois, RIPEstat routing, Shodan InternetDB, VirusTotal …) is ever attempted for an
   address that is not globally routable (private, loopback, link-local, CGNAT 100.64.0.0/10, benchmarking
   198.18.0.0/15 — the demo data —, documentation ranges), and none at all when EASM_OFFLINE=1. The HTTP layer is
   patched and asserted not called.
2. The API's 404 handler keeps a generic message for unknown routes (no path echo) but passes through the detail our
   own endpoints raise ("Unknown seed", "No such profile", the prioritisation-off message), never anything that could
   expose the server's insides.
"""
import os
import shutil
import tempfile
import time
import unittest
from unittest import mock

import requests

from easm import db, enrich, intel, outside, server, sources

NON_GLOBAL = ["198.18.0.1", "198.19.255.254", "100.64.0.9", "100.127.1.1", "10.1.2.3", "172.16.5.5", "192.168.1.10",
              "127.0.0.1", "169.254.1.1", "192.0.2.10", "198.51.100.7", "203.0.113.5", "0.0.0.1", "224.0.0.5",
              "240.0.0.1", "::1", "fe80::1", "fd00::5", "2001:db8::1", "::ffff:10.0.0.1", "::ffff:198.18.0.1"]
GLOBAL = ["1.1.1.1", "8.8.8.8", "45.33.32.156", "2606:4700:4700::1111"]


def _close_conn():
    c = getattr(db._local, "conn", None)
    if c is not None:
        c.close()
        db._local.conn = None


class _HttpSpy:
    """Patches the lowest HTTP layer every outside lookup goes through (requests' adapter, and plain requests.get /
    requests.post used by a few probes) and records every call."""

    def __enter__(self):
        self.calls = []

        def send(adapter, request, *a, **kw):
            self.calls.append(request.url)
            raise AssertionError(f"outside request attempted: {request.url}")
        self._p = [mock.patch("requests.adapters.HTTPAdapter.send", send)]
        for p in self._p:
            p.start()
        return self

    def __exit__(self, *exc):
        for p in self._p:
            p.stop()
        return False


class AddressRuleTests(unittest.TestCase):
    def test_non_global_addresses_are_not_public(self):
        for ip in NON_GLOBAL:
            self.assertFalse(outside.is_global_address(ip), ip)
            self.assertFalse(intel.is_public(ip), ip)
            self.assertFalse(intel.may_lookup(ip)[0], ip)

    def test_global_addresses_are_public(self):
        for ip in GLOBAL:
            self.assertTrue(intel.is_public(ip), ip)
            with mock.patch.dict(os.environ, {"EASM_OFFLINE": "0"}):
                self.assertTrue(intel.may_lookup(ip)[0], ip)

    def test_not_an_address_is_not_public(self):
        for v in ("", "example.com", "198.18.0.0/15", "300.1.1.1"):
            self.assertFalse(outside.is_global_address(v), v)

    def test_offline_refuses_every_lookup(self):
        with mock.patch.dict(os.environ, {"EASM_OFFLINE": "1"}):
            self.assertTrue(outside.offline())
            self.assertFalse(intel.may_lookup("1.1.1.1")[0])
            self.assertIn("EASM_OFFLINE", outside.refuse_reason("https://crt.sh/?q=example.com"))

    def test_url_rule_spots_the_address_a_lookup_is_about(self):
        with mock.patch.dict(os.environ, {"EASM_OFFLINE": "0"}):
            self.assertTrue(outside.refuse_reason("https://rdap.org/ip/198.18.0.1"))
            self.assertTrue(outside.refuse_reason("https://internetdb.shodan.io/100.64.3.4"))
            self.assertTrue(outside.refuse_reason("https://stat.ripe.net/data/prefix-overview/data.json",
                                                  {"resource": "10.0.0.1"}))
            self.assertTrue(outside.refuse_reason("https://x.example/data?resource=192.168.0.1"))
            self.assertIsNone(outside.refuse_reason("https://rdap.org/ip/1.1.1.1"))
            self.assertIsNone(outside.refuse_reason("https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS13335"))


class NoOutsideCallTests(unittest.TestCase):
    def setUp(self):
        outside.reset()
        intel._IDENT_CACHE.clear()
        self._env = mock.patch.dict(os.environ, {"EASM_OFFLINE": "0"})
        self._env.start()

    def tearDown(self):
        self._env.stop()
        outside.reset()

    def test_lookups_about_non_global_addresses_never_reach_http(self):
        settings = {"passive_sources": "internetdb,virustotal,alienvault,abuseipdb,leakix", "vt_key": "k",
                    "otx_key": "k", "abuseipdb_key": "k", "leakix_key": "k"}
        with _HttpSpy() as spy, mock.patch.object(sources, "cached_call",
                                                  side_effect=lambda ns, k, ttl, fn, *a, **kw: fn()):
            for ip in NON_GLOBAL:
                self.assertEqual(intel.rdap_ip(ip)[0], None, ip)
                self.assertEqual(intel.routing(ip)[0], None, ip)
                self.assertEqual(intel.host_identity(ip), {}, ip)
                self.assertEqual(sources.internetdb(ip)[0], None, ip)
                self.assertEqual(sources.virustotal_ip(ip, "k")[0], None, ip)
                out = sources.passive_lookup(ip, settings)
                self.assertEqual((out["ports"], out["vulns"]), ([], []), ip)
                prof = intel.passive_profile(ip, settings)
                self.assertIn("scope", prof["errors"], ip)
                self.assertIsNone(enrich._asn_of_ip(ip), ip)
            self.assertEqual(intel.identities(NON_GLOBAL), {ip: {} for ip in NON_GLOBAL if intel.is_ip(ip)})
        self.assertEqual(spy.calls, [])

    def test_the_outside_session_refuses_without_io_or_backoff(self):
        with _HttpSpy() as spy:
            with self.assertRaises(outside.NotAllowed):
                outside.Session().get("https://rdap.org/ip/198.18.0.1", timeout=5)
            with self.assertRaises(outside.NotAllowed):
                outside.Session().get("https://stat.ripe.net/data/prefix-overview/data.json", params={"resource": "100.64.0.1"})
        self.assertEqual(spy.calls, [])
        self.assertEqual(outside.status(), {})   # a refusal is not a network failure: the service is not backed off

    def test_offline_install_makes_no_outside_call_even_for_global_addresses(self):
        with mock.patch.dict(os.environ, {"EASM_OFFLINE": "1"}), _HttpSpy() as spy, \
                mock.patch.object(sources, "cached_call", side_effect=lambda ns, k, ttl, fn, *a, **kw: fn()):
            for ip in GLOBAL:
                self.assertEqual(intel.rdap_ip(ip)[0], None)
                self.assertEqual(intel.routing(ip)[0], None)
                self.assertEqual(intel.host_identity(ip), {})
                self.assertEqual(sources.internetdb(ip)[0], None)
                self.assertIn("scope", intel.passive_profile(ip)["errors"])
                self.assertIn("scope", intel.passive_profile("scanme.example.com")["errors"])   # not even DNS
            self.assertEqual(intel.rdap_domain("example.com")[0], None)
            self.assertEqual(sources._get("https://crt.sh/?q=example.com", retries=1)[0], None)
            self.assertEqual(sources._epss_batch(["CVE-2021-44228"]), {})
        self.assertEqual(spy.calls, [])

    def test_a_global_address_still_reaches_the_http_layer(self):
        # the guard is not a blanket block: a public address is still asked (the spy stops it there)
        with _HttpSpy() as spy:
            intel.rdap_ip("1.1.1.1")
        self.assertTrue(spy.calls and spy.calls[0].startswith("https://rdap.org/ip/1.1.1.1"))


class SuiteGuardTests(unittest.TestCase):
    def test_the_suite_never_reaches_the_internet(self):
        # tests/conftest.py: any request to a non-loopback host fails at once, like a blocked network
        t = time.monotonic()
        with self.assertRaises(requests.exceptions.ConnectionError):
            requests.get("https://internetdb.shodan.io/1.1.1.1", timeout=10)
        self.assertLess(time.monotonic() - t, 1.0)


class _ApiCase(unittest.TestCase):
    TOKEN = "net-guard-token"

    @classmethod
    def setUpClass(cls):
        from fastapi.testclient import TestClient
        cls._tmp = tempfile.mkdtemp(prefix="easm-netguard-")
        cls._orig = db.DB_PATH
        cls._envp = mock.patch.dict(os.environ, {"EASM_API_TOKEN": cls.TOKEN, "EASM_API_TOKEN_ROLE": "admin",
                                                 "EASM_OFFLINE": "0"})
        cls._envp.start()
        cls.client = TestClient(server.app, headers={"Authorization": f"Bearer {cls.TOKEN}"})

    @classmethod
    def tearDownClass(cls):
        cls._envp.stop()
        _close_conn()
        db.DB_PATH = cls._orig
        shutil.rmtree(cls._tmp, ignore_errors=True)

    def setUp(self):
        _close_conn()
        db.DB_PATH = os.path.join(self._tmp, f"easm-{time.time_ns()}.db")
        db.init_db()


class IntelEndpointTests(_ApiCase):
    def test_host_drawer_intel_for_demo_address_makes_no_outside_call(self):
        from easm import cache
        with _HttpSpy() as spy, mock.patch.object(cache, "cached_call", side_effect=lambda ns, k, ttl, fn, *a, **kw: fn()), \
                mock.patch.object(server, "cached_call", side_effect=lambda ns, k, ttl, fn, *a, **kw: fn()):
            for ip in ("198.18.0.1", "100.64.0.1", "10.0.0.1"):
                r = self.client.get(f"/api/easm/intel/{ip}")
                self.assertEqual(r.status_code, 200, r.text)
                self.assertIn("scope", r.json()["errors"])
        self.assertEqual(spy.calls, [])

    def test_virustotal_refresh_refuses_a_non_global_host(self):
        c = db.get_conn()
        c.execute("INSERT INTO hosts(ip, ip_num, up) VALUES('198.18.0.7', ?, 1)", (db.ip_to_num("198.18.0.7"),))
        c.commit()
        db.set_settings({"vt_key": "k"})
        with _HttpSpy() as spy:
            r = self.client.post("/api/easm/host/198.18.0.7/intel")
        self.assertEqual(r.status_code, 400)
        self.assertIn("not asked", r.json()["detail"])
        self.assertEqual(spy.calls, [])

    def test_connector_checks_make_no_outside_call_offline(self):
        with mock.patch.dict(os.environ, {"EASM_OFFLINE": "1"}), _HttpSpy() as spy, \
                mock.patch("requests.get", side_effect=AssertionError("requests.get called")), \
                mock.patch("requests.post", side_effect=AssertionError("requests.post called")):
            for name in sorted(server._OUTSIDE_PROBES) + ["crtsh", "osint_hackertarget"]:
                got = server._connector_probe(name)
                self.assertFalse(got["ok"], name)
                self.assertIn("EASM_OFFLINE", got["detail"], name)
        self.assertEqual(spy.calls, [])


class NotFoundDetailTests(_ApiCase):
    def test_unknown_api_route_stays_generic_without_path_echo(self):
        for path in ("/api/easm/no-such-endpoint", "/api/easm/no/such/etc-passwd", "/api/nothing/<script>x</script>"):
            r = self.client.get(path)
            self.assertEqual(r.status_code, 404, path)
            self.assertEqual(r.json(), {"detail": "Not found"}, path)
            self.assertNotIn("passwd", r.text)
            self.assertNotIn("script", r.text)

    def test_own_endpoint_details_pass_through(self):
        r = self.client.get("/api/easm/targets/987654/assets")
        self.assertEqual(r.status_code, 404)
        self.assertNotEqual(r.json()["detail"], "Not found")
        r = self.client.get("/api/easm/profiles/no-such-profile")
        self.assertEqual((r.status_code, r.json()["detail"]), (404, "No such profile"))
        r = self.client.get("/api/easm/scan/987654/targets")
        self.assertEqual(r.status_code, 404)
        self.assertEqual(r.json()["detail"], "No such scan")

    def test_prioritisation_off_message_passes_through(self):
        db.set_settings({"vuln_priority_enabled": "0"})
        r = self.client.get("/api/easm/remed/hub")
        self.assertEqual(r.status_code, 404)
        self.assertIn("prioritisation is off", r.json()["detail"])

    def test_unsafe_details_fall_back_to_generic(self):
        from fastapi import HTTPException

        class _Req:
            def __init__(self):
                self.scope = {"endpoint": object()}
        for detail in ('Traceback (most recent call last):\n  File "/app/easm/server.py", line 3',
                       "cannot open /home/user/data/easm.db", "C:\\easm\\data", "boom in scanner.py",
                       "", "Not Found", None, {"x": 1}):
            self.assertIsNone(server._own_404_detail(_Req(), HTTPException(404, detail)), detail)
        self.assertEqual(server._own_404_detail(_Req(), HTTPException(404, "Unknown seed")), "Unknown seed")
        self.assertEqual(len(server._own_404_detail(_Req(), HTTPException(404, "x" * 900))), 300)

        class _NoRoute:
            scope = {}
        self.assertIsNone(server._own_404_detail(_NoRoute(), HTTPException(404, "Unknown seed")))

    def test_spa_paths_still_get_the_app(self):
        r = self.client.get("/some/spa/route")
        self.assertEqual(r.status_code, 200)
        self.assertIn("<html", r.text.lower())


if __name__ == "__main__":
    unittest.main()

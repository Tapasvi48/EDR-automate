"""nmap modes, nmap as the discovery engine, and plain reasons for blocked outside calls (Dec 24)."""
import unittest

from easm import policy, scanner, sources


class NmapModes(unittest.TestCase):
    def cmd(self, mode, **extra):
        return scanner._nmap_detail_cmd("198.51.100.7", [22, 443], "standard", {"nmap_mode": mode, **extra})

    def test_fast_is_light_without_os_or_default_scripts(self):
        c = self.cmd("fast")
        self.assertIn("--version-light", c)
        self.assertNotIn("-O", c)
        scripts = c[c.index("--script") + 1]
        self.assertNotIn("default", scripts)
        self.assertNotIn("vulners", scripts)   # a version-only CVE is no finding (easm/vulnview.py)
        self.assertIn("ssl-heartbleed", scripts)
        # 20 s killed slow vulnerability scripts before they printed (owner: "nmap finds no vulnerabilities now")
        self.assertEqual(c[c.index("--script-timeout") + 1], "30s")

    def test_standard_is_light_with_one_os_try(self):
        c = self.cmd("standard")
        self.assertIn("--version-light", c)
        self.assertEqual(c[c.index("--max-os-tries") + 1], "1")
        self.assertEqual(c[c.index("--script-timeout") + 1], "45s")

    def test_thorough_uses_full_version_probes(self):
        c = self.cmd("thorough")
        self.assertNotIn("--version-light", c)
        self.assertEqual(c[c.index("--script-timeout") + 1], "90s")

    def test_settings_override_the_mode(self):
        c = self.cmd("fast", nmap_script_timeout="45", nmap_version_intensity="7")
        self.assertEqual(c[c.index("--script-timeout") + 1], "45s")
        self.assertEqual(c[c.index("--version-intensity") + 1], "7")


class NmapDiscovery(unittest.TestCase):
    def test_nmap_sweep_skips_dns(self):
        c = scanner._disc_cmd("nmap", "198.51.100.0/24", False, "22,80", 3000)
        self.assertIn("-n", c)
        self.assertIn("--max-rtt-timeout", c)

    def test_policy_accepts_nmap_engine_and_mode(self):
        p = dict(policy.PROFILES["standard"], engines=["nmap"], nmap_mode="fast")
        out, errs = policy.validate(p)
        self.assertEqual(errs, [])
        e = policy.effective_settings({}, out)
        self.assertEqual(e["tcp_discovery_engine"], "nmap")
        self.assertEqual(e["nmap_mode"], "fast")

    def test_old_policy_without_mode_gets_standard(self):
        p = {k: v for k, v in policy.PROFILES["standard"].items() if k != "nmap_mode"}
        out, errs = policy.validate(p)
        self.assertEqual(errs, [])
        self.assertEqual(out["nmap_mode"], "standard")

    def test_discovery_is_the_first_step(self):
        self.assertEqual(policy.STEPS[0]["key"], "engines")


class NetReason(unittest.TestCase):
    def test_certificate_error_points_at_the_proxy_ca(self):
        e = ("HTTPSConnectionPool(host='internetdb.shodan.io', port=443): Max retries exceeded with url: /1.1.1.1 "
             "(Caused by SSLError(SSLCertVerificationError(1, '[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify "
             "failed: unable to get local issuer certificate')))")
        r = sources.net_reason(e)
        self.assertIn("easm/certs", r)
        self.assertIn("Zscaler", r)
        self.assertEqual(scanner._why(e), r)

    def test_timeout(self):
        self.assertIn("timed out", sources.net_reason("Read timed out. (read timeout=10)"))


class OutsideTls(unittest.TestCase):
    def test_env_switch(self):
        import os
        from easm import tlsrelax
        old = os.environ.get("EASM_OUTSIDE_TLS_INSECURE")
        try:
            os.environ["EASM_OUTSIDE_TLS_INSECURE"] = "0"
            self.assertFalse(tlsrelax.enabled())
            os.environ["EASM_OUTSIDE_TLS_INSECURE"] = "1"
            self.assertTrue(tlsrelax.enabled())
        finally:
            if old is None:
                os.environ.pop("EASM_OUTSIDE_TLS_INSECURE", None)
            else:
                os.environ["EASM_OUTSIDE_TLS_INSECURE"] = old

    def test_requests_patched(self):
        import requests
        from easm import sources  # noqa: F401 - installs the patch
        self.assertEqual(requests.sessions.Session.request.__name__, "request")


if __name__ == "__main__":
    unittest.main()


class BasicProfile(unittest.TestCase):
    def test_basic_is_valid_and_light(self):
        b = policy.PROFILES["basic"]
        out, errs = policy.validate(b)
        self.assertEqual(errs, [])
        self.assertEqual(out, b)
        self.assertEqual(policy.profile_of(b), "basic")
        self.assertEqual((b["ports"], b["nmap_mode"]), ("top", "fast"))
        self.assertFalse(b["udp"] or b["katana"] or b["screenshots"] or b["mirror"])
        self.assertNotIn("testssl", b["web"])
        e = policy.effective_settings({}, b)
        self.assertEqual(e["nmap_mode"], "fast")

    def test_fast_mode_has_no_banner_script(self):
        c = scanner._nmap_detail_cmd("198.51.100.7", [80], "standard", {"nmap_mode": "fast"})
        self.assertNotIn("banner", c[c.index("--script") + 1].split(","))

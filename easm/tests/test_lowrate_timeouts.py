"""At a low packet-rate ceiling (scan_rate_pps 50-100 for a home router) a verify / UDP / identification nmap's per-host
time limit grows to what its probes need at the rate it was granted; at the default ceiling nothing changes (owner
approval, Dec 24)."""
import threading
import unittest
from types import SimpleNamespace
from unittest import mock

from easm import jobctx, ratebudget, scanner

RATES = (10, 50, 100, 250, 1000)
IP = "198.51.100.1"


def _host_to(cmd):
    return int(cmd[cmd.index("--host-timeout") + 1].rstrip("s"))


def _expected(hosts, ports, retries, granted, current):
    if granted >= ratebudget.LOW_RATE:
        return current
    need = int(min(1800, hosts * ports * (1 + retries) / granted * 2 + 60))
    return max(current, need)


def _granted(cmd, g):
    """The command as _run_cancellable runs it at `g` packets/s: rate applied, then the time limit stretched."""
    cmd = ratebudget.apply(cmd, g)
    st = ratebudget.stretch(cmd, g)
    return st[0] if st else cmd


class Formula(unittest.TestCase):
    def test_counts(self):
        self.assertEqual(ratebudget._nmap_ports(["nmap", "-p", "22,80-89,U:53", "x"]), 12)
        self.assertEqual(ratebudget._nmap_ports(["nmap", "-p-", "x"]), 65535)
        self.assertEqual(ratebudget._nmap_ports(["nmap", "--top-ports", "100", "x"]), 100)
        self.assertEqual(ratebudget._nmap_ports(["nmap", "-sV", "x"]), 1000)
        self.assertEqual(ratebudget._nmap_hosts(["nmap", "--version-light", "-p", "80", "1.2.3.4", "1.2.3.5"]), 2)
        self.assertEqual(ratebudget._nmap_hosts(["nmap", "--script-timeout", "45s", "1.2.3.0/28"]), 16)
        self.assertEqual(ratebudget._secs("2m"), 120)
        self.assertEqual(ratebudget._secs("500ms"), 0.5)

    def test_cap_and_untouched_commands(self):
        cmd = ["nmap", "-sV", "--host-timeout", "120s", "--max-retries", "1", "-p-", IP]
        self.assertEqual(ratebudget.host_timeout_needed(cmd, 10), 1800)
        # discovery sweeps, other tools and runs without a --host-timeout are left alone
        self.assertIsNone(ratebudget.stretch(["nmap", "-n", "-Pn", "-p-", IP], 10))
        self.assertIsNone(ratebudget.stretch(["masscan", IP, "-p", "1-65535", "--rate", "10"], 10))
        self.assertIsNone(ratebudget.stretch(["nmap", "-sn", IP], 10))


class Stretch(unittest.TestCase):
    def test_verify_single_host_fast_profile(self):
        s = {"scan_rate_pps": "1000"}
        base = scanner._nmap_detail_cmd(IP, [80], "fast", s)
        ports = len(scanner.detail_port_set([80], s))
        got = {g: _host_to(_granted(base, g)) for g in RATES}
        self.assertEqual(got, {g: _expected(1, ports, 1, g, 45) for g in RATES})
        self.assertEqual(got, {10: 95, 50: 67, 100: 63, 250: 45, 1000: 45})

    def test_verify_silent_batch(self):
        s = {"scan_rate_pps": "1000"}
        ips = " ".join(f"198.51.100.{i}" for i in range(1, 17))
        base = scanner._nmap_detail_cmd(ips, set(), "standard", s)
        ports = len(scanner.detail_port_set(set(), s))
        got = {g: _host_to(_granted(base, g)) for g in RATES}
        self.assertEqual(got, {g: _expected(16, ports, 1, g, 120) for g in RATES})
        self.assertEqual(got[10], 629)    # 16 x 89 x 2 / 10 x 2 + 60
        self.assertEqual(got[50], 173)
        self.assertEqual(got[250], 120)
        self.assertEqual(got[1000], 120)

    def test_udp(self):
        s = {"scan_rate_pps": "1000"}
        ips = " ".join(f"198.51.100.{i}" for i in range(1, 17))
        base, ports = scanner._nmap_udp_cmd(ips, s)
        got = {g: _host_to(_granted(base, g)) for g in RATES}
        self.assertEqual(got, {g: _expected(16, len(ports), 1, g, 180) for g in RATES})
        self.assertGreater(got[10], 180)
        self.assertEqual(got[250], 180)

    def test_ident(self):
        s = {"scan_rate_pps": "1000", "ident_host_timeout": "30"}
        base = scanner._nmap_ident_cmd(IP, list(range(9000, 9008)), s)
        got = {g: _host_to(_granted(base, g)) for g in RATES}
        self.assertEqual(got, {g: _expected(1, 8, 1, g, 30) for g in RATES})
        self.assertEqual(got, {10: 63, 50: 60, 100: 60, 250: 30, 1000: 30})

    def test_default_ceiling_changes_nothing(self):
        # the default 1,000 packets/s grants a lone probe run 250/s: every limit is today's
        s = {"scan_rate_pps": "1000", "verify_workers": "16"}
        g = ratebudget.wanted(scanner._nmap_detail_cmd(IP, [80], "fast", s), s)[0]
        self.assertEqual(g, 250)
        for cmd in (scanner._nmap_detail_cmd(IP, [80], "fast", s),
                    scanner._nmap_detail_cmd(" ".join(f"198.51.100.{i}" for i in range(1, 33)), set(), "standard", s),
                    scanner._nmap_udp_cmd(IP, s)[0], scanner._nmap_ident_cmd(IP, [5060], s)):
            self.assertIsNone(ratebudget.stretch(ratebudget.apply(cmd, g), g))


class RunCancellable(unittest.TestCase):
    def _run(self, granted, cmd, timeout):
        seen = {}

        def inner(c, t, ev=None, **kw):
            seen["cmd"], seen["timeout"] = c, t
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        job = {"cancel_event": threading.Event()}
        prev = jobctx.current()
        jobctx.set_job(job)
        try:
            with mock.patch.object(scanner.db, "get_settings", return_value={"scan_rate_pps": "1000"}), \
                    mock.patch.object(ratebudget.BUDGET, "acquire", return_value=granted), \
                    mock.patch.object(ratebudget.BUDGET, "release"), \
                    mock.patch.object(scanner, "_record_artifact"), \
                    mock.patch.object(scanner, "_run_cancellable_inner", side_effect=inner):
                scanner._run_cancellable(cmd, timeout)
        finally:
            jobctx.set_job(prev)
        return seen, job

    def test_low_rate_stretches_host_and_process_limits(self):
        cmd = scanner._nmap_detail_cmd(IP, [80], "fast", {"scan_rate_pps": "1000"})
        seen, job = self._run(10, cmd, 900)
        self.assertEqual(_host_to(seen["cmd"]), 95)
        self.assertEqual(seen["timeout"], 900)          # already above 95 + margin
        ident = scanner._nmap_ident_cmd(IP, list(range(9000, 9008)), {"ident_host_timeout": "30"})
        seen, job = self._run(10, ident, 90)
        self.assertEqual(_host_to(seen["cmd"]), 63)
        self.assertEqual(seen["timeout"], 63 + scanner._STRETCH_MARGIN)
        self.assertEqual(job["rate_stretch"], {"runs": 1, "max_from": 30, "max_to": 63, "min_rate": 10})
        self.assertIn("up to 63 s instead of 30 s", scanner.rate_stretch_note(job))

    def test_default_rate_leaves_limits(self):
        cmd = scanner._nmap_detail_cmd(IP, [80], "fast", {"scan_rate_pps": "1000"})
        seen, job = self._run(250, cmd, 900)
        self.assertEqual(_host_to(seen["cmd"]), 45)
        self.assertEqual(seen["timeout"], 900)
        self.assertNotIn("rate_stretch", job)
        self.assertIsNone(scanner.rate_stretch_note(job))


if __name__ == "__main__":
    unittest.main()

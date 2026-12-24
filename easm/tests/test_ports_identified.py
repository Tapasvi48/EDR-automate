"""A service is what nmap (or a banner we read) identified, never what the port number suggests; and a port a passive
source or masscan reported is listed open only once nmap confirms it (owner's report, Dec 24)."""
import unittest
from unittest import mock

from easm import db, findings, scanner
from easm.tests import test_scan_pipeline as _tsp

DBTestCase = _tsp.DBTestCase
setUpModule, tearDownModule = _tsp.setUpModule, _tsp.tearDownModule

_XML = """<?xml version="1.0"?><nmaprun><host><status state="up"/><address addr="198.51.100.7" addrtype="ipv4"/><ports>
<port protocol="tcp" portid="5060"><state state="open"/><service name="sip" method="table" conf="3"/></port>
<port protocol="tcp" portid="3389"><state state="open"/><service name="ms-wbt-server" method="table" conf="3"/></port>
<port protocol="tcp" portid="8443"><state state="open"/><service name="https-alt" tunnel="ssl" method="table" conf="3"/></port>
<port protocol="tcp" portid="5061"><state state="open"/><service name="sip" product="Asterisk PBX" method="probed" conf="10"/></port>
<port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="8.9p1" method="probed" conf="10"/></port>
</ports></host></nmaprun>"""


class NmapIdentificationTests(unittest.TestCase):
    def test_table_guess_is_a_hint_not_the_service(self):
        ports = {p["port"]: p for p in scanner._parse_nmap(_XML)["198.51.100.7"]["ports"]}
        self.assertEqual(ports[5060]["service"], "unknown")
        self.assertEqual(ports[5060]["service_hint"], "sip")
        self.assertEqual(ports[3389]["service"], "unknown")
        self.assertEqual(ports[8443]["service"], "ssl/unknown")      # the TLS layer nmap saw stays
        self.assertEqual(ports[8443]["service_hint"], "https-alt")
        self.assertEqual(ports[5061]["service"], "sip")               # probed: identified
        self.assertNotIn("service_hint", ports[5061])
        self.assertEqual(ports[22]["service"], "ssh")

    def test_telco_needs_an_identified_protocol(self):
        self.assertIsNone(scanner.telco_classify(5060, "udp", ""))
        self.assertIsNone(scanner.telco_classify(5060, "tcp", "unknown"))
        self.assertIsNone(scanner.telco_classify(3868, "tcp", "tcpwrapped"))
        self.assertEqual(scanner.telco_classify(5060, "udp", "sip")["short"], "SIP")
        self.assertEqual(scanner.telco_classify(15060, "tcp", "ssl/sip")["short"], "SIP")   # on any port, once named
        self.assertEqual(scanner.telco_classify(9999, "tcp", "", "Asterisk PBX")["short"], "SIP")
        self.assertEqual(scanner.telco_classify(3868, "tcp", "diameter")["severity"], "critical")

    def test_risk_follows_the_service_not_the_port(self):
        self.assertEqual(scanner.port_risk(3389, ""), 15)
        self.assertEqual(scanner.port_risk(13389, "ms-wbt-server"), 90)
        self.assertEqual(scanner.port_risk(5060, "unknown"), 15)
        self.assertEqual(scanner.port_risk(5060, "sip"), 90)

    def test_exposure_needs_the_identified_service(self):
        got = findings.exposure_findings([{"port": 3389, "service": ""}, {"port": 23, "service": "tcpwrapped"},
                                          {"port": 6379, "service": "unknown"}, {"port": 33890, "service": "ms-wbt-server"}])
        self.assertEqual([(v["port"], v["vuln_id"]) for v in got], [(33890, "exposed-rdp")])

    def test_measured_service_replaces_a_passive_label(self):
        dst = {"ports": [{"port": 5060, "proto": "tcp", "service": "sip", "source": "leakix"}], "vulns": [], "web": []}
        scanner._merge_rec(dst, {"ports": [{"port": 5060, "proto": "tcp", "service": "http", "product": "nginx",
                                            "source": "nmap"}], "vulns": []})
        self.assertEqual(dst["ports"][0]["service"], "http")
        self.assertEqual(dst["ports"][0]["product"], "nginx")
        # and a passive label never replaces nmap's
        scanner._merge_rec(dst, {"ports": [{"port": 5060, "proto": "tcp", "service": "sip", "source": "leakix"}], "vulns": []})
        self.assertEqual(dst["ports"][0]["service"], "http")

    def test_detail_port_set_is_discovery_plus_passive_plus_major(self):
        s = {"verify_major_ports": "0"}
        self.assertEqual(scanner.detail_port_set({8081, 5060}, s), {8081, 5060})
        self.assertIn(22, scanner.detail_port_set({8081}, {"verify_major_ports": "1"}))


class ApplyIdentifiedTests(DBTestCase):
    IP = "198.51.100.7"

    def ids(self):
        return {(r["port"], r["vuln_id"]) for r in db.rows("SELECT port, vuln_id FROM vulns")}

    def test_unidentified_5060_is_no_sip_finding(self):
        self.apply(1, self.IP, [self.port(self.IP, 5060, service="unknown", proto="udp")], first=True)
        self.assertFalse({k for k in self.ids() if k[1].startswith("telco-exposure")})
        row = db.one("SELECT service, service_hint FROM ports WHERE port=5060")
        self.assertEqual(row["service"], "unknown")
        self.assertEqual(row["service_hint"], "sip")
        self.apply(2, self.IP, [self.port(self.IP, 5060, service="sip", proto="udp")])
        self.assertIn((5060, "telco-exposure-sip"), self.ids())

    def test_passive_claim_of_a_telco_port_raises_nothing(self):
        self.apply(1, self.IP, [self.port(self.IP, 3868, service="diameter", source="leakix")], first=True)
        self.assertEqual(self.ids(), set())

    def test_new_port_change_names_no_guessed_service(self):
        self.apply(1, self.IP, [self.port(self.IP, 22, service="ssh")], first=True)
        self.apply(2, self.IP, [self.port(self.IP, 22, service="ssh"), self.port(self.IP, 3389, service="unknown")])
        detail = db.one("SELECT detail FROM changes WHERE kind='new_port'")["detail"]
        self.assertIn("service not identified", detail)
        self.assertNotIn("Remote Desktop", detail)

    def test_passive_port_nmap_found_closed_is_not_open(self):
        self.apply(1, self.IP, [self.port(self.IP, 22, service="ssh")], first=True)
        claim = self.port(self.IP, 8081, source="internetdb", service="")
        self.apply(2, self.IP, [claim], partial=True)                       # passive phase: a claim
        self.assertEqual(self.state(self.IP, 8081), "claimed")
        self.apply(2, self.IP, [self.port(self.IP, 22, service="ssh"), claim], refuted={(8081, "tcp")})
        row = db.one("SELECT state, check_note FROM ports WHERE port=8081")
        self.assertEqual(row["state"], "closed")
        self.assertIn("nmap found it closed or filtered", row["check_note"])
        self.assertIn("internetdb", row["check_note"])
        # the next scan's claim does not bring it back
        self.apply(3, self.IP, [self.port(self.IP, 22, service="ssh"), claim], refuted={(8081, "tcp")})
        self.assertEqual(self.state(self.IP, 8081), "closed")

    def test_masscan_plus_passive_refuted_is_unverified(self):
        self.apply(1, self.IP, [self.port(self.IP, 22, service="ssh")], first=True)
        p = self.port(self.IP, 9000, source="masscan+internetdb", service="")
        self.apply(2, self.IP, [p], partial=True)
        self.assertEqual(self.state(self.IP, 9000), "open")       # corroborated discovery, before nmap ran
        self.apply(2, self.IP, [self.port(self.IP, 22, service="ssh"), p], refuted={(9000, "tcp")})
        self.assertEqual(self.state(self.IP, 9000), "unverified")
        self.assertEqual(self.changes("new_port"), 0)

    def test_port_nmap_measured_before_closes_by_misses_despite_a_claim(self):
        self.apply(1, self.IP, [self.port(self.IP, 80)], first=True)
        claim = self.port(self.IP, 80, source="internetdb", service="")
        self.apply(2, self.IP, [claim], refuted={(80, "tcp")})
        self.assertEqual(self.state(self.IP, 80), "open")          # one miss
        self.apply(3, self.IP, [claim], refuted={(80, "tcp")})
        self.assertEqual(self.state(self.IP, 80), "closed")        # the claim no longer keeps it open


class RemoteRefutedTests(DBTestCase):
    def test_remote_result_keeps_nmaps_verdict(self):
        from easm import remote
        ip = "198.51.100.9"
        tid = self.add_target(ip)
        sid = self.c.execute("INSERT INTO scans(target_id, started_at, status) VALUES (?,?,'running')", (tid, db.iso())).lastrowid
        self.c.commit()
        payload = {"scan": {"status": "ok"}, "hosts": [{"ip": ip}], "ran_engines": ["nmap"], "close_ports": True,
                   "ports": [{"ip": ip, "port": 22, "proto": "tcp", "service": "ssh", "source": "nmap"},
                             {"ip": ip, "port": 9000, "proto": "tcp", "service": "", "source": "masscan+internetdb",
                              "check_note": "masscan saw a SYN-ACK; nmap found it closed or filtered"},
                             {"ip": ip, "port": 5060, "proto": "tcp", "service": "unknown", "service_hint": "sip",
                              "source": "nmap"}]}
        from easm import attribution
        with mock.patch.object(attribution, "refresh_hosts", return_value=None):   # no outside lookups in a unit test
            remote.ingest({"scan_id": sid, "target_id": tid, "node_id": 0, "mode": "full"}, payload)
        self.assertEqual(self.state(ip, 22), "open")
        self.assertEqual(self.state(ip, 9000), "unverified")
        self.assertEqual(db.one("SELECT service_hint FROM ports WHERE port=5060")["service_hint"], "sip")
        self.assertFalse(db.one("SELECT 1 FROM vulns WHERE vuln_id LIKE 'telco-exposure%'"))


class WorkerVerifiesDiscoveryTests(DBTestCase):
    """masscan's ports go to nmap; one nmap does not confirm is not listed open (and says why)."""
    IP = "45.33.32.156"
    def setUp(self):
        super().setUp()
        db.set_settings({"passive_enabled": "0", "udp_enabled": "0", "katana_enabled": "0", "enrich_enabled": "0",
                         "snapshot_enabled": "0", "mirror_enabled": "0", "nuclei_enabled": "0", "cdncheck_enabled": "0",
                         "nmap_enabled": "1", "port_close_misses": "2", "verify_major_ports": "0"})
        self.disc_fail = False
        self.patches = [mock.patch.object(scanner, "have", side_effect=lambda t: t == "nmap"),
                        mock.patch.object(scanner, "_fast_discover", side_effect=self._disc),
                        mock.patch.object(scanner, "_nmap_detail", side_effect=self._detail),
                        mock.patch.object(scanner, "cached_call", return_value={})]
        for p in self.patches:
            p.start()

    def tearDown(self):
        for p in self.patches:
            p.stop()
        super().tearDown()

    _disc = _tsp.WorkerIntegrationTests._disc
    scan = _tsp.WorkerIntegrationTests.scan

    def _detail(self, value, ports, profile, s, phase, cancel_event=None, retries=1, errors=None):
        self.probed = set(ports)
        live = [p for p in ports if p in self.open_ports - {8080}]
        return {self.IP: {"hostname": "", "os_guess": "", "vulns": [],
                          "ports": [{"port": p, "proto": "tcp", "service": "x", "product": "", "version": "",
                                     "source": "nmap"} for p in live]}} if live else {}

    def test_masscan_port_nmap_does_not_confirm(self):
        self.open_ports = {22, 80, 8080}
        tid = self.add_target(self.IP)
        r = self.scan(tid)
        self.assertEqual(r["status"], "ok", r["message"])
        self.assertTrue({22, 80, 8080} <= self.probed)
        self.assertEqual(self.state(self.IP, 22), "open")
        row = db.one("SELECT state, check_note FROM ports WHERE port=8080")
        self.assertEqual(row["state"], "unverified")
        self.assertIn("masscan", row["check_note"])


if __name__ == "__main__":
    unittest.main()


class ScanNoteTests(unittest.TestCase):
    """Short, plain scan notes: no proxy wording, no certificate-setting note; masscan's state said in one line."""

    NMAP_XML = ('<?xml version="1.0"?><nmaprun><host><status state="up"/><address addr="45.33.32.156" addrtype="ipv4"/>'
                '<ports><port protocol="tcp" portid="22"><state state="open"/><service name="ssh" method="table" conf="3"/>'
                '</port></ports></host><runstats><finished/></runstats></nmaprun>')

    def test_masscan_that_cannot_run_falls_back_to_nmap_and_says_why(self):
        import subprocess as sp

        def run(cmd, timeout, cancel_event=None, **kw):
            if cmd[0] == "masscan":
                return sp.CompletedProcess(cmd, 1, stdout="", stderr="FAIL: permission denied\n")
            return sp.CompletedProcess(cmd, 0, stdout=self.NMAP_XML, stderr="")
        errs, notes = [], []
        with mock.patch.object(scanner, "have", side_effect=lambda t: t in ("masscan", "nmap")), \
                mock.patch.object(scanner, "_run_cancellable", side_effect=run), \
                mock.patch.object(scanner.time, "sleep"):
            found, _ = scanner._fast_discover("45.33.32.156", "standard",
                                              {"tcp_discovery_engine": "masscan", "nmap_enabled": "1"},
                                              lambda m: None, ports=[22], errors=errs, notes=notes)
        self.assertEqual(found, {"45.33.32.156": {22: {"masscan"}}})
        self.assertEqual(errs, [])            # nmap measured the shard: the sweep is complete
        self.assertEqual(len(notes), 1)
        self.assertIn("raw sockets", notes[0])
        self.assertIn("discovery used nmap", notes[0])

    def test_masscan_problem_lines(self):
        with mock.patch.object(scanner, "have", return_value=False):
            self.assertIn("masscan is not installed", scanner.masscan_problem({}))
            self.assertIsNone(scanner.masscan_problem({"tcp_discovery_engine": "nmap"}))
        with mock.patch.object(scanner, "have", return_value=True), \
                mock.patch.object(scanner, "_has_net_raw", return_value=False):
            self.assertIn("NET_RAW", scanner.masscan_problem({}))
        with mock.patch.object(scanner, "have", return_value=True), \
                mock.patch.object(scanner, "_has_net_raw", return_value=True):
            self.assertIsNone(scanner.masscan_problem({}))
        self.assertIn("router", scanner.masscan_rc_reason("FAIL: failed to detect router MAC address"))

    def test_no_proxy_or_certificate_setting_notes(self):
        import inspect
        body = inspect.getsource(scanner._worker_body)
        for gone in ("Zscaler", "TLS-inspecting", "outside_tls_insecure", "Scan from a machine without the proxy"):
            self.assertNotIn(gone, body)
        self.assertIn("accepted the connection but sent no data", body)
        self.assertNotIn("Zscaler", scanner.enrich._CURL_EXIT[35])

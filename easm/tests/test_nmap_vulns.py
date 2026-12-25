"""nmap's vulnerability output becomes findings (owner, Dec 24: "before nmap found vulnerabilities, now none"):
a recorded verify-pass XML with vulners tables and VULNERABLE script blocks goes through the real command runner path,
the host apply and the default Vulnerabilities view; the second identification pass names what the light pass could
not; a vulners.com outage keeps earlier vulners findings open instead of closing them as fixed."""
import subprocess
import unittest
from unittest import mock

from easm import confidence, db, evidence, scanner
from easm.tests import test_scan_pipeline as _tsp

setUpModule, tearDownModule = _tsp.setUpModule, _tsp.tearDownModule
IP = "198.51.100.20"

XML = f"""<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" args="nmap -sV" version="7.95" xmloutputversion="1.05">
<host><status state="up" reason="user-set"/><address addr="{IP}" addrtype="ipv4"/><ports>
<port protocol="tcp" portid="22"><state state="open" reason="syn-ack"/>
<service name="ssh" product="OpenSSH" version="7.4" extrainfo="protocol 2.0" method="probed" conf="10"><cpe>cpe:/a:openbsd:openssh:7.4</cpe></service>
<script id="vulners" output="&#xa;  cpe:/a:openbsd:openssh:7.4: &#xa;    CVE-2023-38408 9.8 https://vulners.com/cve/CVE-2023-38408 *EXPLOIT*&#xa;">
<table key="cpe:/a:openbsd:openssh:7.4">
<table><elem key="is_exploit">true</elem><elem key="cvss">9.8</elem><elem key="id">CVE-2023-38408</elem><elem key="type">cve</elem></table>
<table><elem key="is_exploit">false</elem><elem key="cvss">7.8</elem><elem key="id">CVE-2016-10009</elem><elem key="type">cve</elem></table>
<table><elem key="is_exploit">true</elem><elem key="cvss">9.8</elem><elem key="id">95499236-C9FE-56A6-9D7D-E943A24B633A</elem><elem key="type">githubexploit</elem></table>
<table><elem key="is_exploit">false</elem><elem key="cvss">5.3</elem><elem key="id">PRION:CVE-2018-15473</elem><elem key="type">prion</elem></table>
</table></script></port>
<port protocol="tcp" portid="443"><state state="open" reason="syn-ack"/>
<service name="http" product="Apache httpd" version="2.4.49" tunnel="ssl" method="probed" conf="10"><cpe>cpe:/a:apache:http_server:2.4.49</cpe></service>
<script id="ssl-poodle" output="&#xa;  VULNERABLE:&#xa;  SSL POODLE information leak&#xa;    State: VULNERABLE&#xa;">
<table key="CVE-2014-3566"><elem key="title">SSL POODLE information leak</elem><elem key="state">VULNERABLE</elem>
<table key="ids"><elem>BID:70574</elem><elem>CVE:CVE-2014-3566</elem></table>
<table key="scores"><elem key="CVSSv3">3.4</elem></table></table></script>
<script id="http-vuln-cve2011-3192" output="VULNERABLE">
<table key="CVE-2011-3192"><elem key="title">Apache byterange filter DoS</elem><elem key="state">LIKELY VULNERABLE</elem>
<table key="ids"><elem>CVE:CVE-2011-3192</elem></table></table></script>
<script id="ssl-ccs-injection" output="NOT VULNERABLE">
<table key="CVE-2014-0224"><elem key="title">SSL/TLS MITM vulnerability (CCS Injection)</elem><elem key="state">NOT VULNERABLE</elem>
<table key="ids"><elem>CVE:CVE-2014-0224</elem></table></table></script>
<script id="vulners" output="...">
<table key="cpe:/a:apache:http_server:2.4.49">
<table><elem key="is_exploit">true</elem><elem key="cvss">7.5</elem><elem key="id">CVE-2021-41773</elem><elem key="type">cve</elem></table>
</table></script></port>
<port protocol="tcp" portid="445"><state state="open" reason="syn-ack"/>
<service name="microsoft-ds" product="Microsoft Windows 7 - 10 microsoft-ds" method="probed" conf="10"/>
<script id="smb-vuln-ms17-010" output="VULNERABLE">
<table key="CVE-2017-0143"><elem key="title">Remote Code Execution vulnerability in Microsoft SMBv1 servers (ms17-010)</elem>
<elem key="state">VULNERABLE</elem><table key="ids"><elem>CVE:CVE-2017-0143</elem></table></table></script></port>
</ports></host>
<runstats><finished time="1" elapsed="20.1" exit="success"/><hosts up="1" down="0" total="1"/></runstats></nmaprun>"""


def _proc(stdout):
    return subprocess.CompletedProcess(["nmap"], 0, stdout=stdout, stderr="")


class VerifyPassVulnTests(_tsp.DBTestCase):
    def detail(self, xml=XML):
        with mock.patch.object(scanner, "_run_cancellable", return_value=_proc(xml)), \
                mock.patch.object(scanner.sources, "_kev_epss_nvd", return_value={}):
            return scanner._nmap_detail(IP, {22, 443, 445}, "standard", dict(self.s, verify_major_ports="0"), lambda m: None)

    def test_recorded_xml_becomes_findings(self):
        rec = self.detail()[IP]
        got = {(v["port"], v["vuln_id"]): v for v in rec["vulns"]}
        # vulners output (CVEs listed for a version) is no finding: a version does not prove a vulnerability
        self.assertFalse(any(v["source"] == "nmap-vulners" for v in rec["vulns"]))
        self.assertNotIn((22, "CVE-2023-38408"), got)
        self.assertNotIn((22, "CVE-2016-10009"), got)
        # VULNERABLE blocks from the vulns library
        self.assertEqual(got[(443, "CVE-2014-3566")]["source"], "nmap-nse")
        self.assertEqual(got[(445, "CVE-2017-0143")]["severity"], "critical")
        self.assertEqual(got[(443, "CVE-2011-3192")]["info"]["state"], "LIKELY VULNERABLE")
        self.assertNotIn((443, "CVE-2014-0224"), got)          # NOT VULNERABLE is no finding

    def test_findings_are_stored_and_shown_by_default(self):
        rec = self.detail()[IP]
        self.apply(1, IP, rec["ports"], rec["vulns"], first=True)
        rows = db.rows("SELECT vuln_id, source, confidence, status FROM vulns WHERE source LIKE 'nmap%'")
        ids = {r["vuln_id"] for r in rows}
        self.assertTrue({"CVE-2014-3566", "CVE-2017-0143"} <= ids, ids)
        self.assertFalse({"CVE-2023-38408", "CVE-2016-10009"} & ids, ids)
        for r in rows:
            shown = r["confidence"] in confidence.SHOWN_BY_DEFAULT or evidence.classify(r["source"]) == "active"
            self.assertTrue(shown, r)

    def test_vuln_scripts_run_in_every_nmap_mode(self):
        for mode in ("fast", "standard", "medium", "thorough"):
            s = dict(self.s, nmap_mode=mode, nmap_script_timeout="", os_detect_enabled="0")
            cmd = scanner._nmap_detail_cmd(IP, {22}, "standard", s)
            scripts = cmd[cmd.index("--script") + 1].split(",")
            self.assertNotIn("vulners", scripts, mode)
            self.assertTrue(set(scanner.NSE_VULN_SCRIPTS) <= set(scripts), mode)
            secs = int(cmd[cmd.index("--script-timeout") + 1].rstrip("s"))
            self.assertGreaterEqual(secs, 45 if mode != "fast" else 30, mode)


IDENT_XML = f"""<?xml version="1.0"?><nmaprun><host><status state="up"/><address addr="{IP}" addrtype="ipv4"/><ports>
<port protocol="tcp" portid="5060"><state state="open"/><service name="sip" product="Asterisk PBX" version="16.2.1" method="probed" conf="10">
<cpe>cpe:/a:digium:asterisk:16.2.1</cpe></service></port>
<port protocol="tcp" portid="7000"><state state="open"/><service name="afs3-fileserver" method="table" conf="3"/>
<script id="banner" output="HELLO custom-daemon v2"/></port>
</ports></host><runstats><finished/></runstats></nmaprun>"""


class IdentifyPassTests(unittest.TestCase):
    def rec(self):
        return {"ports": [{"port": 5060, "proto": "tcp", "service": "unknown", "service_hint": "sip", "product": "", "version": "",
                           "source": "nmap"},
                          {"port": 7000, "proto": "tcp", "service": "unknown", "product": "", "version": "", "source": "nmap"},
                          {"port": 22, "proto": "tcp", "service": "ssh", "product": "OpenSSH", "version": "9.6", "source": "nmap"},
                          {"port": 2000, "proto": "tcp", "service": "tcpwrapped", "product": "", "source": "nmap"}],
                "vulns": []}

    def test_unidentified_ports_get_every_probe(self):
        r = self.rec()
        self.assertEqual(scanner.unidentified_ports(r), [5060, 7000])
        cmd = scanner._nmap_ident_cmd(IP, [5060, 7000], {})
        self.assertEqual(cmd[cmd.index("--version-intensity") + 1], "5")
        self.assertIn("banner", cmd[cmd.index("--script") + 1].split(","))
        self.assertEqual(cmd[cmd.index("-p") + 1], "5060,7000")
        with mock.patch.object(scanner, "_run_cancellable", return_value=_proc(IDENT_XML)) as run:
            named = scanner._nmap_identify(IP, r, {})
        self.assertEqual(run.call_count, 1)
        self.assertEqual(named, [5060])
        p = {x["port"]: x for x in r["ports"]}
        self.assertEqual((p[5060]["service"], p[5060]["product"], p[5060]["version"]), ("sip", "Asterisk PBX", "16.2.1"))
        self.assertNotIn("service_hint", p[5060])
        self.assertEqual(p[7000]["service"], "unknown")                    # still unidentified ...
        self.assertEqual(p[7000]["extrainfo"], "banner: HELLO custom-daemon v2")   # ... but its banner is kept
        self.assertEqual(scanner.telco_classify(5060, "tcp", p[5060]["service"])["short"], "SIP")

    def test_nothing_to_identify_runs_nothing(self):
        with mock.patch.object(scanner, "_run_cancellable") as run:
            self.assertEqual(scanner._nmap_identify(IP, {"ports": [{"port": 22, "service": "ssh"}]}, {}), [])
        run.assert_not_called()


class VersionOnlyCveTests(unittest.TestCase):
    """A CVE listed for a product version is not a finding (owner, Dec 24): vulners does not run, and its output in an
    older nmap XML is ignored."""
    def test_vulners_is_not_run_and_its_output_is_ignored(self):
        import xml.etree.ElementTree as ET
        cmd = " ".join(scanner._nmap_detail_cmd(IP, [22], "standard", {}, 1))
        self.assertNotIn("vulners", cmd)
        self.assertIn("ssl-heartbleed", cmd)
        self.assertNotIn("vulners", " ".join(scanner._nmap_ident_cmd(IP, [5060], {})))
        scr = ET.fromstring('<script id="vulners" output="x"><table key="cpe:/a:openbsd:openssh:7.4"><table>'
                            '<elem key="id">CVE-2016-10009</elem><elem key="type">cve</elem><elem key="cvss">7.8</elem>'
                            '</table></table></script>')
        self.assertEqual(scanner._nse_findings(scr, 22, {"product": "OpenSSH", "version": "7.4"}), [])


if __name__ == "__main__":
    unittest.main()


class IdentifiedMergeTests(unittest.TestCase):
    def test_second_pass_result_replaces_unknown_and_drops_the_hint(self):
        dst = {"ports": [{"port": 5061, "proto": "tcp", "service": "unknown", "service_hint": "sip-tls", "source": "nmap"},
                         {"port": 7000, "proto": "tcp", "service": "unknown", "service_hint": "afs3-fileserver", "source": "nmap"},
                         {"port": 8443, "proto": "tcp", "service": "ssl/unknown", "source": "nmap"}],
               "vulns": [], "web": []}
        scanner._merge_rec(dst, {"ports": [
            {"port": 5061, "proto": "tcp", "service": "sip-proxy", "product": "Asterisk PBX", "version": "16.2.1", "source": "nmap"},
            {"port": 7000, "proto": "tcp", "service": "unknown", "extrainfo": "banner: HELLO", "source": "nmap"},
            {"port": 8443, "proto": "tcp", "service": "unknown", "source": "nmap"}], "vulns": []})
        p = {x["port"]: x for x in dst["ports"]}
        self.assertEqual((p[5061]["service"], p[5061]["product"]), ("sip-proxy", "Asterisk PBX"))
        self.assertNotIn("service_hint", p[5061])
        self.assertEqual(p[7000]["extrainfo"], "banner: HELLO")
        self.assertEqual(p[7000]["service_hint"], "afs3-fileserver")
        self.assertEqual(p[8443]["service"], "ssl/unknown")   # "unknown" does not wipe the TLS layer nmap saw

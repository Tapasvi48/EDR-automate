"""Regressions found by running real scans against a loopback lab (nmap / testssl / curl against local services)."""
import unittest

from easm import scanner

NMAP_OS_TIE = """<?xml version="1.0"?><nmaprun scanner="nmap"><host><status state="up"/>
<address addr="127.0.77.10" addrtype="ipv4"/><ports>
<port protocol="tcp" portid="80"><state state="open"/><service name="http" product="Apache httpd" version="2.4.49">
<cpe>cpe:/a:apache:http_server:2.4.49</cpe></service></port></ports>
<os><osmatch name="Linux 4.15 - 5.8" accuracy="96"/><osmatch name="Linux 5.0 - 5.14" accuracy="96"/>
<osmatch name="Linux 2.6.32" accuracy="90"/><osmatch name="odd" accuracy=""/></os></host>
<runstats><finished exit="success"/></runstats></nmaprun>"""


class NmapParseTests(unittest.TestCase):
    def test_two_os_matches_of_the_same_accuracy_keep_the_host(self):
        # max() over (accuracy, Element) pairs compared the Elements on a tie: TypeError, and the host's versions,
        # CVE matches and every NSE finding were lost ("nmap verification incomplete")
        recs = scanner._parse_nmap(NMAP_OS_TIE)
        rec = recs["127.0.77.10"]
        self.assertEqual(rec["os_guess"], "Linux 4.15 - 5.8")
        self.assertEqual([(p["port"], p["product"], p["version"]) for p in rec["ports"]], [(80, "Apache httpd", "2.4.49")])


if __name__ == "__main__":
    unittest.main()

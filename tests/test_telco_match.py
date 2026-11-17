"""Telco Hostname + O&M IP matcher (app/edrlookup.match_inventory). One test per cell of the decision table, plus an
order-independence (shuffle) test. Pure function over a fixture index — no database."""
import os
import random
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
os.environ.setdefault("DEMO", "1")
os.environ.setdefault("DEMO_DB_PATH", str(Path(tempfile.mkdtemp(prefix="edr-telco-test-")) / "demo.db"))
sys.path.insert(0, str(ROOT))

from app import edrlookup as el  # noqa: E402


def agent(aid, hn, conn, nics=(), state="active", online="online", last="2026-11-10T00:00:00Z", removal=None):
    return {"aid": aid, "hostname": hn.upper(), "hostname_norm": hn, "connection_ip": conn, "local_ip": conn,
            "console_state": state, "online_state": online, "last_seen": last, "first_seen": "2026-01-01T00:00:00Z",
            "agent_version": "7.0", "os_version": "RHEL 9", "platform_name": "Linux", "removal_type": removal,
            "nics": {conn, *nics}}


def build(agents, nic_fetched=None):
    by_conn, by_nic, by_hn = {}, {}, {}
    ags = {a["aid"]: a for a in agents}
    for aid, a in ags.items():
        if a["connection_ip"]:
            by_conn.setdefault(a["connection_ip"], set()).add(aid)
        by_hn.setdefault(a["hostname_norm"], set()).add(aid)
        for ip in a["nics"]:
            by_nic.setdefault(ip, set()).add(aid)
    return {"agents": ags, "by_conn": by_conn, "by_nic": by_nic, "by_hn": by_hn,
            "nic_fetched": set(ags) if nic_fetched is None else set(nic_fetched), "stale_cut": "2026-11-01T00:00:00Z"}


def row(n, hn, ip):
    return {"row_no": n, "hn": hn, "ip": ip}


class DecisionTable(unittest.TestCase):
    def setUp(self):
        self.idx = build([
            agent("a", "hosta", "10.0.0.1", nics={"192.168.1.1"}),        # multi-NIC: O&M 10.0.0.1, secondary 192.168.1.1
            agent("b", "hostb", "10.0.0.2"),
            agent("c", "hostc", "10.0.0.9", state="removed", removal="imported"),
        ])

    def one(self, hn, ip):
        return el.match_inventory([row(0, hn, ip)], self.idx)[0]

    def test_case1_conn_ip_and_hostname(self):
        r = self.one("hosta", "10.0.0.1")
        self.assertEqual(r["edr_status"], "Online")
        self.assertTrue(r["edr_match"].startswith("Connection IP + hostname"))
        self.assertEqual(r["matched_aid"], "a")

    def test_case2_hostname_plus_secondary_nic(self):
        r = self.one("hosta", "192.168.1.1")  # the O&M column held a secondary NIC IP
        self.assertEqual(r["matched_aid"], "a")
        self.assertIn("NIC IP", r["edr_match"])

    def test_case3_hostname_only_ip_not_in_console(self):
        r = self.one("hosta", "172.31.5.5")   # name matches, IP on no agent
        self.assertEqual(r["matched_aid"], "a")
        self.assertTrue(r["edr_match"].startswith("Hostname only"))

    def test_case3_no_nic_list_caveat(self):
        idx = build([agent("a", "hosta", "10.0.0.1")], nic_fetched=[])  # agent has no NIC history
        r = el.match_inventory([row(0, "hosta", "172.31.5.5")], idx)[0]
        self.assertIn("no NIC list", r["edr_match"])

    def test_case4_ip_only_hostname_differs(self):
        r = self.one("totally-different", "10.0.0.2")
        self.assertEqual(r["matched_aid"], "b")
        self.assertIn("hostname differs", r["edr_match"])
        self.assertTrue(r["edr_match"].startswith("Connection IP only"))

    def test_case5_not_found(self):
        r = self.one("ghost", "203.0.113.200")
        self.assertEqual(r["edr_status"], "Not found")
        self.assertIsNone(r["matched_aid"])

    def test_removed_agent_status(self):
        r = self.one("hostc", "10.0.0.9")
        self.assertEqual(r["edr_status"], "Old EDR import")


class StatefulDuplicates(unittest.TestCase):
    def setUp(self):
        self.idx = build([agent("a", "hosta", "10.0.0.1", nics={"192.168.1.1"}), agent("b", "hostb", "10.0.0.2")])

    def test_duplicate_hostname_when_actual_already_matched(self):
        # row 0 matches hosta by conn IP; row 1 has the same name but an IP on no agent -> duplicate of the matched host
        res = el.match_inventory([row(0, "hosta", "10.0.0.1"), row(1, "hosta", "172.16.9.9")], self.idx)
        self.assertEqual(res[0]["matched_aid"], "a")
        self.assertEqual(res[1]["edr_status"], "Duplicate (same host)")
        self.assertIsNone(res[1]["matched_aid"])
        self.assertIn("already matched by row 1", res[1]["edr_match"])  # 1-based: row_no 0 -> "row 1"

    def test_ip_duplicate_when_ip_already_claimed(self):
        # row 0 matches hostb by conn IP; row 1 reuses that IP with a different name -> IP duplicate, not a second match
        res = el.match_inventory([row(0, "hostb", "10.0.0.2"), row(1, "other-node", "10.0.0.2")], self.idx)
        self.assertEqual(res[0]["matched_aid"], "b")
        self.assertEqual(res[1]["edr_status"], "IP duplicate (already matched)")
        self.assertIsNone(res[1]["matched_aid"])

    def test_second_nic_row_maps_to_same_host(self):
        res = el.match_inventory([row(0, "hosta", "10.0.0.1"), row(1, "hosta", "192.168.1.1")], self.idx)
        self.assertEqual(res[0]["matched_aid"], res[1]["matched_aid"], "a")
        self.assertIn("extra NIC", res[1]["edr_match"])


class OrderIndependence(unittest.TestCase):
    def test_shuffle_gives_same_verdict_per_logical_row(self):
        idx = build([agent("a", "hosta", "10.0.0.1", nics={"192.168.1.1"}), agent("b", "hostb", "10.0.0.2"),
                     agent("c", "hostc", "10.0.0.3")])
        base = [row(0, "hosta", "10.0.0.1"), row(1, "hosta", "192.168.1.1"), row(2, "hostb", "10.0.0.2"),
                row(3, "other", "10.0.0.2"), row(4, "hostc", "172.16.0.9"), row(5, "ghost", "203.0.113.9")]
        want = {r["row_no"]: el.match_inventory(base, idx)[r["row_no"]]["edr_status"] for r in base}
        for seed in range(5):
            shuffled = base[:]
            random.Random(seed).shuffle(shuffled)
            got = el.match_inventory(shuffled, idx)
            for rn, status in want.items():
                self.assertEqual(got[rn]["edr_status"], status, f"row {rn} changed under shuffle seed {seed}")


if __name__ == "__main__":
    unittest.main()

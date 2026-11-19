"""Telco Hostname + O&M IP matcher (app/edrlookup.match_inventory). One test per cell of the decision table, the
subtract (steps 1-2) / annotate-all (steps 3-5) rule, and an order-independence (shuffle) test. Pure function over a
fixture index built the way build_index builds it — no database."""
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


def agent(aid, hn, conn, ips=None, state="active", online="online", last="2026-11-10T00:00:00Z", removal=None):
    nics = {conn: "connection IP", **(ips or {})}
    return {"aid": aid, "hostname": hn.upper(), "hostname_norm": hn.split(".")[0], "hostname_full": hn, "connection_ip": conn, "local_ip": conn,
            "external_ip": None, "console_state": state, "online_state": online, "last_seen": last,
            "first_seen": "2026-01-01T00:00:00Z", "agent_version": "7.0", "os_version": "RHEL 9",
            "platform_name": "Linux", "removal_type": removal, "nics": nics}


def build(agents, nic_fetched=None):
    by_conn, by_any, by_hn, by_hn_short = {}, {}, {}, {}
    ags = {a["aid"]: a for a in agents}
    for aid, a in ags.items():
        if a["connection_ip"]:
            by_conn.setdefault(a["connection_ip"], set()).add(aid)
        by_hn.setdefault(a["hostname_full"], set()).add(aid)
        by_hn_short.setdefault(a["hostname_full"].split(".")[0], set()).add(aid)
        for ip in a["nics"]:
            by_any.setdefault(ip, set()).add(aid)
    return {"agents": ags, "by_conn": by_conn, "by_any": by_any, "by_hn": by_hn, "by_hn_short": by_hn_short,
            "nic_fetched": set(ags) if nic_fetched is None else set(nic_fetched), "stale_cut": "2026-11-01T00:00:00Z"}


def row(n, hn, ip):
    # mirror _norm_rows: the inventory hostname is normalised with _full_hn (full name, lower-cased) before matching
    return {"row_no": n, "hn": el._full_hn(hn), "ip": ip}


def match(idx, *rows):
    return el.match_inventory(list(rows), idx)


class DecisionTable(unittest.TestCase):
    def setUp(self):
        self.idx = build([
            agent("a", "hosta", "10.0.0.1", ips={"192.168.1.1": "local IP", "100.64.0.1": "NIC IP"}),
            agent("b", "hostb", "10.0.0.2"),
            agent("c", "hostc", "10.0.0.9", state="removed", removal="imported"),
        ])

    def one(self, hn, ip):
        return match(self.idx, row(0, hn, ip))[0]

    def test_step1_conn_ip_and_hostname(self):
        r = self.one("hosta", "10.0.0.1")
        self.assertEqual(r["matched_aid"], "a")
        self.assertEqual(r["ip_type"], "connection IP")
        self.assertTrue(r["edr_match"].startswith("Connection IP + hostname"))

    def test_step2_hostname_plus_other_ip_labels_type(self):
        r = self.one("hosta", "192.168.1.1")
        self.assertEqual(r["matched_aid"], "a")
        self.assertEqual(r["ip_type"], "local IP")
        self.assertIn("Hostname + local IP", r["edr_match"])

    def test_step3_connection_ip_only_hostname_differs(self):
        r = self.one("totally-different", "10.0.0.2")
        self.assertEqual(r["matched_aid"], "b")
        self.assertTrue(r["edr_match"].startswith("Connection IP only"))
        self.assertIn("hostname differs", r["edr_match"])

    def test_step4_hostname_only(self):
        r = self.one("hosta", "172.31.9.9")   # name matches, IP on no agent
        self.assertEqual(r["matched_aid"], "a")
        self.assertTrue(r["edr_match"].startswith("Hostname only"))

    def test_step5_other_ip_only_hostname_differs(self):
        r = self.one("nobody", "100.64.0.1")  # a NIC IP of agent a, but hostname does not match
        self.assertEqual(r["matched_aid"], "a")
        self.assertEqual(r["ip_type"], "NIC IP")
        self.assertIn("NIC IP only", r["edr_match"])

    def test_step6_not_found(self):
        r = self.one("ghost", "203.0.113.200")
        self.assertEqual(r["edr_status"], "Not found")
        self.assertIsNone(r["matched_aid"])

    def test_removed_agent_status_and_type(self):
        r = self.one("hostc", "10.0.0.9")
        self.assertEqual(r["edr_status"], "Old EDR import")


class Independence(unittest.TestCase):
    """Rows are matched on their own — no agent is subtracted because an earlier row matched it."""

    def test_duplicate_rows_get_identical_results(self):
        idx = build([agent("a", "hosta", "10.0.0.1"), agent("b", "hostb", "10.0.0.2")])
        res = match(idx, row(0, "hosta", "10.0.0.1"), row(1, "hosta", "10.0.0.1"))
        self.assertEqual(res[0]["matched_aid"], "a")
        self.assertEqual(res[1]["matched_aid"], "a")            # the second row is NOT "already matched"
        self.assertEqual(res[0]["all_aids"], res[1]["all_aids"])
        self.assertNotIn("Already matched", res[1]["edr_match"])

    def test_second_row_same_ip_other_name_matches_by_connection_ip(self):
        idx = build([agent("a", "hosta", "10.0.0.1"), agent("b", "hostb", "10.0.0.2")])
        res = match(idx, row(0, "hosta", "10.0.0.1"), row(1, "other", "10.0.0.1"))
        self.assertEqual(res[1]["matched_aid"], "a")            # still matches agent a (tier 3), not "already matched"
        self.assertTrue(res[1]["edr_match"].startswith("Connection IP only"))


class ArrayCell(unittest.TestCase):
    def test_single_match_has_no_brackets(self):
        idx = build([agent("a", "hosta", "10.0.0.1")])
        r = match(idx, row(0, "hosta", "10.0.0.1"))[0]
        self.assertEqual(r["cs_agents"], 1)
        self.assertNotIn("[", r["all_aids"])
        self.assertTrue(r["all_aids"].startswith("a ("))

    def test_multiple_matches_are_a_bracketed_array(self):
        idx = build([agent("x", "hx", "10.0.0.5", last="2026-11-09T00:00:00Z"),
                     agent("y", "hy", "10.0.0.5", last="2026-11-11T00:00:00Z")])
        r = match(idx, row(0, "inv-name", "10.0.0.5"))[0]       # connection IP only, two agents
        self.assertEqual(r["matched_aid"], "y")                 # primary = latest last-seen
        self.assertEqual(r["cs_agents"], 2)
        self.assertTrue(r["all_aids"].startswith("[") and r["all_aids"].endswith("]"))
        self.assertIn("x", r["all_aids"])
        self.assertIn("y", r["all_aids"])


class ImportDedup(unittest.TestCase):
    """Old EDR import records that are twins of a listed live/removed agent are not shown twice."""

    def test_import_twin_of_live_agent_is_dropped_and_counted(self):
        idx = build([agent("live", "dup", "10.0.0.7", last="2026-01-01T00:00:00Z"),
                     agent("imp", "dup", "10.0.0.8", state="removed", removal="imported", last="2026-11-12T00:00:00Z")])
        r = match(idx, row(0, "dup", "172.16.0.0"))[0]          # hostname-only; both agents share the name
        self.assertEqual(r["matched_aid"], "live")              # live agent wins; the import twin is NOT newest-wins
        self.assertEqual(r["cs_agents"], 1)
        self.assertNotIn("[", r["all_aids"])                    # single -> no brackets
        self.assertIn("old EDR import record", r["edr_match"])  # but the hidden twin is noted, not silently gone

    def test_import_reusing_an_ip_under_another_name_is_still_listed(self):
        idx = build([agent("live", "hosta", "10.0.0.1"),
                     agent("imp", "hostb", "10.0.0.1", state="removed", removal="imported")])
        r = match(idx, row(0, "zzz", "10.0.0.1"))[0]            # connection IP only; a different host reused the IP
        self.assertEqual(r["cs_agents"], 2)
        self.assertIn("imp", r["all_aids"])
        self.assertIn("live", r["all_aids"])

    def test_only_imports_match_listed_normally(self):
        idx = build([agent("imp", "hostc", "10.0.0.9", state="removed", removal="imported")])
        r = match(idx, row(0, "hostc", "10.0.0.9"))[0]
        self.assertEqual(r["matched_aid"], "imp")
        self.assertEqual(r["edr_status"], "Old EDR import")
        self.assertNotIn("not listed", r["edr_match"])


class FullHostname(unittest.TestCase):
    """Hostname is matched in full — the domain is not dropped, so a short label can't collide with every agent."""

    def test_fqdn_matches_only_the_exact_host(self):
        idx = build([agent("a", "node-01.site-a.net", "10.0.0.1"),
                     agent("b", "node-01.site-b.net", "10.0.0.2"),
                     agent("c", "node-01.site-c.net", "10.0.0.3")])
        r = match(idx, row(0, "node-01.site-a.net", "172.16.0.9"))[0]   # hostname-only
        self.assertEqual(r["matched_aid"], "a")
        self.assertEqual(r["cs_agents"], 1)          # NOT all three agents that share the first label "node-01"

    def test_hostname_match_is_case_insensitive(self):
        idx = build([agent("a", "node-01.site-a.net", "10.0.0.1")])
        r = match(idx, row(0, "NODE-01.SITE-A.NET", "172.16.0.9"))[0]
        self.assertEqual(r["matched_aid"], "a")


class HostnameFallback(unittest.TestCase):
    """Full name matches first; when it doesn't, the first label is a fall-back so FQDN<->short still matches."""

    def test_short_inventory_name_matches_fqdn_agent(self):
        idx = build([agent("a", "node-07.oam.telco.net", "10.0.0.1")])   # CrowdStrike stores the FQDN
        r = match(idx, row(0, "node-07", "172.16.0.9"))[0]               # inventory has the short name only
        self.assertEqual(r["matched_aid"], "a")
        self.assertIn("ignoring domain", r["edr_match"])

    def test_fqdn_inventory_name_matches_short_agent(self):
        idx = build([agent("a", "node-07", "10.0.0.1")])                 # CrowdStrike stores the short name
        r = match(idx, row(0, "node-07.oam.telco.net", "172.16.0.9"))[0]  # inventory has the FQDN
        self.assertEqual(r["matched_aid"], "a")
        self.assertIn("ignoring domain", r["edr_match"])

    def test_exact_full_match_has_no_ignoring_domain_note(self):
        idx = build([agent("a", "node-07.site-a.net", "10.0.0.1"),
                     agent("b", "node-07.site-b.net", "10.0.0.2")])
        r = match(idx, row(0, "node-07.site-a.net", "172.16.0.9"))[0]
        self.assertEqual(r["matched_aid"], "a")
        self.assertEqual(r["cs_agents"], 1)                              # exact full match -> only the one host
        self.assertNotIn("ignoring domain", r["edr_match"])


class IpOnlyPriority(unittest.TestCase):
    """IP-only matches (no hostname) are tiered by IP type: local IP before NIC IP, done after hostname tiers."""

    def test_local_ip_wins_over_nic_ip_for_the_same_ip(self):
        idx = build([agent("L", "hostl", "10.0.0.1", ips={"192.168.5.5": "local IP"}),
                     agent("N", "hostn", "10.0.0.2", ips={"192.168.5.5": "NIC IP"})])
        r = match(idx, row(0, "no-such-name", "192.168.5.5"))[0]   # name matches neither
        self.assertEqual(r["matched_aid"], "L")                     # local-IP agent wins over the NIC-IP agent
        self.assertEqual(r["ip_type"], "local IP")
        self.assertTrue(r["edr_match"].startswith("local IP only"))

    def test_nic_ip_only_when_no_stronger_type(self):
        idx = build([agent("N", "hostn", "10.0.0.2", ips={"100.64.0.1": "NIC IP"})])
        r = match(idx, row(0, "nobody", "100.64.0.1"))[0]
        self.assertEqual(r["matched_aid"], "N")
        self.assertTrue(r["edr_match"].startswith("NIC IP only"))


class OrderIndependence(unittest.TestCase):
    def test_shuffle_gives_same_verdict_per_logical_row(self):
        idx = build([agent("a", "hosta", "10.0.0.1", ips={"192.168.1.1": "local IP"}),
                     agent("b", "hostb", "10.0.0.2"), agent("c", "hostc", "10.0.0.3")])
        base = [row(0, "hosta", "10.0.0.1"), row(1, "hosta", "192.168.1.1"), row(2, "hostb", "10.0.0.2"),
                row(3, "other", "10.0.0.2"), row(4, "hostc", "172.16.0.9"), row(5, "ghost", "203.0.113.9")]
        want = {r["row_no"]: match(idx, *base)[r["row_no"]]["edr_status"] for r in base}
        for seed in range(6):
            shuffled = base[:]
            random.Random(seed).shuffle(shuffled)
            got = el.match_inventory(shuffled, idx)
            for rn, status in want.items():
                self.assertEqual(got[rn]["edr_status"], status, f"row {rn} changed under shuffle seed {seed}")


if __name__ == "__main__":
    unittest.main()

"""Asset page endpoint (easm/ui_assetpage.py): GET /api/easm/host/{ip}/detail — certificates, related hosts (shared
certificate serial, /24, ASN, seed), the logbook and the commands that targeted the address. It needs a signed-in
session, answers 404 for an address that is not in the inventory, never writes, tolerates malformed TLS JSON and
stays fast on a 2,000-host / 6,000-port surface. Throw-away SQLite only. Run:
    python -m pytest -q easm/tests/test_ui_assetpage.py
"""
import json
import os
import shutil
import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

from easm import db, server, ui_assetpage

_TMP = None
_ORIG_DB = None
_TOKEN = "assetpage-test-token"


def setUpModule():
    global _TMP, _ORIG_DB
    _TMP = tempfile.mkdtemp(prefix="easm-assetpage-test-")
    _ORIG_DB = db.DB_PATH


def tearDownModule():
    _close_conn()
    db.DB_PATH = _ORIG_DB
    shutil.rmtree(_TMP, ignore_errors=True)


def _close_conn():
    c = getattr(db._local, "conn", None)
    if c is not None:
        c.close()
        db._local.conn = None


def _iso(days, hours=0):
    return (datetime.now(timezone.utc) + timedelta(days=days, hours=hours)).strftime("%Y-%m-%dT%H:%M:%SZ")


def _ipnum(ip):
    a, b, c, d = (int(x) for x in ip.split("."))
    return (a << 24) | (b << 16) | (c << 8) | d


class SupernetTests(unittest.TestCase):
    def test_ipv4_supernets_are_canonical(self):
        nets = ui_assetpage._supernets("198.18.5.47")
        self.assertIn("198.18.4.0/22", nets)
        self.assertIn("198.18.5.0/24", nets)
        self.assertIn("198.0.0.0/8", nets)
        self.assertEqual(nets[-1], "198.18.5.47/32")

    def test_ipv6_and_garbage(self):
        self.assertIn("2001:db8::/32", ui_assetpage._supernets("2001:db8::5"))
        self.assertEqual(ui_assetpage._supernets("not-an-ip"), [])


class AssetPageApiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from fastapi.testclient import TestClient
        cls._token = mock.patch.dict(os.environ, {"EASM_API_TOKEN": _TOKEN})
        cls._token.start()
        cls.client = TestClient(server.app, headers={"Authorization": f"Bearer {_TOKEN}"})

    @classmethod
    def tearDownClass(cls):
        cls._token.stop()

    def setUp(self):
        _close_conn()
        db.DB_PATH = os.path.join(_TMP, f"easm-{time.time_ns()}.db")
        db.init_db()
        self.c = db.get_conn()

    # ------------------------------------------------------------ helpers
    def target(self, tid, value, label=""):
        self.c.execute("INSERT INTO targets(id, label, kind, value) VALUES(?,?,?,?)", (tid, label, "cidr", value))

    def host(self, ip, risk=10, asn="AS64500", target_id=1, hostname="", first=-60):
        num = _ipnum(ip) if ":" not in ip else None
        self.c.execute("""INSERT INTO hosts(ip, ip_num, target_id, hostname, up, risk, asn, asn_holder, first_seen, last_seen, last_scan_id, open_ports)
                          VALUES(?,?,?,?,1,?,?,?,?,?,1,0)""", (ip, num, target_id, hostname, risk, asn, "DEMO-NET", _iso(first), _iso(0)))

    def port(self, ip, port, tls=None, state="open", risk=10, first=-30, service="https", scan=1):
        self.c.execute("""INSERT INTO ports(ip, port, proto, service, state, tls, risk, first_seen, last_seen, last_scan_id)
                          VALUES(?,?,'tcp',?,?,?,?,?,?,?)""",
                       (ip, port, service, state, tls if isinstance(tls, str) or tls is None else json.dumps(tls), risk, _iso(first), _iso(0), scan))

    def artifact(self, ip, tool, cmd, scan=1):
        self.c.execute("""INSERT INTO scan_artifacts(scan_id, ip, phase, tool, command, exit_code, duration_ms, output, created_at)
                          VALUES(?,?,?,?,?,0,1200,'out',?)""", (scan, ip, "stage", tool, cmd, _iso(0)))

    def get(self, ip):
        return self.client.get(f"/api/easm/host/{ip}/detail")

    def seed_surface(self):
        self.target(1, "10.1.0.0/22", "Edge")
        self.target(2, "10.9.0.0/24", "Other")
        self.c.execute("INSERT INTO scans(id, target_id, kind, status, tool, started_at, finished_at) VALUES(1,1,'full','ok','masscan+nmap',?,?)", (_iso(-1), _iso(-1, 1)))
        self.host("10.1.0.5", risk=80, hostname="edge.example")
        self.host("10.1.0.6", risk=50)
        self.host("10.1.0.7", risk=95)
        self.host("10.1.1.9", risk=20)                 # same seed + ASN, different /24
        self.host("10.9.0.1", risk=30, asn="AS65000", target_id=2)
        shared = {"subject": "CN=*.example", "issuer": "R11", "expires": _iso(5, 1), "serial": "abc123", "protocols": ["TLSv1.2", "TLSv1.0"]}
        self.port("10.1.0.5", 443, shared, risk=40)
        self.port("10.1.0.5", 22, None, service="ssh", first=-10)
        self.port("10.1.0.5", 8080, None, state="closed", service="http-proxy")
        self.port("10.1.0.6", 443, shared)
        self.port("10.9.0.1", 8443, shared)
        self.port("10.1.0.7", 443, {"subject": "CN=other.example", "serial": "zzz", "expires": _iso(200)})
        # a web row with its own certificate on a port that has no TLS blob
        self.c.execute("""INSERT INTO web(ip, port, scheme, url, status, title, tls, first_seen, last_seen)
                          VALUES('10.1.0.5', 9443, 'https', 'https://10.1.0.5:9443/', 200, 'Admin', ?, ?, ?)""",
                       (json.dumps({"subject": "CN=admin.example", "issuer": "Self", "self_signed": True, "serial": "s9443", "expires": _iso(-2)}), _iso(-5), _iso(0)))
        self.c.execute("""INSERT INTO vulns(ip, port, vuln_id, name, severity, status, kev, first_seen, last_seen, last_scan_id, source)
                          VALUES('10.1.0.5', 443, 'CVE-2024-0001', 'Bad thing', 'critical', 'open', 1, ?, ?, 1, 'nuclei')""", (_iso(-3), _iso(0)))
        # an open third-party claim: counted only with evidence=all (easm/vulnview.py)
        self.c.execute("""INSERT INTO vulns(ip, port, vuln_id, name, severity, status, kev, first_seen, last_seen, last_scan_id, source)
                          VALUES('10.1.0.5', 443, 'CVE-2019-9999', 'Claimed', 'high', 'open', 0, ?, ?, 1, 'internetdb')""", (_iso(-3), _iso(0)))
        self.c.execute("""INSERT INTO vulns(ip, port, vuln_id, name, severity, status, first_seen, last_seen, last_scan_id)
                          VALUES('10.1.0.5', 22, 'SSH-WEAK', 'Weak ssh', 'low', 'fixed', ?, ?, 1)""", (_iso(-9), _iso(-1)))
        self.c.execute("""INSERT INTO vulns(ip, port, vuln_id, name, severity, status, first_seen, last_seen)
                          VALUES('10.1.0.5', 0, 'telco-exposure-x', 'hidden', 'info', 'open', ?, ?)""", (_iso(-3), _iso(0)))
        self.c.execute("INSERT INTO changes(at, ip, port, kind, severity, detail, scan_id) VALUES(?, '10.1.0.5', 22, 'new_port', 'medium', 'new port 22', 1)", (_iso(-10),))
        self.c.execute("INSERT INTO changes(at, ip, port, kind, severity, detail, scan_id) VALUES(?, '10.1.0.6', 443, 'new_port', 'medium', 'not mine', 1)", (_iso(-10),))
        self.artifact("10.1.0.5", "nmap", "nmap -sV -p 22,443 10.1.0.5")
        self.artifact("10.1.0.0/22", "masscan", "masscan 10.1.0.0/22 -p 1-65535")
        self.artifact("10.1.0.6", "nmap", "nmap -sV 10.1.0.6")
        self.artifact("10.9.0.0/24", "masscan", "masscan 10.9.0.0/24")
        self.artifact("edge.example", "curl", "curl https://edge.example/")
        self.c.commit()

    # ------------------------------------------------------------ tests
    def test_requires_sign_in(self):
        from fastapi.testclient import TestClient
        self.seed_surface()
        anon = TestClient(server.app)
        self.assertEqual(anon.get("/api/easm/host/10.1.0.5/detail").status_code, 401)

    def test_unknown_ip_is_404(self):
        self.seed_surface()
        r = self.get("192.0.2.77")
        self.assertEqual(r.status_code, 404)
        self.assertEqual(self.get("not-an-ip").status_code, 404)

    def test_certificates_and_shared_serial(self):
        self.seed_surface()
        d = self.get("10.1.0.5").json()
        certs = {c["port"]: c for c in d["certificates"]}
        self.assertEqual(sorted(certs), [443, 9443])
        self.assertEqual(certs[443]["shared"], 2)                    # 10.1.0.6 and 10.9.0.1 serve the same serial
        self.assertEqual(certs[443]["transport"], "tcp")
        self.assertEqual(certs[443]["protocols"], ["TLSv1.2", "TLSv1.0"])
        self.assertTrue(certs[443]["weak"])
        self.assertEqual(certs[9443]["source"], "web")
        self.assertTrue(certs[9443]["self_signed"])
        self.assertLess(certs[9443]["days"], 0)
        grp = d["related"]["certificate"]
        self.assertEqual(len(grp), 1)
        self.assertEqual(grp[0]["serial"], "abc123")
        self.assertEqual(grp[0]["count"], 2)
        self.assertEqual({h["ip"] for h in grp[0]["hosts"]}, {"10.1.0.6", "10.9.0.1"})
        self.assertEqual(grp[0]["hosts"][0]["ip"], "10.1.0.6")     # riskiest first

    def test_related_subnet_asn_seed(self):
        self.seed_surface()
        r = self.get("10.1.0.5").json()["related"]
        self.assertEqual(r["subnet"]["cidr"], "10.1.0.0/24")
        self.assertEqual(r["subnet"]["count"], 2)
        self.assertEqual([h["ip"] for h in r["subnet"]["hosts"]], ["10.1.0.7", "10.1.0.6"])
        self.assertEqual(r["asn"]["asn"], "AS64500")
        self.assertEqual(r["asn"]["count"], 3)
        self.assertEqual(r["seed"]["count"], 3)
        self.assertEqual(r["seed"]["value"], "10.1.0.0/22")
        self.assertNotIn("10.1.0.5", [h["ip"] for g in ("subnet", "asn", "seed") for h in r[g]["hosts"]])

    def test_history_merges_change_feed_and_stored_rows(self):
        self.seed_surface()
        h = self.get("10.1.0.5").json()["history"]
        kinds = [(e["kind"], e.get("port")) for e in h]
        self.assertEqual(kinds.count(("new_port", 22)), 1)            # the change-feed entry, not a duplicate
        self.assertIn(("new_port", 443), kinds)                       # derived from first_seen
        self.assertIn(("port_closed", 8080), kinds)
        self.assertIn(("new_vuln", 443), kinds)
        self.assertIn(("vuln_fixed", 22), kinds)
        self.assertIn(("web_new", 9443), kinds)
        self.assertIn(("cert_expiring", 443), kinds)
        self.assertIn(("new_host", None), kinds)
        self.assertTrue(any(e["kind"] == "scan" and e["scan_id"] == 1 for e in h))
        self.assertFalse(any("not mine" in (e.get("detail") or "") for e in h))
        self.assertFalse(any("telco-exposure" in (e.get("detail") or "") for e in h))
        ats = [e["at"] for e in h]
        self.assertEqual(ats, sorted(ats, reverse=True))
        self.assertTrue(next(e for e in h if e["kind"] == "cert_expiring" and e["port"] == 443)["future"])

    def test_commands_hit_host_range_and_hostname_only(self):
        self.seed_surface()
        cm = self.get("10.1.0.5").json()["commands"]
        self.assertEqual(cm["total"], 3)
        by = {r["ip"]: r for r in cm["rows"]}
        self.assertEqual(set(by), {"10.1.0.5", "10.1.0.0/22", "edge.example"})
        self.assertEqual(by["10.1.0.5"]["scope"], "host")
        self.assertEqual(by["10.1.0.0/22"]["scope"], "range")
        self.assertEqual(by["edge.example"]["scope"], "host")
        self.assertNotIn("output", by["10.1.0.5"])
        self.assertEqual(cm["scans"], [{"scan_id": 1, "count": 3}])

    def test_counts_and_hostnames(self):
        self.seed_surface()
        d = self.get("10.1.0.5").json()
        c = d["counts"]
        self.assertEqual(c["services"], 2)
        self.assertEqual(c["ports"], 3)
        self.assertEqual(c["vulns"], 3)                                # telco-exposure rows are not findings
        self.assertEqual(c["vulns_open"], 1)                           # active by default: the InternetDB claim is not
        self.assertEqual((c["vulns_open_active"], c["vulns_open_all"]), (1, 2))
        self.assertEqual(c["by_severity"]["critical"], 1)
        self.assertEqual(c["kev"], 1)
        self.assertEqual(c["certificates"], 2)
        self.assertEqual(c["commands"], 3)
        names = [n["name"] for n in d["hostnames"]]
        self.assertEqual(names[0], "edge.example")
        self.assertIn("admin.example", names)
        self.assertNotIn("*.example", names)

    def test_malformed_tls_and_empty_host(self):
        self.target(1, "10.2.0.0/24")
        self.host("10.2.0.1")
        self.port("10.2.0.1", 443, "{not json")
        self.port("10.2.0.1", 444, '{"intercepted": true, "subject": "CN=proxy"}')
        self.c.execute("INSERT INTO hosts(ip, up) VALUES('10.2.0.2', 1)")   # no ip_num, no ASN, no seed
        self.c.commit()
        d = self.get("10.2.0.1").json()
        self.assertEqual(d["certificates"], [])
        self.assertEqual(d["related"]["certificate"], [])
        e = self.get("10.2.0.2")
        self.assertEqual(e.status_code, 200)
        r = e.json()["related"]
        self.assertEqual((r["asn"]["count"], r["seed"]["count"]), (0, 0))

    def test_ipv6_subnet(self):
        self.target(1, "2001:db8::/48")
        for ip, risk in (("2001:db8::5", 10), ("2001:db8::6", 70), ("2001:db8:0:1::6", 90)):
            self.host(ip, risk=risk)
        self.c.commit()
        r = self.get("2001:db8::5").json()["related"]["subnet"]
        self.assertEqual(r["cidr"], "2001:db8::/64")
        self.assertEqual([h["ip"] for h in r["hosts"]], ["2001:db8::6"])

    def test_read_only(self):
        self.seed_surface()
        before = self.c.execute("PRAGMA data_version").fetchone()[0]
        changes_before = self.c.total_changes
        self.assertEqual(self.get("10.1.0.5").status_code, 200)
        self.assertEqual(self.c.execute("PRAGMA data_version").fetchone()[0], before)
        self.assertEqual(self.c.total_changes, changes_before)

    def test_fast_on_a_large_surface(self):
        self.target(1, "10.0.0.0/16")
        hosts, ports, arts = [], [], []
        for i in range(2000):
            ip = f"10.0.{i // 250}.{i % 250}"
            hosts.append((ip, _ipnum(ip), 1, "", i % 100, f"AS{64500 + i % 3}", _iso(-30), _iso(0)))
            for j, p in enumerate((22, 443, 8443)):
                tls = json.dumps({"subject": f"CN=h{i}.example", "serial": "shared" if i % 50 == 0 else f"s{i}-{p}", "expires": _iso(30)}) if p != 22 else None
                ports.append((ip, p, tls, _iso(-30), _iso(0)))
            arts.append((1, ip, "nmap", f"nmap {ip}", _iso(0)))
        self.c.executemany("INSERT INTO hosts(ip, ip_num, target_id, hostname, risk, asn, first_seen, last_seen) VALUES(?,?,?,?,?,?,?,?)", hosts)
        self.c.executemany("INSERT INTO ports(ip, port, proto, service, state, tls, first_seen, last_seen) VALUES(?,?,'tcp','x','open',?,?,?)", ports)
        self.c.executemany("INSERT INTO scan_artifacts(scan_id, ip, tool, command, created_at, output) VALUES(?,?,?,?,?,'x')", arts)
        for k in range(40):
            self.artifact(f"10.0.{k}.0/24", "masscan", f"masscan 10.0.{k}.0/24")
        self.c.commit()
        self.get("10.0.0.0")   # warm up
        t0 = time.perf_counter()
        d = self.get("10.0.0.0").json()
        took = time.perf_counter() - t0
        self.assertLess(took, 0.5, f"detail took {took * 1000:.0f} ms")
        self.assertEqual(d["counts"]["services"], 3)
        self.assertEqual(d["related"]["certificate"][0]["count"], 39)
        self.assertEqual(d["related"]["subnet"]["count"], 249)
        self.assertEqual(d["commands"]["total"], 2)


if __name__ == "__main__":
    unittest.main()

"""Asset side panel and relationship graph endpoints (easm/ui_asset.py):
GET /api/easm/host/{ip}/sources, GET /api/easm/graph/{ip}?depth=1|2 and GET /api/easm/graph-pick.
They need a signed-in session, answer 404 for an address that is not in the inventory, never write, credit every
property to the engines that reported it, and stay fast on a 2,000-host / 6,000-port surface. Throw-away SQLite only.
Run:
    python -m pytest -q easm/tests/test_ui_asset.py
"""
import json
import os
import shutil
import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

from easm import db, server, ui_asset

_TMP = None
_ORIG_DB = None
_TOKEN = "asset-panel-test-token"


def setUpModule():
    global _TMP, _ORIG_DB
    _TMP = tempfile.mkdtemp(prefix="easm-asset-test-")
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


class EngineTokenTests(unittest.TestCase):
    def test_suffix_folds_into_engine(self):
        self.assertEqual(ui_asset._engine("nmap-udp"), "nmap")
        self.assertEqual(ui_asset._engine("nmap-vulners"), "nmap")
        self.assertEqual(ui_asset._engine("crt.sh"), "crtsh")
        self.assertEqual(ui_asset._engine("mytool-x"), "mytool-x")


class AssetPanelApiTests(unittest.TestCase):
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
    def host(self, ip, risk=10, asn="AS64500", target_id=1, hostname="", whois=None, **extra):
        self.c.execute("""INSERT INTO hosts(ip, ip_num, target_id, hostname, up, risk, asn, asn_holder, netname, country, org,
                                            first_seen, last_seen, last_scan_id, open_ports, whois, os_guess)
                          VALUES(?,?,?,?,1,?,?,?,?,?,?,?,?,1,0,?,?)""",
                       (ip, _ipnum(ip), target_id, hostname, risk, asn, "DEMO-NET", "demo-net", "IN", "Demo Org",
                        _iso(-60), _iso(0), json.dumps(whois) if whois else None, extra.get("os", "")))

    def port(self, ip, port, source, tls=None, state="open", service="https", product="nginx", version="1.24", risk=10, proto="tcp"):
        self.c.execute("""INSERT INTO ports(ip, port, proto, service, product, version, state, tls, risk, source, first_seen, last_seen, last_scan_id)
                          VALUES(?,?,?,?,?,?,?,?,?,?,?,?,1)""",
                       (ip, port, proto, service, product, version, state, json.dumps(tls) if tls else None, risk, source, _iso(-30), _iso(0)))

    def seed_surface(self):
        self.c.execute("INSERT INTO targets(id, label, kind, value, owner) VALUES(1,'Edge','cidr','10.1.0.0/22','secops')")
        self.c.execute("INSERT INTO targets(id, label, kind, value) VALUES(2,'Other','cidr','10.9.0.0/24')")
        whois = {"rdap": {"name": "EDGE-NET", "org": "Example Corp", "country": "IN", "cidr": "10.1.0.0/22", "registry": "APNIC"},
                 "routing": {"prefix": "10.1.0.0/20", "announced": True, "origin": "AS64500", "holder": "EXAMPLE-AS"}}
        self.host("10.1.0.5", risk=80, hostname="edge.example", whois=whois, os="Linux 5.x")
        self.host("10.1.0.6", risk=50)
        self.host("10.1.0.7", risk=95)
        self.host("10.9.0.1", risk=30, asn="AS65000", target_id=2)
        shared = {"subject": "CN=*.example", "issuer": "R11", "expires": _iso(90), "serial": "abc123", "protocols": ["TLSv1.3"]}
        self.port("10.1.0.5", 443, "masscan+nmap", tls=shared, risk=40)
        self.port("10.1.0.5", 22, "masscan+nmap", service="ssh", product="OpenSSH", version="9.6")
        self.port("10.1.0.5", 161, "nmap-udp", service="snmp", product="net-snmp", version="5.9", proto="udp")
        self.port("10.1.0.5", 6379, "internetdb", state="claimed", service="redis", product="", version="")
        self.port("10.1.0.6", 443, "masscan+nmap", tls=shared)
        self.port("10.9.0.1", 8443, "masscan+nmap", tls=shared)
        self.port("10.1.0.7", 443, "masscan+nmap", tls={"subject": "CN=other.example", "serial": "zzz", "expires": _iso(200)})
        self.c.execute("""INSERT INTO web(ip, port, scheme, url, status, title, server, tech, source, first_seen, last_seen)
                          VALUES('10.1.0.5', 443, 'https', 'https://10.1.0.5/', 200, 'Portal', 'nginx', '["React","PHP 8.1"]',
                                 'curl+whatweb+openssl', ?, ?)""", (_iso(-20), _iso(0)))
        self.c.execute("""INSERT INTO vulns(ip, port, vuln_id, name, severity, status, source, kev, first_seen, last_seen, last_scan_id)
                          VALUES('10.1.0.5', 443, 'CVE-2024-0001', 'Bad thing', 'critical', 'open', 'nuclei', 1, ?, ?, 1)""", (_iso(-3), _iso(0)))
        self.c.execute("""INSERT INTO vulns(ip, port, vuln_id, name, severity, status, source, first_seen, last_seen)
                          VALUES('10.1.0.5', 22, 'SSH-OLD', 'Old', 'low', 'fixed', 'nmap-vulners', ?, ?)""", (_iso(-9), _iso(-1)))
        self.c.execute("""INSERT INTO vulns(ip, port, vuln_id, name, severity, status, source, first_seen, last_seen)
                          VALUES('10.1.0.5', 0, 'telco-exposure-x', 'hidden', 'info', 'open', 'telecom', ?, ?)""", (_iso(-3), _iso(0)))
        self.c.execute("""INSERT INTO threat_intel(ip, source, malicious, suspicious, harmless, undetected, reputation, data, fetched_at)
                          VALUES('10.1.0.5','virustotal',2,0,60,20,-6,?,?)""", (json.dumps({"malicious": 2, "suspicious": 0, "reputation": -6}), _iso(0)))
        self.c.execute("INSERT INTO subdomains(target_id, host, ips, source, first_seen, last_seen) VALUES(1,'www.example','[\"10.1.0.5\",\"10.1.0.7\"]','findomain',?,?)",
                       (_iso(-10), _iso(0)))
        self.c.execute("""INSERT INTO scan_artifacts(scan_id, ip, phase, tool, command, exit_code, duration_ms, output, created_at)
                          VALUES(1,'10.1.0.5','web','chromium','chromium --screenshot https://10.1.0.5/',0,900,'',?)""", (_iso(0),))
        self.c.execute("""INSERT INTO scan_artifacts(scan_id, ip, phase, tool, command, exit_code, duration_ms, output, created_at)
                          VALUES(1,'10.1.0.0/22','discovery','masscan','masscan 10.1.0.0/22 -p1-65535',0,9000,'',?)""", (_iso(-1),))
        self.c.commit()

    def src(self, ip="10.1.0.5"):
        r = self.client.get(f"/api/easm/host/{ip}/sources")
        self.assertEqual(r.status_code, 200, r.text)
        return r.json()

    # ------------------------------------------------------------ /sources
    def test_requires_sign_in_and_404(self):
        from fastapi.testclient import TestClient
        self.seed_surface()
        anon = TestClient(server.app)
        self.assertEqual(anon.get("/api/easm/host/10.1.0.5/sources").status_code, 401)
        self.assertEqual(anon.get("/api/easm/graph/10.1.0.5").status_code, 401)
        self.assertEqual(self.client.get("/api/easm/host/192.0.2.9/sources").status_code, 404)
        self.assertEqual(self.client.get("/api/easm/graph/192.0.2.9").status_code, 404)

    def test_one_tab_per_source(self):
        self.seed_surface()
        d = self.src()
        ids = {s["id"] for s in d["sources"]}
        # port engines (nmap-udp folds into nmap), web engines, finding engine, passive db, registry, intel, recon, seed
        for want in ("masscan", "nmap", "curl", "whatweb", "openssl", "nuclei", "internetdb", "rdap", "bgp", "virustotal",
                     "findomain", "seed", "chromium"):
            self.assertIn(want, ids)
        self.assertNotIn("nmap-udp", ids)
        self.assertNotIn("telecom", ids)                 # telco-exposure rows never surface here
        kinds = {s["id"]: s["kind"] for s in d["sources"]}
        self.assertEqual(kinds["nmap"], "active")
        self.assertEqual(kinds["masscan"], "discovery")
        self.assertEqual(kinds["internetdb"], "passive")
        self.assertEqual(kinds["rdap"], "registry")
        self.assertEqual(kinds["seed"], "operator")
        # an engine that ran but stored no row still gets a tab, with its command
        chrom = next(s for s in d["sources"] if s["id"] == "chromium")
        self.assertEqual(chrom["properties"], [])
        self.assertEqual(chrom["commands"]["count"], 1)
        masscan = next(s for s in d["sources"] if s["id"] == "masscan")
        self.assertEqual(masscan["commands"]["count"], 1)    # the range command that held the address
        self.assertEqual(masscan["commands"]["host_count"], 0)

    def test_properties_credit_the_right_engines(self):
        self.seed_surface()
        d = self.src()
        by = {s["id"]: {p["key"]: p for p in s["properties"]} for s in d["sources"]}
        self.assertEqual(set(by["masscan"]["open_ports"]["values"]), {"443/tcp", "22/tcp"})
        self.assertIn("161/udp", by["nmap"]["open_ports"]["values"])
        self.assertNotIn("services", by["masscan"])                 # masscan never names a service
        self.assertIn("443/tcp https · nginx 1.24", by["nmap"]["services"]["values"])
        self.assertEqual(by["internetdb"]["claimed_ports"]["values"], ["6379/tcp"])
        self.assertNotIn("open_ports", by["internetdb"])
        self.assertEqual(by["whatweb"]["technologies"]["values"], ["React", "PHP 8.1"])
        self.assertIn("Portal", by["curl"]["web_titles"]["values"])
        self.assertIn("*.example · :443", by["openssl"]["certificates"]["values"])
        self.assertEqual(by["nuclei"]["findings"]["values"], ["CVE-2024-0001 · critical · :443"])
        self.assertNotIn("findings", by.get("nmap", {}))            # the fixed nmap-vulners finding is not open
        self.assertEqual(by["bgp"]["asn"]["values"], ["AS64500 EXAMPLE-AS"])
        self.assertEqual(by["rdap"]["org"]["values"], ["Example Corp"])
        self.assertIn("www.example", by["findomain"]["hostnames"]["values"])
        self.assertTrue(by["virustotal"]["reputation"]["values"][0].startswith("2 malicious"))
        self.assertIn("Edge 10.1.0.0/22", by["seed"]["seed"]["values"])
        self.assertEqual(by["seed"]["owner"]["values"], ["secops"])

    def test_general_lists_value_source_and_time(self):
        self.seed_surface()
        d = self.src()
        gen = {g["key"]: g for g in d["general"]}
        self.assertEqual(d["general"][0]["key"], "ip")
        ports = gen["open_ports"]
        self.assertEqual(set(ports["source_ids"]), {"masscan", "nmap"})
        hit = [x for x in ports["sources"] if x["value"] == "443/tcp"]
        self.assertEqual({x["source"] for x in hit}, {"masscan", "nmap"})
        self.assertTrue(all(x["at"] for x in hit))
        self.assertEqual(set(gen["hostnames"]["values"]), {"edge.example", "www.example"})
        self.assertEqual(gen["os"]["values"], ["Linux 5.x"])
        self.assertIn("risk", gen)
        self.assertEqual(gen["risk"]["sources"], [])
        keys = [c["key"] for c in d["correlation"]]
        self.assertEqual(keys[0], "ip")
        self.assertIn("cert_serial", keys)
        self.assertGreater(d["coverage"]["completeness"], 0)

    def test_identity_fallback_without_whois(self):
        self.seed_surface()
        d = self.src("10.1.0.6")
        ids = {s["id"] for s in d["sources"]}
        self.assertIn("identity", ids)
        self.assertNotIn("rdap", ids)
        gen = {g["key"]: g for g in d["general"]}
        self.assertEqual(gen["asn"]["source_ids"], ["identity"])

    def test_read_only(self):
        self.seed_surface()
        before = self.c.total_changes
        self.src()
        self.client.get("/api/easm/graph/10.1.0.5?depth=2")
        self.client.get("/api/easm/graph-pick?q=10.1")
        self.assertEqual(self.c.total_changes, before)

    # ------------------------------------------------------------ /graph
    def test_graph_depth1_nodes_and_edges(self):
        self.seed_surface()
        g = self.client.get("/api/easm/graph/10.1.0.5").json()
        self.assertEqual(g["depth"], 1)
        ids = {n["id"] for n in g["nodes"]}
        for want in ("ip:10.1.0.5", "svc:10.1.0.5:443/tcp", "svc:10.1.0.5:161/udp", "cert:abc123", "dns:edge.example",
                     "dns:www.example", "asn:AS64500", "net:10.1.0.0/24", "seed:1"):
            self.assertIn(want, ids)
        self.assertNotIn("svc:10.1.0.5:6379/tcp", ids)          # a claimed port is not an exposed service
        self.assertFalse(any(n["type"] == "ip" and not n.get("center") for n in g["nodes"]))   # no hop-2 hosts
        center = next(n for n in g["nodes"] if n.get("center"))
        self.assertEqual(center["id"], "ip:10.1.0.5")
        e = {(x["source"], x["target"], x["label"]) for x in g["edges"]}
        self.assertIn(("ip:10.1.0.5", "svc:10.1.0.5:443/tcp", "EXPOSES"), e)
        self.assertIn(("svc:10.1.0.5:443/tcp", "cert:abc123", "PRESENTS"), e)
        self.assertIn(("dns:edge.example", "ip:10.1.0.5", "RESOLVES_TO"), e)
        self.assertIn(("seed:1", "ip:10.1.0.5", "DISCOVERED"), e)
        self.assertIn(("net:10.1.0.0/24", "asn:AS64500", "ANNOUNCED_BY"), e)
        fnd = [n for n in g["nodes"] if n["type"] == "finding"]
        self.assertEqual([n["label"] for n in fnd], ["CVE-2024-0001"])      # only open findings, telco rows left out
        self.assertIn(("svc:10.1.0.5:443/tcp", fnd[0]["id"], "AFFECTED_BY"), e)
        svc = next(n for n in g["nodes"] if n["id"] == "svc:10.1.0.5:443/tcp")
        self.assertEqual(svc["data"]["tech"], ["React", "PHP 8.1"])
        for x in g["edges"]:
            self.assertIn(x["source"], ids)
            self.assertIn(x["target"], ids)

    def test_graph_depth2_shared_cert_names_and_neighbours(self):
        self.seed_surface()
        g = self.client.get("/api/easm/graph/10.1.0.5?depth=2").json()
        e = {(x["source"], x["target"], x["label"]) for x in g["edges"]}
        self.assertIn(("ip:10.1.0.6", "cert:abc123", "PRESENTS"), e)
        self.assertIn(("ip:10.9.0.1", "cert:abc123", "PRESENTS"), e)      # same certificate, another seed
        self.assertIn(("dns:www.example", "ip:10.1.0.7", "RESOLVES_TO"), e)
        self.assertIn(("ip:10.1.0.7", "net:10.1.0.0/24", "IN"), e)
        self.assertEqual(self.client.get("/api/easm/graph/10.1.0.5?depth=3").status_code, 422)

    def test_graph_is_capped(self):
        self.seed_surface()
        with mock.patch.object(ui_asset, "_GRAPH_MAX", 6):
            g = self.client.get("/api/easm/graph/10.1.0.5?depth=2").json()
        self.assertEqual(len(g["nodes"]), 6)
        self.assertTrue(g["truncated"])
        ids = {n["id"] for n in g["nodes"]}
        self.assertTrue(all(x["source"] in ids and x["target"] in ids for x in g["edges"]))

    def test_graph_pick(self):
        self.seed_surface()
        top = self.client.get("/api/easm/graph-pick").json()["hosts"]
        self.assertEqual(top[0]["ip"], "10.1.0.7")
        q = self.client.get("/api/easm/graph-pick?q=edge").json()["hosts"]
        self.assertEqual([h["ip"] for h in q], ["10.1.0.5"])

    def test_malformed_rows_do_not_break(self):
        self.seed_surface()
        self.c.execute("UPDATE ports SET tls='{not json', source='+,,bad token!' WHERE ip='10.1.0.5' AND port=22")
        self.c.execute("UPDATE hosts SET whois='garbage', attr_reasons='[1,2' WHERE ip='10.1.0.5'")
        self.c.execute("UPDATE web SET tech='nope' WHERE ip='10.1.0.5'")
        self.c.commit()
        self.assertEqual(self.client.get("/api/easm/host/10.1.0.5/sources").status_code, 200)
        self.assertEqual(self.client.get("/api/easm/graph/10.1.0.5?depth=2").status_code, 200)

    # ------------------------------------------------------------ scale
    def test_fast_on_a_large_surface(self):
        rows_h, rows_p = [], []
        for i in range(2000):
            ip = f"10.{20 + i // 250}.{(i // 250) % 4}.{i % 250 + 1}"
            rows_h.append((ip, _ipnum(ip), 1, f"h{i}.example", 1, i % 100, "AS64500", _iso(-30), _iso(0)))
            for k in range(3):
                tls = json.dumps({"subject": "CN=*.example", "serial": f"s{i % 40}"}) if k == 0 else None
                rows_p.append((ip, 443 + k, "tcp", "https", "open", tls, "masscan+nmap", _iso(-30), _iso(0)))
        self.c.execute("INSERT INTO targets(id, label, kind, value) VALUES(1,'Big','cidr','10.0.0.0/8')")
        self.c.executemany("INSERT INTO hosts(ip, ip_num, target_id, hostname, up, risk, asn, first_seen, last_seen) VALUES(?,?,?,?,?,?,?,?,?)", rows_h)
        self.c.executemany("INSERT INTO ports(ip, port, proto, service, state, tls, source, first_seen, last_seen) VALUES(?,?,?,?,?,?,?,?,?)", rows_p)
        self.c.commit()
        ip = rows_h[777][0]
        t = time.perf_counter()
        self.assertEqual(self.client.get(f"/api/easm/host/{ip}/sources").status_code, 200)
        g = self.client.get(f"/api/easm/graph/{ip}?depth=2")
        self.assertEqual(g.status_code, 200)
        self.client.get("/api/easm/graph-pick")
        self.assertLess(time.perf_counter() - t, 1.5)
        self.assertLessEqual(len(g.json()["nodes"]), ui_asset._GRAPH_MAX)


if __name__ == "__main__":
    unittest.main()

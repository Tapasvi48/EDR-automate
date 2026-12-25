"""Dashboards tabs (easm/ui_dashboards.py): every widget number equals the list its "View all" link opens (risky
services, findings by severity, KEV, certificates, web panels / headers), the seed / ASN / country scope narrows every
tab and the linked lists honour it, empty inventories give empty widgets instead of errors, and the legacy
/api/easm/dashboards summary no longer reports 0 domains or counts VNC / X11 as RDP.
Throw-away SQLite only. Run:
    python -m pytest -q easm/tests/test_ui_dashboards.py
"""
import json
import os
import shutil
import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

from easm import db, server, ui_dashboards

_TMP = None
_ORIG_DB = None
_TOKEN = "dashboards-test-token"


def setUpModule():
    global _TMP, _ORIG_DB
    _TMP = tempfile.mkdtemp(prefix="easm-dash-test-")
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


class UnitTests(unittest.TestCase):
    def test_change_families(self):
        f = ui_dashboards.change_family
        self.assertEqual(f("new_host"), "hosts_new")
        self.assertEqual(f("host_back_up"), "hosts_new")
        self.assertEqual(f("port_closed"), "ports_closed")
        self.assertEqual(f("closed_port"), "ports_closed")
        self.assertEqual(f("vuln_reopened"), "findings_new")
        self.assertEqual(f("vuln_fixed"), "findings_fixed")
        self.assertEqual(f("cert_expiring"), "certs")
        self.assertEqual(f("tls_version"), "certs")
        self.assertEqual(f("something_else"), "other")
        self.assertEqual(f(None), "other")

    def test_scope_params_are_validated(self):
        sp = ui_dashboards.scope_params
        self.assertEqual(sp({"target": "1|x|2", "asn": "as64500|bogus", "country": "in|IND"}),
                         {"target": "1|2", "asn": "AS64500", "country": "IN"})
        self.assertEqual(sp({"target": "'; DROP TABLE hosts", "asn": "", "country": "1"}), {})


class DashboardApiTests(unittest.TestCase):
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

    # ---------------------------------------------------------------- fixtures
    def seed(self, sid, label, kind="cidr", value="10.0.0.0/24"):
        self.c.execute("INSERT INTO targets(id, label, kind, value, enabled, created_at) VALUES(?,?,?,?,1,?)", (sid, label, kind, value, _iso(-90)))

    def host(self, ip, target=1, asn="AS64500", cc="IN", hostname="", risk=10, first=-60):
        self.c.execute("""INSERT INTO hosts(ip, ip_num, target_id, up, asn, asn_holder, country, hostname, risk, first_seen, last_seen)
                          VALUES(?,?,?,1,?,?,?,?,?,?,?)""",
                       (ip, int.from_bytes(bytes(int(x) for x in ip.split(".")), "big"), target, asn, asn + "-HOLDER", cc, hostname, risk,
                        _iso(first), _iso(0)))

    def port(self, ip, port, service="http", risk=10, tls=None, product="", version="", proto="tcp", first=-30, baselined=1):
        self.c.execute("""INSERT INTO ports(ip, port, proto, service, product, version, state, tls, risk, first_seen, last_seen, baselined)
                          VALUES(?,?,?,?,?,?,'open',?,?,?,?,?)""",
                       (ip, port, proto, service, product, version, json.dumps(tls) if tls else None, risk, _iso(first), _iso(0), baselined))

    def vuln(self, ip, port, vid, sev, status="open", kev=0, epss=None, first=-10, source="nuclei", name=""):
        self.c.execute("""INSERT INTO vulns(ip, port, vuln_id, name, severity, cvss, source, status, kev, epss, first_seen, last_seen, category)
                          VALUES(?,?,?,?,?,?,?,?,?,?,?,?,'network')""",
                       (ip, port, vid, name or vid, sev, 9.0, source, status, kev, epss, _iso(first), _iso(0)))

    def web(self, ip, port, scheme="https", status=200, title="", server="", tech=None, missing=None, grade=""):
        self.c.execute("""INSERT INTO web(ip, port, scheme, url, status, title, server, tech, missing_headers, tls_grade, last_seen)
                          VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
                       (ip, port, scheme, f"{scheme}://{ip}:{port}/", status, title, server, json.dumps(tech or []),
                        json.dumps(missing or []), grade, _iso(0)))

    def build(self):
        """Two seeds on two ASNs / countries, a mix of risky services, findings, certificates and web pages."""
        self.seed(1, "Mobile")
        self.seed(2, "Enterprise", value="10.0.1.0/24")
        self.seed(3, "Shop", kind="host", value="www.shop.example")
        for i in range(1, 6):
            self.host(f"10.0.0.{i}", 1, "AS64500", "IN", hostname=f"edge-{i}.demo.example", risk=85 if i <= 2 else 20, first=-5 if i == 1 else -60)
        for i in range(1, 4):
            self.host(f"10.0.1.{i}", 2, "AS64502", "SG", hostname="", risk=10)
        # risky: telnet (80), redis (85), rdp (75 → not risky), elasticsearch over http on 9200 (85)
        self.port("10.0.0.1", 23, "telnet", 80)
        self.port("10.0.0.1", 6379, "redis", 85, product="Redis key-value store", version="6.0.9")
        self.port("10.0.0.2", 3389, "ms-wbt-server", 75)
        self.port("10.0.0.2", 9200, "http", 85, product="Elasticsearch REST API", version="7.10.2")
        self.port("10.0.0.3", 443, "https", 10, tls={"subject": "CN=www.demo.example", "issuer": "R11", "expires": _iso(5, 1), "sans": ["api.demo.example"]},
                  product="nginx", version="1.24.0")
        self.port("10.0.0.4", 443, "https", 10, tls={"subject": "CN=old.demo.example", "issuer": "R11", "expires": _iso(-3)})
        self.port("10.0.0.5", 2222, "ssh", 30)
        self.port("10.0.1.1", 23, "telnet", 80)
        self.port("10.0.1.2", 5900, "vnc", 70)
        self.port("10.0.1.3", 443, "https", 10, tls={"subject": "CN=self.local", "self_signed": True, "expires": _iso(400)})
        self.port("10.0.1.3", 31337, "", 40)
        # findings: open critical KEV, open high, fixed high (not counted as open), an accepted one, a telco marker row
        self.vuln("10.0.0.1", 23, "CVE-2023-1111", "critical", kev=1, epss=0.9, first=-200)
        self.vuln("10.0.0.2", 9200, "CVE-2023-1111", "critical", kev=1, epss=0.9, first=-40)
        self.vuln("10.0.0.3", 443, "CVE-2022-2222", "high", epss=0.6, first=-3, source="zap")
        self.vuln("10.0.1.1", 23, "TELNET-OPEN", "high", first=-20, source="whatweb")
        self.vuln("10.0.1.1", 23, "CVE-2020-3333", "medium", status="fixed", first=-50)
        self.vuln("10.0.1.2", 5900, "VNC-NOAUTH", "low", status="accepted")
        self.vuln("10.0.0.5", 2222, "telco-exposure-ssh", "info")
        # web
        self.web("10.0.0.3", 443, "https", 200, "Router admin", "nginx/1.24.0", ["jQuery 3.5.1", "WordPress 6.2"], ["content-security-policy"], "A")
        self.web("10.0.0.2", 9200, "http", 200, "Customer portal", "Elasticsearch REST API", ["jQuery 3.6.0"], ["strict-transport-security", "content-security-policy"])
        self.web("10.0.1.3", 443, "https", 403, "Login", "Apache/2.4.57", ["Apache"], ["strict-transport-security"], "F")
        # changes over two scans
        self.c.execute("INSERT INTO scans(id, status, started_at, finished_at, kind) VALUES(1,'ok',?,?,'full')", (_iso(-2), _iso(-2, 1)))
        self.c.execute("INSERT INTO scans(id, status, started_at, finished_at, kind) VALUES(2,'ok',?,?,'full')", (_iso(-1), _iso(-1, 1)))
        for kind, ip, port, sid in [("new_host", "10.0.0.1", None, 2), ("new_port", "10.0.0.1", 6379, 2), ("port_closed", "10.0.1.1", 22, 2),
                                    ("new_vuln", "10.0.0.3", 443, 2), ("vuln_fixed", "10.0.1.1", 23, 2), ("cert_expiring", "10.0.0.3", 443, 1)]:
            self.c.execute("INSERT INTO changes(at, ip, port, kind, severity, detail, scan_id) VALUES(?,?,?,?,?,?,?)",
                           (_iso(-1 if sid == 2 else -2), ip, port, kind, "high", f"{kind} on {ip}", sid))
        self.c.commit()

    def tab(self, t, qs=""):
        r = self.client.get(f"/api/easm/dashboards/tabs/{t}" + (f"?{qs}" if qs else ""))
        self.assertEqual(r.status_code, 200, r.text)
        return r.json()

    def total(self, path):
        r = self.client.get(path)
        self.assertEqual(r.status_code, 200, r.text)
        return r.json()["total"]

    # ---------------------------------------------------------------- tests
    def test_requires_sign_in_and_unknown_tab(self):
        from fastapi.testclient import TestClient
        self.assertEqual(TestClient(server.app).get("/api/easm/dashboards/tabs/summary").status_code, 401)
        self.assertEqual(self.client.get("/api/easm/dashboards/tabs/nope").status_code, 404)

    def test_empty_inventory_every_tab(self):
        for t in ui_dashboards.TABS:
            d = self.tab(t)
            self.assertEqual(d["tab"], t)
            self.assertIn("options", d)
        self.assertEqual(self.tab("summary")["kpis"]["external_ips"], 0)
        self.assertEqual(self.tab("vulns")["kpis"]["open"], 0)
        self.assertEqual(self.tab("certs")["kpis"]["certs"], 0)
        self.assertIsNone(self.tab("changes")["latest"])

    def test_seed_bars_use_the_seed_rule(self):
        """A domain seed owns the hosts named under it though another seed scanned them: its bar and the scope picker's
        count equal its #qips?target= list (both used to group by hosts.target_id and showed 0 here)."""
        self.build()
        self.seed(4, "Demo domain", kind="domain", value="demo.example")
        self.c.commit()
        d = self.tab("summary")
        seeds = {x["label"]: x for x in d["assets_by_seed"]}
        self.assertEqual(seeds["Demo domain"]["n"], 5)
        self.assertEqual(seeds["Demo domain"]["n"], self.total("/api/easm/explore/hosts?target=4&facets=0"))
        self.assertEqual(seeds["Mobile"]["n"], 5)                       # a host may belong to two seeds
        opts = {x["label"]: x["n"] for x in d["options"]["seeds"]}
        self.assertEqual(opts["Demo domain"], 5)
        self.assertEqual(opts["Shop"], 0)                                 # the picker still lists an empty seed

    def test_change_tiles_open_their_own_kinds(self):
        """Each change family carries its kinds; #changes?kind=<those> holds exactly the family's count."""
        self.build()
        d = self.tab("changes")
        fams = {f["key"]: f["kinds"] for f in d["families"]}
        self.assertIn("cert_expiring", fams["certs"])
        for key, n in d["kpis"].items():
            if key in fams and n:
                self.assertEqual(n, self.total("/api/easm/changes?page=1&size=5&kind=" + "|".join(fams[key])), key)

    def test_summary_matches_the_lists(self):
        self.build()
        d = self.tab("summary")
        k = d["kpis"]
        self.assertEqual(k["external_ips"], self.total("/api/easm/explore/hosts?facets=0") )
        self.assertEqual(k["services"], self.total("/api/easm/explore/services?facets=0"))
        self.assertEqual(k["risky_services"], self.total("/api/easm/explore/services?risky=1&facets=0"))
        self.assertEqual(k["risky_services"], 4)                         # 80, 85, 85, 80 — the 75 RDP is not risky
        self.assertEqual(k["open_findings"], self.total("/api/easm/explore/findings?facets=0"))
        self.assertEqual(k["open_findings"], 4)                          # fixed, accepted and telco markers excluded
        self.assertEqual(k["kev"], 2)
        self.assertEqual(k["certificates"], self.total("/api/easm/certificates"))
        self.assertEqual(k["new_ips_30d"], 1)
        self.assertEqual(k["domains"], 3)                                # demo.example, shop.example, self.local
        sev = {x["key"]: x["n"] for x in d["findings_by_severity"]}
        self.assertEqual(sev, {"critical": 2, "high": 2, "medium": 0, "low": 0, "info": 0})
        for s, n in sev.items():
            if n:
                self.assertEqual(n, self.total(f"/api/easm/explore/findings?severity={s}&facets=0"))
        seeds = {x["label"]: x["n"] for x in d["assets_by_seed"]}
        self.assertEqual(seeds, {"Mobile": 5, "Enterprise": 3})
        self.assertEqual(seeds["Mobile"], self.total("/api/easm/explore/hosts?target=1&facets=0"))
        self.assertEqual({x["asn"]: x["n"] for x in d["assets_by_asn"]}, {"AS64500": 5, "AS64502": 3})
        self.assertEqual(sum(sum(v) for v in d["findings_weekly"]["series"].values()), 5)   # 6 non-telco incl. fixed/accepted, 1 is 200 days old
        self.assertEqual(d["top_hosts"][0]["ip"], "10.0.0.1")
        risk = {x["key"]: x["n"] for x in d["services_by_risk"]}
        self.assertEqual(risk["high"] + risk["critical"], 4)
        self.assertEqual(sum(risk.values()), k["services"])

    def test_scope_narrows_every_tab_and_the_lists(self):
        self.build()
        s = self.tab("summary", "target=2")
        self.assertEqual(s["scope"], {"target": "2"})
        self.assertEqual(s["kpis"]["external_ips"], 3)
        self.assertEqual(s["kpis"]["risky_services"], 1)
        self.assertEqual(s["kpis"]["risky_services"], self.total("/api/easm/explore/services?risky=1&target=2&facets=0"))
        self.assertEqual(s["kpis"]["open_findings"], self.total("/api/easm/explore/findings?target=2&facets=0"))
        self.assertEqual(self.tab("summary", "asn=AS64502")["kpis"]["external_ips"], 3)
        self.assertEqual(self.tab("summary", "country=IN")["kpis"]["external_ips"], 5)
        self.assertEqual(self.tab("summary", "target=1|2")["kpis"]["external_ips"], 8)
        c = self.tab("certs", "target=2")
        self.assertEqual(c["kpis"]["certs"], 1)
        self.assertEqual(c["kpis"]["certs"], self.total("/api/easm/certificates?target=2"))
        self.assertEqual(self.total("/api/easm/certificates?target=1"), 2)
        self.assertEqual(self.total("/api/easm/certificates?country=ZZ"), 0)        # empty scope: nothing, not everything
        a = self.tab("apps", "target=1")
        self.assertEqual(a["kpis"]["web"], 2)
        self.assertEqual(a["kpis"]["web"], self.total("/api/easm/web/exposure?target=1"))
        self.assertEqual(a["kpis"]["panels"], self.total("/api/easm/web/exposure?panel=1&target=1"))
        ch = self.tab("changes", "target=2")
        self.assertEqual(ch["kpis"]["total"], 2)
        self.assertEqual(self.tab("vulns", "asn=AS64502")["kpis"]["open"], 1)
        self.assertEqual(self.tab("risky", "country=SG")["kpis"]["risky"], 1)

    def test_vulns_tab(self):
        self.build()
        d = self.tab("vulns")
        k = d["kpis"]
        self.assertEqual((k["open"], k["critical"], k["high"], k["kev"], k["likely"], k["hosts"]), (4, 2, 2, 2, 1, 4))
        self.assertEqual(k["kev"], self.total("/api/easm/explore/findings?kev=1&facets=0"))
        self.assertEqual(k["likely"], self.total("/api/easm/explore/findings?exploit=likely&facets=0"))
        self.assertEqual(k["cves"], 2)
        self.assertEqual(d["top_cves"][0]["id"], "CVE-2023-1111")
        self.assertEqual(d["top_cves"][0]["hosts"], 2)
        self.assertEqual(d["top_cves"][0]["hosts"], self.total("/api/easm/explore/findings?cve_id=CVE-2023-1111&facets=0"))
        self.assertEqual(d["oldest"][0]["vuln_id"], "CVE-2023-1111")
        self.assertGreaterEqual(d["oldest"][0]["age_days"], 199)
        ex = {x["key"]: x["n"] for x in d["exploitability"]}
        self.assertEqual(ex["kev"], 2)
        self.assertEqual(ex["e50"], 1)
        self.assertEqual(ex["none"], 1)
        self.assertEqual(sum(ex.values()), k["open"])
        ages = {a["key"]: a["n"] for a in d["age"]}
        self.assertEqual(ages["d7"], 1)
        self.assertEqual(ages["older"], 1)
        self.assertEqual(sum(ages.values()), k["open"])
        src = {x["source"]: x["n"] for x in d["by_source"]}
        self.assertEqual(src, {"nuclei": 2, "zap": 1, "whatweb": 1})
        for name, n in src.items():
            self.assertEqual(n, self.total(f"/api/easm/explore/findings?source={name}&facets=0"))
        self.assertEqual(d["top_checks"][0]["id"], "TELNET-OPEN")
        self.assertEqual(sum(d["weekly"]["fixed"]), 1)

    def test_risky_tab(self):
        self.build()
        d = self.tab("risky")
        k = d["kpis"]
        self.assertEqual(k["risky"], 4)
        self.assertEqual(k["risky_hosts"], 3)
        g = {x["key"]: x for x in d["groups"]}
        self.assertEqual(g["telnet"]["n"], 2)
        self.assertEqual(g["telnet"]["n"], self.total("/api/easm/explore/services?port=23|2323&facets=0"))
        self.assertEqual(g["rdp"]["n"], 1)
        self.assertEqual(g["vnc"]["n"], 1)
        self.assertEqual(g["redis"]["hosts"], 1)
        self.assertEqual(g["smb"]["n"], 0)
        self.assertEqual({(u["service"], u["port"]) for u in d["unusual"]}, {("ssh", 2222), ("http", 9200)})
        self.assertEqual([u["port"] for u in d["uncommon_ports"]], [2222, 31337])
        self.assertEqual(d["risky_by_port"][0]["port"], 23)

    def test_apps_tab(self):
        self.build()
        d = self.tab("apps")
        k = d["kpis"]
        self.assertEqual((k["web"], k["hosts"], k["https"], k["cleartext"], k["grade_f"]), (3, 3, 2, 1, 1))
        self.assertEqual(k["panels"], 2)                                   # "Router admin", "Login"
        self.assertEqual(k["panels"], self.total("/api/easm/web/exposure?panel=1"))
        self.assertEqual(k["missing_hsts"], 1)                             # only the HTTPS service counts for HSTS
        self.assertEqual(k["missing_hsts"], self.total("/api/easm/web/exposure?header=strict-transport-security&scheme=https"))
        self.assertEqual(k["missing_csp"], self.total("/api/easm/web/exposure?header=content-security-policy"))
        tech = {t["name"]: t for t in d["technologies"]}
        self.assertEqual(tech["jQuery"]["n"], 2)
        self.assertEqual({v["v"] for v in tech["jQuery"]["versions"]}, {"3.5.1", "3.6.0"})
        self.assertEqual(tech["jQuery"]["n"], self.total("/api/easm/web/exposure?tech=jQuery"))
        soft = {s["product"]: s for s in d["software"]}
        self.assertEqual(soft["nginx"]["versions"], [{"v": "1.24.0", "n": 1}])
        self.assertEqual(soft["nginx"]["web"], 1)
        self.assertEqual({s["name"] for s in d["servers"]}, {"nginx", "Elasticsearch REST API", "Apache"})

    def test_certs_tab_and_domains(self):
        self.build()
        d = self.tab("certs")
        k = d["kpis"]
        self.assertEqual((k["certs"], k["expired"], k["expiring_30"], k["self_signed"]), (3, 1, 1, 1))
        b = {x["key"]: x["n"] for x in d["buckets"]}
        self.assertEqual(b["expired"], self.total("/api/easm/certificates?bucket=expired"))
        self.assertEqual([c["cn"] for c in d["soonest"]], ["www.demo.example", "self.local"])   # valid ones only, soonest first
        doms = {x["domain"]: x for x in d["domains"]}
        self.assertEqual(doms["demo.example"]["hosts"], 5)
        self.assertEqual(doms["demo.example"]["names"], 8)                 # 5 host names + www + api + old
        self.assertTrue(doms["shop.example"]["seed"])
        self.assertEqual(doms["demo.example"]["hosts"], self.total("/api/easm/explore/hosts?domain=demo.example&facets=0"))

    def test_changes_tab(self):
        self.build()
        d = self.tab("changes")
        k = d["kpis"]
        self.assertEqual((k["total"], k["hosts_new"], k["ports_new"], k["ports_closed"], k["findings_new"], k["findings_fixed"], k["certs"]),
                         (6, 1, 1, 1, 1, 1, 1))
        self.assertEqual(d["latest"]["scan"], 2)
        self.assertEqual(d["latest"]["total"], 5)
        self.assertEqual([s["id"] for s in d["scans"]], [1, 2])            # oldest first, for the per-scan chart
        self.assertEqual(sum(sum(v) for v in d["daily"]["series"].values()), 6)
        self.assertEqual(len(d["recent"]), 6)

    def test_legacy_summary_numbers_fixed(self):
        self.build()
        d = self.client.get("/api/easm/dashboards").json()
        # the Overview tile links to the Domains page, so the legacy summary counts what that page lists
        from easm import server
        self.assertEqual((d["summary"]["domains"], d["summary"]["subdomains"]), server._domain_counts())
        self.assertGreater(d["summary"]["domains"] + d["summary"]["subdomains"], 0)
        self.assertEqual(d["summary"]["certs"], 3)
        self.assertEqual(d["risky"]["total"], self.total("/api/easm/explore/services?risky=1&facets=0"))
        self.assertEqual(d["risky"]["rdp"], 1)                             # VNC 5900 is not RDP

    def test_fast_on_a_large_surface(self):
        self.seed(1, "Big")
        rows_h, rows_p, rows_v = [], [], []
        for i in range(2000):
            ip = f"10.{i // 65536}.{(i // 256) % 256}.{i % 256}"
            rows_h.append((ip, i, 1, "AS64500", "AS64500-H", "IN", f"h{i}.big.example", i % 100, _iso(-i % 90), _iso(0)))
            for j, (pt, svc) in enumerate([(22, "ssh"), (80, "http"), (443, "https")]):
                rows_p.append((ip, pt, "tcp", svc, "", "", None, (i + j * 7) % 100, _iso(-(i % 40)), _iso(0), 1))
            if i % 3 == 0:
                rows_v.append((ip, 443, f"CVE-2024-{i % 50:04d}", "x", ["critical", "high", "medium", "low"][i % 4], 7.0, "zap", "open", i % 2, 0.3, _iso(-(i % 120)), _iso(0), "network"))
        self.c.executemany("INSERT INTO hosts(ip, ip_num, target_id, up, asn, asn_holder, country, hostname, risk, first_seen, last_seen) VALUES(?,?,?,1,?,?,?,?,?,?,?)", rows_h)
        self.c.executemany("INSERT INTO ports(ip, port, proto, service, product, version, tls, risk, first_seen, last_seen, baselined, state) VALUES(?,?,?,?,?,?,?,?,?,?,?,'open')", rows_p)
        self.c.executemany("INSERT INTO vulns(ip, port, vuln_id, name, severity, cvss, source, status, kev, epss, first_seen, last_seen, category) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)", rows_v)
        self.c.commit()
        for t in ui_dashboards.TABS:
            t0 = time.perf_counter()
            self.tab(t, "target=1" if t == "summary" else "")
            self.assertLess(time.perf_counter() - t0, 1.5, t)   # generous for slow CI; ~30-60 ms locally


if __name__ == "__main__":
    unittest.main()

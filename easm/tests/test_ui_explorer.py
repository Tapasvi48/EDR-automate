"""Explorer API tests (easm/ui_explorer.py): token search, every filter and facet parameter, sorting, paging, CSV
export, parity with the older /vulns and /technologies endpoints, auth, and the time budget on a 1,500-host surface.
Runs against a throw-away SQLite file filled by easm/scripts/seed_demo.py (198.18.0.0/15 benchmark addresses).
    python -m pytest -q easm/tests/test_ui_explorer.py
"""
import csv
import io
import ipaddress
import json
import os
import shutil
import tempfile
import time
import unittest
from unittest import mock

from easm import ui_active  # noqa: E402
from easm import db, evidence

_TMP = _ORIG = None


def _close():
    c = getattr(db._local, "conn", None)
    if c is not None:
        c.close()
        db._local.conn = None


def setUpModule():
    # These tests predate the Active / Passive / All switch (easm/ui_active.py) and check counts over every finding,
    # so they run with the "all" default; test_ui_active.py covers the active default and the three modes.
    global _MODE_PATCH
    _MODE_PATCH = mock.patch.object(ui_active, "DEFAULT", "all")
    _MODE_PATCH.start()
    global _TMP, _ORIG
    _TMP = tempfile.mkdtemp(prefix="easm-explorer-test-")
    _ORIG = db.DB_PATH
    _close()
    db.DB_PATH = os.path.join(_TMP, "easm.db")
    from easm.scripts import seed_demo
    with mock.patch("sys.stdout", new_callable=io.StringIO):
        seed_demo.main(["--hosts", "1500"])
    c = db.get_conn()
    # edge rows: a spreadsheet-formula hostname, a passive-only finding, a cert that expired, a tagged / watched host
    c.execute("UPDATE hosts SET hostname='=HYPERLINK(\"x\")', tags='crown-jewel,dmz', watched=1 WHERE ip=(SELECT ip FROM hosts ORDER BY ip_num LIMIT 1)")
    ip0 = c.execute("SELECT ip FROM hosts ORDER BY ip_num LIMIT 1").fetchone()[0]
    c.execute("INSERT INTO vulns(ip,port,vuln_id,name,severity,cvss,source,status,first_seen,last_seen,kev,epss) "
              "VALUES(?,443,'CVE-2099-0001','Passive-only claim','high',7.0,'internetdb','open',?,?,0,0)", (ip0, db.iso(db.now()), db.iso(db.now())))
    c.commit()


def tearDownModule():
    _MODE_PATCH.stop()
    _close()
    db.DB_PATH = _ORIG
    shutil.rmtree(_TMP, ignore_errors=True)


def _client():
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from easm import server, ui_explorer
    app = FastAPI()
    app.include_router(ui_explorer.router)
    # the endpoints the explorer replaces, mounted unauthenticated for parity checks
    app.add_api_route("/api/easm/vulns", server.vulns)
    app.add_api_route("/api/easm/technologies", server.technologies)
    app.add_api_route("/api/easm/hosts", server.hosts)
    return TestClient(app)


def _cert_days(tls):
    try:
        t = json.loads(tls or "")
    except ValueError:
        return None
    if t.get("expires"):
        from datetime import datetime, timezone
        exp = datetime.strptime(t["expires"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        return (exp - datetime.now(timezone.utc)).total_seconds() / 86400
    return t.get("days_left")


class SearchParseTests(unittest.TestCase):
    def test_tokens(self):
        from easm.ui_explorer import parse_search
        kinds = lambda q: [(k, str(v)) for k, v in parse_search(q)]   # noqa: E731
        self.assertEqual(kinds("198.18.0.5"), [("ip", "198.18.0.5")])
        self.assertEqual(kinds("198.18.0.0/22"), [("cidr", "198.18.0.0/22")])
        self.assertEqual(kinds("198.18.3."), [("ipprefix", "198.18.3.")])
        self.assertEqual(kinds("443 cve-2024-6387 as64500"), [("port", "443"), ("cve", "CVE-2024-6387"), ("asn", "AS64500")])
        self.assertEqual(kinds("svc:redis port:22 cc:in host:edge tech:nginx seed:Mobile product:OpenSSH"),
                         [("service", "redis"), ("port", "22"), ("country", "IN"), ("host", "edge"), ("tech", "nginx"),
                          ("seed", "Mobile"), ("product", "OpenSSH")])
        self.assertEqual(kinds("ip:198.18.4.0/24"), [("cidr", "198.18.4.0/24")])
        # versions and words are free text, never an address prefix or a port
        self.assertEqual(kinds("2.4.57 8.9 nginx 70000"), [("text", "2.4.57"), ("text", "8.9"), ("text", "nginx"), ("text", "70000")])
        self.assertEqual(kinds("2001:db8::1"), [("ip", "2001:db8::1")])
        self.assertEqual(kinds(""), [])
        self.assertEqual(kinds("port:abc"), [])
        self.assertLessEqual(len(parse_search(" ".join(["x"] * 50))), 16)


class HostTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.c = _client()

    def get(self, **p):
        r = self.c.get("/api/easm/explore/hosts", params=p)
        self.assertEqual(r.status_code, 200, r.text)
        return r.json()

    def ips(self, sql, prm=()):
        return {r["ip"] for r in db.rows(sql, prm)}

    def test_all_hosts_paged_not_capped(self):
        n = db.one("SELECT COUNT(*) n FROM hosts WHERE up=1")["n"]
        d = self.get(size=500)
        self.assertEqual((d["total"], d["total_all"], len(d["rows"])), (n, n, 500))
        seen = set()
        for page in (1, 2, 3):
            seen |= {r["ip"] for r in self.get(size=500, page=page, facets=0)["rows"]}
        self.assertEqual(len(seen), n)                       # every host reachable, nothing silently dropped
        self.assertEqual(len(self.get(size=99999)["rows"]), 500)   # page size is bounded
        self.assertEqual(self.get(page="junk", size="junk")["page"], 1)

    def test_row_shape_matches_hosts_endpoint(self):
        d = self.get(size=5, sort="ip", dir="asc", facets=0)
        old = self.c.get("/api/easm/hosts", params={"size": 5, "sort": "ip", "dir": "asc"}).json()
        self.assertEqual([r["ip"] for r in d["rows"]], [r["ip"] for r in old["rows"]])
        for a, b in zip(d["rows"], old["rows"]):
            for k in ("vulns", "vulns_critical", "vulns_high", "critical_ports", "new_ports_7d", "nessus_status", "vt", "watched", "tags"):
                self.assertEqual(a[k], b[k], k)
            self.assertEqual([p["port"] for p in a["ports"]], [p["port"] for p in b["ports"]])

    def test_sorting(self):
        asc = [r["ip_num"] for r in self.get(size=50, sort="ip", dir="asc", facets=0)["rows"]]
        self.assertEqual(asc, sorted(asc))
        risk = [r["risk"] for r in self.get(size=50, sort="risk", dir="desc", facets=0)["rows"]]
        self.assertEqual(risk, sorted(risk, reverse=True))
        f = [r["vulns"] for r in self.get(size=50, sort="findings", dir="desc", facets=0)["rows"]]
        self.assertEqual(f, sorted(f, reverse=True))
        self.assertEqual(self.get(size=5, sort="nope; DROP TABLE hosts", facets=0)["total"], db.one("SELECT COUNT(*) n FROM hosts")["n"])

    def test_search_cidr_and_port(self):
        net = ipaddress.ip_network("198.18.0.0/22")
        want = self.ips("SELECT DISTINCT h.ip FROM hosts h JOIN ports p ON p.ip=h.ip AND p.state='open' AND p.port=443 "
                        "WHERE h.up=1 AND h.ip_num BETWEEN ? AND ?", (int(net.network_address), int(net.broadcast_address)))
        d = self.get(q="198.18.0.0/22 443", size=500)
        self.assertEqual({r["ip"] for r in d["rows"]}, want)
        self.assertEqual([t["kind"] for t in d["query"]], ["cidr", "port"])
        # same-kind tokens are OR-ed: two ports = hosts with either
        either = self.ips("SELECT DISTINCT ip FROM ports WHERE state='open' AND port IN (22,3389)")
        self.assertEqual(self.get(q="22 3389", size=1, facets=0)["total"], len(either))

    def test_search_ip_prefix_text_cve_and_keys(self):
        self.assertEqual(self.get(q="198.18.4.", size=1, facets=0)["total"], len(self.ips("SELECT ip FROM hosts WHERE ip LIKE '198.18.4.%'")))
        ip = db.one("SELECT ip FROM hosts ORDER BY ip_num DESC LIMIT 1")["ip"]
        self.assertEqual([r["ip"] for r in self.get(q=ip, facets=0)["rows"]], [ip])
        cve = self.ips("SELECT DISTINCT ip FROM vulns WHERE vuln_id='CVE-2024-6387' AND status<>'fixed'")
        self.assertEqual({r["ip"] for r in self.get(q="cve-2024-6387", size=500, facets=0)["rows"]}, cve)
        redis = self.ips("SELECT DISTINCT ip FROM ports WHERE state='open' AND (service LIKE '%redis%' OR product LIKE '%redis%')")
        self.assertEqual(self.get(q="redis", size=1, facets=0)["total"], len(redis))
        self.assertEqual(self.get(q="svc:redis", size=1, facets=0)["total"], len(redis))
        self.assertEqual(self.get(q="AS64503", size=1, facets=0)["total"], len(self.ips("SELECT ip FROM hosts WHERE asn='AS64503'")))
        self.assertEqual(self.get(q="cc:sg", size=1, facets=0)["total"], len(self.ips("SELECT ip FROM hosts WHERE country='SG'")))
        self.assertEqual(self.get(q="seed:Infra", size=1, facets=0)["total"], len(self.ips("SELECT ip FROM hosts WHERE target_id=4")))
        self.assertEqual(self.get(q="tech:wordpress", size=1, facets=0)["total"], len(self.ips("SELECT ip FROM web WHERE tech LIKE '%WordPress%'")))
        self.assertEqual(self.get(q="no-such-thing-anywhere", facets=0)["total"], 0)

    def test_facet_filters(self):
        cases = {
            "port": ({"port": "22|3389"}, "SELECT DISTINCT ip FROM ports WHERE state='open' AND port IN (22,3389)"),
            "service": ({"service": "ssh|telnet"}, "SELECT DISTINCT ip FROM ports WHERE state='open' AND service IN ('ssh','telnet')"),
            "severity": ({"severity": "critical"}, "SELECT DISTINCT ip FROM vulns WHERE status='open' AND severity='critical' AND vuln_id NOT LIKE 'telco-exposure-%'"),
            "info": ({"severity": "info"}, "SELECT DISTINCT ip FROM vulns WHERE status='open' AND severity IN ('info','unknown')"),
            "kev": ({"kev": "1"}, "SELECT DISTINCT ip FROM vulns WHERE status='open' AND kev=1"),
            "asn": ({"asn": "AS64500|AS64503"}, "SELECT ip FROM hosts WHERE asn IN ('AS64500','AS64503')"),
            "country": ({"country": "SG"}, "SELECT ip FROM hosts WHERE country='SG'"),
            "target": ({"target": "2|3"}, "SELECT ip FROM hosts WHERE target_id IN (2,3)"),
            "web1": ({"web": "1"}, "SELECT DISTINCT ip FROM web"),
            "web0": ({"web": "0"}, "SELECT ip FROM hosts WHERE ip NOT IN (SELECT ip FROM web)"),
            "watched": ({"watched": "1"}, "SELECT ip FROM hosts WHERE watched=1"),
            "tag": ({"tag": "dmz"}, "SELECT ip FROM hosts WHERE ','||tags||',' LIKE '%,dmz,%'"),
            "cidr": ({"cidr": "198.18.8.0/22"}, "SELECT ip FROM hosts WHERE ip LIKE '198.18.8.%' OR ip LIKE '198.18.9.%' OR ip LIKE '198.18.10.%' OR ip LIKE '198.18.11.%'"),
        }
        for name, (p, sql) in cases.items():
            with self.subTest(name):
                want = self.ips(sql)
                d = self.get(size=500, facets=0, **p)
                self.assertEqual(d["total"], len(want))
                if len(want) <= 500:
                    self.assertEqual({r["ip"] for r in d["rows"]}, want)
        ips = ",".join(sorted(self.ips("SELECT ip FROM hosts LIMIT 3")))
        self.assertEqual(self.get(ips=ips, facets=0)["total"], 3)
        # facets AND across kinds
        both = self.ips("SELECT ip FROM hosts WHERE country='SG'") & self.ips("SELECT DISTINCT ip FROM ports WHERE state='open' AND port=22")
        self.assertEqual(self.get(country="SG", port="22", facets=0)["total"], len(both))

    def test_cert_buckets(self):
        days = {}
        for r in db.rows("SELECT ip, tls FROM ports WHERE state='open' AND tls IS NOT NULL"):
            d = _cert_days(r["tls"])
            if d is not None:
                days.setdefault(r["ip"], []).append(d)
        expired = {ip for ip, ds in days.items() if any(d < 0 for d in ds)}
        soon = {ip for ip, ds in days.items() if any(0 <= d <= 30 for d in ds)}
        self.assertTrue(expired and soon)
        self.assertEqual(self.get(cert="expired", facets=0)["total"], len(expired))
        self.assertEqual(self.get(cert="30", facets=0)["total"], len(soon))
        self.assertEqual(self.get(cert="expired|30", facets=0)["total"], len(expired | soon))
        f = {e["value"]: e["n"] for e in self.get(size=1, facets="cert")["facets"]["cert"]}
        self.assertEqual((f["expired"], f["30"]), (len(expired), len(soon)))

    def test_facets_count_the_filtered_set_but_not_their_own_filter(self):
        d = self.get(size=1, port="22")
        ports = {e["value"]: e["n"] for e in d["facets"]["port"]}
        self.assertIn("3389", ports)                                   # other ports stay pickable while 22 is chosen
        self.assertEqual(ports["22"], d["total"])
        self.assertEqual(sum(e["n"] for e in d["facets"]["country"]), d["total"])   # other facets count the filtered hosts
        self.assertEqual(sum(e["n"] for e in d["facets"]["asn"]), d["total"])
        self.assertTrue(all(e.get("label") for e in d["facets"]["target"]))
        self.assertTrue(all(e.get("label") for e in d["facets"]["asn"]))
        sev = [e["value"] for e in d["facets"]["severity"]]
        self.assertEqual(sev, [s for s in ("critical", "high", "medium", "low", "info") if s in sev])
        w = {e["value"]: e["n"] for e in d["facets"]["web"]}
        self.assertEqual(w["1"] + w["0"], d["total"])
        self.assertEqual(set(d["facets"]), {"port", "service", "severity", "asn", "country", "target", "kev", "web", "cert"})
        self.assertNotIn("facets", self.get(size=1, facets=0))
        self.assertEqual(set(self.get(size=1, facets="os,tag,netname,attribution")["facets"]), {"os", "tag", "netname", "attribution"})
        tags = {e["value"] for e in self.get(size=1, facets="tag")["facets"]["tag"]}
        self.assertEqual(tags, {"crown-jewel", "dmz"})

    def test_csv_export_has_every_matching_row_and_no_formulas(self):
        r = self.c.get("/api/easm/explore/hosts", params={"format": "csv", "country": "SG"})
        self.assertEqual(r.status_code, 200)
        self.assertIn("text/csv", r.headers["content-type"])
        self.assertIn("attachment", r.headers["content-disposition"])
        rows = list(csv.reader(io.StringIO(r.text.lstrip("\ufeff"))))
        self.assertEqual(rows[0][:3], ["IP", "Hostname", "Seed"])
        self.assertEqual(len(rows) - 1, len(self.ips("SELECT ip FROM hosts WHERE country='SG'")))
        allrows = list(csv.reader(io.StringIO(self.c.get("/api/easm/explore/hosts", params={"format": "csv"}).text.lstrip("\ufeff"))))
        self.assertEqual(len(allrows) - 1, db.one("SELECT COUNT(*) n FROM hosts WHERE up=1")["n"])   # not one page
        cells = [c for row in allrows for c in row]
        self.assertIn("'=HYPERLINK(\"x\")", cells)
        self.assertFalse(any(c.startswith("=") for c in cells))


class ServiceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.c = _client()

    def get(self, **p):
        r = self.c.get("/api/easm/explore/services", params=p)
        self.assertEqual(r.status_code, 200, r.text)
        return r.json()

    def test_totals_filters_and_sort(self):
        n = db.one("SELECT COUNT(*) n FROM ports WHERE state='open'")["n"]
        d = self.get(size=25)
        self.assertEqual((d["total"], d["total_all"]), (n, n))
        self.assertEqual(self.get(port="22|3389", facets=0)["total"], db.one("SELECT COUNT(*) n FROM ports WHERE state='open' AND port IN (22,3389)")["n"])
        self.assertEqual(self.get(q="22 3389", facets=0)["total"], db.one("SELECT COUNT(*) n FROM ports WHERE state='open' AND port IN (22,3389)")["n"])
        self.assertEqual(self.get(service="redis", facets=0)["total"], db.one("SELECT COUNT(*) n FROM ports WHERE state='open' AND service='redis'")["n"])
        self.assertEqual(self.get(proto="udp", facets=0)["total"], db.one("SELECT COUNT(*) n FROM ports WHERE state='open' AND proto='udp'")["n"])
        self.assertEqual(self.get(product="OpenSSH", facets=0)["total"], db.one("SELECT COUNT(*) n FROM ports WHERE state='open' AND product='OpenSSH'")["n"])
        self.assertEqual(self.get(q="product:openssh", facets=0)["total"], db.one("SELECT COUNT(*) n FROM ports WHERE state='open' AND product LIKE '%openssh%'")["n"])
        self.assertEqual(self.get(state="closed", facets=0)["total"], 0)
        ports = [r["port"] for r in self.get(sort="port", dir="asc", size=200, facets=0)["rows"]]
        self.assertEqual(ports, sorted(ports))
        risk = [r["risk"] for r in self.get(size=200, facets=0)["rows"]]
        self.assertEqual(risk, sorted(risk, reverse=True))

    def test_port_level_facets_narrow_to_the_port(self):
        want = db.one("""SELECT COUNT(*) n FROM ports p WHERE p.state='open' AND EXISTS (SELECT 1 FROM vulns v WHERE v.ip=p.ip
                         AND v.port=p.port AND v.status='open' AND v.severity='critical')""")["n"]
        self.assertEqual(self.get(severity="critical", facets=0)["total"], want)
        web = db.one("SELECT COUNT(*) n FROM ports p WHERE p.state='open' AND EXISTS (SELECT 1 FROM web w WHERE w.ip=p.ip AND w.port=p.port)")["n"]
        self.assertEqual(self.get(web="1", facets=0)["total"], web)
        exp = sum(1 for r in db.rows("SELECT tls FROM ports WHERE state='open' AND tls IS NOT NULL") if (_cert_days(r["tls"]) or 0) < 0)
        self.assertEqual(self.get(cert="expired", facets=0)["total"], exp)
        rows = self.get(cert="expired", size=50, facets=0)["rows"]
        self.assertTrue(rows and all(r["cert_days"] < 0 for r in rows))

    def test_rows_and_facets(self):
        d = self.get(size=10, kev="1")
        self.assertTrue(all(r["kev"] >= 1 and r["findings"] >= 1 for r in d["rows"]))
        for k in ("ip", "port", "proto", "service", "product", "hostname", "asn", "risk", "evidence", "engines", "seed", "has_web"):
            self.assertIn(k, d["rows"][0])
        self.assertEqual(sum(e["n"] for e in self.get(size=1, facets="proto")["facets"]["proto"]), db.one("SELECT COUNT(*) n FROM ports WHERE state='open'")["n"])
        f = self.get(size=1, port="443")["facets"]
        self.assertIn("22", {e["value"] for e in f["port"]})
        self.assertEqual({e["value"] for e in f["service"]}, {r["service"] for r in db.rows("SELECT DISTINCT service FROM ports WHERE port=443")})

    def test_csv(self):
        r = self.c.get("/api/easm/explore/services", params={"format": "csv", "port": "443"})
        rows = list(csv.reader(io.StringIO(r.text.lstrip("\ufeff"))))
        self.assertEqual(rows[0][:3], ["IP", "Port", "Protocol"])
        self.assertEqual(len(rows) - 1, db.one("SELECT COUNT(*) n FROM ports WHERE state='open' AND port=443")["n"])


class FindingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.c = _client()

    def both(self, **p):
        new = self.c.get("/api/easm/explore/findings", params=p).json()
        old = self.c.get("/api/easm/vulns", params=p).json()
        return new, old

    def test_parity_with_vulns_endpoint(self):
        cases = [{}, {"evidence": "active"}, {"evidence": "passive"}, {"status": "all"}, {"status": "open|in-progress"},
                 {"severity": "critical|high"}, {"severity": "info|unknown"}, {"exploit": "kev"}, {"exploit": "likely|no"},
                 {"cve": "only"}, {"cve": "none"}, {"cvss_min": "9"}, {"q": "redis"}, {"q": "CVE-2023-44487 CVE-2024-6387"},
                 {"cve_id": "CVE-2021-44228"}, {"category": "network"}, {"source": "zap"}, {"asset": "AS64502"},
                 {"first_days": "30"}, {"last_days": "1"}, {"kev": "1", "evidence": "active", "severity": "critical"}]
        for p in cases:
            with self.subTest(p):
                new, old = self.both(size=25, **p)
                self.assertEqual(new["total"], old["total"])
                self.assertEqual(new["counts"], old["counts"])
                self.assertEqual(new["evidence"], old["evidence"])
                self.assertEqual(new["sources"], old["sources"])
                self.assertEqual(new["categories"], old["categories"])
                self.assertEqual(sorted(r["id"] for r in new["rows"]) if new["total"] <= 25 else len(new["rows"]),
                                 sorted(r["id"] for r in old["rows"]) if old["total"] <= 25 else len(old["rows"]))

    def test_host_facets_and_tokens(self):
        g = lambda **p: self.c.get("/api/easm/explore/findings", params=p).json()   # noqa: E731
        n_asn = db.one("SELECT COUNT(*) n FROM vulns v JOIN hosts h ON h.ip=v.ip WHERE v.status='open' AND h.asn='AS64500'")["n"]
        self.assertEqual(g(asn="AS64500", facets=0)["total"], n_asn)
        self.assertEqual(g(port="443|22", facets=0)["total"], db.one("SELECT COUNT(*) n FROM vulns WHERE status='open' AND port IN (443,22)")["n"])
        self.assertEqual(g(q="443", facets=0)["total"], db.one("SELECT COUNT(*) n FROM vulns WHERE status='open' AND port=443")["n"])
        self.assertEqual(g(target="1", facets=0)["total"], db.one("SELECT COUNT(*) n FROM vulns v JOIN hosts h ON h.ip=v.ip WHERE v.status='open' AND h.target_id=1")["n"])
        self.assertEqual(g(q="198.18.0.0/22", facets=0)["total"], db.one("SELECT COUNT(*) n FROM vulns v JOIN hosts h ON h.ip=v.ip WHERE v.status='open' AND h.ip_num BETWEEN ? AND ?",
                                                                          (int(ipaddress.ip_address("198.18.0.0")), int(ipaddress.ip_address("198.18.3.255"))))["n"])
        self.assertEqual(g(service="ssh", facets=0)["total"], db.one("""SELECT COUNT(*) n FROM vulns v WHERE v.status='open' AND EXISTS
                         (SELECT 1 FROM ports p WHERE p.ip=v.ip AND p.port=v.port AND p.service='ssh')""")["n"])
        d = g(size=1, asn="AS64500")
        self.assertIn("AS64501", {e["value"] for e in d["facets"]["asn"]})
        self.assertEqual(sum(e["n"] for e in d["facets"]["country"]), d["total"])
        self.assertEqual(set(d["facets"]), {"port", "service", "asn", "country", "target", "category", "web", "cert"})
        self.assertEqual(g(size=1, status="all")["total_all"], db.one("SELECT COUNT(*) n FROM vulns")["n"])
        self.assertEqual(g(size=1, severity="critical")["total_all"], db.one("SELECT COUNT(*) n FROM vulns WHERE status='open'")["n"])
        sev = [r["cvss"] or 0 for r in g(size=100, sort="cvss", dir="desc", facets=0)["rows"]]
        self.assertEqual(sev, sorted(sev, reverse=True))

    def test_one_finding_and_csv(self):
        fid = db.one("SELECT id FROM vulns ORDER BY id DESC LIMIT 1")["id"]
        r = self.c.get(f"/api/easm/explore/findings/{fid}")
        self.assertEqual((r.status_code, r.json()["id"]), (200, fid))
        self.assertIn("evidence", r.json())
        self.assertEqual(self.c.get("/api/easm/explore/findings/99999999").status_code, 404)
        out = self.c.get("/api/easm/explore/findings", params={"format": "csv", "status": "all", "evidence": "passive"})
        rows = list(csv.reader(io.StringIO(out.text.lstrip("\ufeff"))))
        self.assertEqual(rows[0][:3], ["IP", "Port", "Hostname"])
        # ?evidence=passive reads as mode=passive (easm/ui_active.py): every finding without active proof
        passive = sum(1 for r in db.rows("SELECT source FROM vulns WHERE vuln_id NOT LIKE 'telco-exposure-%'")
                      if not ui_active.is_active(r["source"]))
        self.assertEqual(len(rows) - 1, passive)
        self.assertGreaterEqual(passive, 1)


class TechTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.c = _client()

    def test_names_and_counts_match_technologies_endpoint(self):
        new = self.c.get("/api/easm/explore/technologies").json()
        old = self.c.get("/api/easm/technologies").json()
        self.assertEqual((new["total"], new["hosts"], new["web_rows"]), (old["total"], old["hosts"], old["web_rows"]))
        self.assertEqual({r["name"].lower(): r["count"] for r in new["rows"]}, {r["name"].lower(): r["count"] for r in old["rows"]})
        self.assertNotIn("assets", new["rows"][0])
        self.assertTrue(all(r["hosts"] <= r["count"] for r in new["rows"]))

    def test_web_by_technology_any_all_paging_csv(self):
        old = {r["name"].lower(): r for r in self.c.get("/api/easm/technologies").json()["rows"]}
        g = lambda **p: self.c.get("/api/easm/explore/web", params=p).json()   # noqa: E731
        self.assertEqual(g(tech="nginx", size=1)["total"], old["nginx"]["count"])   # every service, not 250 per name
        self.assertGreater(old["nginx"]["count"], 250)
        names = {}
        for r in db.rows("SELECT ip, port, tech, server FROM web"):
            n = {str(x).strip().lower() for x in json.loads(r["tech"] or "[]")}
            if (r["server"] or "").strip():
                n.add(r["server"].split("/", 1)[0].strip().lower())
            names[(r["ip"], r["port"])] = n
        a, b = {k for k, n in names.items() if "php 8.1" in n}, {k for k, n in names.items() if "react" in n}
        self.assertEqual(g(tech="php 8.1|react", size=1)["total"], len(a | b))
        self.assertEqual(g(tech="PHP 8.1|React", match="all", size=1)["total"], len(a & b))
        rows = g(tech="nginx", size=500)["rows"]
        self.assertTrue(all("nginx" in [t.lower() for t in r["techs"]] for r in rows))
        p2 = g(tech="nginx", size=500, page=2)["rows"]
        self.assertFalse({(r["ip"], r["port"]) for r in rows} & {(r["ip"], r["port"]) for r in p2})
        net = ipaddress.ip_network("198.18.0.0/22")
        self.assertEqual(g(tech="nginx", q="198.18.0.0/22", size=1)["total"],
                         sum(1 for (ip, _), n in names.items() if "nginx" in n and ipaddress.ip_address(ip) in net))
        out = self.c.get("/api/easm/explore/web", params={"tech": "react", "format": "csv"})
        self.assertEqual(len(list(csv.reader(io.StringIO(out.text.lstrip("\ufeff"))))) - 1, old["react"]["count"])


class AuthAndSpeedTests(unittest.TestCase):
    def test_explorer_routes_need_sign_in(self):
        from fastapi.testclient import TestClient
        from easm import server
        with mock.patch.dict(os.environ, {"EASM_API_TOKEN": ""}):
            c = TestClient(server.app)
            for path in ("/api/easm/explore/hosts", "/api/easm/explore/services", "/api/easm/explore/findings",
                         "/api/easm/explore/web", "/api/easm/explore/technologies", "/api/easm/explore/hosts?format=csv"):
                self.assertEqual(c.get(path).status_code, 401, path)

    def test_every_list_call_is_fast_on_1500_hosts(self):
        c = _client()
        calls = ["/api/easm/explore/hosts?size=25", "/api/easm/explore/hosts?size=25&q=198.18.0.0/22%20443&severity=critical",
                 "/api/easm/explore/hosts?size=200&port=22|3389&cert=30|expired", "/api/easm/explore/services?size=25",
                 "/api/easm/explore/services?size=25&q=redis&kev=1&facets=port,service,product,severity,asn,country,target,kev,web,cert,proto",
                 "/api/easm/explore/findings?size=25&evidence=active", "/api/easm/explore/findings?size=25&q=CVE-2024-6387&asn=AS64500",
                 "/api/easm/explore/technologies", "/api/easm/explore/web?tech=nginx&size=25"]
        for u in calls:
            c.get(u)                      # warm the page cache once
            t = time.perf_counter()
            r = c.get(u)
            ms = (time.perf_counter() - t) * 1000
            self.assertEqual(r.status_code, 200)
            self.assertLess(ms, 300, f"{u} took {ms:.0f} ms")


if __name__ == "__main__":
    unittest.main()

"""Discovery Seeds endpoints (easm/ui_seeds.py): seeds with assets per seed and the Seed Data summary, the assets inside
one seed (CIDR / range / IP span and domain), Add-seeds validation, dynamic seed queries with their Active flag and CSV,
the External discoveries list (outside-seed hosts, sub-domains, attribution proposals) with KPIs, filters and review,
role checks and speed on a 2,000-host surface. Throw-away SQLite only. Run:
    python -m pytest -q easm/tests/test_ui_seeds.py
"""
import json
import os
import shutil
import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

from easm import attribution, auth, db, server, ui_seeds

_TMP = None
_ORIG_DB = None
_TOKEN = "seeds-test-token"


def setUpModule():
    global _TMP, _ORIG_DB
    _TMP = tempfile.mkdtemp(prefix="easm-seeds-test-")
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


def _iso(days=0):
    return (datetime.now(timezone.utc) + timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")


class SeedsApiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from fastapi.testclient import TestClient
        cls._env = mock.patch.dict(os.environ, {"EASM_API_TOKEN": _TOKEN, "EASM_API_TOKEN_ROLE": "admin"})
        cls._env.start()
        cls.client = TestClient(server.app, headers={"Authorization": f"Bearer {_TOKEN}"})

    @classmethod
    def tearDownClass(cls):
        cls._env.stop()

    def setUp(self):
        _close_conn()
        db.DB_PATH = os.path.join(_TMP, f"easm-{time.time_ns()}.db")
        db.init_db()
        attribution.ensure()
        self.c = db.get_conn()
        seeds = [(1, "Core", "cidr", "198.18.0.0/24", 1, "core,net", ""), (2, "Corp", "host", "demo.example", 1, "", "Brand"),
                 (3, "Gateway", "ip", "198.18.5.5", 1, "", ""), (4, "DR", "range", "198.18.6.10-198.18.6.20", 0, "", ""),
                 (5, "AS piece", "cidr", "198.18.7.0/28", 1, "", "Expanded from AS64500 via asnmap")]
        for sid, label, kind, value, en, tags, note in seeds:
            self.c.execute("""INSERT INTO targets(id,label,kind,value,authorized,enabled,tags,note,owner,created_at,created_by)
                              VALUES(?,?,?,?,1,?,?,?,'secops',?, 'aether.admin')""", (sid, label, kind, value, en, tags, note, _iso(-30)))

    # -------------------------------------------------- helpers
    def host(self, ip, tid, hostname="", first=-10, up=1):
        self.c.execute("""INSERT OR IGNORE INTO hosts(ip, ip_num, target_id, up, hostname, first_seen, last_seen, open_ports)
                          VALUES(?,?,?,?,?,?,?,0)""", (ip, db.ip_to_num(ip), tid, up, hostname, _iso(first), _iso(0)))

    def port(self, ip, port, service="https"):
        self.c.execute("INSERT INTO ports(ip, port, proto, service, state, first_seen, last_seen) VALUES(?,?,'tcp',?,'open',?,?)",
                       (ip, port, service, _iso(-5), _iso(0)))
        self.c.execute("UPDATE hosts SET open_ports=(SELECT COUNT(*) FROM ports WHERE ip=? AND state='open') WHERE ip=?", (ip, ip))

    def vuln(self, ip, sev):
        self.c.execute("""INSERT INTO vulns(ip, port, vuln_id, name, severity, source, status, first_seen, last_seen)
                          VALUES(?,443,?,?,?,'nmap','open',?,?)""", (ip, f"X-{sev}-{ip}", "x", sev, _iso(-3), _iso(0)))

    def sub(self, tid, host, ips, first=-4):
        self.c.execute("INSERT INTO subdomains(target_id, host, ips, source, first_seen, last_seen) VALUES(?,?,?,?,?,?)",
                       (tid, host, json.dumps(ips), "crtsh", _iso(first), _iso(0)))

    def get(self, path, **params):
        r = self.client.get(path, params=params)
        self.assertEqual(r.status_code, 200, r.text)
        return r.json()

    # -------------------------------------------------- auth
    def test_requires_sign_in_and_admin_for_writes(self):
        from fastapi.testclient import TestClient
        anon = TestClient(server.app)
        for path in ("/api/easm/discovery/seeds", "/api/easm/discovery/queries", "/api/easm/discovery/discoveries",
                     "/api/easm/discovery/validate", "/api/easm/discovery/seeds/1/assets"):
            self.assertEqual(anon.get(path).status_code, 401, path)
        self.assertEqual(auth.required_role("GET", "/api/easm/discovery/discoveries"), "viewer")
        self.assertEqual(auth.required_role("POST", "/api/easm/discovery/discoveries/review"), "admin")
        self.assertEqual(auth.required_role("PUT", "/api/easm/discovery/queries/rdns"), "admin")
        with mock.patch.dict(os.environ, {"EASM_API_TOKEN_ROLE": "viewer"}):
            self.assertEqual(self.client.get("/api/easm/discovery/seeds").status_code, 200)
            self.assertEqual(self.client.put("/api/easm/discovery/queries/rdns", json={"active": False}).status_code, 403)
            self.assertEqual(self.client.post("/api/easm/discovery/discoveries/review",
                                              json={"keys": ["ip:198.19.1.1"], "status": "accepted"}).status_code, 403)

    # -------------------------------------------------- seeds
    def test_seed_list_counts_assets_inside_each_seed(self):
        self.host("198.18.0.5", 1); self.port("198.18.0.5", 443); self.port("198.18.0.5", 22, "ssh")
        self.host("198.18.0.9", 2, "www.demo.example")     # scanned under the domain seed but inside the CIDR
        self.host("198.18.0.10", 1, up=0)                   # down: not counted
        self.host("198.18.6.12", 4)                         # inside the range
        self.host("198.19.1.1", 2, "shop.demo.example")     # named by the domain
        self.host("198.19.1.2", 2)                          # resolved from a sub-domain
        self.sub(2, "api.demo.example", ["198.19.1.2"])
        d = self.get("/api/easm/discovery/seeds")
        by = {r["id"]: r for r in d["rows"]}
        self.assertEqual(by[1]["assets"], 2)
        self.assertEqual(by[1]["ports"], 2)
        self.assertEqual(by[4]["assets"], 1)
        self.assertEqual(by[2]["assets"], 3)                # www (named), shop (named), the sub-domain's address
        self.assertEqual(by[3]["assets"], 0)
        self.assertEqual(by[1]["type"], "CIDR")
        self.assertEqual(by[2]["type"], "Domain")
        self.assertEqual(by[3]["type"], "IP Address")
        self.assertEqual(by[4]["type"], "IP Range")
        self.assertEqual(by[4]["status"], "blocked")
        self.assertEqual(by[1]["tags_list"], ["core", "net"])
        self.assertEqual(by[5]["source"]["label"], "ASN expansion · AS64500")
        self.assertEqual(by[1]["source"]["label"], "Added in console")
        s = d["summary"]
        self.assertEqual(s["provided"], {"total": 5, "ips": 1, "domains": 1, "cidrs": 2, "ranges": 1, "asns": 1})
        self.assertEqual(s["discovered"]["ips"], 5)
        self.assertEqual(s["discovered"]["domains"], 1)      # demo.example
        self.assertEqual(s["discovered"]["services"], 2)

    def test_assets_inside_a_seed_with_ports_paging_and_search(self):
        for i in range(1, 31):
            self.host(f"198.18.0.{i}", 1)
            self.port(f"198.18.0.{i}", 443)
        self.port("198.18.0.7", 3306, "mysql")
        self.host("198.18.1.1", 1)                          # scanned under seed 1 but outside its CIDR: still its asset
        self.host("198.18.9.9", 3)                          # another seed's host
        d = self.get("/api/easm/discovery/seeds/1/assets", size=25)
        self.assertEqual(d["total"], 31)
        self.assertEqual(len(d["rows"]), 25)
        self.assertEqual(d["ports"], 31)
        self.assertEqual(d["assets_link"], "#assets?tab=hosts&target=1")
        # the list the link opens holds exactly the assets the panel counts (?cidr= left out 198.18.1.1)
        self.assertEqual(self.get("/api/easm/explore/hosts", target=1, size=1)["total"], d["total"])
        d2 = self.get("/api/easm/discovery/seeds/1/assets", size=25, page=2)
        self.assertEqual(len(d2["rows"]), 6)
        d3 = self.get("/api/easm/discovery/seeds/1/assets", q="mysql")
        self.assertEqual([r["ip"] for r in d3["rows"]], ["198.18.0.7"])
        self.assertEqual(sorted(p["port"] for p in d3["rows"][0]["ports"]), [443, 3306])
        self.assertEqual(self.client.get("/api/easm/discovery/seeds/999/assets").status_code, 404)

    def test_domain_seed_assets_include_subdomains(self):
        self.host("198.19.1.2", 2)
        self.sub(2, "api.demo.example", ["198.19.1.2"])
        d = self.get("/api/easm/discovery/seeds/2/assets")
        self.assertEqual(d["total"], 1)
        self.assertEqual(d["subdomains"][0]["host"], "api.demo.example")
        self.assertEqual(d["subdomains"][0]["ips"], ["198.19.1.2"])
        self.assertEqual(d["assets_link"], "#assets?tab=hosts&target=2")
        self.assertEqual(self.get("/api/easm/explore/hosts", target=2, size=1)["total"], d["total"])

    # -------------------------------------------------- validation
    def test_validate_entries(self):
        d = self.get("/api/easm/discovery/validate", values="203.0.113.77/22\n10.0.0.0/8, example.org AS64500 nope..x 198.18.0.4 198.18.0.0/23 example.org",
                     max_ips=256)
        rows = {r["input"]: r for r in d["rows"]}
        r = rows["203.0.113.77/22"]
        self.assertEqual(r["suggested"], "203.0.112.0/22")
        self.assertEqual(r["value"], "203.0.112.0/22")
        self.assertEqual(r["level"], "warn")
        self.assertTrue(any("per-seed limit" in i["text"] for i in r["issues"]))
        self.assertEqual(rows["10.0.0.0/8"]["level"], "error")            # private space
        self.assertEqual(rows["AS64500"]["type"], "ASN")
        self.assertEqual(rows["nope..x"]["level"], "error")
        self.assertIn("Already covered", " ".join(i["text"] for i in rows["198.18.0.4"]["issues"]))
        self.assertIn("Contains 1 seed", " ".join(i["text"] for i in rows["198.18.0.0/23"]["issues"]))
        dup = [x for x in d["rows"] if x["input"] == "example.org"]
        self.assertEqual(len(dup), 2)
        self.assertEqual(dup[1]["level"], "error")                           # listed twice
        self.assertEqual(self.get("/api/easm/discovery/validate", values="demo.example")["rows"][0]["level"], "error")

    def test_validate_flags_cdn_ranges(self):
        with mock.patch("easm.cdnranges.classify", return_value={"104.16.0.0": "cloudflare"}):
            d = self.get("/api/easm/discovery/validate", values="104.16.0.0/24")
        self.assertIn("Cloudflare", d["rows"][0]["issues"][-1]["text"])
        self.assertEqual(d["rows"][0]["level"], "warn")

    # -------------------------------------------------- dynamic seed queries
    def test_queries_counts_active_flag_and_csv(self):
        self.host("198.19.1.2", 2, "edge.demo.example")
        self.sub(2, "api.demo.example", ["198.19.1.2", "198.19.1.3"])
        self.c.execute("INSERT INTO ports(ip, port, proto, state, tls) VALUES('198.19.1.2', 443, 'tcp', 'open', ?)",
                       (json.dumps({"subject": "CN=www.demo.example", "sans": ["www.demo.example", "pay.demo.example"]}),))
        self.c.execute("INSERT INTO ports(ip, port, proto, state, tls) VALUES('198.19.1.2', 8443, 'tcp', 'open', 'not json')")
        self.c.execute("""INSERT INTO attribution_candidates(seed_id, kind, value, score, status) VALUES (2,'domain','demo-x.net',80,'pending')""")
        self.c.execute("INSERT INTO identities(target_id, value, type, source) VALUES (2, 'a@demo.example', 'email', 'x')")
        d = {r["key"]: r for r in self.get("/api/easm/discovery/queries")["rows"]}
        self.assertEqual(d["dns_hosts"]["count"], 2)
        self.assertEqual(d["subdomains"]["count"], 1)
        self.assertEqual(d["cert_names"]["count"], 2)
        self.assertEqual(d["rdns"]["count"], 1)
        self.assertEqual(d["attr_pending"]["count"], 1)
        self.assertEqual(d["email_domains"]["count"], 1)
        self.assertTrue(all(r["active"] for r in d.values()))
        r = self.client.put("/api/easm/discovery/queries/rdns", json={"active": False})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertFalse({x["key"]: x for x in self.get("/api/easm/discovery/queries")["rows"]}["rdns"]["active"])
        self.assertEqual(self.client.put("/api/easm/discovery/queries/rdns", json={"active": "no"}).status_code, 400)
        self.assertEqual(self.client.put("/api/easm/discovery/queries/nope", json={"active": True}).status_code, 404)
        csv_ = self.client.get("/api/easm/discovery/queries/cert_names/download")
        self.assertEqual(csv_.status_code, 200)
        self.assertEqual(csv_.text.splitlines()[1:], ["pay.demo.example,Domain,Certificate names", "www.demo.example,Domain,Certificate names"])

    # -------------------------------------------------- discoveries
    def _discoveries_fixture(self):
        self.host("198.18.0.5", 1)                                  # inside a seed: not a discovery
        self.host("198.19.1.1", 2, "shop.demo.example", first=-5)   # outside every IP seed
        self.vuln("198.19.1.1", "critical")
        self.host("198.19.1.2", 2, first=-60)
        self.vuln("198.19.1.2", "high")
        self.sub(2, "shop.demo.example", ["198.19.1.1"], first=-5)
        self.sub(2, "old.demo.example", [], first=-90)
        self.sub(2, "demo.example", [])                             # the seed itself
        self.c.execute("""INSERT INTO attribution_candidates(seed_id, kind, value, score, status, first_seen, last_seen)
                          VALUES (2,'domain','demo-x.net',80,'pending',?,?), (2,'ip','198.19.2.2',40,'third-party',?,?),
                                 (2,'ip','198.18.0.7',40,'pending',?,?)""", (_iso(-2), _iso(0)) * 3)

    def test_discoveries_list_kpis_and_filters(self):
        self._discoveries_fixture()
        d = self.get("/api/easm/discovery/discoveries")
        names = {r["name"]: r for r in d["rows"]}
        self.assertEqual(set(names), {"198.19.1.1", "198.19.1.2", "shop.demo.example", "old.demo.example", "demo-x.net", "198.19.2.2"})
        self.assertEqual(names["shop.demo.example"]["severity"], "critical")   # from the address it resolves to
        self.assertEqual(names["198.19.1.2"]["severity"], "high")
        self.assertEqual(names["198.19.2.2"]["status"], "rejected")            # attribution said third-party
        self.assertEqual(names["demo-x.net"]["status"], "not_reviewed")
        self.assertEqual(names["198.19.1.1"]["owner"], "secops")
        k = d["kpis"]
        self.assertEqual((k["ips"], k["domains"], k["critical"], k["high"], k["not_reviewed"]), (3, 3, 2, 1, 5))
        self.assertEqual(k["recent"], 4)
        self.assertEqual({r["name"] for r in self.get("/api/easm/discovery/discoveries", type="ip")["rows"]},
                         {"198.19.1.1", "198.19.1.2", "198.19.2.2"})
        self.assertEqual({r["name"] for r in self.get("/api/easm/discovery/discoveries", severity="critical")["rows"]},
                         {"198.19.1.1", "shop.demo.example"})
        self.assertEqual(self.get("/api/easm/discovery/discoveries", first_to=_iso(-30)[:10])["total"], 2)
        self.assertEqual(self.get("/api/easm/discovery/discoveries", recent="1")["total"], 4)
        self.assertEqual([r["name"] for r in self.get("/api/easm/discovery/discoveries", sort="name", dir="asc", size=2)["rows"]],
                         ["198.19.1.1", "198.19.1.2"])
        self.assertEqual(self.get("/api/easm/discovery/discoveries", q="shop")["total"], 2)
        csv_ = self.client.get("/api/easm/discovery/discoveries", params={"format": "csv", "type": "domain"})
        self.assertEqual(len(csv_.text.strip().splitlines()), 4)

    def test_review_accept_reject_reset(self):
        self._discoveries_fixture()
        r = self.client.post("/api/easm/discovery/discoveries/review", json={"keys": ["ip:198.19.1.1", "domain:Shop.Demo.Example"], "status": "accepted"})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(r.json()["updated"], 2)
        names = {x["name"]: x for x in self.get("/api/easm/discovery/discoveries")["rows"]}
        self.assertEqual(names["198.19.1.1"]["status"], "accepted")
        self.assertEqual(names["shop.demo.example"]["status"], "accepted")
        self.assertEqual(self.get("/api/easm/discovery/discoveries", status="accepted")["total"], 2)
        self.client.post("/api/easm/discovery/discoveries/review", json={"keys": ["ip:198.19.2.2"], "status": "accepted"})
        self.assertEqual({x["name"]: x for x in self.get("/api/easm/discovery/discoveries")["rows"]}["198.19.2.2"]["status"], "accepted")
        self.client.post("/api/easm/discovery/discoveries/review", json={"keys": ["ip:198.19.1.1"], "status": "not_reviewed"})
        self.assertEqual({x["name"]: x for x in self.get("/api/easm/discovery/discoveries")["rows"]}["198.19.1.1"]["status"], "not_reviewed")
        # the review never touches scan scope: hosts.attribution (read by the scanner) is unchanged
        self.client.post("/api/easm/discovery/discoveries/review", json={"keys": ["ip:198.19.1.2"], "status": "rejected"})
        self.assertEqual(db.one("SELECT attribution FROM hosts WHERE ip='198.19.1.2'")["attribution"], "unverified")
        for bad in ({"keys": ["ip:198.19.1.1"], "status": "maybe"}, {"keys": [], "status": "accepted"},
                    {"keys": ["ip:not-an-ip"], "status": "accepted"}, {"keys": ["port:1"], "status": "accepted"},
                    {"keys": ["domain:-bad-"], "status": "accepted"}):
            self.assertEqual(self.client.post("/api/easm/discovery/discoveries/review", json=bad).status_code, 400, bad)

    # -------------------------------------------------- speed
    def test_fast_on_2000_hosts(self):
        rows = []
        for i in range(2000):
            ip = f"198.{18 + (i // 1000)}.{(i // 250) % 4}.{i % 250 + 1}"
            rows.append((ip, db.ip_to_num(ip), 1 if ip.startswith("198.18.0.") else 2, f"h{i}.demo.example", _iso(-i % 90), _iso(0)))
        self.c.executemany("INSERT OR IGNORE INTO hosts(ip, ip_num, target_id, up, hostname, first_seen, last_seen, open_ports) VALUES(?,?,?,1,?,?,?,3)", rows)
        self.c.executemany("INSERT OR IGNORE INTO ports(ip, port, proto, service, state) VALUES(?,?,'tcp','https','open')",
                           [(r[0], p) for r in rows for p in (443, 80, 22)])
        self.c.executemany("INSERT INTO subdomains(target_id, host, ips, source) VALUES(2,?,?,'crtsh')",
                           [(f"s{i}.demo.example", json.dumps([rows[i][0]])) for i in range(500)])
        for path in ("/api/easm/discovery/seeds", "/api/easm/discovery/seeds/2/assets", "/api/easm/discovery/queries",
                     "/api/easm/discovery/discoveries"):
            self.get(path)
            t0 = time.perf_counter()
            self.get(path)
            self.assertLess(time.perf_counter() - t0, 1.5, path)


if __name__ == "__main__":
    unittest.main()

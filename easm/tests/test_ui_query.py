"""Queries area (easm/ui_query.py): the query model compiles to correct counts (conditions, ANY / ALL groups, related
records on the same address or address + port, has_no), the text form round-trips and gives readable errors, saved
queries record their tracked count at most once a day and lazily, and dashboard widgets (CRUD, order, data, built-in
data hygiene and SLA compliance) work over the API. Throw-away SQLite only. Run:
    python -m pytest -q easm/tests/test_ui_query.py
"""
import json
import os
import shutil
import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

from easm import ui_active  # noqa: E402
from easm import db, server, ui_query as U

_TMP = None
_ORIG_DB = None
_TOKEN = "query-test-token"


def setUpModule():
    # These tests predate the Active / Passive / All switch (easm/ui_active.py) and check counts over every finding,
    # so they run with the "all" default; test_ui_active.py covers the active default and the three modes.
    global _MODE_PATCH
    _MODE_PATCH = mock.patch.object(ui_active, "DEFAULT", "all")
    _MODE_PATCH.start()
    global _TMP, _ORIG_DB
    _TMP = tempfile.mkdtemp(prefix="easm-query-test-")
    _ORIG_DB = db.DB_PATH


def tearDownModule():
    _MODE_PATCH.stop()
    _close_conn()
    db.DB_PATH = _ORIG_DB
    shutil.rmtree(_TMP, ignore_errors=True)


def _close_conn():
    c = getattr(db._local, "conn", None)
    if c is not None:
        c.close()
        db._local.conn = None


def _iso(days):
    return (datetime.now(timezone.utc) + timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")


class Base(unittest.TestCase):
    def setUp(self):
        _close_conn()
        db.DB_PATH = os.path.join(_TMP, f"easm-{time.time_ns()}.db")
        db.init_db()
        self.c = db.get_conn()
        self.build()

    def host(self, ip, risk=10, cc="IN", hostname="", first=-60, target=1, up=1):
        self.c.execute("""INSERT INTO hosts(ip, ip_num, target_id, up, asn, asn_holder, country, hostname, risk, open_ports, first_seen, last_seen)
                          VALUES(?,?,?,?,?,?,?,?,?,1,?,?)""",
                       (ip, db.ip_to_num(ip), target, up, "AS64500", "DEMO", cc, hostname, risk, _iso(first), _iso(0)))

    def port(self, ip, port, service="http", product="", risk=10, tls=None, proto="tcp"):
        self.c.execute("""INSERT INTO ports(ip, port, proto, service, product, state, tls, risk, first_seen, last_seen)
                          VALUES(?,?,?,?,?,'open',?,?,?,?)""", (ip, port, proto, service, product, json.dumps(tls) if tls else None, risk, _iso(-30), _iso(0)))

    def vuln(self, ip, port, vid, sev, status="open", kev=0, source="nmap-vulners", first=-10):
        self.c.execute("""INSERT INTO vulns(ip, port, vuln_id, name, severity, cvss, source, status, kev, first_seen, last_seen)
                          VALUES(?,?,?,?,?,?,?,?,?,?,?)""", (ip, port, vid, vid, sev, 9.0, source, status, kev, _iso(first), _iso(0)))

    def build(self):
        self.c.execute("INSERT INTO targets(id, label, kind, value, enabled) VALUES(1,'Mobile','cidr','10.0.0.0/24',1)")
        self.host("10.0.0.1", risk=90, hostname="vpn.demo.example", first=-2)
        self.host("10.0.0.2", risk=85, cc="SG")
        self.host("10.0.0.3", risk=20)
        self.host("10.0.0.4", risk=5, cc="SG")
        self.host("10.0.0.9", risk=99, up=0)                       # down: never counted
        self.port("10.0.0.1", 3389, "ms-wbt-server", risk=75)
        self.port("10.0.0.1", 443, "https", "nginx", tls={"subject": "CN=vpn.demo.example", "issuer": "R11", "expires": _iso(10), "serial": "aa"})
        self.port("10.0.0.2", 22, "ssh", "OpenSSH")
        self.port("10.0.0.2", 443, "https", "Apache httpd", tls={"subject": "CN=old.demo.example", "issuer": "Self", "expires": _iso(-3), "self_signed": True, "serial": "aa"})
        self.port("10.0.0.3", 3389, "ms-wbt-server", risk=75)
        self.port("10.0.0.4", 23, "telnet", risk=80)
        self.vuln("10.0.0.1", 443, "CVE-2024-0001", "critical", kev=1)
        self.vuln("10.0.0.2", 22, "CVE-2023-0002", "high")
        self.vuln("10.0.0.2", 443, "CVE-2022-0003", "medium", status="fixed")
        self.vuln("10.0.0.4", 23, "TELNET-OPEN", "high", source="whatweb")
        self.c.execute("""INSERT INTO web(ip, port, scheme, url, status, title, server, tech, last_seen, first_seen)
                          VALUES('10.0.0.1',443,'https','https://10.0.0.1:443/',200,'VPN','nginx','["PHP 8.1","jQuery"]',?,?)""", (_iso(0), _iso(-20)))
        self.c.execute("""INSERT INTO subdomains(target_id, host, ips, source, first_seen, last_seen)
                          VALUES(1,'vpn.demo.example','["10.0.0.1"]','findomain',?,?)""", (_iso(-40), _iso(0)))
        self.c.execute("""INSERT INTO subdomains(target_id, host, ips, source, first_seen, last_seen)
                          VALUES(1,'mail.demo.example','["10.0.0.3"]','crtsh',?,?)""", (_iso(-40), _iso(-45)))

    def n(self, text):
        return U.count(U.parse_text(text))


class QueryModelTests(Base):
    def test_conditions_and_groups(self):
        self.assertEqual(self.n("type:hosts"), 4)                              # the down host is not live
        self.assertEqual(self.n("type:hosts risk>=80"), 2)
        self.assertEqual(self.n("type:hosts risk>=80 country:SG"), 1)
        self.assertEqual(self.n("type:hosts country:in OR country:sg"), 4)     # equality ignores case
        self.assertEqual(self.n("type:hosts risk<50 (country:IN OR risk<10)"), 2)
        self.assertEqual(self.n("type:hosts hostname~VPN"), 1)
        self.assertEqual(self.n("type:hosts -hostname:*"), 3)
        self.assertEqual(self.n("type:hosts first_seen<7d"), 1)
        self.assertEqual(self.n("type:hosts first_seen>30d"), 3)
        self.assertEqual(self.n("type:services port:[22,23,3389]"), 4)
        self.assertEqual(self.n("type:services -service:https"), 4)
        self.assertEqual(self.n("type:hosts seed:Mobile"), 4)

    def test_related_records(self):
        self.assertEqual(self.n("type:hosts has:services(port:3389)"), 2)
        self.assertEqual(self.n("type:hosts risk>=80 has:services(port:3389)"), 1)
        self.assertEqual(self.n("type:hosts has_no:findings(status:open)"), 1)          # 10.0.0.3
        # address + port: a service HAS a finding on that same port
        self.assertEqual(self.n("type:services has:findings(status:open)"), 3)
        self.assertEqual(self.n("type:services port:443 has:findings(status:open)"), 1)
        self.assertEqual(self.n("type:services has_no:findings()"), 2)        # 4 of the 6 services carry a finding
        # domains walk their addresses, both ways
        self.assertEqual(self.n("type:domains has:hosts(risk>=80)"), 1)
        self.assertEqual(self.n("type:hosts has:domains(source:crtsh)"), 1)
        self.assertEqual(self.n("type:web tech~php has:findings(severity:[critical,high])"), 1)

    def test_entities(self):
        self.assertEqual(self.n("type:certificates"), 2)
        self.assertEqual(self.n("type:certificates days_left<0"), 1)
        self.assertEqual(self.n("type:certificates self_signed:true"), 1)
        self.assertEqual(self.n("type:domains"), 2)                                # vpn.* is both a sub-domain and a host name: once
        self.assertEqual(self.n("type:domains last_seen>30d"), 1)
        self.assertEqual(self.n("type:findings severity:critical kev:true"), 1)
        self.assertEqual(self.n("type:findings status:open"), 3)
        self.assertEqual(self.n("type:web status:200"), 1)

    def test_text_round_trip(self):
        for t in ["type:hosts country:IN risk>=80 has:services(port:3389)", "type:services port:[22,3389] -product:*",
                  "type:hosts (country:IN OR country:SG)", 'type:web title~"Customer portal"', "type:hosts last_seen<7d",
                  "type:findings severity:[critical,high] has_no:services(service~http)"]:
            q = U.parse_text(t)
            self.assertEqual(U.parse_text(U.to_text(q)), q, t)

    def test_text_errors_are_readable(self):
        for bad, msg in [("type:hosts port:22", "has:services"), ("type:hosts risk>abc", "number"), ("type:hosts (country:IN", "never closed"),
                         ("type:hosts country:IN OR", "both sides"), ("type:hosts country:IN OR risk>1 risk<3", "ambiguous"),
                         ("type:robots", "unknown record type"), ("type:hosts country:IN OR has:services(port:22)", "OR")]:
            with self.assertRaises(U.QueryError) as cm:
                U.parse_text(bad)
            self.assertIn(msg, str(cm.exception), bad)

    def test_values_are_bound_not_spliced(self):
        q = U.normalize({"entity": "hosts", "conditions": [{"field": "hostname", "op": "contains", "value": "'; DROP TABLE hosts; --"}]})
        self.assertEqual(U.count(q), 0)
        self.assertEqual(db.one("SELECT COUNT(*) n FROM hosts")["n"], 5)
        with self.assertRaises(U.QueryError):
            U.normalize({"entity": "hosts", "conditions": [{"field": "ip; DROP TABLE hosts", "op": "eq", "value": 1}]})
        with self.assertRaises(U.QueryError):   # an operator that does not apply to the type
            U.normalize({"entity": "hosts", "conditions": [{"field": "risk", "op": "contains", "value": "1"}]})
        q = U.normalize({"entity": "hosts", "conditions": [{"field": "hostname", "op": "contains", "value": "%"}]})
        self.assertEqual(U.count(q), 0)                                    # LIKE wildcards are literal

    def test_grouped_and_trend(self):
        q = U.parse_text("type:hosts")
        items = {i["label"]: i["n"] for i in U._grouped(q, "country")}
        self.assertEqual(items, {"IN": 2, "SG": 2})
        sev = [i["label"] for i in U._grouped(U.parse_text("type:findings"), "severity")]
        self.assertEqual(sev, ["Critical", "High", "Medium"])               # enum order, capitalised
        tech = {i["label"] for i in U._grouped(U.parse_text("type:web"), "tech")}
        self.assertEqual(tech, {"PHP 8.1", "jQuery"})
        pts = U._first_seen_trend(q, days=30)
        self.assertEqual(len(pts), 30)
        self.assertEqual(pts[-1]["n"], 4)
        self.assertEqual(pts[0]["n"], 3)                                    # 10.0.0.1 was first seen 2 days ago


class QueryApiTests(Base):
    @classmethod
    def setUpClass(cls):
        from fastapi.testclient import TestClient
        cls._token = mock.patch.dict(os.environ, {"EASM_API_TOKEN": _TOKEN})
        cls._token.start()
        cls.client = TestClient(server.app, headers={"Authorization": f"Bearer {_TOKEN}"})

    @classmethod
    def tearDownClass(cls):
        cls._token.stop()

    def get(self, path, **params):
        r = self.client.get(path, params=params)
        self.assertEqual(r.status_code, 200, r.text)
        return r.json()

    def test_requires_auth(self):
        from fastapi.testclient import TestClient
        self.assertEqual(TestClient(server.app).get("/api/easm/query/schema").status_code, 401)

    def test_schema_counts_values(self):
        s = self.get("/api/easm/query/schema")
        self.assertEqual([e["key"] for e in s["entities"]], ["hosts", "services", "certificates", "domains", "web", "findings"])
        hosts = s["entities"][0]
        self.assertIn("risk", [f["key"] for f in hosts["fields"]])
        c = {e["key"]: e["n"] for e in self.get("/api/easm/query/counts")["entities"]}
        self.assertEqual(c, {"hosts": 4, "services": 6, "certificates": 2, "domains": 2, "web": 1, "findings": 4})
        v = self.get("/api/easm/query/values", entity="services", field="service")["values"]
        self.assertEqual(v[0], {"value": "ms-wbt-server", "n": 2})
        self.assertEqual(self.client.get("/api/easm/query/values", params={"entity": "hosts", "field": "nope"}).status_code, 400)

    def test_run(self):
        r = self.get("/api/easm/query/run", text="type:hosts risk>=80", size=10, sort="risk", dir="asc")
        self.assertEqual(r["total"], 2)
        self.assertEqual([x["ip"] for x in r["rows"]], ["10.0.0.2", "10.0.0.1"])
        self.assertEqual(r["text"], "type:hosts risk>=80")
        self.assertEqual(r["query"]["entity"], "hosts")
        r2 = self.get("/api/easm/query/run", q=json.dumps(r["query"]), size=1, page=2, columns="ip,country")
        self.assertEqual(r2["total"], 2)
        self.assertEqual([c["key"] for c in r2["columns"]], ["ip", "country"])
        self.assertEqual(len(r2["rows"]), 1)
        bad = self.client.get("/api/easm/query/run", params={"text": "type:hosts port:22"})
        self.assertEqual(bad.status_code, 400)
        self.assertIn("has:services", bad.json()["detail"])

    def test_saved_queries_and_lazy_daily_trend(self):
        r = self.client.post("/api/easm/query/saved", json={"name": "RDP", "text": "type:hosts has:services(port:3389)", "tracked": True})
        self.assertEqual(r.status_code, 200, r.text)
        sid = r.json()["id"]
        self.assertEqual(r.json()["count"], 2)
        self.assertEqual(self.client.post("/api/easm/query/saved", json={"name": "rdp", "text": "type:hosts"}).status_code, 409)
        self.assertEqual(self.client.post("/api/easm/query/saved", json={"name": "x", "text": "type:hosts nope:1"}).status_code, 400)
        rows = self.get("/api/easm/query/saved")["rows"]
        self.assertEqual(rows[0]["trend"], [{"day": db.iso()[:10], "n": 2}])
        # a second load the same day records nothing new, even when the count changed
        self.port("10.0.0.4", 3389, "ms-wbt-server")
        self.get("/api/easm/query/saved")
        self.assertEqual(db.one("SELECT COUNT(*) n FROM query_trend WHERE query_id=?", (sid,))["n"], 1)
        # yesterday's row exists -> today is recorded once
        self.c.execute("DELETE FROM query_trend")
        self.c.execute("INSERT INTO query_trend(query_id, day, count) VALUES(?,?,1)", (sid, (datetime.now(timezone.utc) - timedelta(days=1)).strftime("%Y-%m-%d")))
        t = self.get(f"/api/easm/query/saved/{sid}/trend")["points"]
        self.assertEqual([p["n"] for p in t], [1, 3])
        # untracked queries record nothing
        r2 = self.client.post("/api/easm/query/saved", json={"name": "All hosts", "query": {"entity": "hosts"}}).json()
        self.assertEqual(U.record_trends(), 0)
        self.assertFalse(r2["tracked"])
        # tracking it records today straight away; changing the query drops the old history
        self.client.put(f"/api/easm/query/saved/{r2['id']}", json={"tracked": True})
        self.assertEqual(db.one("SELECT COUNT(*) n FROM query_trend WHERE query_id=?", (r2["id"],))["n"], 1)
        up = self.client.put(f"/api/easm/query/saved/{r2['id']}", json={"text": "type:hosts country:SG"}).json()
        self.assertEqual(up["count"], 2)
        self.assertEqual(db.one("SELECT COUNT(*) n FROM query_trend WHERE query_id=?", (r2["id"],))["n"], 1)   # re-recorded for the new query
        self.assertEqual(self.client.put(f"/api/easm/query/saved/{r2['id']}", json={"name": "RDP"}).status_code, 409)
        # delete removes its trend and widgets
        w = self.client.post("/api/easm/query/widgets", json={"title": "t", "chart": "number", "saved_id": sid}).json()
        self.assertEqual(self.client.delete(f"/api/easm/query/saved/{sid}").status_code, 200)
        self.assertIsNone(db.one("SELECT 1 FROM dash_widgets WHERE id=?", (w["id"],)))
        self.assertEqual(db.one("SELECT COUNT(*) n FROM query_trend WHERE query_id=?", (sid,))["n"], 0)
        self.assertEqual(self.client.delete(f"/api/easm/query/saved/{sid}").status_code, 404)

    def test_widget_data(self):
        d = self.get("/api/easm/query/widget-data", text="type:findings status:open", chart="donut", group="severity")
        self.assertEqual(d["total"], 3)
        self.assertEqual([(i["label"], i["n"]) for i in d["items"]], [("Critical", 1), ("High", 2)])
        self.assertEqual(self.get("/api/easm/query/widget-data", text="type:hosts", chart="number")["total"], 4)
        t = self.get("/api/easm/query/widget-data", text="type:services risk>=75", chart="table")
        self.assertEqual(len(t["rows"]), 3)
        tr = self.get("/api/easm/query/widget-data", text="type:hosts", chart="trend")
        self.assertEqual(tr["trend_source"], "first_seen")
        self.assertEqual(self.client.get("/api/easm/query/widget-data", params={"text": "type:hosts nope:1"}).status_code, 400)

    def test_dashboard_widgets(self):
        sid = self.client.post("/api/easm/query/saved", json={"name": "Hosts", "text": "type:hosts", "tracked": True}).json()["id"]
        a = self.client.post("/api/easm/query/widgets", json={"title": "Hosts", "chart": "trend", "saved_id": sid}).json()
        b = self.client.post("/api/easm/query/widgets", json={"title": "By country", "chart": "bar", "text": "type:hosts", "group_by": "country", "width": 2}).json()
        c = self.client.post("/api/easm/query/widgets", json={"title": "Hygiene", "chart": "table", "builtin": "hygiene", "width": 3}).json()
        self.assertEqual(self.client.post("/api/easm/query/widgets", json={"title": "x", "chart": "radar", "text": "type:hosts"}).status_code, 400)
        self.assertEqual(self.client.post("/api/easm/query/widgets", json={"title": "x", "chart": "bar", "saved_id": 999}).status_code, 400)
        self.assertEqual([w["id"] for w in self.get("/api/easm/query/widgets")["rows"]], [a["id"], b["id"], c["id"]])
        o = self.client.post("/api/easm/query/widgets/order", json={"ids": [c["id"], a["id"], b["id"]]}).json()
        self.assertEqual([w["id"] for w in o["rows"]], [c["id"], a["id"], b["id"]])
        da = self.get(f"/api/easm/query/widgets/{a['id']}/data")
        self.assertEqual(da["trend_source"], "tracked")
        self.assertEqual(da["points"][-1]["n"], 4)
        db_ = self.get(f"/api/easm/query/widgets/{b['id']}/data")
        self.assertEqual({i["label"]: i["n"] for i in db_["items"]}, {"IN": 2, "SG": 2})
        dc = self.get(f"/api/easm/query/widgets/{c['id']}/data")
        self.assertEqual(dc["builtin"], "hygiene")
        up = self.client.put(f"/api/easm/query/widgets/{b['id']}", json={"title": "Hosts by country", "chart": "pie"}).json()
        self.assertEqual((up["title"], up["chart"], up["group_by"]), ("Hosts by country", "pie", "country"))
        self.assertEqual(self.client.delete(f"/api/easm/query/widgets/{b['id']}").status_code, 200)
        self.assertEqual(self.client.delete(f"/api/easm/query/widgets/{b['id']}").status_code, 404)
        self.assertEqual(len(self.get("/api/easm/query/widgets")["rows"]), 2)

    def test_builtin_hygiene_and_sla(self):
        h = {(r["dataset"], r["source"]): r for r in self.get("/api/easm/query/builtin/hygiene")["rows"]}
        self.assertEqual(h[("Hosts", "Mobile")]["total"], 4)
        cert = h[("Certificates", "")]
        self.assertEqual((cert["total"], cert["unique"], cert["duplicates"]), (2, 1, 1))   # one serial on two endpoints
        dom = h[("Domains", "crtsh")]
        self.assertEqual((dom["active"], dom["older"]), (0, 1))
        self.assertEqual(h[("Findings", "whatweb")]["total"], 1)
        s = self.get("/api/easm/query/builtin/sla")
        self.assertEqual(s["open"], 3)
        by = {b["severity"]: b for b in s["by_severity"]}
        self.assertEqual(by["critical"]["open"], 1)
        self.assertEqual(by["critical"]["compliant"] + by["critical"]["overdue"], 1)
        self.assertGreaterEqual(s["within_sla_pct"], 0)


if __name__ == "__main__":
    unittest.main()

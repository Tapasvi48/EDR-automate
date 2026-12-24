"""Column filters on every console table (easm/ui_filters.py): the distinct-values answer (?values=<col>, search,
limit, counts over every other filter) and the value / contains filters (the list's own parameter or cf_<col>,
cq_<col>) on the hosts, services, findings, inventory, certificates and web-exposure lists. Every value picked from
the values answer must return only matching rows, and the total must equal a direct SQL count.
    python -m pytest -q easm/tests/test_ui_filters.py
"""
import io
import os
import shutil
import tempfile
import time
import unittest
from unittest import mock

from easm import db

_TMP = _ORIG = None


def _close():
    c = getattr(db._local, "conn", None)
    if c is not None:
        c.close()
        db._local.conn = None


def setUpModule():
    global _TMP, _ORIG
    _TMP = tempfile.mkdtemp(prefix="easm-filters-test-")
    _ORIG = db.DB_PATH
    _close()
    db.DB_PATH = os.path.join(_TMP, "easm.db")
    from easm.scripts import seed_demo
    with mock.patch("sys.stdout", new_callable=io.StringIO):
        seed_demo.main(["--hosts", "1500"])


def tearDownModule():
    _close()
    db.DB_PATH = _ORIG
    shutil.rmtree(_TMP, ignore_errors=True)


def _client():
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from easm import ui_certweb, ui_explorer, ui_tables
    app = FastAPI()
    app.include_router(ui_explorer.router)
    app.include_router(ui_tables.router)
    app.include_router(ui_certweb.router)
    return TestClient(app)


def _n(sql, prm=()):
    return db.one(sql, list(prm))["n"]


class ValuesEndpoint(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.c = _client()

    def vals(self, path, **kw):
        r = self.c.get(path, params=kw)
        self.assertEqual(r.status_code, 200, r.text)
        return r.json()

    def test_every_port_with_counts_not_only_the_top(self):
        d = self.vals("/api/easm/explore/hosts", values="port", vlimit=1000)
        got = {e["value"]: e["n"] for e in d["values"]}
        want = {str(r["port"]): r["n"] for r in db.rows(
            "SELECT p.port, COUNT(DISTINCT p.ip) n FROM ports p JOIN hosts h ON h.ip=p.ip WHERE h.up=1 AND p.state='open' GROUP BY p.port")}
        self.assertEqual(got, want)
        self.assertEqual(d["param"], "port")
        self.assertEqual(d["distinct"], len(want))
        self.assertFalse(d["truncated"])

    def test_search_and_limit(self):
        d = self.vals("/api/easm/explore/hosts", values="ip", vsearch="198.18.1.", vlimit=5)
        self.assertEqual(len(d["values"]), 5)
        self.assertTrue(d["truncated"])
        self.assertTrue(all("198.18.1." in e["value"] for e in d["values"]))
        self.assertEqual(d["distinct"], _n("SELECT COUNT(*) n FROM hosts WHERE up=1 AND ip LIKE '%198.18.1.%'"))
        self.assertEqual(d["param"], "cf_ip")

    def test_counts_follow_the_other_filters_but_not_their_own(self):
        d = self.vals("/api/easm/explore/hosts", values="port", port="443", vlimit=1000)
        self.assertGreater(len(d["values"]), 1, "picking 443 must still list the other ports")
        d2 = self.vals("/api/easm/explore/hosts", values="hostname", port="443", vlimit=1000)
        self.assertEqual(sum(e["n"] for e in d2["values"]), _n(
            "SELECT COUNT(*) n FROM hosts h WHERE h.up=1 AND EXISTS (SELECT 1 FROM ports p WHERE p.ip=h.ip AND p.state='open' AND p.port=443)"))

    def test_unknown_column_is_an_empty_answer(self):
        d = self.vals("/api/easm/explore/hosts", values="nope")
        self.assertEqual(d["values"], [])

    def test_seed_values_carry_labels(self):
        d = self.vals("/api/easm/explore/hosts", values="target")
        self.assertTrue(d["values"])
        self.assertTrue(all(e.get("label") for e in d["values"]))

    def test_fast(self):
        for path, col in (("/api/easm/explore/hosts", "port"), ("/api/easm/explore/hosts", "source"), ("/api/easm/explore/hosts", "findings"),
                          ("/api/easm/explore/services", "service"), ("/api/easm/explore/findings", "name"),
                          ("/api/easm/explore/inventory", "name"), ("/api/easm/certificates", "issuer"), ("/api/easm/web/exposure", "tech")):
            t = time.perf_counter()
            self.vals(path, values=col)
            self.assertLess(time.perf_counter() - t, 1.5, f"{path} values={col}")


class FiltersMatchSql(unittest.TestCase):
    """Pick values from the values answer, filter, and check every row and the total against SQL."""

    @classmethod
    def setUpClass(cls):
        cls.c = _client()

    def rows(self, path, **kw):
        kw.setdefault("size", 500)
        kw.setdefault("facets", "0")
        r = self.c.get(path, params=kw)
        self.assertEqual(r.status_code, 200, r.text)
        return r.json()

    def pick(self, path, col, i=0, **kw):
        d = self.c.get(path, params={"values": col, "vlimit": 1000, **kw}).json()
        self.assertTrue(d["values"], f"{path} has no values for {col}")
        return d["param"], d["values"][min(i, len(d["values"]) - 1)]

    def check(self, path, col, sql_count, row_ok, i=0, extra=None, page_all=True):
        param, e = self.pick(path, col, i)
        d = self.rows(path, **{param: e["value"] or "__empty__"}, **(extra or {}))
        self.assertEqual(d["total"], sql_count(e["value"]), f"{col}={e['value']}")
        self.assertEqual(d["total"], e["n"], f"the values count for {col}={e['value']} must equal the rows the filter returns")
        for r in d["rows"]:
            self.assertTrue(row_ok(r, e["value"]), f"{col}={e['value']}: {r}")
        if page_all and d["total"] > 3:
            seen = []
            for pg in (1, 2):
                seen += [str(r.get("id") or r.get("ip")) + str(r.get("port")) for r in self.rows(path, **{param: e["value"]}, page=pg, size=2)["rows"]]
            self.assertEqual(len(seen), len(set(seen)), "paging repeats rows")
        return e

    # ---- hosts (Assets · Hosts, IP Addresses)
    def test_hosts_port_8443_style(self):
        for i in (0, 3, 8):
            self.check("/api/easm/explore/hosts", "port",
                       lambda v: _n("SELECT COUNT(*) n FROM hosts h WHERE h.up=1 AND EXISTS (SELECT 1 FROM ports p WHERE p.ip=h.ip AND p.state='open' AND p.port=?)", [int(v)]),
                       lambda r, v: int(v) in [x["port"] for x in r["ports"]], i=i)

    def test_hosts_hostname_os_org_and_more(self):
        H = "/api/easm/explore/hosts"
        self.check(H, "hostname", lambda v: _n("SELECT COUNT(*) n FROM hosts WHERE up=1 AND COALESCE(hostname,'')=?", [v]),
                   lambda r, v: (r.get("hostname") or "") == v, i=1)
        self.check(H, "os", lambda v: _n("SELECT COUNT(*) n FROM hosts WHERE up=1 AND COALESCE(os_guess,'')=?", [v]),
                   lambda r, v: (r.get("os_guess") or "") == v)
        self.check(H, "org", lambda v: _n("SELECT COUNT(*) n FROM hosts WHERE up=1 AND COALESCE(NULLIF(org,''),asn_holder,'')=?", [v]),
                   lambda r, v: (r.get("org") or r.get("asn_holder") or "") == v)
        self.check(H, "risk", lambda v: _n("SELECT COUNT(*) n FROM hosts WHERE up=1 AND COALESCE(risk,0)=?", [int(v)]),
                   lambda r, v: int(r.get("risk") or 0) == int(v), i=2)
        self.check(H, "findings", lambda v: _n("""SELECT COUNT(*) n FROM hosts h WHERE h.up=1 AND (SELECT COUNT(*) FROM vulns v WHERE v.ip=h.ip
                   AND v.status='open' AND v.vuln_id NOT LIKE 'telco-exposure-%')=?""", [int(v)]), lambda r, v: int(r["vulns"]) == int(v), i=1)
        self.check(H, "last_seen", lambda v: _n("SELECT COUNT(*) n FROM hosts WHERE up=1 AND substr(last_seen,1,10)=?", [v]),
                   lambda r, v: str(r["last_seen"]).startswith(v))
        self.check(H, "asn", lambda v: _n("SELECT COUNT(*) n FROM hosts WHERE up=1 AND asn=?", [v]), lambda r, v: r["asn"] == v, i=1)
        self.check(H, "service", lambda v: _n("""SELECT COUNT(*) n FROM hosts h WHERE h.up=1 AND EXISTS (SELECT 1 FROM ports p WHERE p.ip=h.ip
                   AND p.state='open' AND LOWER(COALESCE(NULLIF(p.service,''),'unknown'))=?)""", [v]),
                   lambda r, v: v in [(x["service"] or "unknown").lower() for x in r["ports"]], i=2)
        self.check(H, "ip", lambda v: 1, lambda r, v: r["ip"] == v, i=4)

    def test_hosts_source_token(self):
        e = self.check("/api/easm/explore/hosts", "source",
                       lambda v: _n("""SELECT COUNT(*) n FROM hosts h WHERE h.up=1 AND (
                           EXISTS (SELECT 1 FROM ports x WHERE x.ip=h.ip AND x.state<>'closed' AND (',' || REPLACE(x.source,'+',',') || ',') LIKE ?)
                           OR EXISTS (SELECT 1 FROM web x WHERE x.ip=h.ip AND (',' || REPLACE(x.source,'+',',') || ',') LIKE ?)
                           OR EXISTS (SELECT 1 FROM vulns x WHERE x.ip=h.ip AND (',' || REPLACE(x.source,'+',',') || ',') LIKE ?))""", [f"%,{v},%"] * 3),
                       lambda r, v: v in r["sources"], i=2)
        self.assertTrue(e["value"])

    def test_multi_select_is_an_or(self):
        H = "/api/easm/explore/hosts"
        d = self.c.get(H, params={"values": "port", "vlimit": 50}).json()["values"]
        a, b = d[0]["value"], d[5]["value"]
        got = self.rows(H, port=f"{a}|{b}")
        want = _n("SELECT COUNT(*) n FROM hosts h WHERE h.up=1 AND EXISTS (SELECT 1 FROM ports p WHERE p.ip=h.ip AND p.state='open' AND p.port IN (?,?))", [int(a), int(b)])
        self.assertEqual(got["total"], want)
        d2 = self.c.get(H, params={"values": "hostname", "vlimit": 50}).json()["values"]
        hs = [x["value"] for x in d2 if x["value"]][:3]
        got = self.rows(H, cf_hostname="|".join(hs))
        self.assertEqual(got["total"], _n(f"SELECT COUNT(*) n FROM hosts WHERE up=1 AND hostname IN ({','.join('?' * len(hs))})", hs))

    def test_contains(self):
        H = "/api/easm/explore/hosts"
        d = self.rows(H, cq_hostname="EDGE-1")
        self.assertEqual(d["total"], _n("SELECT COUNT(*) n FROM hosts WHERE up=1 AND LOWER(hostname) LIKE '%edge-1%'"))
        self.assertTrue(all("edge-1" in r["hostname"].lower() for r in d["rows"]))
        d = self.rows(H, cq_port="44")
        self.assertEqual(d["total"], _n("SELECT COUNT(*) n FROM hosts h WHERE h.up=1 AND EXISTS (SELECT 1 FROM ports p WHERE p.ip=h.ip AND p.state='open' AND CAST(p.port AS TEXT) LIKE '%44%')"))
        d = self.rows(H, cq_target="mobile")
        self.assertEqual(d["total"], _n("SELECT COUNT(*) n FROM hosts h JOIN targets t ON t.id=h.target_id WHERE h.up=1 AND LOWER(t.label) LIKE '%mobile%'"))

    def test_blank_value_and_combined_with_sort(self):
        H = "/api/easm/explore/hosts"
        d = self.rows(H, cf_hostname="__empty__", sort="ip", dir="asc")
        self.assertEqual(d["total"], _n("SELECT COUNT(*) n FROM hosts WHERE up=1 AND COALESCE(hostname,'')=''"))
        nums = [r["ip_num"] for r in d["rows"]]
        self.assertEqual(nums, sorted(nums))
        self.assertTrue(all(not r["hostname"] for r in d["rows"]))

    # ---- services
    def test_services_columns(self):
        S = "/api/easm/explore/services"
        self.check(S, "port", lambda v: _n("SELECT COUNT(*) n FROM ports WHERE state='open' AND port=?", [int(v)]),
                   lambda r, v: r["port"] == int(v), i=4)
        self.check(S, "hostname", lambda v: _n("SELECT COUNT(*) n FROM ports p LEFT JOIN hosts h ON h.ip=p.ip WHERE p.state='open' AND COALESCE(h.hostname,'')=?", [v]),
                   lambda r, v: (r.get("hostname") or "") == v, i=1)
        self.check(S, "product", lambda v: _n("SELECT COUNT(*) n FROM ports WHERE state='open' AND COALESCE(NULLIF(product,''),'unknown')=?", [v]),
                   lambda r, v: (r.get("product") or "unknown") == v, i=1)
        self.check(S, "risk", lambda v: _n("SELECT COUNT(*) n FROM ports WHERE state='open' AND COALESCE(risk,0)=?", [int(v)]),
                   lambda r, v: int(r.get("risk") or 0) == int(v), i=1)
        self.check(S, "proto", lambda v: _n("SELECT COUNT(*) n FROM ports WHERE state='open' AND LOWER(COALESCE(proto,'tcp'))=?", [v]),
                   lambda r, v: (r.get("proto") or "tcp").lower() == v)
        self.check(S, "ip", lambda v: _n("SELECT COUNT(*) n FROM ports WHERE state='open' AND ip=?", [v]), lambda r, v: r["ip"] == v, i=3)
        self.check(S, "first_seen", lambda v: _n("SELECT COUNT(*) n FROM ports WHERE state='open' AND substr(first_seen,1,10)=?", [v]),
                   lambda r, v: str(r["first_seen"]).startswith(v), i=2)

    def test_services_source_and_contains(self):
        S = "/api/easm/explore/services"
        param, e = self.pick(S, "source", 1)
        d = self.rows(S, **{param: e["value"]})
        self.assertEqual(d["total"], e["n"])
        self.assertTrue(all(e["value"] in r["source"] for r in d["rows"]))
        d = self.rows(S, cq_service="SQL")
        self.assertEqual(d["total"], _n("SELECT COUNT(*) n FROM ports WHERE state='open' AND LOWER(COALESCE(NULLIF(service,''),'unknown')) LIKE '%sql%'"))

    # ---- findings
    def test_findings_columns(self):
        F = "/api/easm/explore/findings"
        base = "FROM vulns v LEFT JOIN hosts h ON h.ip=v.ip WHERE v.status='open' AND v.vuln_id NOT LIKE 'telco-exposure-%'"
        self.check(F, "name", lambda v: _n(f"SELECT COUNT(*) n {base} AND v.name=?", [v]), lambda r, v: r["name"] == v, i=2)
        self.check(F, "cve", lambda v: _n(f"SELECT COUNT(*) n {base} AND v.vuln_id=?", [v]), lambda r, v: r["vuln_id"] == v, i=1)
        self.check(F, "ip", lambda v: _n(f"SELECT COUNT(*) n {base} AND v.ip=?", [v]), lambda r, v: r["ip"] == v)
        self.check(F, "severity", lambda v: _n(f"SELECT COUNT(*) n {base} AND (CASE WHEN v.severity IN ('critical','high','medium','low') THEN v.severity ELSE 'info' END)=?", [v]),
                   lambda r, v: (r["severity"] if r["severity"] in ("critical", "high", "medium", "low") else "info") == v, i=1)
        self.check(F, "port", lambda v: _n(f"SELECT COUNT(*) n {base} AND v.port=?", [int(v)]), lambda r, v: r["port"] == int(v), i=2)
        e = self.check(F, "source", lambda v: _n(f"SELECT COUNT(*) n {base} AND (',' || REPLACE(v.source,'+',',') || ',') LIKE ?", [f"%,{v},%"]),
                       lambda r, v: v in r["source"].split("+"))
        self.assertTrue(e["value"])
        d = self.rows(F, cq_name="header")
        self.assertEqual(d["total"], _n(f"SELECT COUNT(*) n {base} AND LOWER(v.name) LIKE '%header%'"))

    def test_findings_values_respect_status(self):
        F = "/api/easm/explore/findings"
        open_names = self.c.get(F, params={"values": "name", "vlimit": 1000}).json()
        self.assertEqual(sum(e["n"] for e in open_names["values"]),
                         _n("SELECT COUNT(*) n FROM vulns WHERE status='open' AND vuln_id NOT LIKE 'telco-exposure-%'"))

    # ---- inventory (Assets tabs)
    def test_inventory_columns(self):
        I = "/api/easm/explore/inventory"
        for col, i in (("kind", 1), ("name", 3), ("risk", 1), ("first_seen", 0), ("findings", 1)):
            param, e = self.pick(I, col, i)
            d = self.rows(I, **{param: e["value"]}, size=500)
            self.assertEqual(d["total"], e["n"], f"inventory {col}={e['value']}")
            for r in d["rows"]:
                if col == "kind":
                    self.assertEqual(r["kind"], e["value"])
                elif col == "name":
                    self.assertEqual(r["name"], e["value"])
                elif col == "risk":
                    self.assertEqual(str(r["risk"]), e["value"])
                elif col == "first_seen":
                    self.assertTrue(str(r["first_seen"]).startswith(e["value"]))
                elif col == "findings":
                    self.assertEqual(str(r["findings"]), e["value"])
        self.assertEqual(self.rows(I, type="host", cf_kind="host")["total"], _n("SELECT COUNT(*) n FROM hosts WHERE up=1"))
        param, e = self.pick(I, "source", 1)
        self.assertEqual(self.rows(I, **{param: e["value"]})["total"], e["n"])
        d = self.rows(I, cq_name="edge-1")
        self.assertTrue(d["total"] > 0 and all("edge-1" in r["name"].lower() for r in d["rows"]))

    # ---- Python lists: certificates and web exposure
    def test_certificates(self):
        C = "/api/easm/certificates"
        allc = self.c.get(C, params={"size": 500}).json()
        for col, key in (("issuer", "issuer"), ("proto", "proto"), ("sig", "sig"), ("cn", "cn")):
            d = self.c.get(C, params={"values": col}).json()
            self.assertTrue(d["values"], col)
            e = d["values"][0]
            got = self.c.get(C, params={d["param"]: e["value"] or "__empty__", "size": 500}).json()
            self.assertEqual(got["total"], e["n"], col)
            self.assertEqual(got["total"], sum(1 for c in allc["rows"] if (c.get(key) or "") == e["value"]) if allc["total"] <= 500 else got["total"])
            self.assertTrue(all((c.get(key) or "") == e["value"] for c in got["rows"]), col)
        d = self.c.get(C, params={"cq_cn": "demo", "size": 500}).json()
        self.assertTrue(all("demo" in c["cn"].lower() for c in d["rows"]))

    def test_web_exposure(self):
        W = "/api/easm/web/exposure"
        total = db.one("SELECT COUNT(*) n FROM web")["n"]
        for col in ("status", "title", "server", "tech", "header", "grade"):
            d = self.c.get(W, params={"values": col}).json()
            self.assertTrue(d["values"], col)
            e = d["values"][0]
            got = self.c.get(W, params={d["param"]: e["value"] or "__empty__", "size": 500}).json()
            self.assertEqual(got["total"], e["n"], col)
            self.assertLessEqual(got["total"], total)
        e = self.c.get(W, params={"values": "status"}).json()["values"][0]
        self.assertEqual(self.c.get(W, params={"cf_status": e["value"]}).json()["total"], _n("SELECT COUNT(*) n FROM web WHERE status=?", [int(e["value"])]))
        d = self.c.get(W, params={"cq_title": "log", "size": 500}).json()
        self.assertEqual(d["total"], _n("SELECT COUNT(*) n FROM web WHERE LOWER(COALESCE(title,'')) LIKE '%log%'"))


class Auth(unittest.TestCase):
    def test_values_need_a_session(self):
        from fastapi.testclient import TestClient
        from easm import server
        c = TestClient(server.app)
        r = c.get("/api/easm/explore/hosts", params={"values": "port"})
        self.assertIn(r.status_code, (401, 403))


if __name__ == "__main__":
    unittest.main()

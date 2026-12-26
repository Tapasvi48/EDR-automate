"""Console tables on table_query for Certificates, Web exposure and Risks (easm/ui_certweb.py, easm/ui_risks.py,
easm/table_mem.py): every column's value list filters to exactly the rows (and count) it showed, value lists count
over the other filters but never their own (nor the page's older parameter for the same column), sort + paging
neither drop nor repeat rows, ranges / dates / contains work, unknown names are refused (values=) or ignored, and
CSV carries every matching row.
    python -m pytest -q easm/tests/test_tables_certweb_risks.py
"""
import csv
import io
import os
import shutil
import tempfile
import unittest
from unittest import mock

from easm import db, table_mem
from easm import table_query as tq

_TMP = _ORIG = None


def _close():
    c = getattr(db._local, "conn", None)
    if c is not None:
        c.close()
        db._local.conn = None


def setUpModule():
    global _TMP, _ORIG
    _TMP = tempfile.mkdtemp(prefix="easm-w1-tables-")
    _ORIG = db.DB_PATH
    _close()
    db.DB_PATH = os.path.join(_TMP, "easm.db")
    from easm.scripts import seed_demo
    with mock.patch("sys.stdout", new_callable=io.StringIO):
        seed_demo.main(["--hosts", "400"])


def tearDownModule():
    _close()
    db.DB_PATH = _ORIG
    shutil.rmtree(_TMP, ignore_errors=True)


def _client():
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from easm import ui_certweb, ui_risks
    app = FastAPI()
    app.include_router(ui_certweb.router)
    app.include_router(ui_risks.router)
    return TestClient(app)


def _e(x):
    return tq.EMPTY if x is None or str(x).strip() == "" else str(x)


def _csv_rows(text):
    return list(csv.reader(io.StringIO(text.lstrip("\ufeff"))))


class _Endpoint:
    path = ""
    key = None

    @classmethod
    def setUpClass(cls):
        cls.c = _client()

    def get(self, **p):
        r = self.c.get(self.path, params=p)
        self.assertEqual(r.status_code, 200, r.text)
        return r.json()

    def walk(self, size=37, **p):
        out, page = [], 1
        while True:
            d = self.get(page=page, size=size, **p)
            out += [self.key(r) for r in d["rows"]]
            if page * size >= d["total"]:
                return out, d["total"]
            page += 1

    def check_values(self, col, row_values, extra=None, top=3):
        """Each listed value filters to exactly n rows, and every one of them carries the value."""
        extra = extra or {}
        v = self.get(values=col, **extra)
        self.assertEqual(v["column"], col)
        self.assertTrue(v["values"], col)
        for e in v["values"][:top]:
            d = self.get(size=500, **{f"f_{col}": e["value"]}, **extra)
            self.assertEqual(d["total"], e["n"], (col, e))
            for r in d["rows"]:
                self.assertIn(e["value"], row_values(r), (col, r))
        return v

    def check_paging(self, sort, **p):
        base = self.get(size=1, **p)["total"]
        for d in ("asc", "desc"):
            keys, total = self.walk(sort=sort, dir=d, **p)
            self.assertEqual(total, base, (sort, d))
            self.assertEqual(len(keys), total, (sort, d))
            self.assertEqual(len(set(keys)), total, (sort, d))

    def check_bad_names(self):
        self.assertEqual(self.c.get(self.path, params={"values": "no_such_col"}).status_code, 400)
        self.assertEqual(self.c.get(self.path, params={"values": "ip UNION SELECT 1"}).status_code, 400)
        base = self.get(size=5)["total"]
        self.assertEqual(self.get(size=5, f_no_such="x", q_nope="y", min_zz="1", sort="no_such")["total"], base)
        self.assertEqual(self.get(size=5, sort="x; DROP TABLE hosts", dir="sideways")["total"], base)
        self.assertGreater(db.one("SELECT COUNT(*) n FROM hosts")["n"], 0)


class MemTableTests(unittest.TestCase):
    def test_load_and_filter(self):
        frm = table_mem.load("t_unit", [{"a": "x", "n": 3, "tags": ["p", "q"]}, {"a": None, "n": "7", "tags": []},
                                        {"a": "y", "n": None, "tags": "p"}], {"a": "TEXT", "n": "INTEGER", "tags": "JSON"})
        cols = {"a": tq.Col("c.a"), "n": tq.Col("c.n"), "tags": tq.Col("c.tags", many=table_mem.json_many("tags"))}
        w = tq.apply(tq.Where(), cols, {"min_n": "4"})
        s, prm = w.sql()
        self.assertEqual(db.one(f"SELECT COUNT(*) n {frm} WHERE {s}", prm)["n"], 1)
        v = tq.values(cols, {"values": "tags"}, frm, tq.Where(), key="c.rowid")
        self.assertEqual({e["value"]: e["n"] for e in v["values"]}, {"p": 2, "q": 1, tq.EMPTY: 1})
        # a reload replaces the rows; bad names never reach SQL
        frm = table_mem.load("t_unit", [], {"a": "TEXT"})
        self.assertEqual(db.one(f"SELECT COUNT(*) n {frm}")["n"], 0)
        with self.assertRaises(ValueError):
            table_mem.load("x; DROP TABLE hosts", [], {"a": "TEXT"})
        with self.assertRaises(ValueError):
            table_mem.load("ok", [], {"a b": "TEXT"})


class CertificatesTableTests(_Endpoint, unittest.TestCase):
    path = "/api/easm/certificates"
    key = staticmethod(lambda r: r["key"])

    def test_values_filter_rows(self):
        self.assertGreater(self.get(size=1)["total"], 20)
        self.check_values("issuer", lambda r: [r["issuer"]])
        self.check_values("asn", lambda r: [_e(r["asn"])])
        self.check_values("proto", lambda r: r["protocols"] or [tq.EMPTY])
        self.check_values("ksize", lambda r: [_e(r["ksize"])])
        self.check_values("sig", lambda r: [_e(r["sig"])])
        self.check_values("severity", lambda r: [_e(r["severity"])])
        self.check_values("status", lambda r: ["Unknown" if r["days"] is None else "Not Reviewed"])

    def test_value_list_ignores_its_own_filters(self):
        all_issuers = {e["value"] for e in self.get(values="issuer")["values"]}
        one = sorted(all_issuers)[0]
        # the page's issuer link and the column filter: the issuer list still offers every issuer
        self.assertEqual({e["value"] for e in self.get(values="issuer", issuer=one)["values"]}, all_issuers)
        self.assertEqual({e["value"] for e in self.get(values="issuer", f_issuer=one)["values"]}, all_issuers)
        # ... but counts over the other filters
        exp = self.get(values="issuer", bucket="expired")
        self.assertEqual(sum(e["n"] for e in exp["values"]), self.get(size=1, bucket="expired")["total"])

    def test_ranges_dates_contains(self):
        rows = self.get(size=1000)["rows"]
        want = [r for r in rows if r["days"] is not None and -10 <= r["days"] <= 60]
        self.assertEqual(self.get(size=1, min_days=-10, max_days=60)["total"], len(want))
        day = min(r["first"] for r in rows if r["first"])[:10]
        self.assertEqual(self.get(size=1, to_first=day)["total"], sum(1 for r in rows if r["first"] and r["first"][:10] <= day))
        exp_days = sorted({(r["expires"] or "")[:10] for r in rows if r["expires"]})
        if exp_days:
            d0 = exp_days[len(exp_days) // 2]
            self.assertEqual(self.get(size=1, from_expires=d0)["total"],
                             sum(1 for r in rows if r["expires"] and r["expires"][:10] >= d0))
        ip = rows[0]["ip"]
        got = self.get(size=1000, q_ip=ip)["rows"]
        self.assertTrue(got and all(ip in f"{r['key']} {r['name']} {r['hostname']}" for r in got))

    def test_sort_paging_every_column(self):
        for s in ("ip", "cn", "issuer", "asn", "expires", "days", "ksize", "sig", "proto", "status", "severity", "first", "last"):
            if s != "proto":   # child-table column: no sort
                self.check_paging(s)
        days = [r["days"] for r in self.get(size=1000, sort="days", dir="asc")["rows"]]
        known = [d for d in days if d is not None]
        self.assertEqual(known, sorted(known))
        self.assertEqual(days[len(known):], [None] * (len(days) - len(known)))   # no expiry date: always last
        desc = [r["days"] for r in self.get(size=1000, sort="days", dir="desc")["rows"]]
        self.assertEqual([d for d in desc if d is not None], sorted(known, reverse=True))
        # the old sort names still work
        self.assertEqual(self.get(size=3, sort="name")["sort"], "ip")

    def test_summary_is_whole_scope_and_csv(self):
        d = self.get(size=1, f_issuer="Self-signed")
        self.assertEqual(d["summary"]["total"], self.get(size=1)["total"])
        r = self.c.get(self.path, params={"format": "csv", "f_severity": "High"})
        self.assertEqual(r.status_code, 200)
        rows = _csv_rows(r.text)
        self.assertEqual(rows[0][0], "Name")
        self.assertEqual(len(rows) - 1, self.get(size=1, f_severity="High")["total"])
        self.assertTrue(all(x[rows[0].index("Severity")] == "High" for x in rows[1:]))

    def test_bad_names(self):
        self.check_bad_names()


class WebExposureTableTests(_Endpoint, unittest.TestCase):
    path = "/api/easm/web/exposure"
    key = staticmethod(lambda r: f"{r['ip']}:{r['port']}")

    def test_values_filter_rows(self):
        self.assertEqual(self.get(size=1)["total"], db.one("SELECT COUNT(*) n FROM web")["n"])
        self.check_values("scheme", lambda r: [r["scheme"]])
        self.check_values("status", lambda r: [_e(r["status"])])
        self.check_values("server", lambda r: [_e((r["server"] or "").strip())])
        self.check_values("grade", lambda r: [_e((r["tls_grade"] or "").strip().upper())])
        self.check_values("tech", lambda r: [t.strip() for t in r["tech"]] or [tq.EMPTY])
        self.check_values("missing", lambda r: [h.strip().lower() for h in r["missing_headers"]] or [tq.EMPTY])
        self.check_values("panel", lambda r: ["yes" if r["panel"] else "no"])

    def test_page_filters_still_work_and_page_correctly(self):
        # panel / tech used to be filtered in Python after the SQL page; now every total is exact and pages add up
        for p in ({"panel": "1"}, {"tech": "nginx"}, {"status": "4xx"}, {"cleartext": "1"}, {"grade": "none"}):
            keys, total = self.walk(**p)
            self.assertEqual(len(keys), total, p)
            self.assertEqual(len(set(keys)), total, p)
        for r in self.get(size=500, panel="1")["rows"]:
            self.assertTrue(r["panel"])
        # the legacy status filter and the status column narrow together; the column's value list ignores the legacy one
        st = {e["value"] for e in self.get(values="status")["values"]}
        self.assertEqual({e["value"] for e in self.get(values="status", status="4xx")["values"]}, st)
        n4 = self.get(size=1, status="4xx")["total"]
        self.assertEqual(n4, db.one("SELECT COUNT(*) n FROM web WHERE status BETWEEN 400 AND 499")["n"])

    def test_sort_paging_and_ranges(self):
        for s in ("service", "scheme", "hostname", "status", "title", "panel", "server", "grade", "missing", "asn", "last_seen"):
            self.check_paging(s)
        n = db.one("SELECT COUNT(*) n FROM web WHERE status BETWEEN 300 AND 404")["n"]
        self.assertEqual(self.get(size=1, min_status=300, max_status=404)["total"], n)
        day = db.one("SELECT substr(MIN(last_seen),1,10) d FROM web")["d"]
        n = db.one("SELECT COUNT(*) n FROM web WHERE last_seen < date(?, '+1 day')", (day,))["n"]
        self.assertEqual(self.get(size=1, to_last_seen=day)["total"], n)
        n = db.one("SELECT COUNT(*) n FROM web WHERE title LIKE '%admin%'")["n"]
        self.assertEqual(self.get(size=1, q_title="admin")["total"], n)

    def test_csv(self):
        r = self.c.get(self.path, params={"format": "csv", "f_scheme": "https"})
        self.assertEqual(r.status_code, 200)
        rows = _csv_rows(r.text)
        self.assertEqual(rows[0][0], "Service")
        self.assertEqual(len(rows) - 1, self.get(size=1, f_scheme="https")["total"])

    def test_bad_names(self):
        self.check_bad_names()
        self.assertEqual(self.c.get(self.path, params={"values": "tech", "f_tech": "x' OR '1'='1"}).status_code, 200)


class RisksTableTests(_Endpoint, unittest.TestCase):
    path = "/api/easm/risks"
    key = staticmethod(lambda r: r["key"])

    def test_values_filter_rows(self):
        self.assertGreater(self.get(size=1, status="all")["total"], 5)
        self.check_values("severity", lambda r: [r["severity"]], extra={"status": "all"})
        self.check_values("category", lambda r: [r["category"]], extra={"status": "all"})
        self.check_values("kind", lambda r: [r["kind"]], extra={"status": "all"})
        self.check_values("kev", lambda r: ["yes" if r["kev"] else "no"], extra={"status": "all"})
        self.check_values("port", lambda r: [str(p) for p in r["ports"]] or [tq.EMPTY], extra={"status": "all"})

    def test_pills_and_columns_share_counts(self):
        sev = {e["value"]: e["n"] for e in self.get(values="severity", status="all")["values"]}
        # the severity pill (severity=) and the column filter do not narrow the severity list itself
        self.assertEqual({e["value"]: e["n"] for e in self.get(values="severity", status="all", severity="high")["values"]}, sev)
        self.assertEqual({e["value"]: e["n"] for e in self.get(values="severity", status="all", f_severity="high")["values"]}, sev)
        # the summary's severity counts ignore the severity filter but follow every other one
        d = self.get(status="all", severity="critical", min_affected=2)
        base = self.get(status="all", min_affected=2)
        self.assertEqual({k: v["risks"] for k, v in d["summary"]["severity"].items()},
                         {k: v["risks"] for k, v in base["summary"]["severity"].items()})
        self.assertEqual(d["total"], base["summary"]["severity"]["critical"]["risks"])
        self.assertTrue(all(r["affected"] >= 2 for r in base["rows"]))

    def test_ranges_and_sort(self):
        rows = self.get(status="all")["rows"]
        self.assertEqual(self.get(size=1, status="all", min_affected=3, max_affected=50)["total"],
                         sum(1 for r in rows if 3 <= r["affected"] <= 50))
        with_epss = [r for r in rows if r["epss"] is not None]
        if with_epss:
            self.assertEqual(self.get(size=1, status="all", min_epss=50)["total"], sum(1 for r in with_epss if r["epss"] * 100 >= 50))
        self.assertEqual(self.get(size=1, status="all", q_name="exposed")["total"],
                         sum(1 for r in rows if "exposed" in f"{r['name']} {r['vuln_id']} {r['ports']}".lower()))
        for s in ("severity", "name", "category", "affected", "open", "epss", "sla", "last_seen", "vuln_id", "kind"):
            self.check_paging(s, status="all")
        aff = [r["affected"] for r in self.get(status="all", sort="affected", dir="asc")["rows"]]
        self.assertEqual(aff, sorted(aff))

    def test_csv_and_bad_names(self):
        r = self.c.get(self.path, params={"format": "csv", "status": "all", "f_category": "service"})
        rows = _csv_rows(r.text)
        self.assertEqual(len(rows) - 1, self.get(size=1, status="all", f_category="service")["total"])
        self.check_bad_names()


class RiskAssetsTableTests(_Endpoint, unittest.TestCase):
    key = staticmethod(lambda r: f"{r.get('asset')}:{r.get('port')}:{r.get('id')}")

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        risks = cls.c.get("/api/easm/risks", params={"status": "all"}).json()["rows"]
        cls.finding = max((r for r in risks if r["kind"] == "finding"), key=lambda r: r["affected"])["key"]
        svc = [r for r in risks if r["key"].startswith("svc:")]
        cls.service = max(svc, key=lambda r: r["affected"])["key"] if svc else None
        cls.path = f"/api/easm/risks/{cls.finding}/assets"

    def test_values_filter_rows(self):
        self.check_values("target", lambda r: [_e(r["target"])], extra={"status": "all"})
        self.check_values("status", lambda r: [r["status"]], extra={"status": "all"})
        self.check_values("port", lambda r: [_e(r["port"])], extra={"status": "all"})

    def test_ids_follow_every_filter(self):
        port = self.get(values="port", status="all")["values"][0]["value"]
        ids = self.get(status="all", f_port=port, ids=1)["ids"]
        rows = self.get(status="all", f_port=port, size=500)["rows"]
        self.assertEqual(sorted(ids), sorted(r["id"] for r in rows))
        self.assertTrue(all(str(r["port"]) == port for r in rows))

    def test_paging_sort_csv(self):
        for s in ("asset", "port", "target", "status", "first_seen", "detail"):
            self.check_paging(s, status="all")
        r = self.c.get(self.path, params={"format": "csv", "status": "all", "q_asset": "198."})
        self.assertEqual(len(_csv_rows(r.text)) - 1, self.get(size=1, status="all", q_asset="198.")["total"])
        if self.service:
            p = f"/api/easm/risks/{self.service}/assets"
            v = self.c.get(p, params={"values": "port"}).json()
            e = v["values"][0]
            d = self.c.get(p, params={"f_port": e["value"], "size": 500}).json()
            self.assertEqual(d["total"], e["n"])
            self.assertEqual(d["key"], self.service)

    def test_bad_names(self):
        self.assertEqual(self.c.get(self.path, params={"values": "nope"}).status_code, 400)
        self.assertEqual(self.c.get("/api/easm/risks/f:NO-SUCH/assets").status_code, 404)
        base = self.get(size=1, status="all")["total"]
        self.assertEqual(self.get(size=1, status="all", sort="1; DROP TABLE vulns", f_zz="1")["total"], base)

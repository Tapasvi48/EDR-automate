"""Console table parameters (easm/table_query.py) and the explore endpoints that answer them for the migrated tables
(Assets / IP Addresses -> /explore/hosts, Network Services -> /explore/services, Vulnerabilities -> /explore/findings).

Checks: a value from values=<col> filters to rows that all carry it and to exactly the count it showed; totals equal a
direct SQL count; sort + paging neither drop nor repeat rows; contains / range / date / __empty__ filters; unknown
columns and sort names are rejected (values=) or ignored (filters, sort) and nothing reaches SQL unbound.
    python -m pytest -q easm/tests/test_table_query.py
"""
import io
import os
import shutil
import tempfile
import unittest
from unittest import mock

from easm import db
from easm import table_query as tq

_TMP = _ORIG = None


def _close():
    c = getattr(db._local, "conn", None)
    if c is not None:
        c.close()
        db._local.conn = None


def setUpModule():
    global _TMP, _ORIG
    _TMP = tempfile.mkdtemp(prefix="easm-tq-test-")
    _ORIG = db.DB_PATH
    _close()
    db.DB_PATH = os.path.join(_TMP, "easm.db")
    from easm.scripts import seed_demo
    with mock.patch("sys.stdout", new_callable=io.StringIO):
        seed_demo.main(["--hosts", "600"])
    c = db.get_conn()
    # a small stand-alone table for the helper's own tests
    c.execute("CREATE TABLE tq_items (id INTEGER PRIMARY KEY, name TEXT, kind TEXT, score REAL, seen TEXT)")
    c.execute("CREATE TABLE tq_tags (item_id INTEGER, tag TEXT)")
    kinds = ["alpha", "beta", "gamma", None, ""]
    for i in range(1, 121):
        c.execute("INSERT INTO tq_items VALUES (?,?,?,?,?)",
                  (i, f"item-{i:03d}{' 50%_off' if i % 17 == 0 else ''}", kinds[i % 5], i % 13, f"2026-0{1 + i % 9}-{10 + i % 18:02d}T08:00:00Z"))
        for t in (["red", "blue"] if i % 3 == 0 else ["red"] if i % 3 == 1 else []):
            c.execute("INSERT INTO tq_tags VALUES (?,?)", (i, t))
    # edge rows for the endpoints: tags on a host, an 'unknown' severity, an empty hostname
    ip0 = c.execute("SELECT ip FROM hosts ORDER BY ip_num LIMIT 1").fetchone()[0]
    c.execute("UPDATE hosts SET tags='crown-jewel, dmz' WHERE ip=?", (ip0,))
    c.execute("UPDATE vulns SET severity='unknown' WHERE id=(SELECT MIN(id) FROM vulns WHERE severity='info')")
    c.commit()


def tearDownModule():
    _close()
    db.DB_PATH = _ORIG
    shutil.rmtree(_TMP, ignore_errors=True)


ITEM_COLS = {
    "id": tq.Col("i.id"),
    "name": tq.Col("i.name", search=True),
    "kind": tq.Col("i.kind", search=True),
    "score": tq.Col("i.score"),
    "seen": tq.Col("i.seen"),
    "tag": tq.Col("i.id", sortable=False, many={"exists": "EXISTS (SELECT 1 FROM tq_tags x WHERE x.item_id=i.id AND {cond})",
                                                 "expr": "x.tag", "join": "JOIN tq_tags x ON x.item_id=i.id"}),
}
FRM = "FROM tq_items i"


def _items(p):
    w = tq.Where()
    tq.apply(w, ITEM_COLS, p)
    tq.apply_search(w, ITEM_COLS, p.get("q"))
    return tq.run(ITEM_COLS, p, FRM, w, "i.*", "i.id ASC", key="i.id")


class HelperTests(unittest.TestCase):
    def ids(self, sql, prm=()):
        return {r["id"] for r in db.rows(sql, prm)}

    def all_ids(self, p):
        out, page = [], 1
        while True:
            d = _items({**p, "page": page, "size": 7})
            out += [r["id"] for r in d["rows"]]
            if page * 7 >= d["total"]:
                return out, d["total"]
            page += 1

    def test_values_then_filter(self):
        v = _items({"values": "kind"})
        self.assertEqual(v["column"], "kind")
        got = {e["value"]: e["n"] for e in v["values"]}
        self.assertEqual(got["alpha"], 24)
        self.assertEqual(got[tq.EMPTY], 48)                       # NULL and '' are one "(empty)" value
        self.assertEqual(sum(got.values()), 120)
        for val, n in got.items():
            d = _items({"f_kind": val, "size": 500})
            self.assertEqual(d["total"], n, val)
            want = self.ids("SELECT id FROM tq_items WHERE kind IS NULL OR kind=''") if val == tq.EMPTY else self.ids("SELECT id FROM tq_items WHERE kind=?", (val,))
            self.assertEqual({r["id"] for r in d["rows"]}, want)
        self.assertEqual(_items({"f_kind": "alpha|beta"})["total"], 48)

    def test_values_count_over_other_filters_not_own(self):
        v = _items({"values": "kind", "f_kind": "alpha", "min_score": "6"})
        got = {e["value"]: e["n"] for e in v["values"]}
        self.assertIn("beta", got)                                # its own filter does not narrow its own list
        n = db.one("SELECT COUNT(*) n FROM tq_items WHERE kind='beta' AND score>=6")["n"]
        self.assertEqual(got["beta"], n)
        # search + limit + truncation
        v = _items({"values": "name", "vsearch": "item-00", "vlimit": "3"})
        self.assertEqual(len(v["values"]), 3)
        self.assertTrue(v["truncated"])
        self.assertEqual(v["total_values"], 9)

    def test_child_table_values(self):
        v = _items({"values": "tag"})
        got = {e["value"]: e["n"] for e in v["values"]}
        self.assertEqual(got, {"red": 80, "blue": 40, tq.EMPTY: 40})
        self.assertEqual(_items({"f_tag": "blue"})["total"], 40)
        self.assertEqual(_items({"f_tag": tq.EMPTY})["total"], 40)
        self.assertEqual(_items({"f_tag": "blue|__empty__"})["total"], 80)

    def test_contains_range_dates(self):
        d = _items({"q_name": "50%_", "size": 500})              # LIKE wildcards are literal
        self.assertEqual({r["id"] for r in d["rows"]}, {17, 34, 51, 68, 85, 102, 119})
        self.assertEqual(_items({"q_name": "ITEM-00"})["total"], 9)   # case-insensitive
        n = db.one("SELECT COUNT(*) n FROM tq_items WHERE score BETWEEN 3 AND 5")["n"]
        self.assertEqual(_items({"min_score": "3", "max_score": "5"})["total"], n)
        n = db.one("SELECT COUNT(*) n FROM tq_items WHERE seen>='2026-03-12' AND seen<'2026-05-16'")["n"]
        self.assertEqual(_items({"from_seen": "2026-03-12", "to_seen": "2026-05-15"})["total"], n)   # both days inclusive
        # junk numbers / dates are ignored, not errors
        self.assertEqual(_items({"min_score": "abc", "from_seen": "2026-13-45", "max_score": "nan"})["total"], 120)

    def test_sort_and_paging_cover_every_row_once(self):
        for sort in ("kind", "score", "seen", "name"):
            for d in ("asc", "desc"):
                ids, total = self.all_ids({"sort": sort, "dir": d})
                self.assertEqual(total, 120)
                self.assertEqual(len(ids), 120, (sort, d))
                self.assertEqual(len(set(ids)), 120, (sort, d))    # ties broken: no row repeated or dropped
        rows = _items({"sort": "score", "dir": "desc", "size": 500})["rows"]
        self.assertEqual([r["score"] for r in rows], sorted([r["score"] for r in rows], reverse=True))

    def test_global_search(self):
        n = db.one("SELECT COUNT(*) n FROM tq_items WHERE kind='gamma' AND name LIKE '%1%'")["n"]
        self.assertEqual(_items({"q": "gamma 1"})["total"], n)

    def test_unknown_names_are_safe(self):
        with self.assertRaises(tq.BadColumn):
            _items({"values": "secret"})
        with self.assertRaises(tq.BadColumn):
            _items({"values": "name) FROM sqlite_master --"})
        self.assertEqual(_items({"f_nope": "x", "q_nope": "x", "min_nope": "1"})["total"], 120)
        self.assertEqual(_items({"sort": "id; DROP TABLE tq_items", "size": 3})["total"], 120)   # falls back to the default order
        self.assertIsNone(tq.order_by(ITEM_COLS, {"sort": "tag"}))          # not sortable
        with self.assertRaises(tq.BadColumn):
            tq.order_by(ITEM_COLS, {"sort": "zzz"}, strict=True)
        self.assertEqual(_items({"f_name": "x' OR '1'='1"})["total"], 0)
        self.assertEqual(db.one("SELECT COUNT(*) n FROM tq_items")["n"], 120)
        self.assertEqual(_items({"size": "100000"})["size"], tq.PAGE_MAX)
        self.assertEqual(_items({"page": "-4", "size": "x"})["page"], 1)


def _e(x):
    return tq.EMPTY if x is None or str(x).strip() == "" else str(x)


def _client():
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from easm import ui_explorer
    app = FastAPI()
    app.include_router(ui_explorer.router)
    return TestClient(app)


class _Endpoint:
    path = ""
    key = None          # row identity
    base_sql = ""       # FROM ... WHERE <the endpoint's default rows>

    @classmethod
    def setUpClass(cls):
        cls.c = _client()

    def get(self, **p):
        r = self.c.get(self.path, params={"facets": "0", **p})
        self.assertEqual(r.status_code, 200, r.text)
        return r.json()

    def keys(self, rows):
        return [self.key(r) for r in rows]

    def walk(self, size=97, **p):
        out, page = [], 1
        while True:
            d = self.get(page=page, size=size, **p)
            out += self.keys(d["rows"])
            if page * size >= d["total"]:
                return out, d["total"]
            page += 1

    def check_values(self, col, row_value, extra=None, top=3):
        """Every value values=<col> lists filters to exactly n rows, each of which carries that value."""
        extra = extra or {}
        v = self.get(values=col, **extra)
        self.assertEqual(v["column"], col)
        self.assertTrue(v["values"], col)
        for e in v["values"][:top]:
            d = self.get(size=500, **{f"f_{col}": e["value"]}, **extra)
            self.assertEqual(d["total"], e["n"], (col, e))
            for r in d["rows"]:
                self.assertEqual(row_value(r), e["value"], (col, r))
        return v

    def check_paging(self, sort):
        total_direct = db.one(f"SELECT COUNT(*) n {self.base_sql}")["n"]
        for d in ("asc", "desc"):
            keys, total = self.walk(sort=sort, dir=d)
            self.assertEqual(total, total_direct)
            self.assertEqual(len(keys), total, (sort, d))
            self.assertEqual(len(set(keys)), total, (sort, d))

    def test_bad_names(self):
        r = self.c.get(self.path, params={"values": "no_such_col"})
        self.assertEqual(r.status_code, 400)
        r = self.c.get(self.path, params={"values": "ip UNION SELECT 1"})
        self.assertEqual(r.status_code, 400)
        base = self.get(size=5)["total"]
        self.assertEqual(self.get(size=5, f_no_such="x", q_nope="y", min_zz="1", sort="no_such")["total"], base)
        self.assertEqual(self.get(size=5, sort="ip; DROP TABLE hosts", dir="sideways")["total"], base)
        self.assertEqual(self.get(size=5, q_ip="' OR 1=1 --")["total"], 0)
        self.assertEqual(db.one("SELECT COUNT(*) n FROM hosts")["n"] > 0, True)


class HostsEndpointTests(_Endpoint, unittest.TestCase):
    path = "/api/easm/explore/hosts"
    key = staticmethod(lambda r: r["ip"])
    base_sql = "FROM hosts WHERE up=1"

    def test_values_filter_rows(self):
        self.check_values("asn", lambda r: _e(r["asn"]))
        self.check_values("netname", lambda r: _e(r["netname"]))
        self.check_values("os", lambda r: _e(r["os_guess"]), top=8)
        self.check_values("ipver", lambda r: "IPv6" if ":" in r["ip"] else "IPv4")
        self.check_values("attribution", lambda r: (r["attribution"] or "unverified").lower())
        # a value list counts over the other filters
        asn = self.get(values="asn")["values"][0]["value"]
        self.check_values("netname", lambda r: _e(r["netname"]), extra={"f_asn": asn})

    def test_ports_column_is_per_open_port(self):
        v = self.get(values="ports")
        port, n = v["values"][0]["value"], v["values"][0]["n"]
        want = {r["ip"] for r in db.rows("SELECT DISTINCT h.ip FROM hosts h JOIN ports p ON p.ip=h.ip AND p.state='open' WHERE h.up=1 AND p.port=?", (int(port),))}
        d = self.get(size=500, f_ports=port)
        self.assertEqual(d["total"], n)
        self.assertEqual(set(self.keys(d["rows"])), want)
        # the older port= facet and the column filter are the same thing
        self.assertEqual(self.get(size=1, port=port)["total"], n)

    def test_tags_and_empty(self):
        v = {e["value"]: e["n"] for e in self.get(values="tags")["values"]}
        self.assertEqual(v.get("dmz"), 1)
        self.assertEqual(v.get("crown-jewel"), 1)
        total = self.get(size=1)["total"]
        self.assertEqual(v.get(tq.EMPTY), total - 1)
        self.assertEqual(self.get(size=1, f_tags="dmz")["total"], 1)
        self.assertEqual(self.get(size=1, f_tags=tq.EMPTY)["total"], total - 1)
        empty_host = db.one("SELECT COUNT(*) n FROM hosts WHERE up=1 AND (hostname IS NULL OR TRIM(hostname)='')")["n"]
        self.assertEqual(self.get(size=1, f_hostname=tq.EMPTY)["total"], empty_host)

    def test_total_matches_sql_and_ranges(self):
        n = db.one("SELECT COUNT(*) n FROM hosts WHERE up=1 AND risk BETWEEN 40 AND 80")["n"]
        self.assertEqual(self.get(min_risk=40, max_risk=80)["total"], n)
        day = db.one("SELECT substr(MIN(last_seen),1,10) d FROM hosts WHERE up=1")["d"]
        n = db.one("SELECT COUNT(*) n FROM hosts WHERE up=1 AND last_seen < date(?, '+1 day')", (day,))["n"]
        self.assertEqual(self.get(to_last_seen=day)["total"], n)
        n = db.one("SELECT COUNT(*) n FROM hosts WHERE up=1 AND (ip LIKE '%18.3.%' OR hostname LIKE '%18.3.%')")["n"]
        self.assertEqual(self.get(q_ip="18.3.")["total"], n)
        pub = {e["value"]: e["n"] for e in self.get(values="public")["values"]}
        self.assertEqual(pub, {"False": self.get(size=1)["total"]})   # the demo surface is 198.18.0.0/15 (benchmark, not public)

    def test_sort_paging(self):
        for s in ("asn", "ipver", "risk", "findings", "ports", "last_seen", "cloud"):
            self.check_paging(s)
        rows = self.get(size=200, sort="risk", dir="desc")["rows"]
        self.assertEqual([r["risk"] for r in rows], sorted([r["risk"] for r in rows], reverse=True))


class ServicesEndpointTests(_Endpoint, unittest.TestCase):
    path = "/api/easm/explore/services"
    key = staticmethod(lambda r: f"{r['ip']}:{r['port']}/{r['proto'] or 'tcp'}")
    base_sql = "FROM ports WHERE state='open'"

    def test_values_filter_rows(self):
        self.check_values("port", lambda r: str(r["port"]))
        self.check_values("service", lambda r: (r["service"] or "unknown").lower())
        self.check_values("proto", lambda r: (r["proto"] or "tcp").lower())
        self.check_values("product", lambda r: " ".join(x for x in (r["product"] or "", r["version"] or "") if x).strip() or tq.EMPTY)
        port = self.get(values="port")["values"][0]["value"]
        self.check_values("service", lambda r: (r["service"] or "unknown").lower(), extra={"f_port": port})

    def test_totals(self):
        port = self.get(values="port")["values"][0]["value"]
        n = db.one("SELECT COUNT(*) n FROM ports WHERE state='open' AND port=?", (int(port),))["n"]
        self.assertEqual(self.get(f_port=port)["total"], n)
        self.assertEqual(self.get(port=port)["total"], n)                 # the older param still works
        n = db.one("SELECT COUNT(*) n FROM ports WHERE state='open' AND risk>=50")["n"]
        self.assertEqual(self.get(min_risk=50)["total"], n)

    def test_sort_paging(self):
        for s in ("port", "service", "hostname", "first_seen", "proto", "risk"):
            self.check_paging(s)


class FindingsEndpointTests(_Endpoint, unittest.TestCase):
    path = "/api/easm/explore/findings"
    key = staticmethod(lambda r: r["id"])
    base_sql = ""

    def setUp(self):
        from easm import vulnview
        self.base_sql = (f"FROM vulns v WHERE v.vuln_id NOT LIKE 'telco-exposure-%' AND v.status='open' "
                         f"AND {vulnview.evidence_sql('active', 'v')}")

    def test_values_filter_rows(self):
        self.check_values("category", lambda r: r["category"] or tq.EMPTY)
        self.check_values("exploit", lambda r: "kev" if r["kev"] == 1 else "likely" if (r["epss"] or 0) >= 0.5 else "no")
        sev = self.check_values("severity", lambda r: "info" if r["severity"] in ("info", "unknown", None, "") else r["severity"], top=5)
        self.assertEqual({e["value"] for e in sev["values"]} - {"critical", "high", "medium", "low", "info"}, set())

    def test_status_values_ignore_the_default_status(self):
        v = {e["value"]: e["n"] for e in self.get(values="status")["values"]}
        self.assertTrue({"open", "fixed"} <= set(v), v)
        for st, n in v.items():
            self.assertEqual(self.get(status=st)["total"], n, st)
        self.assertEqual(self.get(status="open|fixed")["total"], v["open"] + v["fixed"])

    def test_info_includes_unknown(self):
        from easm import vulnview
        n = db.one(f"SELECT COUNT(*) n {self.base_sql} AND v.severity IN ('info','unknown')")["n"]
        self.assertGreater(n, 0)
        self.assertEqual(self.get(severity="info")["total"], n)

    def test_total_and_text_filters(self):
        n = db.one(f"SELECT COUNT(*) n {self.base_sql}")["n"]
        self.assertEqual(self.get()["total"], n)
        n = db.one(f"SELECT COUNT(*) n {self.base_sql} AND v.vuln_id LIKE '%CVE-2023%'")["n"]
        self.assertEqual(self.get(q_vuln_id="cve-2023")["total"], n)
        day = db.one(f"SELECT substr(MAX(v.first_seen),1,10) d {self.base_sql}")["d"]
        n = db.one(f"SELECT COUNT(*) n {self.base_sql} AND v.first_seen >= ?", (day,))["n"]
        self.assertEqual(self.get(from_first_seen=day)["total"], n)

    def test_sort_paging(self):
        for s in ("severity", "exploit", "cve", "category", "last_seen", "status", "name"):
            self.check_paging(s)


if __name__ == "__main__":
    unittest.main()

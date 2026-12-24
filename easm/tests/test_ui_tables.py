"""Inventory table tests (easm/ui_tables.py and the coverage-gap additions to easm/ui_explorer.py): the unified asset
list behind the Assets page's type tabs, per-host sources, the "Coverage gap by source" filter (seen by / NOT seen by
the selected engines), the source facet, new-within-a-week marks, auth and the time budget on a 1,500-host surface.
    python -m pytest -q easm/tests/test_ui_tables.py
"""
import io
import os
import shutil
import tempfile
import time
import unittest
from datetime import timedelta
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
    _TMP = tempfile.mkdtemp(prefix="easm-tables-test-")
    _ORIG = db.DB_PATH
    _close()
    db.DB_PATH = os.path.join(_TMP, "easm.db")
    from easm.scripts import seed_demo
    with mock.patch("sys.stdout", new_callable=io.StringIO):
        seed_demo.main(["--hosts", "1500"])


def tearDownModule():
    _MODE_PATCH.stop()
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


def _host_tokens(ip):
    out = set()
    for t, extra in (("ports", " AND state<>'closed'"), ("web", ""), ("vulns", "")):
        for r in db.rows(f"SELECT source FROM {t} WHERE ip=?{extra}", [ip]):
            out |= {x.replace("-udp", "").replace("-tcp", "") for x in evidence.tokens(r["source"])}
    return out


class InventoryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.c = _client()

    def get(self, **p):
        r = self.c.get("/api/easm/explore/inventory", params=p)
        self.assertEqual(r.status_code, 200, r.text)
        return r.json()

    def test_tab_counts_match_each_type(self):
        d = self.get(size=1)
        t = d["tabs"]
        self.assertEqual(t["host"], db.one("SELECT COUNT(*) n FROM hosts WHERE up=1")["n"])
        self.assertEqual(t["web"], db.one("SELECT COUNT(*) n FROM web")["n"])
        self.assertEqual(t["all"], t["host"] + t["web"] + t["domain"] + t["cert"])
        self.assertEqual(d["total"], t["all"])
        # the Certificates tab counts what the Certificates page lists
        self.assertEqual(t["cert"], self.c.get("/api/easm/certificates", params={"size": 1}).json()["total"])
        # every name once: sub-domains, live host names and domain seeds merged by name
        names = {r["host"].strip().lower() for r in db.rows("SELECT host FROM subdomains WHERE COALESCE(host,'')<>''")}
        names |= {r["hostname"].strip().lower() for r in db.rows("SELECT hostname FROM hosts WHERE up=1 AND COALESCE(hostname,'')<>''")
                  if any(ch.isalpha() for ch in r["hostname"]) and "." in r["hostname"]}
        names |= {r["value"].strip().lower() for r in db.rows("SELECT value FROM targets WHERE kind IN ('domain','host') AND COALESCE(value,'')<>''")}
        self.assertEqual(t["domain"], len(names))
        for k in ("host", "web", "domain", "cert"):
            dd = self.get(type=k, size=5)
            self.assertEqual(dd["total"], t[k])
            self.assertTrue(all(r["kind"] == k for r in dd["rows"]))
            self.assertEqual(dd["tabs"], t)                 # tabs count every type whichever tab is open

    def test_paging_reaches_every_asset_once(self):
        total = self.get(type="cert", size=1)["total"]
        seen = []
        page = 1
        while True:
            rows = self.get(type="cert", size=200, page=page, sort="name", dir="asc")["rows"]
            if not rows:
                break
            seen += [r["id"] for r in rows]
            page += 1
        self.assertEqual(len(seen), total)
        self.assertEqual(len(set(seen)), total)

    def test_rows_carry_sources_findings_and_new_mark(self):
        rows = self.get(type="host", size=50, sort="risk")["rows"]
        week = db.iso(db.now() - timedelta(days=7))
        for r in rows[:10]:
            self.assertEqual(set(r["sources"]), _host_tokens(r["ip"]), r["ip"])
            n = db.one(f"SELECT COUNT(*) n FROM vulns v WHERE v.ip=? AND v.status='open' AND v.vuln_id NOT LIKE 'telco-exposure-%'", [r["ip"]])["n"]
            self.assertEqual(r["findings"], n)
            self.assertEqual(r["is_new"], (r["first_seen"] or "") >= week)
        web = self.get(type="web", size=5)["rows"][0]
        src = db.one("SELECT source FROM web WHERE ip=? AND port=?", [web["ip"], web["port"]])["source"]
        self.assertEqual(web["sources"], [t for t in evidence.tokens(src)])

    def test_new7_search_and_sort(self):
        all_ = self.get(size=1)["tabs"]
        d = self.get(new7=1, size=200)
        week = db.iso(db.now() - timedelta(days=7))
        self.assertTrue(all((r["first_seen"] or "") >= week for r in d["rows"]))
        self.assertEqual(d["tabs"]["all"], self.get(size=1)["tabs_new"]["all"])
        self.assertLessEqual(d["total"], all_["all"])
        self.assertEqual(d["total_all"], all_["all"])
        ip = db.one("SELECT ip FROM hosts WHERE up=1 ORDER BY ip_num LIMIT 1")["ip"]
        hits = self.get(q=ip, size=100)["rows"]
        self.assertTrue(hits and all(ip in (r["name"] + r["sub"] + (r["ip"] or "")) for r in hits))
        rs = [r["last_seen"] or "" for r in self.get(sort="last_seen", dir="desc", size=100)["rows"]]
        self.assertEqual(rs, sorted(rs, reverse=True))
        self.assertEqual(self.get(page="x", size="y", type="junk")["type"], "all")

    def test_coverage_gap_by_source(self):
        seen = self.get(source="internetdb", size=500)
        gap = self.get(source="internetdb", source_mode="not", size=1)
        full = self.get(size=1)
        for k in ("host", "web", "domain", "cert"):
            self.assertEqual(seen["tabs"][k] + gap["tabs"][k], full["tabs"][k], k)   # seen + not seen = everything
        hosts_seen = {r["ip"] for r in db.rows("""SELECT ip FROM ports WHERE state<>'closed' AND source LIKE '%internetdb%'
                                                 UNION SELECT ip FROM web WHERE source LIKE '%internetdb%'
                                                 UNION SELECT ip FROM vulns WHERE source LIKE '%internetdb%'""")} & \
                     {r["ip"] for r in db.rows("SELECT ip FROM hosts WHERE up=1")}
        self.assertEqual(seen["tabs"]["host"], len(hosts_seen))
        for r in seen["rows"]:
            self.assertIn("internetdb", r["sources"])
        for r in self.get(source="internetdb", source_mode="not", type="host", size=200)["rows"]:
            self.assertNotIn("internetdb", r["sources"])
        # several engines: NOT seen by any of them
        two = self.get(source="internetdb|zap", source_mode="not", type="host", size=500)
        for r in two["rows"]:
            self.assertFalse({"internetdb", "zap"} & set(r["sources"]))
        # a malformed engine name is ignored, never put into SQL
        self.assertEqual(self.get(source="x' OR 1=1 --", size=1)["total"], full["total"])

    def test_source_facet(self):
        d = self.get(type="host", size=1, facets="source")
        fac = {e["value"]: e["n"] for e in d["facets"]["source"]}
        self.assertIn("nmap", fac)
        self.assertNotIn("nmap-udp", fac)                    # the transport suffix is not an engine
        self.assertEqual(fac.get("internetdb"), self.get(type="host", source="internetdb", size=1)["total"])
        # the facet ignores its own filter: the full list stays visible while a gap is selected
        g = self.get(type="host", size=1, facets="source", source="internetdb", source_mode="not")
        self.assertEqual({e["value"] for e in g["facets"]["source"]}, set(fac))


class HostSourceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.c = _client()

    def get(self, **p):
        r = self.c.get("/api/easm/explore/hosts", params=p)
        self.assertEqual(r.status_code, 200, r.text)
        return r.json()

    def test_rows_have_sources_and_is_new(self):
        for r in self.get(size=25, facets=0)["rows"]:
            self.assertEqual(set(r["sources"]), _host_tokens(r["ip"]))
            self.assertIn("is_new", r)

    def test_gap_and_facet(self):
        n = self.get(size=1, facets=0)["total"]
        seen = self.get(source="internetdb", size=1, facets=0)["total"]
        gap = self.get(source="internetdb", source_mode="not", size=500, facets=0)
        self.assertEqual(seen + gap["total"], n)
        self.assertTrue(all("internetdb" not in r["sources"] for r in gap["rows"]))
        fac = {e["value"]: e["n"] for e in self.get(size=1, facets="source")["facets"]["source"]}
        self.assertEqual(fac["internetdb"], seen)
        # combines with the other filters
        both = self.get(source="internetdb", source_mode="not", asn="AS64500", size=1, facets=0)["total"]
        self.assertLessEqual(both, gap["total"])
        self.assertEqual(self.get(new7=1, size=1, facets=0)["total"],
                         db.one("SELECT COUNT(*) n FROM hosts WHERE up=1 AND first_seen>=?", [db.iso(db.now() - timedelta(days=7))])["n"])

    def test_services_source_filter_and_facet(self):
        r = self.c.get("/api/easm/explore/services", params={"size": 1, "facets": "source"}).json()
        fac = {e["value"]: e["n"] for e in r["facets"]["source"]}
        gap = self.c.get("/api/easm/explore/services", params={"size": 1, "facets": "0", "source": "internetdb", "source_mode": "not"}).json()["total"]
        self.assertEqual(fac["internetdb"] + gap, r["total"])

    def test_csv_has_sources(self):
        r = self.c.get("/api/easm/explore/hosts", params={"format": "csv", "source": "internetdb"})
        self.assertEqual(r.status_code, 200)
        head = r.text.lstrip("\ufeff").splitlines()[0]
        self.assertIn("Sources", head)
        self.assertTrue(all("internetdb" in line for line in r.text.splitlines()[1:6]))


class AuthAndSpeedTests(unittest.TestCase):
    def test_needs_sign_in(self):
        from fastapi.testclient import TestClient
        from easm import server
        with mock.patch.dict(os.environ, {"EASM_API_TOKEN": ""}):
            c = TestClient(server.app)
            self.assertEqual(c.get("/api/easm/explore/inventory").status_code, 401)

    def test_fast_on_1500_hosts(self):
        c = _client()
        for path in ("/api/easm/explore/inventory?size=25", "/api/easm/explore/inventory?type=cert&size=25&facets=source",
                     "/api/easm/explore/inventory?source=nmap&source_mode=not&size=25&q=edge",
                     "/api/easm/explore/hosts?size=25&facets=source", "/api/easm/explore/hosts?size=25&source=internetdb&source_mode=not"):
            c.get(path)   # warm
            t0 = time.perf_counter()
            r = c.get(path)
            ms = (time.perf_counter() - t0) * 1000
            self.assertEqual(r.status_code, 200, path)
            self.assertLess(ms, 900, f"{path} took {ms:.0f} ms")


if __name__ == "__main__":
    unittest.main()

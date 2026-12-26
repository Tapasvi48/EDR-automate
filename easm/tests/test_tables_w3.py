"""Console-table parameters (easm/table_query.py) on the lists migrated to static/etable.js in round 10 / w3:
Recon intelligence (GET /recon/events), Audit log (GET /audit), Attribution review (GET /attribution/candidates) and
the run page's per-host table (GET /scan/{sid}/timeline).

Each: a value from values=<col> filters to exactly the rows it counted, each carrying it; sort + paging cover every
row once; the endpoint's older parameters keep working (and a value list ignores its own legacy filter); unknown
columns are refused (values=) or ignored (filters, sort) and user text never reaches SQL unbound.
    python -m pytest -q easm/tests/test_tables_w3.py
"""
import json
import os
import shutil
import tempfile
import unittest
from datetime import timedelta
from unittest import mock

from easm import attribution, db, server
from easm import table_query as tq

_TMP = _ORIG = None
_TOKEN = "tables-w3-token"
_PATCH = None


def _close():
    c = getattr(db._local, "conn", None)
    if c is not None:
        c.close()
        db._local.conn = None


def setUpModule():
    global _TMP, _ORIG, _PATCH
    _TMP = tempfile.mkdtemp(prefix="easm-w3-tables-")
    _ORIG = db.DB_PATH
    _close()
    db.DB_PATH = os.path.join(_TMP, "easm.db")
    db._FERNET["checked"] = False
    db.init_db()
    _PATCH = mock.patch.dict(os.environ, {"EASM_API_TOKEN": _TOKEN})
    _PATCH.start()
    c = db.get_conn()
    now = db.now()
    for i in range(1, 5):
        c.execute("INSERT INTO targets(id,label,kind,value,authorized,created_at) VALUES (?,?,?,?,1,?)",
                  (i, f"Seed {i}" if i != 4 else None, "domain", f"seed{i}.example", db.iso(now)))
    # BBOT events: kinds this page lists, plus mapped kinds it leaves to the inventory pages
    from easm import bbot_engine
    bbot_engine.ensure_schema()
    kinds = ["CODE_REPOSITORY", "STORAGE_BUCKET", "SOCIAL", "AZURE_TENANT", "DNS_NAME", "OPEN_TCP_PORT"]
    for i in range(90):
        c.execute("INSERT INTO bbot_events(target_id,type,data,host,module,evidence,tags,first_seen,last_seen) VALUES (?,?,?,?,?,?,?,?,?)",
                  (1 + i % 4, kinds[i % 6], f"https://found-{i:03d}.example/x{'%_' if i % 11 == 0 else ''}",
                   None if i % 7 == 0 else f"h{i % 9}.example", ["github_org", "bucket_amazon", "social", "azure_tenant"][i % 4],
                   ["passive", "active", "", None][i % 4], "t1,t2" if i % 2 else "",
                   db.iso(now - timedelta(days=i)), db.iso(now - timedelta(days=i % 30))))
    # audit log
    for i in range(120):
        m = ["POST", "PUT", "DELETE", None][i % 4]
        c.execute("INSERT INTO audit_log(at,actor,role,via,ip,method,action,target,status,detail) VALUES (?,?,?,?,?,?,?,?,?,?)",
                  (db.iso(now - timedelta(hours=i * 7)), ["alice", "bob", "carol"][i % 3], ["admin", "viewer"][i % 2],
                   ["password", "sso", "token"][i % 3], f"10.0.0.{i % 5}", m,
                   f"{m} /api/easm/targets/{i}" if m else "sign-in", f"target-{i % 6}" if i % 5 else None,
                   [200, 201, 403, 401, 500][i % 5], json.dumps({"n": i})))
    # attribution candidates
    attribution.ensure()
    pivots = list(attribution.PIVOT_LABEL)
    for i in range(75):
        reasons = [{"pivot": pivots[(i + k) % len(pivots)], "label": attribution.PIVOT_LABEL[pivots[(i + k) % len(pivots)]],
                    "weight": 0.5, "detail": f"d{i}{k}"} for k in range(i % 3)]
        c.execute("""INSERT INTO attribution_candidates(seed_id,kind,value,score,confidence,reasons,status,first_seen,last_seen)
                     VALUES (?,?,?,?,?,?,?,?,?)""",
                  (1 + i % 3, ["domain", "ip"][i % 2], f"cand{i:03d}.example" if i % 2 == 0 else f"198.51.100.{i}",
                   (i * 7) % 100, ["high", "medium", "low"][i % 3], json.dumps(reasons),
                   ["pending", "pending", "owned", "third-party", "out-of-scope"][i % 5],
                   db.iso(now - timedelta(days=i)), db.iso(now - timedelta(days=i % 10))))
    # one scan run with commands on 40 hosts
    c.execute("INSERT INTO scans(id,target_id,scope,kind,status,started_at,finished_at) VALUES (1,1,'192.0.2.0/24','full','ok',?,?)",
              (db.iso(now - timedelta(hours=1)), db.iso(now)))
    for i in range(40):
        ip = f"192.0.2.{i + 1}"
        c.execute("INSERT INTO hosts(ip,ip_num,up,hostname) VALUES (?,?,1,?)", (ip, 3221225984 + i + 1, f"web{i}.example" if i % 3 else None))
        for k in range(1 + i % 4):
            tool = ["nmap", "nuclei", "httpx", "masscan"][(i + k) % 4]
            c.execute("""INSERT INTO scan_artifacts(scan_id,ip,phase,tool,command,exit_code,duration_ms,timed_out,cancelled,created_at)
                         VALUES (1,?,?,?,?,?,?,?,0,?)""",
                      (ip, "active", tool, f"{tool} {ip}", 1 if (i + k) % 7 == 0 else 0, 500 + ((i * 37 + k * 101) % 9000),
                       1 if (i + k) % 9 == 0 else 0, db.iso(now - timedelta(minutes=50 - i))))
    c.commit()


def tearDownModule():
    _close()
    _PATCH.stop()
    db.DB_PATH = _ORIG
    shutil.rmtree(_TMP, ignore_errors=True)


def _e(x):
    return tq.EMPTY if x is None or str(x).strip() == "" else str(x)


class _Endpoint:
    path = ""
    rows_key = "rows"
    total_key = "total"
    key = None
    base = {}

    @classmethod
    def setUpClass(cls):
        from fastapi.testclient import TestClient
        cls.c = TestClient(server.app, headers={"Authorization": f"Bearer {_TOKEN}"})

    def get(self, **p):
        r = self.c.get(self.path, params={**self.base, **p})
        self.assertEqual(r.status_code, 200, r.text)
        return r.json()

    def walk(self, size=17, **p):
        out, page = [], 1
        while True:
            d = self.get(page=page, size=size, **p)
            out += [self.key(r) for r in d[self.rows_key]]
            if page * size >= d[self.total_key]:
                return out, d[self.total_key]
            page += 1

    def check_values(self, col, row_value, extra=None, top=4):
        extra = extra or {}
        v = self.get(values=col, **extra)
        self.assertEqual(v["column"], col)
        self.assertTrue(v["values"], col)
        for e in v["values"][:top]:
            d = self.get(page=1, size=500, **{f"f_{col}": e["value"]}, **extra)
            self.assertEqual(d[self.total_key], e["n"], (col, e))
            for r in d[self.rows_key]:
                self.assertEqual(row_value(r), e["value"], (col, r))
        return v

    def check_paging(self, sort, total):
        for d in ("asc", "desc"):
            keys, t = self.walk(sort=sort, dir=d)
            self.assertEqual(t, total, (sort, d))
            self.assertEqual(len(keys), total, (sort, d))
            self.assertEqual(len(set(keys)), total, (sort, d))

    def check_bad_names(self, probe_col):
        self.assertEqual(self.c.get(self.path, params={**self.base, "values": "no_such_col"}).status_code, 400)
        self.assertEqual(self.c.get(self.path, params={**self.base, "values": f"{probe_col} UNION SELECT 1"}).status_code, 400)
        base = self.get(page=1, size=5)[self.total_key]
        self.assertEqual(self.get(page=1, size=5, f_no_such="x", q_nope="y", min_zz="1", sort="no_such", dir="asc")[self.total_key], base)
        self.assertEqual(self.get(page=1, size=5, sort=f"{probe_col}; DROP TABLE hosts", dir="sideways")[self.total_key], base)
        self.assertEqual(self.get(page=1, size=5, **{f"q_{probe_col}": "' OR 1=1 --"})[self.total_key], 0)


class ReconEventsTests(_Endpoint, unittest.TestCase):
    path = "/api/easm/recon/events"
    key = staticmethod(lambda r: (r["target_id"], r["type"], r["data"]))
    listed = "type NOT IN ('DNS_NAME','OPEN_TCP_PORT')"

    def test_values_filter_rows(self):
        self.check_values("type", lambda r: r["type"])
        self.check_values("module", lambda r: r["module"])
        self.check_values("seed", lambda r: _e(r["seed"]) if r["seed"] else "seed4.example")
        self.check_values("evidence", lambda r: (r["evidence"] or "passive").lower())
        # mapped kinds never show up, in the rows or the value list
        self.assertNotIn("DNS_NAME", [x["value"] for x in self.get(values="type")["values"]])

    def test_type_tab_is_the_columns_legacy_filter(self):
        v = self.get(values="type", type="SOCIAL")
        self.assertGreater(len(v["values"]), 1)                # the tab does not narrow the Kind value list
        d = self.get(type="SOCIAL", size=500)
        self.assertTrue(d["rows"])
        self.assertTrue(all(r["type"] == "SOCIAL" for r in d["rows"]))
        self.assertTrue(d["types"])                            # the tab counts are still there
        both = self.get(type="SOCIAL|code_repository", size=500)     # several kinds, as the Kind column sends them
        self.assertEqual(both["total"], db.one("SELECT COUNT(*) n FROM bbot_events WHERE type IN ('SOCIAL','CODE_REPOSITORY')")["n"])

    def test_total_text_and_dates(self):
        direct = db.one(f"SELECT COUNT(*) n FROM bbot_events WHERE {self.listed}")["n"]
        self.assertEqual(self.get()["total"], direct)
        self.check_paging("last_seen", direct)
        self.check_paging("data", direct)
        d = self.get(q_data="%_", size=500)                    # LIKE wildcards are literal
        self.assertTrue(d["rows"])
        self.assertTrue(all("%_" in r["data"] for r in d["rows"]))
        d = self.get(f_host=tq.EMPTY, size=500)
        self.assertTrue(d["rows"])
        self.assertTrue(all(not r["host"] for r in d["rows"]))
        day = (db.now() - timedelta(days=3)).date().isoformat()
        d = self.get(from_last_seen=day, size=500)
        self.assertTrue(all(r["last_seen"][:10] >= day for r in d["rows"]))
        self.assertEqual(self.get(q="found-012")["total"], 1 if 12 % 6 < 4 else 0)

    def test_bad_names(self):
        self.check_bad_names("data")


class AuditTests(_Endpoint, unittest.TestCase):
    path = "/api/easm/audit"
    key = staticmethod(lambda r: r["id"])

    def total(self, where="1=1"):
        return db.one(f"SELECT COUNT(*) n FROM audit_log WHERE {where}")["n"]

    def test_values_filter_rows(self):
        self.check_values("actor", lambda r: r["actor"])
        self.check_values("via", lambda r: r["via"])
        self.check_values("method", lambda r: _e(r["method"]))
        self.check_values("outcome", lambda r: "ok" if r["status"] < 400 else "denied")
        self.check_values("status", lambda r: str(r["status"]))

    def test_outcome_tab_and_legacy_params(self):
        self.assertEqual(self.get(status="denied")["total"], self.total("status >= 400"))
        self.assertEqual(self.get(status="ok")["total"], self.total("status < 400"))
        self.assertEqual(self.get(status="ok|denied")["total"], self.total())
        # the Outcome value list ignores the tab (its own legacy filter), counts over the others
        v = {x["value"]: x["n"] for x in self.get(values="outcome", status="denied", actor="alice")["values"]}
        self.assertEqual(v, {"ok": self.total("actor='alice' AND status<400"), "denied": self.total("actor='alice' AND status>=400")})
        self.assertEqual(self.get(actor="bob")["total"], self.total("actor='bob'"))

    def test_action_text_sort_paging(self):
        self.assertEqual(self.get()["rows"][0]["id"], db.one("SELECT MAX(id) n FROM audit_log")["n"])   # newest first
        d = self.get(q_action="/targets/1", size=500)
        self.assertEqual(d["total"], self.total("action LIKE '%/targets/1%'"))
        self.check_paging("at", self.total())
        self.check_paging("actor", self.total())
        self.assertEqual(self.get(min_status="400", max_status="403")["total"], self.total("status BETWEEN 400 AND 403"))

    def test_bad_names(self):
        self.check_bad_names("actor")


class AttributionTests(_Endpoint, unittest.TestCase):
    path = "/api/easm/attribution/candidates"
    key = staticmethod(lambda r: r["id"])
    base = {"status": "all"}

    def test_legacy_list_unchanged(self):
        d = self.c.get(self.path).json()                       # no table parameters: the first 500, best score first
        self.assertEqual(d["total"], db.one("SELECT COUNT(*) n FROM attribution_candidates WHERE status='pending'")["n"])
        self.assertEqual([r["score"] for r in d["rows"]], sorted((r["score"] for r in d["rows"]), reverse=True))
        self.assertIsInstance(d["rows"][0]["reasons"], list)
        self.assertIn("counts", d)

    def test_values_filter_rows(self):
        self.check_values("kind", lambda r: r["kind"])
        self.check_values("confidence", lambda r: r["confidence"])
        self.check_values("status", lambda r: r["status"])
        self.check_values("seed", lambda r: r["seed_value"])
        v = self.check_values("reasons", lambda r: r, top=0)
        self.assertTrue(all(x.get("label") for x in v["values"] if x["value"] != tq.EMPTY))
        for e in v["values"][:5]:
            d = self.get(page=1, size=500, f_reasons=e["value"])
            self.assertEqual(d["total"], e["n"], e)
            for r in d["rows"]:
                if e["value"] == tq.EMPTY:
                    self.assertEqual(r["reasons"], [])
                else:
                    self.assertIn(e["value"], [x["pivot"] for x in r["reasons"]])

    def test_status_tab_and_paging(self):
        n = db.one("SELECT COUNT(*) n FROM attribution_candidates WHERE status='owned'")["n"]
        d = self.get(status="owned", page=1, size=5)
        self.assertEqual(d["total"], n)
        self.assertEqual(len(d["rows"]), min(5, n))
        both = self.get(status="owned|third-party", kind="ip|domain", page=1, size=5)
        self.assertEqual(both["total"], db.one("SELECT COUNT(*) n FROM attribution_candidates WHERE status IN ('owned','third-party')")["n"])
        # the status column's value list ignores the tab
        self.assertGreater(len(self.get(status="owned", values="status")["values"]), 1)
        total = db.one("SELECT COUNT(*) n FROM attribution_candidates")["n"]
        self.check_paging("score", total)
        self.check_paging("value", total)
        d = self.get(page=1, size=500, min_score="50", max_score="70")
        self.assertTrue(all(50 <= r["score"] <= 70 for r in d["rows"]))
        self.assertEqual(d["total"], db.one("SELECT COUNT(*) n FROM attribution_candidates WHERE score BETWEEN 50 AND 70")["n"])

    def test_bad_names(self):
        self.check_bad_names("value")


class TimelineHostsTests(_Endpoint, unittest.TestCase):
    path = "/api/easm/scan/1/timeline"
    rows_key = "hosts"
    total_key = "hosts_total"
    key = staticmethod(lambda r: r["ip"])

    def test_values_filter_rows(self):
        self.check_values("timeouts", lambda r: str(r["timeouts"]))
        self.check_values("commands", lambda r: str(r["n"]))
        v = self.get(values="slowest_tool")
        self.assertTrue(v["values"])
        for e in v["values"]:
            d = self.get(page=1, size=500, f_slowest_tool=e["value"])
            self.assertEqual(d["hosts_total"], e["n"])
            self.assertTrue(all(r["slowest_tool"] == e["value"] for r in d["hosts"]))

    def test_page_size_sort_dir(self):
        self.check_paging("time", 40)
        self.check_paging("ip", 40)
        self.check_paging("slowest_tool", 40)
        asc = [r["ip"] for r in self.get(page=1, size=40, sort="ip", dir="asc")["hosts"]]
        self.assertEqual(asc, sorted(asc, key=lambda x: int(x.rsplit(".", 1)[1])))
        times = [r["tool_ms"] for r in self.get(page=1, size=40, sort="time", dir="asc")["hosts"]]
        self.assertEqual(times, sorted(times))
        # the run page's own keys (no dir) keep their order and limit / offset paging
        self.assertEqual([r["ip"] for r in self.get(sort="ip", limit=2, offset=1)["hosts"]], ["192.0.2.2", "192.0.2.3"])

    def test_ranges_and_text(self):
        d = self.get(page=1, size=500, min_time="3", max_time="6")
        self.assertTrue(d["hosts"])
        self.assertTrue(all(3000 <= r["tool_ms"] <= 6000 for r in d["hosts"]))
        d = self.get(page=1, size=500, q_ip="web1")
        self.assertEqual({r["ip"] for r in d["hosts"]}, {r["ip"] for r in db.rows("SELECT ip FROM hosts WHERE hostname LIKE '%web1%'")})
        self.assertEqual(self.get(q="192.0.2.4")["hosts_total"], 2)          # .4 and .40
        d = self.get(page=1, size=500, f_failed="0")
        self.assertTrue(all(r["errors"] - r["timeouts"] == 0 for r in d["hosts"]))

    def test_bad_names(self):
        self.check_bad_names("ip")


if __name__ == "__main__":
    unittest.main()

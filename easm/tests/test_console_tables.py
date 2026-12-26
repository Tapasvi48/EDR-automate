"""Console table parameters (easm/table_query.py) on the list endpoints behind the tables migrated to static/etable.js in
round 10 (w2): Hosts / Ports / Web / Changes / Alerts / Events / Audit log / Recon (tableView), Scan Console history
(/scan/runs), the Technologies service list (/explore/web), Reports certificates and SLA findings, and the Python-side
list helpers (tq.py_*).

For each endpoint: a value from values=<col> filters to exactly the rows it counted, each carrying that value; a value
list is counted over the other filters but not its own; sort + paging neither drop nor repeat rows; an unknown column
is 400 for values= and ignored as a filter / sort; text, number and date filters narrow as described.
    python -m pytest -q easm/tests/test_console_tables.py
"""
import io
import os
import shutil
import tempfile
import unittest
from datetime import timedelta
from unittest import mock

from easm import db
from easm import table_query as tq

_TMP = _ORIG = None
_TOKEN = "console-tables-token"


def _close():
    c = getattr(db._local, "conn", None)
    if c is not None:
        c.close()
        db._local.conn = None


def setUpModule():
    global _TMP, _ORIG
    _TMP = tempfile.mkdtemp(prefix="easm-ctables-test-")
    _ORIG = db.DB_PATH
    _close()
    db.DB_PATH = os.path.join(_TMP, "easm.db")
    from easm.scripts import seed_demo
    with mock.patch("sys.stdout", new_callable=io.StringIO):
        seed_demo.main(["--hosts", "400"])
    c = db.get_conn()
    now = db.now()
    # audit log, BBOT events and alerts of every status: the demo seed has few or none
    for i in range(60):
        c.execute("INSERT INTO audit_log(at, actor, role, via, ip, method, action, target, status, detail) VALUES (?,?,?,?,?,?,?,?,?,?)",
                  (db.iso(now - timedelta(hours=i * 7)), ["admin", "alice", "bob", None][i % 4], "admin", "password",
                   f"10.0.0.{i % 5}", ["POST", "PUT", "DELETE"][i % 3], f"POST /api/easm/x/{i}", f"target-{i % 7}",
                   [200, 403, 500, 201][i % 4], '{"n": %d}' % i))
    from easm import bbot_engine
    bbot_engine.ensure_schema(c)
    tid = c.execute("SELECT id FROM targets ORDER BY id LIMIT 1").fetchone()
    tid = tid[0] if tid else None
    for i in range(45):
        c.execute("INSERT INTO bbot_events(target_id, type, data, host, module, evidence, tags, detail, scan_id, first_seen, last_seen) "
                  "VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                  (tid, ["CODE_REPOSITORY", "STORAGE_BUCKET", "SOCIAL", "MOBILE_APP"][i % 4], f"thing-{i}", f"h{i % 6}.demo.example",
                   ["github_org", "bucket_aws", "social", "apkpure"][i % 4], "passive", "", "", 1,
                   db.iso(now - timedelta(days=i)), db.iso(now - timedelta(days=i % 9))))
    ips = [r[0] for r in c.execute("SELECT ip FROM hosts ORDER BY ip_num LIMIT 30")]
    for i in range(70):
        c.execute("INSERT INTO alerts(at, kind, severity, ip, port, title, detail, status) VALUES (?,?,?,?,?,?,?, 'open')",
                  (db.iso(now - timedelta(hours=i * 5)), ["new_port", "new_vuln", "cert_expiring"][i % 3], ["high", "medium", "low", "critical"][i % 4],
                   ips[i % len(ips)], [443, 22, 3389][i % 3], f"Alert {i}", f"detail {i}"))
    c.execute("UPDATE alerts SET status='ack' WHERE id % 5 = 0")
    c.execute("UPDATE alerts SET status='closed', remark='expected' WHERE id % 7 = 0")
    c.commit()


def tearDownModule():
    _close()
    db.DB_PATH = _ORIG
    shutil.rmtree(_TMP, ignore_errors=True)


def _e(x):
    return tq.EMPTY if x is None or str(x).strip() == "" else str(x)


class PyHelperTests(unittest.TestCase):
    ROWS = [{"id": i, "kind": ["a", "b", None, "c"][i % 4], "n": i % 7, "at": f"2026-0{1 + i % 9}-1{i % 9}T00:00:00Z",
             "tags": [["x", "y"], ["y"], []][i % 3]} for i in range(1, 61)]
    COLS = {"id": tq.PyCol(field="id"), "kind": tq.PyCol(field="kind", search=True), "n": tq.PyCol(field="n"),
            "at": tq.PyCol(field="at"), "tags": tq.PyCol(field="tags", many=True, sortable=False)}

    def run_(self, **p):
        return tq.py_run(self.ROWS, self.COLS, p)

    def test_values_then_filter_and_counts_over_other_filters(self):
        v = self.run_(values="kind")
        self.assertEqual(sum(e["n"] for e in v["values"]), 60)
        for e in v["values"]:
            d = self.run_(**{"f_kind": e["value"], "size": 500})
            self.assertEqual(d["total"], e["n"])
            self.assertTrue(all(_e(r["kind"]) == e["value"] for r in d["rows"]))
        # own filter does not narrow its own list; another filter does
        self.assertEqual(len(self.run_(values="kind", f_kind="a")["values"]), len(v["values"]))
        narrowed = self.run_(values="kind", min_n="6")
        self.assertEqual(sum(e["n"] for e in narrowed["values"]), sum(1 for r in self.ROWS if r["n"] >= 6))

    def test_many_valued_column(self):
        v = {e["value"]: e["n"] for e in self.run_(values="tags")["values"]}
        self.assertEqual(v["y"], 40)
        self.assertEqual(v[tq.EMPTY], 20)
        self.assertEqual(self.run_(f_tags="x|__empty__")["total"], 40)

    def test_text_number_date_sort_paging(self):
        self.assertEqual(self.run_(q_kind="B")["total"], 15)
        self.assertEqual(self.run_(min_n="2", max_n="3")["total"], sum(1 for r in self.ROWS if 2 <= r["n"] <= 3))
        self.assertEqual(self.run_(from_at="2026-03-01", to_at="2026-03-31")["total"], sum(1 for r in self.ROWS if r["at"].startswith("2026-03")))
        seen = []
        for page in range(1, 5):
            seen += [r["id"] for r in self.run_(sort="n", dir="desc", page=page, size=17)["rows"]]
        self.assertEqual(sorted(seen), list(range(1, 61)))
        ns = [r["n"] for r in self.run_(sort="n", dir="asc", size=500)["rows"]]
        self.assertEqual(ns, sorted(ns))
        kinds = [r["kind"] for r in self.run_(sort="kind", dir="desc", size=500)["rows"]]
        self.assertTrue(all(k is None for k in kinds[-15:]))   # empty values last, in both directions
        self.assertEqual(self.run_(q="c")["total"], 15)

    def test_unknown_names(self):
        with self.assertRaises(tq.BadColumn):
            self.run_(values="nope")
        self.assertEqual(self.run_(f_nope="x", sort="nope")["total"], 60)


class _Endpoint:
    path = ""
    params = {}
    key = staticmethod(lambda r: r["id"])

    @classmethod
    def setUpClass(cls):
        from fastapi.testclient import TestClient
        from easm import server
        cls._env = mock.patch.dict(os.environ, {"EASM_API_TOKEN": _TOKEN})
        cls._env.start()
        cls.c = TestClient(server.app, headers={"Authorization": f"Bearer {_TOKEN}"})

    @classmethod
    def tearDownClass(cls):
        cls._env.stop()

    def get(self, **p):
        r = self.c.get(self.path, params={**self.params, **p})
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

    def check_values(self, col, row_value, top=3, **extra):
        v = self.get(values=col, **extra)
        self.assertEqual(v["column"], col)
        self.assertTrue(v["values"], col)
        for e in v["values"][:top]:
            d = self.get(size=200, **{f"f_{col}": e["value"]}, **extra)
            self.assertEqual(d["total"], e["n"], (col, e))
            for r in d["rows"]:
                self.assertEqual(_e(row_value(r)), e["value"], (col, r))
        return v

    def check_paging(self, sort):
        base = self.get(size=1)["total"]
        self.assertGreater(base, 0, self.path)
        for d in ("asc", "desc"):
            keys, total = self.walk(sort=sort, dir=d)
            self.assertEqual(total, base)
            self.assertEqual(len(keys), total, (sort, d))
            self.assertEqual(len(set(keys)), total, (sort, d))

    def test_bad_names(self):
        r = self.c.get(self.path, params={**self.params, "values": "no_such_col"})
        self.assertEqual(r.status_code, 400, r.text)
        base = self.get(size=5)["total"]
        self.assertEqual(self.get(size=5, f_no_such="x", q_nope="y", min_zz="1", sort="no_such")["total"], base)
        self.assertEqual(self.get(size=5, sort="id; DROP TABLE hosts", dir="sideways")["total"], base)


class HostsTests(_Endpoint, unittest.TestCase):
    path = "/api/easm/hosts"
    key = staticmethod(lambda r: r["ip"])

    def test_values(self):
        self.check_values("asn", lambda r: r["asn"])
        self.check_values("org", lambda r: r.get("org") or r.get("asn_holder"))
        self.check_values("os", lambda r: r.get("os_guess"))

    def test_number_and_sort(self):
        d = self.get(min_findings="2", size=500)
        self.assertTrue(d["total"] > 0 and all(r["vulns"] >= 2 for r in d["rows"]))
        self.check_paging("findings")
        self.check_paging("org")
        risks = [r["risk"] for r in self.get(sort="risk", dir="asc", size=100)["rows"]]
        self.assertEqual(risks, sorted(risks))

    def test_legacy_params_still_work(self):
        asn = self.get(size=1)["rows"][0]["asn"]
        self.assertEqual(self.get(asn=asn, size=1)["total"], self.get(f_asn=asn, size=1)["total"])


class PortsTests(_Endpoint, unittest.TestCase):
    path = "/api/easm/ports"
    key = staticmethod(lambda r: (r["ip"], r["port"], r["proto"]))

    def test_values(self):
        self.check_values("service", lambda r: (r.get("service") or "unknown").lower())
        self.check_values("port", lambda r: r["port"])

    def test_state_filter_replaces_the_default(self):
        c = db.get_conn()
        ip, port = c.execute("SELECT ip, port FROM ports WHERE state='open' LIMIT 1").fetchone()
        c.execute("UPDATE ports SET state='claimed' WHERE ip=? AND port=?", (ip, port))
        c.commit()
        try:
            states = {e["value"] for e in self.get(values="state")["values"]}
            self.assertEqual(states, {"open", "claimed"})   # the value list ignores the default open-only state
            self.assertEqual(self.get(f_state="claimed")["total"], 1)
            self.assertEqual(self.get(f_state="open|claimed", size=1)["total"], self.get(state="live", size=1)["total"])
        finally:
            c.execute("UPDATE ports SET state='open' WHERE ip=? AND port=?", (ip, port))
            c.commit()

    def test_sort_paging_and_dates(self):
        self.check_paging("service")
        d = self.get(from_last_seen="2000-01-01", size=1)
        self.assertEqual(d["total"], self.get(size=1)["total"])
        self.assertEqual(self.get(to_last_seen="2000-01-01", size=1)["total"], 0)


class WebTests(_Endpoint, unittest.TestCase):
    path = "/api/easm/web"
    key = staticmethod(lambda r: (r["ip"], r["port"]))

    def test_values_text_sort(self):
        self.check_values("server", lambda r: r.get("server"))
        self.check_values("status", lambda r: r.get("status"))
        t = self.get(q_tech="wordpress", size=200)
        self.assertTrue(t["total"] > 0 and all("wordpress" in str(r["tech"]).lower() for r in t["rows"]))
        self.check_paging("status")


class ChangesTests(_Endpoint, unittest.TestCase):
    path = "/api/easm/changes"

    def test_values_sort(self):
        self.check_values("kind", lambda r: r["kind"])
        self.check_values("severity", lambda r: r.get("severity") or "info")
        self.check_paging("severity")
        self.check_paging("at")

    def test_deep_link_scope_counts_values(self):
        kind = self.get(values="kind")["values"][0]["value"]
        v = self.get(values="severity", kind=kind)
        self.assertEqual(sum(e["n"] for e in v["values"]), self.get(kind=kind, size=1)["total"])


class AlertsTests(_Endpoint, unittest.TestCase):
    path = "/api/easm/alerts"
    params = {"status": "open"}

    def test_values_per_status(self):
        for st in ("open", "ack", "closed"):
            v = self.check_values("severity", lambda r: r.get("severity") or "info", status=st)
            self.assertEqual(sum(e["n"] for e in v["values"]), self.get(status=st, size=1)["total"])
        self.check_values("kind", lambda r: r["kind"])
        self.check_paging("at")
        rows = self.get(status="closed", q_remark="expect", size=200)["rows"]
        self.assertTrue(rows and all("expect" in r["remark"] for r in rows))


class AuditTests(_Endpoint, unittest.TestCase):
    path = "/api/easm/audit"

    def test_values_filters_sort(self):
        self.check_values("actor", lambda r: r.get("actor"))
        self.check_values("status", lambda r: r.get("status"))
        d = self.get(q_target="target-3", size=200)
        self.assertTrue(d["total"] > 0 and all("target-3" in r["target"] for r in d["rows"]))
        self.assertEqual(self.get(status="denied", f_status="200", size=1)["total"], 0)   # the Outcome segment and the column AND
        self.check_paging("actor")
        ats = [r["at"] for r in self.get(sort="at", dir="asc", size=500)["rows"]]
        self.assertEqual(ats, sorted(ats))


class ReconTests(_Endpoint, unittest.TestCase):
    path = "/api/easm/recon/events"
    key = staticmethod(lambda r: (r["target_id"], r["type"], r["data"]))

    def test_values_sort_dates(self):
        self.check_values("type", lambda r: r["type"])
        self.check_values("module", lambda r: r["module"])
        self.check_paging("data")
        recent = self.get(from_last_seen=db.iso(db.now() - timedelta(days=3))[:10], size=200)
        self.assertTrue(0 < recent["total"] < self.get(size=1)["total"])


class EventsTests(_Endpoint, unittest.TestCase):
    path = "/api/easm/events"

    def test_values_filters_sort(self):
        self.check_values("severity", lambda r: r["severity"])
        self.check_values("event_type", lambda r: r["event_type"])
        self.check_values("src", lambda r: r["src"])
        self.check_paging("at")
        sev = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}
        ranks = [sev.get(r["severity"], 0) for r in self.get(sort="severity", dir="asc", size=200)["rows"]]
        self.assertEqual(ranks, sorted(ranks))

    def test_column_filter_narrows_counts_and_values_keep_page_filters(self):
        d = self.get(f_src="change", size=1)
        self.assertEqual(sum(d["counts"].values()), d["total"])
        v = self.get(values="src", evidence="active")
        self.assertEqual(sum(e["n"] for e in v["values"]), self.get(evidence="active", size=1)["total"])


class ScanRunsTests(_Endpoint, unittest.TestCase):
    path = "/api/easm/scan/runs"

    def test_list_values_sort(self):
        d = self.get(size=50)
        self.assertEqual(d["total"], db.one("SELECT COUNT(*) n FROM scans")["n"])
        ids = [r["id"] for r in d["rows"]]
        self.assertEqual(ids, sorted(ids, reverse=True))   # newest first by default
        self.assertTrue(all("asset_ips" not in r and "scan_profile_name" in r for r in d["rows"]))
        self.check_values("status", lambda r: r["status"])
        self.check_paging("started_at")
        one = d["rows"][-1]["id"]
        self.assertEqual([r["id"] for r in self.get(q=f"#{one}")["rows"]][:1], [one])
        self.assertEqual(self.get(min_id=str(one), max_id=str(one))["total"], 1)


class ExploreWebTests(_Endpoint, unittest.TestCase):
    path = "/api/easm/explore/web"
    params = {"tech": "nginx"}
    key = staticmethod(lambda r: (r["ip"], r["port"]))

    def test_values_within_the_picked_technology(self):
        v = self.check_values("server", lambda r: r.get("server"))
        self.assertEqual(sum(e["n"] for e in v["values"]), self.get(size=1)["total"])
        self.check_paging("title")
        d = self.get(q_title="login", size=200)
        self.assertTrue(all("login" in (r["title"] or "").lower() for r in d["rows"]))


class WorkflowFindingsTests(_Endpoint, unittest.TestCase):
    path = "/api/easm/workflow/findings"

    def test_values_sort_and_the_fast_path(self):
        self.check_values("severity", lambda r: (r.get("severity") or "info").lower())
        self.check_values("workflow_status", lambda r: r["workflow_status"])
        plain = self.get(size=7)
        filtered = self.get(size=7, q_vuln_id="")   # an empty filter is no filter
        self.assertEqual(plain["total"], filtered["total"])
        self.check_paging("cvss")
        ages = [r["days_open"] for r in self.get(sort="days_open", dir="asc", size=200)["rows"] if r["days_open"] is not None]
        self.assertEqual(ages, sorted(ages))


class CertificatesTests(_Endpoint, unittest.TestCase):
    path = "/api/easm/reports/certificates"
    key = staticmethod(lambda r: (r["ip"], r["port"]))

    def test_values_sort_and_counts(self):
        self.check_values("status", lambda r: r["status"])
        self.check_values("grade", lambda r: r.get("grade"))
        d = self.get(f_status="expired", size=3)
        self.assertIn("counts", d)
        self.check_paging("days_left")
        days = [r["days_left"] for r in self.get(sort="days_left", dir="asc", size=500)["rows"] if r["days_left"] is not None]
        self.assertEqual(days, sorted(days))


if __name__ == "__main__":
    unittest.main()

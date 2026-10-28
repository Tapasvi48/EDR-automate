"""EDR feasibility per combination (app/feasibility.py): suggestion rules a-f, node precedence, decided / pending, mark /
accept / reset with dry run, filters, and the one-off migration of the retired marks. Runs on a throw-away copy of the
sample database (data/demo.db, or a freshly seeded one) - the real database is never opened. Run:
    .venv/bin/python -m unittest discover -s tests -t .
"""
import json
import os
import shutil
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
_TMP = tempfile.mkdtemp(prefix="edr-feas-test-")
# before app.config is imported: point every database path at the temporary copy
os.environ["DEMO"] = "1"
os.environ["DB_PATH"] = str(Path(_TMP) / "unused.db")
os.environ["DEMO_DB_PATH"] = str(Path(_TMP) / "demo.db")
sys.path.insert(0, str(ROOT))

from app import config, db, feasibility as F  # noqa: E402

assert Path(config.DB_PATH).resolve().parent == Path(_TMP).resolve(), "tests must not touch a real database"
TABLES = ("feasibility_combos", "feasibility_overrides", "feasibility_marks", "feasibility_pairs")


# ------------------------------------------------------------------ suggestion rules (no database)
def combo(**kw):
    g = {"lob_id": 1, "lob": "Retail", "domain": "corp.local", "domain_key": "corp.local", "node_type": "Server", "nt_key": "server",
         "os": "Windows Server 2019", "os_key": "windows server 2019", "os_status": "Supported", "last_sensor": None, "nodes": 4, "installed": 0}
    g.update(kw)
    return g


class SuggestTest(unittest.TestCase):
    def test_rules_in_order(self):
        ldn = {(1, "corp.local", "server"): 3}
        self.assertEqual(F.suggest(combo(installed=4), ldn), ("Yes", "EDR installed"))
        self.assertEqual(F.suggest(combo(installed=1, os_status="Not supported"), ldn), ("Yes", "EDR installed on 1 of 4"))
        self.assertEqual(F.suggest(combo(os_status="Not supported"), ldn), ("No", "OS not supported by CrowdStrike sensor"))
        self.assertEqual(F.suggest(combo(os_status="Legacy", last_sensor="6.45"), ldn)[1], "EDR running on 3 Server nodes in corp.local / Retail")
        self.assertEqual(F.suggest(combo(os_status="Legacy", last_sensor="6.45"), {}), ("Yes", "Legacy OS — last supported sensor 6.45"))
        self.assertEqual(F.suggest(combo(), {}), ("Yes", "OS supported by CrowdStrike sensor"))
        self.assertEqual(F.suggest(combo(os_status=None, os="", os_key=""), {}), (F.TO_DECIDE, "OS unknown"))
        # rule c needs the same LOB, domain and node type
        self.assertEqual(F.suggest(combo(os_status=None, os_key="x", os="X"), {(2, "corp.local", "server"): 3})[0], F.TO_DECIDE)
        self.assertEqual(F.suggest(combo(os_status=None, os_key="x", os="X"), {(1, "corp.local", "web"): 3})[0], F.TO_DECIDE)
        self.assertEqual(F.suggest(combo(os_status=None, os_key="x", os="X"), ldn)[0], "Yes")


# ------------------------------------------------------------------ on a temporary demo database
def setUpModule():
    src = ROOT / "data" / "demo.db"
    if src.exists():  # copy through the SQLite backup API (consistent even while the demo server writes)
        s, t = sqlite3.connect(f"file:{src}?mode=ro", uri=True), sqlite3.connect(config.DB_PATH)
        s.backup(t)
        s.close()
        t.close()
    db.init_db()
    with db.get_conn() as c:
        if not c.execute("SELECT 1 FROM inventory_current LIMIT 1").fetchone():
            from app import demo, inventory
            demo.seed(c)
            inventory.refresh_matches(c)


def tearDownModule():
    shutil.rmtree(_TMP, ignore_errors=True)


def nodes(c):
    return {(r["lob_id"], r["item_key"]): dict(r) for r in c.execute(
        "SELECT lob_id, item_key, msp, domain, node_type, os_group_key, edr_state, feasible, feasible_state, feasible_source, feasible_by, feasible_reason FROM inventory_current")}


class CombosTest(unittest.TestCase):
    def setUp(self):
        with db.get_conn() as c:
            for t in TABLES:
                c.execute(f"DELETE FROM {t}")
            F._refresh(c)

    def run_(self, body, by="tester"):
        with db.get_conn() as c:
            return F.apply_combos(c, body, by)

    def combos(self, **filters):
        with db.get_conn() as c:
            _, cs = F.build(c)
        return F._filter(cs, {k: v for k, v in filters.items()})

    def test_node_states_without_decisions(self):
        with db.get_conn() as c:
            for r in nodes(c).values():
                if r["edr_state"] in F.INSTALLED:
                    self.assertEqual((r["feasible"], r["feasible_state"], r["feasible_source"]), ("Yes", "decided", "edr"))
                else:
                    self.assertEqual((r["feasible_state"], r["feasible_source"]), ("pending", "suggestion"))
                    self.assertTrue(r["feasible_reason"].startswith("Suggested: "))
        self.assertTrue(all(g["status"] == "pending" for g in self.combos()))

    def test_mark_filtered_rows_then_reset(self):
        g0 = next(g for g in self.combos() if g["nt_key"])
        flt = {"lob": str(g0["lob_id"]), "node_type": g0["nt_key"]}
        targets = self.combos(**flt)
        keys = {g["key"] for g in targets}
        with db.get_conn() as c:
            before = nodes(c)
        dry = self.run_({"action": "mark", "feasible": "No", "remark": "OT", "filter": flt, "dry_run": True})
        self.assertEqual((dry["combos"], dry["rows"]), (len(targets), len({g["key"][:4] for g in targets})))
        self.assertEqual(dry["nodes"], sum(g["nodes"] for g in targets))
        res = self.run_({"action": "mark", "feasible": "No", "remark": "OT", "filter": flt})
        self.assertEqual((res["rows_changed"], res["nodes_changed"]), (dry["rows_changed"], dry["nodes_changed"]))
        with db.get_conn() as c:
            after = nodes(c)
        for k, r in after.items():
            ck = (r["lob_id"], F._k(r["msp"]), F._k(r["domain"]), F._k(r["node_type"]), r["os_group_key"] or "")
            if ck in keys:
                self.assertEqual((r["feasible"], r["feasible_state"], r["feasible_source"], r["feasible_by"]), ("No", "decided", "combo", "tester"))
                self.assertIn("OT", r["feasible_reason"])
            else:
                self.assertEqual(r["feasible"], before[k]["feasible"])  # other combinations untouched
        self.assertTrue(all(g["status"] == "decided" and g["remark"] == "OT" for g in self.combos(**flt)))
        self.run_({"action": "reset", "filter": flt})
        with db.get_conn() as c:
            self.assertEqual(nodes(c), before)

    def test_node_override_beats_combination(self):
        g = next(g for g in self.combos() if g["nodes"] > 1)
        self.run_({"action": "mark", "feasible": "No", "keys": [list(g["key"])]})
        with db.get_conn() as c:
            F._fns(c)
            where, params, _ = F._query({"combo": json.dumps(list(g["key"]))})
            ns = db.rows(c, f"SELECT ic.lob_id, ic.item_key FROM inventory_current ic JOIN lobs l ON l.id=ic.lob_id {where}", params)
            self.assertEqual(len(ns), g["nodes"])
            c.execute("INSERT INTO feasibility_overrides(lob_id, item_key, feasible, set_at) VALUES (?,?,'Yes','t')", (ns[0]["lob_id"], ns[0]["item_key"]))
            F._refresh(c)
            st = {(r["lob_id"], r["item_key"]): (r["feasible"], r["feasible_source"]) for r in nodes(c).values()}
        self.assertEqual(st[(ns[0]["lob_id"], ns[0]["item_key"])], ("Yes", "node"))
        self.assertEqual(st[(ns[1]["lob_id"], ns[1]["item_key"])], ("No", "combo"))

    def test_accept_suggestion(self):
        pend = [g for g in self.combos(status="pending") if g["suggested"] in ("Yes", "No")]
        self.assertTrue(pend)
        g = pend[0]
        res = self.run_({"action": "accept", "keys": [list(g["key"])]})
        self.assertEqual(res["rows_changed"], 1)
        after = next(x for x in self.combos() if x["key"] == g["key"])
        self.assertEqual((after["decision"], after["remark"], after["status"]), (g["suggested"], g["suggested_remark"], "decided"))
        # a decided row is not accepted again
        self.assertEqual(self.run_({"action": "accept", "keys": [list(g["key"])], "dry_run": True})["rows_changed"], 0)

    def rows(self, **filters):
        with db.get_conn() as c:
            _, cs = F.build(c)
        return F._filter_rows(F.group_rows(cs), filters)

    def test_filters_and_url_params(self):
        allr = self.rows()
        r = allr[0]
        self.assertTrue(all(x["lob_id"] == r["lob_id"] for x in self.rows(lob=str(r["lob_id"]))))
        self.assertEqual(len(self.rows(lob=r["lob"])), len(self.rows(lob=str(r["lob_id"]))))  # LOB by name too
        if r["msp"]:
            self.assertEqual(len(self.rows(msp=r["msp"].upper(), by="lob")), len(self.rows(msp=F._k(r["msp"]))))  # case, unknown param
        self.assertTrue(all("Yes" in x["suggested_set"] for x in self.rows(suggested="Yes")))
        osk = next(k for x in allr for k in x["os_keys"] if k)
        self.assertTrue(all(osk in x["os_keys"] for x in self.rows(os=osk)))

    def test_rows_consolidate_os(self):
        with db.get_conn() as c:
            _, cs = F.build(c)
        rows = F.group_rows(cs)
        self.assertEqual(sum(r["combos"] for r in rows.values()), len(cs))
        self.assertEqual(sum(r["nodes"] for r in rows.values()), sum(g["nodes"] for g in cs.values()))
        for r in rows.values():
            self.assertEqual(len(set(r["os_keys"])), r["combos"])  # one sub-row per OS group
            self.assertEqual(r["feasible"] + r["not_feasible"] + r["to_be_decided"], r["nodes"])
            self.assertEqual(r["installed"] + r["not_installed"], r["nodes"])

    def test_row_and_sub_row_marking(self):
        r = max(self.rows(), key=lambda x: x["combos"])
        self.assertGreater(r["combos"], 1)
        dry = self.run_({"action": "mark", "feasible": "No", "rows": [list(r["key"])], "dry_run": True})
        self.assertEqual((dry["rows"], dry["combos"], dry["nodes"]), (1, r["combos"], r["nodes"]))
        self.run_({"action": "mark", "feasible": "No", "rows": [list(r["key"])], "remark": "row"})
        after = next(x for x in self.rows() if x["key"] == r["key"])
        self.assertEqual((after["status"], after["not_feasible"], after["feasible"], after["decision_remark"]), ("decided", r["nodes"], 0, "row"))
        # one OS sub-row back to pending -> the row is partly decided
        sub = r["subs"][0]
        self.run_({"action": "reset", "keys": [list(sub["key"])]})
        after = next(x for x in self.rows() if x["key"] == r["key"])
        self.assertEqual((after["status"], after["pending_combos"]), ("partly", 1))
        # accept on the row takes each OS's own suggestion
        self.run_({"action": "reset", "rows": [list(r["key"])]})
        self.run_({"action": "accept", "rows": [list(r["key"])]})
        with db.get_conn() as c:
            _, cs = F.build(c)
        for g in r["subs"]:
            if g["suggested"] in ("Yes", "No"):
                self.assertEqual(cs[g["key"]]["decision"], g["suggested"])

    def test_migrate_retired_marks(self):
        with db.get_conn() as c:
            r = c.execute("SELECT lob_id, domain, node_type FROM inventory_current WHERE COALESCE(domain,'')<>'' AND COALESCE(node_type,'')<>'' LIMIT 1").fetchone()
            c.execute("INSERT INTO feasibility_marks(lob_id, dim, key, label, feasible, set_at) VALUES (0,'node_type',?,?,'Yes','t')", (F._k(r["node_type"]), r["node_type"]))
            c.execute("INSERT INTO feasibility_marks(lob_id, dim, key, label, feasible, set_at) VALUES (?,'domain',?,?,'No','t')", (r["lob_id"], F._k(r["domain"]), r["domain"]))
            n = F.migrate_marks_to_combos(c)
            self.assertGreater(n, 0)
            self.assertEqual(F.migrate_marks_to_combos(c), 0)  # idempotent
            dec = {(x["lob_id"], x["domain"], x["node_type"]): (x["feasible"], x["remark"]) for x in db.rows(c, "SELECT * FROM feasibility_combos")}
        # domain (higher precedence) wins where both apply; the node type mark covers the other LOBs
        hit = dec[(r["lob_id"], F._k(r["domain"]), F._k(r["node_type"]))]
        self.assertEqual(hit[0], "No")
        self.assertTrue(hit[1].startswith("Migrated from domain mark"))
        others = [v for (lob, _, nt), v in dec.items() if nt == F._k(r["node_type"]) and lob != r["lob_id"]]
        self.assertTrue(all(v[0] == "Yes" for v in others))

    def test_legacy_mark_endpoint_writes_combinations(self):
        with db.get_conn() as c:
            r = c.execute("SELECT domain FROM inventory_current WHERE COALESCE(domain,'')<>'' LIMIT 1").fetchone()
        out = F.feasibility_mark(None, {"dim": "domain", "key": r["domain"], "feasible": "No"})
        self.assertGreater(out["rows"], 0)
        self.assertTrue(all(g["decision"] == "No" for g in self.combos(domain=F._k(r["domain"]))))
        F.feasibility_mark(None, {"dim": "domain", "key": r["domain"], "feasible": None})
        self.assertTrue(all(g["decision"] is None for g in self.combos(domain=F._k(r["domain"]))))

    def snapshot(self, c):
        reg = {r[0]: tuple(r[1:]) for r in c.execute("SELECT asset_key, edr_applicable, feasibility, feasibility_reason FROM asset_registry")}
        inv = {k: (v["feasible"], v["feasible_state"], v["feasible_source"], v["feasible_reason"]) for k, v in nodes(c).items()}
        cov = {(r[0], r[1]): (r[2], r[3]) for r in c.execute("SELECT lob_id, item_key, applicable, coverage_status FROM inventory_current")}
        return inv, cov, reg

    def test_incremental_marking_equals_full_redecide(self):
        """Marking re-decides only the affected nodes; the result must equal a full re-decide (nodes and All inventory)."""
        gs = [g for g in self.combos() if g["nodes"] > 1][:3]
        self.run_({"action": "mark", "feasible": "No", "remark": "x", "keys": [list(g["key"]) for g in gs]})
        self.run_({"action": "accept", "rows": [list(gs[0]["key"][:4])]})
        with db.get_conn() as c:
            n = F.nodes_of(c, {gs[1]["key"]})
            c.execute("INSERT INTO feasibility_overrides(lob_id, item_key, feasible, set_at) VALUES (?,?,'Yes','t')", (n[0]["lob_id"], n[0]["item_key"]))
            F.refresh_nodes(c, F.nodes_of(c, items=[n[0]]))
            fast = self.snapshot(c)
            F._refresh(c)
            full = self.snapshot(c)
        self.assertEqual(fast[0], full[0])
        self.assertEqual(fast[1], full[1])
        self.assertEqual(fast[2], full[2])

    def test_dry_run_matches_real_run(self):
        g = next(g for g in self.combos() if g["installed"] < g["nodes"])
        body = {"action": "mark", "feasible": "No", "rows": [list(g["key"][:4])]}
        dry = self.run_({**body, "dry_run": True})
        real = self.run_(body)
        self.assertEqual((dry["combos_changed"], dry["nodes_changed"]), (real["combos_changed"], real["nodes_changed"]))
        self.assertGreater(real["nodes_changed"], 0)

    def test_gaps_and_blank_rows(self):
        out = F.feasibility_gaps()
        ids = {x["id"] for x in out["gaps"]}
        self.assertIn("claimed_missing", ids)
        with db.get_conn() as c:
            F._fns(c)
            for gid in ids:
                where, params, _ = F._query({"gap": gid})
                n = c.execute(f"SELECT COUNT(*) FROM inventory_current ic JOIN lobs l ON l.id=ic.lob_id {where}", params).fetchone()[0]
                self.assertEqual(n, next(x["nodes"] for x in out["gaps"] if x["id"] == gid), gid)
        for r in self.rows(missing="node_type"):
            self.assertIn("node_type", r["blank"])
            self.assertEqual(r["node_type"], "")


if __name__ == "__main__":
    unittest.main()

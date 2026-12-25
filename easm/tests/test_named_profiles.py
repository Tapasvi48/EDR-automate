"""Named, user-editable scan profiles (scan_profiles), a seed's own profile (targets.scan_profile), cadence policies
that follow a profile, and the /api/easm/profiles API. Throw-away SQLite only. Run:
    python -m pytest easm/tests/test_named_profiles.py -q
"""
import os
import shutil
import tempfile
import time
import unittest
from datetime import timedelta
from unittest import mock

from easm import db, policy, remote, scanner, sync

_TMP = None
_ORIG_DB = None


def setUpModule():
    global _TMP, _ORIG_DB
    _TMP = tempfile.mkdtemp(prefix="easm-named-profiles-")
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


class DBCase(unittest.TestCase):
    def setUp(self):
        _close_conn()
        db.DB_PATH = os.path.join(_TMP, f"easm-{time.time_ns()}.db")
        db._FERNET["checked"] = False
        db.init_db()
        self.c = db.get_conn()
        scanner.JOBS.clear()

    def add_target(self, value="45.33.32.156", schedule=0, profile=""):
        cur = self.c.execute("""INSERT INTO targets(label, value, kind, enabled, authorized, schedule_minutes, max_ips,
                                created_at, scan_profile) VALUES (?,?, 'ip', 1, 1, ?, 256, ?, ?)""",
                             (value, value, schedule, db.iso(), profile))
        self.c.commit()
        return cur.lastrowid

    def make(self, name="Quiet sweep", **kw):
        p, errs = policy.create_profile({"name": name, **kw}, who="tester")
        self.assertEqual(errs, [])
        return p


# ------------------------------------------------------------------ the store
class StoreTests(DBCase):
    def test_builtins_are_listed_first_and_read_only(self):
        keys = [p["key"] for p in policy.list_profiles()]
        self.assertEqual(keys, list(policy.PROFILE_ORDER))
        self.assertTrue(all(p["builtin"] for p in policy.list_profiles()))
        _p, errs = policy.update_profile("fast", {"name": "Faster"})
        self.assertIn("built-in", errs[0])
        res, errs, _u = policy.delete_profile("standard")
        self.assertIsNone(res)
        self.assertIn("built-in", errs[0])

    def test_create_from_a_builtin_copies_steps_and_tuning(self):
        p = self.make("Low rate fast", **{"from": "fast"})
        self.assertEqual(p["key"], "low-rate-fast")
        self.assertFalse(p["builtin"])
        self.assertEqual(p["based_on"], "fast")
        self.assertEqual(p["steps"], policy.PROFILES["fast"])
        self.assertEqual(p["tuning"]["warm_top_ports"], "100")
        self.assertEqual(p["tuning_mode"], "override")
        self.assertEqual([x["key"] for x in policy.list_profiles()][-1], "low-rate-fast")
        self.assertTrue(policy.is_profile("low-rate-fast"))
        self.assertEqual(policy.check_profile(" Low-Rate-Fast "), "low-rate-fast")

    def test_steps_partial_and_validation(self):
        p = self.make("No UDP", steps={"udp": False, "nuclei": False})
        self.assertFalse(p["steps"]["udp"])
        self.assertEqual(p["steps"]["ports"], policy.PROFILES["standard"]["ports"])   # default base: Standard
        for data, msg in (({"name": ""}, "name"), ({"name": "X", "steps": {"warp": True}}, "unknown step"),
                          ({"name": "X", "steps": {"verify": False}}, "needs nmap verification"),
                          ({"name": "X", "tuning": {"nessus_pass": "1"}}, "not a setting"),
                          ({"name": "X", "tuning": {"fast_rate": 0}}, "between 1"),
                          ({"name": "X", "tuning": {"udp_major_ports": "53,99999"}}, "ports"),
                          ({"name": "X", "key": "fast"}, "reserved"), ({"name": "X", "key": "Bad Key"}, "key must"),
                          ({"name": "No UDP"}, "already exists"), ({"name": "standard"}, "already exists"),
                          ({"name": "X", "from": "nope"}, "no profile")):
            _p, errs = policy.create_profile(data)
            self.assertTrue(errs and msg in errs[0], (data, errs))

    def test_rename_edit_duplicate_keep_the_key(self):
        p = self.make("A")
        q, errs = policy.update_profile(p["key"], {"name": "A renamed", "description": "mine", "steps": {"udp": False},
                                                   "tuning": {"fast_rate": "500", "host_timeout": 60}})
        self.assertEqual(errs, [])
        self.assertEqual((q["key"], q["name"], q["description"]), ("a", "A renamed", "mine"))
        self.assertFalse(q["steps"]["udp"])
        self.assertEqual(q["tuning"], {"fast_rate": "500", "host_timeout": "60"})
        q, _ = policy.update_profile("a", {"tuning": {}})
        self.assertEqual(q["tuning"], {})
        d, errs = policy.duplicate_profile("a")
        self.assertEqual((errs, d["name"], d["steps"]), ([], "A renamed copy", q["steps"]))
        d2, _ = policy.duplicate_profile("complete")
        self.assertEqual((d2["name"], d2["steps"]), ("Complete copy", policy.PROFILES["complete"]))
        _q, errs = policy.update_profile("a", {"colour": "red"})
        self.assertIn("unknown field", errs[0])

    def test_custom_tuning_replaces_the_setting(self):
        self.make("Gentle", **{"from": "fast"}, tuning={"fast_rate": "200", "verify_workers": "4"})
        s = {**db.DEFAULT_SETTINGS, "fast_rate": "3000", "verify_workers": "16"}
        e = policy.run_settings(s, "ondemand", "gentle")
        self.assertEqual((e["fast_rate"], e["verify_workers"]), ("200", "4"))   # lowered, and a smaller pool
        self.assertEqual(e["udp_enabled"], "0")                                 # Fast's steps
        e2 = policy.run_settings(s, "ondemand", "fast")                         # the built-in only tightens
        self.assertEqual(e2["verify_workers"], "32")

    def test_command_preview_uses_the_profiles_tuning(self):
        self.make("Slow", tuning={"fast_rate": "150"})
        cmds = scanner.command_preview(policy.for_run("ondemand", "slow"), db.get_settings(), profile="slow")
        self.assertIn("150", " ".join(c["cmd"] for c in cmds["ports"]))

    def test_old_databases_gain_the_columns(self):
        c = self.c
        self.assertIn("scan_profile", {r[1] for r in c.execute("PRAGMA table_info(targets)")})
        self.assertIn("profile", {r[1] for r in c.execute("PRAGMA table_info(scan_policies)")})
        c.executescript("""DROP TABLE scan_policies; CREATE TABLE scan_policies (cadence TEXT PRIMARY KEY, steps TEXT NOT NULL,
                           updated_at TEXT, updated_by TEXT); DROP TABLE scan_profiles;""")
        policy.init_schema(c)
        self.assertIn("profile", {r[1] for r in c.execute("PRAGMA table_info(scan_policies)")})
        self.assertEqual(policy.list_profiles()[-1]["key"], "complete")
        policy.init_schema(c)   # idempotent


# ------------------------------------------------------------------ cadences that follow a profile, deleting
class CadenceAndDeleteTests(DBCase):
    def test_a_cadence_follows_a_profile_and_sees_its_edits(self):
        self.make("Weekly lite", **{"from": "basic"})
        _all, errs = policy.save({"weekly": "weekly-lite"})
        self.assertEqual(errs, {})
        self.assertEqual(policy.get("weekly"), policy.PROFILES["basic"])
        self.assertEqual(policy.cadence_profile_key("weekly"), "weekly-lite")
        policy.update_profile("weekly-lite", {"steps": {"identity": False}})
        self.assertFalse(policy.get("weekly")["identity"])
        self.assertEqual(policy.run_profile("weekly"), "weekly-lite")
        # sending steps stops following
        policy.save({"weekly": {"identity": True}})
        self.assertEqual(policy.cadence_profiles(), {})
        self.assertEqual(policy.cadence_profile_key("ondemand"), "standard")
        _a, errs = policy.save({"weekly": "nope"})
        self.assertIn("profile must be one of", errs["weekly"][0])

    def test_delete_refused_in_use_then_reassigned(self):
        self.make("P1", **{"from": "medium"})
        self.make("P2")
        tid = self.add_target(profile="p1")
        policy.save({"weekly": "p1"})
        res, errs, use = policy.delete_profile("p1")
        self.assertIsNone(res)
        self.assertIn("in use", errs[0])
        self.assertEqual((use["seed_count"], use["cadences"]), (1, ["weekly"]))
        res, errs, _ = policy.delete_profile("p1", reassign="p1")
        self.assertIn("another profile", errs[0])
        res, errs, _ = policy.delete_profile("p1", reassign="")   # back to the default
        self.assertEqual(errs, [])
        self.assertEqual((res["reassigned_seeds"], res["cadences"]), (1, ["weekly"]))
        self.assertEqual(db.one("SELECT scan_profile FROM targets WHERE id=?", (tid,))["scan_profile"], "")
        self.assertEqual(policy.get("weekly"), policy.PROFILES["medium"])   # keeps the steps it was running
        self.assertFalse(policy.is_profile("p1"))
        self.make("P3")
        self.c.execute("UPDATE targets SET scan_profile='p3' WHERE id=?", (tid,)); self.c.commit()
        res, errs, _ = policy.delete_profile("p3", reassign="p2")
        self.assertEqual(db.one("SELECT scan_profile FROM targets WHERE id=?", (tid,))["scan_profile"], "p2")


# ------------------------------------------------------------------ a seed's own profile in scans
class SeedProfileTests(DBCase):
    def test_run_scan_uses_the_seeds_profile(self):
        self.make("Mine", **{"from": "fast"})
        tid = self.add_target(profile="mine")
        plain = self.add_target("45.33.32.157")
        with mock.patch.object(scanner.threading, "Thread"):
            jid = scanner.run_scan(tid, trigger="manual", mode="full", policy="ondemand")
            self.assertEqual(scanner.JOBS.pop(jid)["scan_profile"], "mine")
            jid = scanner.run_scan(tid, trigger="manual", mode="full", policy="ondemand", scan_profile="complete")
            self.assertEqual(scanner.JOBS.pop(jid)["scan_profile"], "complete")   # a run's own choice wins
            jid = scanner.run_scan(plain, trigger="manual", mode="full", policy="ondemand")
            self.assertIsNone(scanner.JOBS.pop(jid)["scan_profile"])
            jid = scanner.run_scan(tid, trigger="manual", mode="passive")
            self.assertIsNone(scanner.JOBS.pop(jid)["scan_profile"])

    def test_a_deleted_or_unknown_profile_falls_back_to_the_policy(self):
        tid = self.add_target(profile="gone")
        self.assertIsNone(policy.seed_profile(tid))
        with mock.patch.object(scanner.threading, "Thread"):
            jid = scanner.run_scan(tid, trigger="manual", mode="full", policy="ondemand")
        self.assertIsNone(scanner.JOBS.pop(jid)["scan_profile"])

    def test_batches_and_all_seeds_split_by_profile(self):
        self.make("Mine", **{"from": "fast"})
        a = self.add_target("45.33.32.1", profile="mine")
        b = self.add_target("45.33.32.2")
        c = self.add_target("45.33.32.3", profile="mine")
        calls = []
        real = scanner.run_scan

        def spy(tid=None, *a_, **kw):
            calls.append((tid, sorted(kw.get("target_ids") or []), kw.get("scan_profile")))
            if kw.get("target_ids") and len(kw["target_ids"]) > 1:
                return 1
            return 2
        with mock.patch.object(scanner, "run_scan", side_effect=spy):
            real(None, trigger="manual", mode="full", policy="ondemand", target_ids=[a, b, c])
            self.assertEqual(sorted(calls, key=str), sorted([(None, [a, c], "mine"), (None, [b], None)], key=str))
            calls.clear()
            real(None, trigger="manual", mode="full", policy="ondemand")   # every enabled seed
            self.assertEqual(sorted(calls, key=str), sorted([(None, [a, c], "mine"), (None, [b], None)], key=str))

    def test_scheduler_batches_seeds_by_profile(self):
        self.make("Mine", **{"from": "fast"})
        db.set_settings({"auto_scan_minutes": "60", "scan_batch_ips": "256"})
        ids = [self.add_target(f"45.33.32.{i}", schedule=60, profile="mine" if i % 2 else "") for i in range(1, 5)]
        calls = []

        def fake_run(tid=None, *a, **kw):
            calls.append((sorted(kw.get("target_ids") or [tid]), kw.get("scan_profile"), kw.get("policy")))
            return 7
        with mock.patch.object(scanner, "run_scan", side_effect=fake_run), \
             mock.patch.object(scanner, "jobs_snapshot", return_value=[]):
            scanner.scheduler_tick()
        self.assertEqual(sorted(calls, key=str), sorted([([ids[0], ids[2]], "mine", "weekly"),
                                                        ([ids[1], ids[3]], None, "weekly")], key=str))

    def test_remote_job_and_push_resolve_a_saved_profile(self):
        self.make("Gentle", **{"from": "fast"}, tuning={"fast_rate": "200"})
        tid = self.add_target()
        node, token = remote.create_node("probe-a", "tester")
        auth_ = remote.authenticate_node(node["id"], token)
        t = db.one("SELECT * FROM targets WHERE id=?", (tid,))
        _rid, sid = remote.dispatch(node["id"], t, mode="full", profile="gentle")
        self.assertEqual(db.one("SELECT scan_profile FROM scans WHERE id=?", (sid,))["scan_profile"], "gentle")
        job = remote.next_job(auth_, {}, "127.0.0.1")
        self.assertEqual((job["profile"], job["settings"]["fast_rate"], job["settings"]["udp_enabled"]), ("gentle", "200", "0"))
        self.assertEqual(sync._settings_for({"policy": "ondemand", "scan_profile": "gentle"})["fast_rate"], "200")

    def test_seed_schedule_fields(self):
        self.make("Mine", **{"from": "fast"})
        db.set_settings({"weekly_scan_enabled": "1"})
        a = self.add_target("45.33.32.1", profile="mine")
        b = self.add_target("45.33.32.2", schedule=60)
        past = db.now() - timedelta(minutes=30)
        self.c.execute("UPDATE targets SET last_scan_at=? WHERE id=?", (db.iso(past), b)); self.c.commit()
        rows = policy.seed_schedule(db.rows("SELECT * FROM targets ORDER BY id"))
        ra, rb = rows
        self.assertEqual((ra["scan_profile"], ra["scan_profile_name"], ra["scheduled_profile"], ra["scheduled_source"]),
                         ("mine", "Mine", "mine", "seed"))
        self.assertEqual((rb["scan_profile"], rb["scheduled_profile"], rb["scheduled_profile_name"], rb["ondemand_profile"]),
                         ("", "standard", "Standard", "standard"))
        self.assertEqual(rb["next_scan_at"], db.iso(past + timedelta(minutes=60)))
        self.assertTrue(ra["next_scan_at"])   # never scanned: due now
        db.set_settings({"weekly_scan_enabled": "0"})
        rows = policy.seed_schedule(db.rows("SELECT * FROM targets ORDER BY id"))
        self.assertIsNone(rows[0]["next_scan_at"])   # no interval, weekly off, scheduler off


# ------------------------------------------------------------------ the API
class ApiTests(DBCase):
    @classmethod
    def setUpClass(cls):
        from fastapi.testclient import TestClient
        from easm import server
        cls._token = mock.patch.dict(os.environ, {"EASM_API_TOKEN": "named-profiles-token"})
        cls._token.start()
        cls.client = TestClient(server.app, headers={"Authorization": "Bearer named-profiles-token"})

    @classmethod
    def tearDownClass(cls):
        cls._token.stop()

    def test_crud(self):
        cl = self.client
        d = cl.get("/api/easm/profiles").json()
        self.assertEqual([p["key"] for p in d["profiles"]], list(policy.PROFILE_ORDER))
        self.assertFalse(d["profiles"][0]["editable"])
        self.assertEqual(d["cadences"]["ondemand"]["profile"], "standard")
        r = cl.post("/api/easm/profiles", json={"name": "Night", "from": "medium", "steps": {"udp": False},
                                                 "tuning": {"fast_rate": 300}})
        self.assertEqual(r.status_code, 200, r.text)
        p = r.json()["profile"]
        self.assertEqual((p["key"], p["steps"]["udp"], p["tuning"], p["used_by"]["seed_count"]), ("night", False, {"fast_rate": "300"}, 0))
        self.assertIn("summary", p)
        self.assertEqual(cl.post("/api/easm/profiles", json={"name": "Night"}).status_code, 400)
        r = cl.put("/api/easm/profiles/night", json={"name": "Night owl", "steps": {"katana": True}})
        self.assertEqual(r.json()["profile"]["name"], "Night owl")
        self.assertEqual(cl.put("/api/easm/profiles/fast", json={"name": "x"}).status_code, 403)
        self.assertEqual(cl.put("/api/easm/profiles/nope", json={"name": "x"}).status_code, 404)
        r = cl.post("/api/easm/profiles/fast/duplicate", json={"name": "Fast slow rate"})
        self.assertEqual(r.json()["profile"]["key"], "fast-slow-rate")
        one = cl.get("/api/easm/profiles/night").json()
        self.assertIn("ports", one["commands"])
        self.assertEqual(one["used_by"]["seeds"], [])
        tid = self.add_target(profile="night")
        r = cl.delete("/api/easm/profiles/night")
        self.assertEqual(r.status_code, 409)
        self.assertEqual(r.json()["usage"]["seed_count"], 1)
        r = cl.delete("/api/easm/profiles/night?reassign=fast")
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(db.one("SELECT scan_profile FROM targets WHERE id=?", (tid,))["scan_profile"], "fast")
        self.assertEqual(cl.delete("/api/easm/profiles/basic").status_code, 403)

    def test_steps_catalogue_and_preview(self):
        d = self.client.get("/api/easm/profiles/steps").json()
        keys = [s["key"] for s in d["steps"]]
        self.assertNotIn("bbot", keys)
        self.assertEqual(set(keys), set(policy.STEP_KEYS) - set(policy.REMOVED_STEPS))
        types = {s["key"]: s["type"] for s in d["steps"]}
        self.assertEqual((types["udp"], types["web"], types["ports"], types["nmap_mode"]), ("bool", "tools", "choice", "choice"))
        self.assertTrue(any(t["key"] == "fast_rate" for t in d["tuning"]))
        self.assertFalse(any(t["key"] in db.SECRET_SETTINGS for t in d["tuning"]))
        r = self.client.post("/api/easm/profiles/preview", json={"from": "fast", "steps": {"udp": True},
                                                                  "tuning": {"fast_rate": 123}})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertTrue(r.json()["steps"]["udp"])
        self.assertIn("123", " ".join(c["cmd"] for c in r.json()["commands"]["ports"]))
        self.assertEqual(self.client.post("/api/easm/profiles/preview", json={"steps": {"verify": False}}).status_code, 400)

    def test_seed_profile_endpoints(self):
        policy.create_profile({"name": "Mine", "from": "fast"})
        a, b = self.add_target("45.33.32.1"), self.add_target("45.33.32.2")
        self.assertEqual(self.client.put(f"/api/easm/targets/{a}", json={"scan_profile": "mine"}).status_code, 200)
        self.assertEqual(self.client.put(f"/api/easm/targets/{a}", json={"scan_profile": "turbo"}).status_code, 400)
        rows = {r["id"]: r for r in self.client.get("/api/easm/targets").json()["rows"]}
        self.assertEqual((rows[a]["scan_profile"], rows[a]["scan_profile_name"], rows[a]["scheduled_profile"]),
                         ("mine", "Mine", "mine"))
        self.assertEqual((rows[b]["scan_profile"], rows[b]["scheduled_profile"]), ("", "standard"))
        self.assertIn("next_scan_at", rows[b])
        r = self.client.post("/api/easm/targets/scan-profile", json={"ids": [a, b, 999], "scan_profile": "complete"})
        self.assertEqual(r.json(), {"ok": True, "updated": 2, "scan_profile": "complete", "scan_profile_name": "Complete",
                                    "missing": [999]})
        r = self.client.post("/api/easm/targets/scan-profile", json={"ids": [a], "scan_profile": ""})
        self.assertEqual(r.json()["scan_profile"], "")
        from easm import server
        q = {r["id"]: r for r in server._scan_queue()["targets"]}   # the Scan Console's seed list (/overview)
        self.assertEqual((q[b]["scan_profile"], q[b]["scheduled_profile_name"]), ("complete", "Complete"))
        self.assertNotIn("last_attempt_at", q[b])
        r = self.client.post("/api/easm/targets", json={"value": "45.33.32.9", "scan_profile": "Mine", "autoscan": False})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(db.one("SELECT scan_profile FROM targets WHERE id=?", (r.json()["id"],))["scan_profile"], "mine")
        self.assertEqual(self.client.post("/api/easm/targets", json={"value": "45.33.32.10", "scan_profile": "turbo",
                                                                      "autoscan": False}).status_code, 400)
        names = [p["key"] for p in self.client.get("/api/easm/scan/profiles").json()["profiles"]]
        self.assertEqual(names[-1], "mine")
        with mock.patch.object(scanner, "run_scan", return_value=7) as rs:
            r = self.client.post("/api/easm/scan", json={"target_id": b, "profile": "mine"})
            self.assertEqual(rs.call_args.kwargs["scan_profile"], "mine")
            self.client.put(f"/api/easm/targets/{a}", json={"scan_profile": "mine"})
            r = self.client.post("/api/easm/scan", json={"target_id": a})   # no profile: the seed's own
            self.assertEqual((r.json()["profile"], rs.call_args.kwargs["scan_profile"]), ("mine", "mine"))
        node, _tok = remote.create_node("probe-b", "tester")
        r = self.client.post("/api/easm/scan", json={"target_id": a, "node_id": node["id"]})
        self.assertEqual(r.json()["profile"], "mine")
        self.assertEqual(db.one("SELECT profile FROM remote_jobs WHERE target_id=?", (a,))["profile"], "mine")

    def test_policies_endpoint_links_a_cadence(self):
        policy.create_profile({"name": "Weekly lite", "from": "basic"})
        r = self.client.put("/api/easm/policies", json={"cadence_profiles": {"weekly": "weekly-lite"}})
        self.assertEqual(r.status_code, 200, r.text)
        d = r.json()
        self.assertEqual((d["cadence_profiles"]["weekly"], d["profile_of"]["weekly"]), ("weekly-lite", "weekly-lite"))
        self.assertEqual(d["policies"]["weekly"], policy.PROFILES["basic"])
        self.assertIn("weekly-lite", [p["key"] for p in d["profiles"]])
        r = self.client.put("/api/easm/policies", json={"cadence_profiles": {"weekly": ""}})
        self.assertEqual(r.json()["cadence_profiles"]["weekly"], "")
        self.assertEqual(self.client.get("/api/easm/policies/preview?profile=weekly-lite").status_code, 200)


if __name__ == "__main__":
    unittest.main()

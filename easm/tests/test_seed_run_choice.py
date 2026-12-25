"""Scan now's explicit per-run choice: profile "seed" (each seed's own profile, else the On-demand policy — the
default), "policy" / "default" (the On-demand policy, ignoring seeds' own profiles) or a profile key; the profile each
seed actually runs with in the response; scans.profile_source (run | seed | cadence) for local, remote, scheduled and
synced runs; GET /api/easm/targets/{id}; PUT changing a seed's profile and schedule together, followed by the
scheduler. Throw-away SQLite only. Run:
    python -m pytest easm/tests/test_seed_run_choice.py -q
"""
import os
import shutil
import tempfile
import time
import unittest
from unittest import mock

from easm import db, policy, remote, scanner, sync

_TMP = None
_ORIG_DB = None


def setUpModule():
    global _TMP, _ORIG_DB
    _TMP = tempfile.mkdtemp(prefix="easm-seed-run-")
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

    def tearDown(self):
        scanner.JOBS.clear()

    def add_target(self, value="45.33.32.156", schedule=0, profile=""):
        cur = self.c.execute("""INSERT INTO targets(label, value, kind, enabled, authorized, schedule_minutes, max_ips,
                                created_at, scan_profile) VALUES (?,?, 'ip', 1, 1, ?, 256, ?, ?)""",
                             (value, value, schedule, db.iso(), profile))
        self.c.commit()
        return cur.lastrowid

    def make(self, name="Mine", **kw):
        p, errs = policy.create_profile({"name": name, "from": "fast", **kw}, who="tester")
        self.assertEqual(errs, [])
        return p


class ChoiceTests(DBCase):
    def test_parse_run_choice(self):
        self.make()
        for v in (None, "", "seed", " Seed ", "own"):
            self.assertEqual(policy.parse_run_choice(v), ("seed", None), v)
        for v in ("policy", "default", "DEFAULT", "none", "cadence", "ondemand"):
            self.assertEqual(policy.parse_run_choice(v), ("policy", None), v)
        self.assertEqual(policy.parse_run_choice("Fast"), ("profile", "fast"))
        self.assertEqual(policy.parse_run_choice("mine"), ("profile", "mine"))
        with self.assertRaises(ValueError):
            policy.parse_run_choice("turbo")
        self.assertIn("seed", policy.RESERVED_KEYS)   # a saved profile can never be keyed like a choice

    def test_run_plan(self):
        self.make()
        a = db.one("SELECT * FROM targets WHERE id=?", (self.add_target("45.33.32.1", profile="mine"),))
        b = db.one("SELECT * FROM targets WHERE id=?", (self.add_target("45.33.32.2"),))
        src = lambda rows: [(r["profile"], r["profile_source"]) for r in rows]   # noqa: E731
        self.assertEqual(src(policy.run_plan([a, b], "seed")), [("mine", "seed"), ("standard", "cadence")])
        self.assertEqual(src(policy.run_plan([a, b], "policy")), [("standard", "cadence"), ("standard", "cadence")])
        self.assertEqual(src(policy.run_plan([a, b], "profile", "basic")), [("basic", "run"), ("basic", "run")])
        self.assertEqual(src(policy.run_plan([a], "seed", mode="passive")), [(None, None)])
        self.assertEqual(policy.run_plan([a], "seed")[0]["profile_name"], "Mine")


class RunScanTests(DBCase):
    def test_profile_source_on_the_job(self):
        self.make()
        tid = self.add_target(profile="mine")
        with mock.patch.object(scanner.threading, "Thread"):
            j = scanner.JOBS.pop(scanner.run_scan(tid, trigger="manual", mode="full", policy="ondemand"))
            self.assertEqual((j["scan_profile"], j["profile_source"]), ("mine", "seed"))
            j = scanner.JOBS.pop(scanner.run_scan(tid, trigger="manual", mode="full", policy="ondemand", seed_profiles=False))
            self.assertEqual((j["scan_profile"], j["profile_source"]), (None, "cadence"))
            j = scanner.JOBS.pop(scanner.run_scan(tid, trigger="manual", mode="full", policy="ondemand", scan_profile="complete"))
            self.assertEqual((j["scan_profile"], j["profile_source"]), ("complete", "run"))
            j = scanner.JOBS.pop(scanner.run_scan(tid, trigger="manual", mode="passive", policy="ondemand"))
            self.assertEqual((j["scan_profile"], j["profile_source"]), (None, None))

    def test_all_seeds_with_policy_is_one_job_and_seed_splits(self):
        self.make()
        a = self.add_target("45.33.32.1", profile="mine")
        b = self.add_target("45.33.32.2")
        calls = []
        real = scanner.run_scan

        def spy(tid=None, *a_, **kw):
            calls.append((sorted(kw.get("target_ids") or []), kw.get("scan_profile"), kw.get("profile_source")))
            return 1
        with mock.patch.object(scanner, "run_scan", side_effect=spy), mock.patch.object(scanner.threading, "Thread"):
            jid = real(None, trigger="manual", mode="full", policy="ondemand", seed_profiles=False)
            self.assertEqual(calls, [])   # no split: one job of every seed on the policy
            self.assertEqual((scanner.JOBS[jid]["scan_profile"], scanner.JOBS[jid]["profile_source"]), (None, "cadence"))
            real(None, trigger="manual", mode="full", policy="ondemand")
            self.assertEqual(sorted(calls, key=str), sorted([([a], "mine", "seed"), ([b], None, None)], key=str))

    def test_the_worker_records_profile_source(self):
        self.make()
        tid = self.add_target(profile="mine")
        job = scanner._new_job("t", "full", tid)
        job.update(scan_profile="mine", profile_source="seed")
        with mock.patch.object(scanner, "_resume_since", side_effect=RuntimeError("stop here")):
            scanner._worker_guarded(job, tid, None, "manual", "full", [], False, "ondemand")
        row = db.one("SELECT policy, scan_profile, profile_source FROM scans WHERE target_id=?", (tid,))
        self.assertEqual((row["policy"], row["scan_profile"], row["profile_source"]), ("ondemand", "mine", "seed"))

    def test_remote_dispatch_records_profile_source(self):
        tid = self.add_target()
        node, _ = remote.create_node("probe-a", "tester")
        t = db.one("SELECT * FROM targets WHERE id=?", (tid,))
        _rid, sid = remote.dispatch(node["id"], t, mode="full", profile=None, profile_source="cadence")
        row = db.one("SELECT scan_profile, profile_source, policy FROM scans WHERE id=?", (sid,))
        self.assertEqual((row["scan_profile"], row["profile_source"], row["policy"]), (None, "cadence", "ondemand"))
        self.c.execute("UPDATE remote_jobs SET status='done'"); self.c.commit()
        _rid, sid = remote.dispatch(node["id"], t, mode="full", profile="fast")   # no source given: a chosen profile
        self.assertEqual(db.one("SELECT profile_source FROM scans WHERE id=?", (sid,))["profile_source"], "run")
        self.c.execute("UPDATE remote_jobs SET status='done'"); self.c.commit()
        _rid, sid = remote.dispatch(node["id"], t, mode="passive", profile="fast", profile_source="run")
        self.assertIsNone(db.one("SELECT profile_source FROM scans WHERE id=?", (sid,))["profile_source"])

    def test_sync_pending_carries_profile_source(self):
        tid = self.add_target()
        self.c.execute("""INSERT INTO scans(target_id, kind, status, started_at, finished_at, policy, scan_profile, profile_source)
                          VALUES (?, 'full', 'ok', ?, ?, 'ondemand', 'fast', 'seed')""", (tid, db.iso(), db.iso()))
        self.c.commit()
        sync.ensure()
        rows = sync.pending(include_old=True)
        self.assertEqual(rows[0]["profile_source"], "seed")


class SchedulerTests(DBCase):
    @classmethod
    def setUpClass(cls):
        from fastapi.testclient import TestClient
        from easm import server
        cls._token = mock.patch.dict(os.environ, {"EASM_API_TOKEN": "seed-run-token"})
        cls._token.start()
        cls.client = TestClient(server.app, headers={"Authorization": "Bearer seed-run-token"})

    @classmethod
    def tearDownClass(cls):
        cls._token.stop()

    def tick(self):
        calls = []

        def fake_run(tid=None, *a, **kw):
            calls.append((sorted(kw.get("target_ids") or [tid]), kw.get("scan_profile"), kw.get("profile_source")))
            return 7
        with mock.patch.object(scanner, "run_scan", side_effect=fake_run), \
             mock.patch.object(scanner, "jobs_snapshot", return_value=[]):
            scanner.scheduler_tick()
        return calls

    def test_put_profile_and_schedule_together_then_the_scheduler_follows(self):
        self.make()
        db.set_settings({"auto_scan_minutes": "60"})
        tid = self.add_target()
        self.assertEqual(self.tick(), [])   # no repeat interval and weekly off: never due
        r = self.client.put(f"/api/easm/targets/{tid}", json={"scan_profile": "mine", "schedule_minutes": 120})
        self.assertEqual(r.status_code, 200, r.text)
        seed = r.json()["seed"]
        self.assertEqual((seed["scan_profile"], seed["scheduled_profile"], seed["scheduled_source"], seed["schedule_minutes"]),
                         ("mine", "mine", "seed", 120))
        self.assertTrue(seed["next_scan_at"])
        self.assertEqual(self.tick(), [([tid], "mine", "seed")])
        r = self.client.put(f"/api/easm/targets/{tid}", json={"scan_profile": "default"})
        self.assertEqual(r.json()["seed"]["scheduled_source"], "weekly_policy")
        self.assertEqual(self.tick(), [([tid], None, "cadence")])
        r = self.client.put(f"/api/easm/targets/{tid}", json={"scan_profile": "turbo", "schedule_minutes": 5})
        self.assertEqual(r.status_code, 400)
        self.assertEqual(db.one("SELECT schedule_minutes FROM targets WHERE id=?", (tid,))["schedule_minutes"], 120)


class ApiTests(SchedulerTests):
    def scan(self, **body):
        r = self.client.post("/api/easm/scan", json=body)
        return r

    def test_scan_now_choice_on_one_seed(self):
        self.make()
        tid = self.add_target(profile="mine")
        with mock.patch.object(scanner, "run_scan", return_value=7) as rs:
            d = self.scan(target_id=tid).json()   # default: the seed's own
            kw = rs.call_args.kwargs
            self.assertEqual((kw["scan_profile"], kw["profile_source"], kw["seed_profiles"]), ("mine", "seed", True))
            self.assertEqual((d["profile"], d["profile_choice"], d["profile_source"], d["profile_name"]),
                             ("mine", "seed", "seed", "Mine"))
            self.assertEqual(d["runs"], [{"target_id": tid, "label": "45.33.32.156", "value": "45.33.32.156",
                                          "profile": "mine", "profile_name": "Mine", "profile_source": "seed"}])
            for word in ("policy", "default"):
                d = self.scan(target_id=tid, profile=word).json()
                kw = rs.call_args.kwargs
                self.assertEqual((kw["scan_profile"], kw["profile_source"], kw["seed_profiles"]), (None, "cadence", False))
                self.assertEqual((d["profile"], d["profile_choice"], d["profile_source"], d["effective_profile"]),
                                 (None, "policy", "cadence", "standard"))
            d = self.scan(target_id=tid, profile="basic").json()
            self.assertEqual((rs.call_args.kwargs["scan_profile"], d["profile_source"]), ("basic", "run"))
            d = self.scan(target_id=tid, mode="passive").json()
            self.assertEqual((d["profile"], d["profile_source"], d["runs"][0]["profile_source"]), (None, None, None))
            calls = rs.call_count
            self.assertEqual(self.scan(target_id=tid, profile="turbo").status_code, 400)
            self.assertEqual(self.scan(target_id=tid, mode="fast", profile="basic").status_code, 400)
            self.assertEqual(self.scan(target_id=tid, mode="fast", profile="policy").status_code, 200)
            self.assertEqual(rs.call_count, calls + 1)

    def test_scan_now_choice_on_all_and_several_seeds(self):
        self.make()
        a = self.add_target("45.33.32.1", profile="mine")
        b = self.add_target("45.33.32.2")
        with mock.patch.object(scanner, "run_scan", return_value=7) as rs:
            d = self.scan(profile="policy").json()   # every enabled seed
            self.assertEqual((rs.call_args.args[0], rs.call_args.kwargs["seed_profiles"], rs.call_args.kwargs["scan_profile"]),
                             (None, False, None))
            self.assertEqual({r["target_id"]: (r["profile"], r["profile_source"]) for r in d["runs"]},
                             {a: ("standard", "cadence"), b: ("standard", "cadence")})
            d = self.scan().json()
            self.assertTrue(rs.call_args.kwargs["seed_profiles"])
            self.assertEqual({r["target_id"]: r["profile_source"] for r in d["runs"]}, {a: "seed", b: "cadence"})
            self.assertEqual(d["runs_total"], 2)
            d = self.scan(ips=["45.33.32.1", "45.33.32.2"], profile="policy").json()   # two seeds' assets
            self.assertEqual(d["started"], 2)
            self.assertTrue(all(c.kwargs["seed_profiles"] is False for c in rs.call_args_list[-2:]))
            self.assertEqual({r["profile_source"] for r in d["runs"]}, {"cadence"})

    def test_remote_node_scan_records_the_choice(self):
        self.make()
        tid = self.add_target(profile="mine")
        node, _ = remote.create_node("probe-b", "tester")
        d = self.scan(target_id=tid, node_id=node["id"], profile="policy").json()
        self.assertEqual((d["profile"], d["profile_source"]), (None, "cadence"))
        row = db.one("SELECT scan_profile, profile_source FROM scans WHERE id=?", (d["scan_id"],))
        self.assertEqual((row["scan_profile"], row["profile_source"]), (None, "cadence"))
        self.assertIsNone(db.one("SELECT profile FROM remote_jobs WHERE id=?", (d["remote_job_id"],))["profile"])
        self.c.execute("UPDATE remote_jobs SET status='done'"); self.c.commit()
        d = self.scan(target_id=tid, node_id=node["id"]).json()
        row = db.one("SELECT scan_profile, profile_source FROM scans WHERE id=?", (d["scan_id"],))
        self.assertEqual((row["scan_profile"], row["profile_source"]), ("mine", "seed"))

    def test_seed_rows_one_seed_and_scan_lists(self):
        self.make()
        tid = self.add_target(profile="mine", schedule=60)
        self.c.execute("""INSERT INTO scans(target_id, kind, status, started_at, finished_at, policy, scan_profile, profile_source)
                          VALUES (?, 'full', 'ok', ?, ?, 'ondemand', 'mine', 'seed')""", (tid, db.iso(), db.iso()))
        self.c.execute("""INSERT INTO scans(target_id, kind, status, started_at, finished_at, policy, profile_source)
                          VALUES (NULL, 'full', 'ok', ?, ?, 'weekly', 'cadence')""", (db.iso(), db.iso()))
        self.c.commit()
        one = self.client.get(f"/api/easm/targets/{tid}").json()
        for k in ("scan_profile", "scan_profile_name", "ondemand_profile", "ondemand_profile_name", "scheduled_profile",
                  "scheduled_profile_name", "scheduled_source", "next_scan_at", "schedule_minutes", "enabled"):
            self.assertIn(k, one)
        self.assertEqual((one["last_scan_profile"], one["last_scan_profile_name"], one["last_scan_profile_source"]),
                         ("mine", "Mine", "seed"))
        rows = self.client.get("/api/easm/targets").json()["rows"]
        self.assertEqual(rows[0]["last_scan_profile_name"], "Mine")
        self.assertEqual(self.client.get("/api/easm/targets/9999").status_code, 404)
        runs = self.client.get("/api/easm/scan/status").json()["runs"]
        self.assertEqual([(r["profile_source"], r["scan_profile_name"]) for r in runs],
                         [("cadence", "Weekly scan policy"), ("seed", "Mine")])
        from easm import server
        q = {r["id"]: r for r in server._scan_queue()["targets"]}
        self.assertEqual((q[tid]["last_scan_profile"], q[tid]["last_scan_profile_name"]), ("mine", "Mine"))
        d = self.client.get("/api/easm/scan/profiles").json()
        self.assertEqual([c["key"] for c in d["choices"]], ["seed", "policy"])


if __name__ == "__main__":
    unittest.main()

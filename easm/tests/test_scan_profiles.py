"""Scan profiles Fast and Medium, and a profile chosen for one run (Scan now / Run now / re-run): the profile list,
the per-profile tuning, the command preview, run_scan → worker → scans.scan_profile, POST /api/easm/scan with
`profile`, a remote scanner's job settings and a laptop push. Throw-away SQLite only. Run:
    python -m pytest easm/tests/test_scan_profiles.py -q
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
    _TMP = tempfile.mkdtemp(prefix="easm-profiles-test-")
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

    def add_target(self, value="45.33.32.156"):
        cur = self.c.execute("""INSERT INTO targets(label, value, kind, enabled, authorized, schedule_minutes, max_ips,
                                created_at) VALUES (?,?, 'ip', 1, 1, 0, 256, ?)""", (value, value, db.iso()))
        self.c.commit()
        return cur.lastrowid


# ------------------------------------------------------------------ the profiles themselves
class ProfileTests(unittest.TestCase):
    def test_order_labels_notes_and_every_profile_is_valid(self):
        self.assertEqual(list(policy.PROFILES), ["fast", "basic", "medium", "standard", "complete"])
        self.assertEqual(policy.PROFILE_ORDER, tuple(policy.PROFILES))
        for k, pol in policy.PROFILES.items():
            self.assertTrue(policy.PROFILE_LABEL[k] and policy.PROFILE_NOTE[k], k)
            ok, errs = policy.validate(pol)
            self.assertEqual(errs, [], k)
            self.assertEqual(ok, pol, k)                 # canonical form, so profile_of finds it again
            self.assertEqual(policy.profile_of(pol), k)  # no two profiles share the same steps
        self.assertEqual([p["key"] for p in policy.profiles_brief()], list(policy.PROFILE_ORDER))

    def test_fast_is_the_lightest_active_scan(self):
        f = policy.PROFILES["fast"]
        self.assertEqual(f["passive"], ["internetdb"])          # InternetDB ports go to nmap with the sweep's
        self.assertEqual((f["ports"], f["engines"], f["nmap_mode"]), ("top", ["masscan"], "fast"))
        self.assertTrue(f["verify"] and f["identity"])
        self.assertEqual(f["web"], ["httpx", "tlsx"])            # web title / tech / headers + certificate
        for k in ("udp", "katana", "nuclei", "screenshots", "mirror", "bbot"):
            self.assertFalse(f[k], k)
        self.assertEqual(f["deep"], "off")
        t = policy.PROFILE_TUNING["fast"]
        self.assertEqual(t["warm_top_ports"], 100)
        self.assertLess(t["host_timeout"], int(db.DEFAULT_SETTINGS["host_timeout"]))
        self.assertGreater(t["verify_workers"], int(db.DEFAULT_SETTINGS["verify_workers"]))

    def test_medium_sits_between_fast_and_standard(self):
        m, f, s = policy.PROFILES["medium"], policy.PROFILES["fast"], policy.PROFILES["standard"]
        self.assertEqual((m["ports"], m["nmap_mode"]), ("top", "standard"))   # no full sweep (Standard: auto)
        self.assertTrue(m["udp"] and m["screenshots"])
        self.assertFalse(m["katana"] or m["mirror"])
        self.assertIn("sslscan", m["web"])
        self.assertNotIn("testssl", m["web"])
        self.assertTrue(set(f["passive"]) < set(m["passive"]) < set(s["passive"]))
        # nuclei is on in Medium wherever the step is offered; a removed step stays off (validate forces it)
        self.assertEqual(m["nuclei"], "nuclei" not in policy.REMOVED_STEPS)
        self.assertEqual(len(policy.MEDIUM_UDP_PORTS), 20)
        self.assertIn(5060, policy.MEDIUM_UDP_PORTS)

    def test_check_profile(self):
        for blank in (None, "", "  ", "policy", "default"):
            self.assertIsNone(policy.check_profile(blank))
        self.assertEqual(policy.check_profile(" Fast "), "fast")
        for k in policy.PROFILES:
            self.assertEqual(policy.check_profile(k), k)
        with self.assertRaises(ValueError) as cm:
            policy.check_profile("turbo")
        self.assertIn("fast, basic, medium, standard, complete", str(cm.exception))


class TuningTests(unittest.TestCase):
    S = dict(db.DEFAULT_SETTINGS)

    def test_fast_tightens_limits_and_raises_parallelism(self):
        e = policy.effective_settings(self.S, policy.PROFILES["fast"])
        self.assertEqual(e["warm_top_ports"], "100")
        self.assertEqual(e["host_timeout"], "90")
        self.assertEqual(e["nmap_script_timeout"], "15")    # empty in Settings: the profile's value
        self.assertEqual(e["verify_workers"], "32")
        self.assertEqual((e["udp_enabled"], e["katana_enabled"], e["screenshot_enabled"]), ("0", "0", "0"))

    def test_an_operators_tighter_limit_or_bigger_pool_stands(self):
        s = dict(self.S, host_timeout="60", verify_workers="64", warm_top_ports="50")
        e = policy.effective_settings(s, policy.PROFILES["fast"])
        self.assertEqual((e["host_timeout"], e["verify_workers"], e["warm_top_ports"]), ("60", "64", "50"))

    def test_medium_probes_the_top_20_udp_ports_unless_settings_name_them(self):
        e = policy.effective_settings(self.S, policy.PROFILES["medium"])
        self.assertEqual(e["udp_enabled"], "1")
        self.assertEqual(scanner.udp_major_ports(e), sorted(policy.MEDIUM_UDP_PORTS))
        own = policy.effective_settings(dict(self.S, udp_major_ports="53,161"), policy.PROFILES["medium"])
        self.assertEqual(own["udp_major_ports"], "53,161")

    def test_the_older_profiles_and_custom_policies_are_not_tuned(self):
        for k in ("basic", "standard", "complete"):
            e = policy.effective_settings(self.S, policy.PROFILES[k])
            for key in ("warm_top_ports", "host_timeout", "verify_workers", "udp_major_ports"):
                self.assertEqual(e.get(key), self.S.get(key), (k, key))
        custom = dict(policy.PROFILES["fast"], identity=False)
        self.assertEqual(policy.profile_of(custom), "custom")
        self.assertEqual(policy.effective_settings(self.S, custom)["warm_top_ports"], self.S["warm_top_ports"])
        # a profile named for the run tunes even when its steps were edited
        self.assertEqual(policy.effective_settings(self.S, custom, "fast")["warm_top_ports"], "100")

    def test_tuning_twice_changes_nothing_more(self):   # a remote scanner's settings arrive already tuned
        once = policy.effective_settings(self.S, policy.PROFILES["fast"])
        self.assertEqual(policy.effective_settings(once, policy.PROFILES["fast"]), once)


class CommandPreviewTests(unittest.TestCase):
    def test_preview_for_every_profile(self):
        s = dict(db.DEFAULT_SETTINGS)
        for k, pol in policy.PROFILES.items():
            cmds = scanner.command_preview(pol, s)
            self.assertNotIn("_error", cmds, k)
            self.assertTrue(cmds.get("ports") and cmds.get("verify"), k)
        fast = scanner.command_preview(policy.PROFILES["fast"], s)
        self.assertNotIn("udp", fast)
        self.assertIn("--host-timeout 90s", fast["verify"][0]["cmd"])
        self.assertIn("--script-timeout 15s", fast["verify"][0]["cmd"])
        med = scanner.command_preview(policy.PROFILES["medium"], s)
        udp = med["udp"][0]["cmd"]
        self.assertIn("5060", udp)
        self.assertNotIn("47808", udp)    # in the built-in UDP list, not in Medium's top 20


# ------------------------------------------------------------------ storage and the policies page
class StoredPolicyTests(DBCase):
    def test_a_policy_saved_as_fast_or_medium_reads_back_as_that_profile(self):
        saved, errs = policy.save({"ondemand": policy.PROFILES["fast"], "weekly": policy.PROFILES["medium"]}, who="t")
        self.assertEqual(errs, {})
        got = policy.get_all()
        self.assertEqual(policy.profile_of(got["ondemand"]), "fast")
        self.assertEqual(policy.profile_of(got["weekly"]), "medium")

    def test_policies_saved_as_the_older_profiles_still_load(self):
        for k in ("basic", "standard", "complete"):
            saved, errs = policy.save({"ondemand": policy.PROFILES[k]}, who="t")
            self.assertEqual(errs, {})
            self.assertEqual(policy.profile_of(policy.get("ondemand")), k)

    def test_overview_lists_the_profiles_with_their_commands(self):
        d = policy.overview()
        self.assertEqual([p["key"] for p in d["profiles"]], list(policy.PROFILE_ORDER))
        fast = d["profiles"][0]
        self.assertEqual(fast["steps"], policy.PROFILES["fast"])
        self.assertEqual(fast["tuning"]["warm_top_ports"], 100)
        self.assertIn("<top-100+major", fast["commands"]["ports"][0]["cmd"])
        policy.save({"ondemand": policy.PROFILES["fast"]}, who="t")
        d = policy.overview()   # a policy saved as Fast previews Fast's tuned commands
        self.assertEqual(d["profile_of"]["ondemand"], "fast")
        self.assertIn("<top-100+major", d["commands"]["ondemand"]["ports"][0]["cmd"])

    def test_old_databases_gain_the_columns(self):
        cols = {r[1] for r in self.c.execute("PRAGMA table_info(scans)")}
        self.assertIn("scan_profile", cols)
        self.assertIn("profile", {r[1] for r in self.c.execute("PRAGMA table_info(remote_jobs)")})
        policy.init_schema(self.c)   # idempotent


# ------------------------------------------------------------------ one run with a chosen profile
class RunWithProfileTests(DBCase):
    def test_run_scan_carries_the_profile_for_a_full_scan_only(self):
        tid = self.add_target()
        with mock.patch.object(scanner.threading, "Thread"):
            jid = scanner.run_scan(tid, trigger="manual", mode="full", policy="ondemand", scan_profile="fast")
            self.assertEqual(scanner.JOBS[jid]["scan_profile"], "fast")
            scanner.JOBS.pop(jid, None)
            jid = scanner.run_scan(tid, trigger="manual", mode="passive", policy="ondemand", scan_profile="fast")
            self.assertIsNone(scanner.JOBS[jid]["scan_profile"])
            scanner.JOBS.pop(jid, None)

    def test_the_worker_runs_the_chosen_profile_and_records_it(self):
        """The On-demand policy (Standard: UDP on) is not what runs when the run names Fast: no UDP, the top-100
        sweep, and the scan row says fast."""
        tid = self.add_target()
        self.assertTrue(policy.get("ondemand")["udp"])
        seen = {}

        def fake_disc(value, profile, s, phase, cancel_event=None, ports=None, errors=None, exclude=None, status=None):
            seen.setdefault("ports", []).append(ports)
            seen["top"] = s.get("warm_top_ports")
            return {"45.33.32.156": {80: {"masscan"}}}, []
        with mock.patch.object(scanner, "have", side_effect=lambda t: t == "nmap"), \
             mock.patch.object(scanner, "_fast_discover", side_effect=fake_disc), \
             mock.patch.object(scanner, "_nmap_detail", return_value={"45.33.32.156": {"ports": [
                 {"port": 80, "proto": "tcp", "service": "http", "product": "", "version": "", "source": "nmap"}], "vulns": []}}), \
             mock.patch.object(scanner, "_nmap_udp") as udp, \
             mock.patch.object(scanner, "_run_nuclei") as nuc, \
             mock.patch.object(scanner, "cdn_classify", return_value={}), \
             mock.patch.object(scanner.enrich, "enrich_host", return_value={"ports": [], "vulns": [], "web": [], "failed": set()}) as enr, \
             mock.patch.object(scanner.enrich, "mirror_site") as mir, \
             mock.patch.object(scanner.sources, "passive_many", return_value=[]), \
             mock.patch.object(scanner.sources, "tool_exe", return_value=None), \
             mock.patch.object(scanner, "cached_call", return_value={}), \
             mock.patch.object(scanner.notify, "dispatch", return_value={}):
            self.c.execute("UPDATE targets SET last_full_sweep_at=? WHERE id=?", (db.iso(), tid))
            self.c.execute("INSERT INTO hosts(ip, target_id, up, full_sweep_at) VALUES ('45.33.32.156', ?, 1, ?)", (tid, db.iso()))
            self.c.commit()
            job = scanner._new_job("t", "full", tid)
            job["scan_profile"] = "fast"
            scanner._worker(job, tid, None, "manual", "full", [], False, "ondemand")
        udp.assert_not_called()
        nuc.assert_not_called()
        mir.assert_not_called()
        self.assertEqual(seen["top"], "100")
        self.assertEqual(enr.call_args[0][2]["sslscan_enabled"], "0")   # Fast: curl + whatweb / openssl only
        row = db.one("SELECT policy, scan_profile, status FROM scans WHERE target_id=? ORDER BY id DESC LIMIT 1", (tid,))
        self.assertEqual((row["policy"], row["scan_profile"], row["status"]), ("ondemand", "fast", "ok"))
        self.assertEqual(policy.profile_of(policy.get("ondemand")), "standard")   # the saved policy is untouched


class ApiTests(DBCase):
    @classmethod
    def setUpClass(cls):
        from fastapi.testclient import TestClient
        from easm import server
        cls._token = mock.patch.dict(os.environ, {"EASM_API_TOKEN": "profiles-test-token"})
        cls._token.start()
        cls.client = TestClient(server.app, headers={"Authorization": "Bearer profiles-test-token"})

    @classmethod
    def tearDownClass(cls):
        cls._token.stop()

    def test_profiles_endpoint(self):
        d = self.client.get("/api/easm/scan/profiles").json()
        self.assertEqual([p["key"] for p in d["profiles"]], list(policy.PROFILE_ORDER))
        self.assertEqual(d["ondemand_profile"], "standard")

    def test_scan_now_with_a_profile(self):
        tid = self.add_target()
        with mock.patch.object(scanner, "run_scan", return_value=7) as rs:
            r = self.client.post("/api/easm/scan", json={"target_id": tid, "mode": "full", "profile": "medium"})
            self.assertEqual(r.status_code, 200, r.text)
            self.assertEqual(r.json()["profile"], "medium")
            self.assertEqual(rs.call_args.kwargs["scan_profile"], "medium")
            self.assertEqual(rs.call_args.kwargs["policy"], "ondemand")
            r = self.client.post("/api/easm/scan", json={"target_id": tid, "mode": "full"})   # no profile: the policy
            self.assertIsNone(rs.call_args.kwargs["scan_profile"])
            self.assertIsNone(r.json()["profile"])
            r = self.client.post("/api/easm/scan", json={"ips": ["45.33.32.156"], "profile": "fast"})
            self.assertEqual(rs.call_args.kwargs["scan_profile"], "fast")
            calls = rs.call_count
            for body, msg in (({"target_id": tid, "profile": "turbo"}, "profile must be one of"),
                              ({"target_id": tid, "mode": "passive", "profile": "fast"}, "applies to a full scan")):
                r = self.client.post("/api/easm/scan", json=body)
                self.assertEqual(r.status_code, 400, body)
                self.assertIn(msg, r.json()["detail"])
            self.assertEqual(rs.call_count, calls)   # refused requests started nothing

    def test_scan_lists_return_the_profile_used(self):
        tid = self.add_target()
        self.c.execute("INSERT INTO scans(target_id, kind, status, started_at, policy, scan_profile) VALUES (?, 'full', 'ok', ?, 'ondemand', 'fast')",
                       (tid, db.iso()))
        self.c.commit()
        runs = self.client.get("/api/easm/scan/status").json()["runs"]
        self.assertEqual(runs[0]["scan_profile"], "fast")


class RemoteAndSyncTests(DBCase):
    def test_a_remote_scan_gets_the_profiles_settings(self):
        tid = self.add_target()
        node, token = remote.create_node("probe-a", "tester")
        auth_ = remote.authenticate_node(node["id"], token)
        t = db.one("SELECT * FROM targets WHERE id=?", (tid,))
        rid, sid = remote.dispatch(node["id"], t, mode="full", profile="fast")
        self.assertEqual(db.one("SELECT scan_profile FROM scans WHERE id=?", (sid,))["scan_profile"], "fast")
        job = remote.next_job(auth_, {}, "127.0.0.1")
        self.assertEqual(job["profile"], "fast")
        self.assertEqual((job["settings"]["udp_enabled"], job["settings"]["warm_top_ports"]), ("0", "100"))
        # without a profile the job runs the On-demand policy (Standard: UDP on, top 1,000) as before
        db.get_conn().execute("UPDATE remote_jobs SET status='done'"); db.get_conn().commit()
        rid2, _ = remote.dispatch(node["id"], t, mode="full", profile="bogus")
        job2 = remote.next_job(auth_, {}, "127.0.0.1")
        self.assertEqual((job2["id"], job2["profile"]), (rid2, ""))
        self.assertEqual((job2["settings"]["udp_enabled"], job2["settings"]["warm_top_ports"]), ("1", "1000"))

    def test_a_laptop_push_carries_the_profile_and_its_settings(self):
        row = {"policy": "ondemand", "scan_profile": "fast"}
        self.assertEqual(sync._settings_for(row)["udp_enabled"], "0")
        self.assertEqual(sync._settings_for({"policy": "ondemand"})["udp_enabled"], "1")


if __name__ == "__main__":
    unittest.main()

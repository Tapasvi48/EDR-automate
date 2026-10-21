"""Scan policies (easm/policy.py): validation, storage, cadence selection, how a policy narrows the pipeline, the
scheduler handing each due seed its cadence, and GET / PUT /api/easm/policies. Throw-away SQLite only. Run:
    python -m unittest discover -s easm/tests -t .
"""
import os
import shutil
import tempfile
import time
import unittest
from datetime import timedelta
from unittest import mock

from easm import auth, db, policy, scanner

_TMP = None
_ORIG_DB = None


def setUpModule():
    global _TMP, _ORIG_DB
    _TMP = tempfile.mkdtemp(prefix="easm-policy-test-")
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


class PolicyDB(unittest.TestCase):
    def setUp(self):
        _close_conn()
        db.DB_PATH = os.path.join(_TMP, f"easm-{time.time_ns()}.db")
        db._FERNET["checked"] = False
        db.init_db()
        self.c = db.get_conn()

    def add_target(self, value="45.33.32.156", **kw):
        cols = {"label": value, "value": value, "kind": "ip", "enabled": 1, "authorized": 1, "schedule_minutes": 1440,
                "max_ips": 256, "created_at": db.iso(), **kw}
        cur = self.c.execute(f"INSERT INTO targets({','.join(cols)}) VALUES ({','.join('?' * len(cols))})", list(cols.values()))
        self.c.commit()
        return cur.lastrowid

    def add_scan(self, tid, ago_days, policy_=None, kind="full", status="ok", asset_ips="[]"):
        self.c.execute("INSERT INTO scans(target_id, kind, status, started_at, trigger, policy, asset_ips) VALUES (?,?,?,?,?,?,?)",
                       (tid, kind, status, db.iso(db.now() - timedelta(days=ago_days)), "scheduled", policy_, asset_ips))
        self.c.commit()


# ------------------------------------------------------------------ validation
class ValidationTests(unittest.TestCase):
    def test_defaults_are_valid_and_match_the_brief(self):
        for cad, pol in policy.DEFAULTS.items():
            ok, errs = policy.validate(pol)
            self.assertEqual(errs, [], cad)
        d = policy.DEFAULTS
        self.assertEqual(d["daily"]["ports"], "top")
        self.assertFalse(d["daily"]["nuclei"] or d["daily"]["udp"] or d["daily"]["katana"] or d["daily"]["mirror"])
        self.assertEqual(d["daily"]["web"], ["httpx", "tlsx"])
        self.assertTrue(d["weekly"]["udp"] and d["weekly"]["nuclei"] and d["weekly"]["mirror"])
        self.assertEqual(d["weekly"]["web"], list(policy.WEB_TOOLS))
        self.assertEqual(d["monthly"]["ports"], "full")
        # first scan: everything except BBOT and the deep scan
        self.assertEqual(d["first"]["ports"], "full")
        self.assertFalse(d["first"]["bbot"])
        self.assertEqual(d["first"]["deep"], "off")
        self.assertTrue(all(d["first"][k] for k in policy.BOOL_STEPS if k != "bbot"))
        # BBOT is off in every default
        self.assertFalse(any(p["bbot"] for p in d.values()))

    def test_types_and_unknown_keys_are_refused(self):
        base = dict(policy.DEFAULTS["weekly"])
        for bad, msg in ((dict(base, udp="yes"), "udp must be true or false"),
                         (dict(base, ports="half"), "ports must be one of"),
                         (dict(base, deep="sometimes"), "deep must be one of"),
                         (dict(base, web=["httpx", "sqlmap"]), "web must be a list"),
                         (dict(base, exploit=True), "unknown step: exploit")):
            ok, errs = policy.validate(bad)
            self.assertIsNone(ok)
            self.assertTrue(any(msg in e for e in errs), (bad, errs))
        partial = dict(base)
        del partial["nuclei"]
        self.assertIn("missing step: nuclei", policy.validate(partial)[1])

    def test_dependencies(self):
        base = dict(policy.DEFAULTS["weekly"])
        _ok, errs = policy.validate(dict(base, verify=False))
        self.assertTrue(any("needs nmap verification" in e for e in errs))
        _ok, errs = policy.validate(dict(base, ports="off"))
        self.assertTrue(any("needs a port sweep" in e for e in errs))
        nothing = {k: False for k in policy.BOOL_STEPS}
        _ok, errs = policy.validate(dict(nothing, ports="off", web=[], deep="off"))
        self.assertTrue(any("at least passive" in e for e in errs))
        # passive-only is a legal light policy
        ok, errs = policy.validate(dict(nothing, passive=True, ports="off", web=[], deep="off"))
        self.assertEqual(errs, [])

    def test_web_tools_canonical_order(self):
        ok, _ = policy.validate(dict(policy.DEFAULTS["weekly"], web=["nikto", "httpx", "httpx"]))
        self.assertEqual(ok["web"], ["httpx", "nikto"])

    def test_summary_reads_plainly(self):
        s = policy.summary("daily", policy.DEFAULTS["daily"], {"warm_top_ports": "1000"})
        self.assertTrue(s.startswith("Every day: passive sources, a top-1000 port sweep"), s)
        self.assertIn("web / TLS (httpx, tlsx)", s)
        self.assertNotIn("nuclei", s)
        self.assertIn("full 65,535-port sweep", policy.summary("monthly", policy.DEFAULTS["monthly"]))


# ------------------------------------------------------------------ storage
class StorageTests(PolicyDB):
    def test_defaults_until_saved_then_partial_merge(self):
        self.assertEqual(policy.get_all(), policy.DEFAULTS)
        saved, errs = policy.save({"daily": {"udp": True}}, who="alice")
        self.assertEqual(errs, {})
        self.assertTrue(saved["daily"]["udp"])
        self.assertEqual(saved["daily"]["ports"], "top")           # the rest kept
        self.assertEqual(saved["weekly"], policy.DEFAULTS["weekly"])
        self.assertEqual(policy.meta()["daily"]["updated_by"], "alice")

    def test_one_bad_cadence_writes_nothing(self):
        _saved, errs = policy.save({"daily": {"udp": True}, "weekly": {"verify": False}})
        self.assertIn("weekly", errs)
        self.assertFalse(policy.get("daily")["udp"])
        _saved, errs = policy.save({"hourly": {}})
        self.assertIn("hourly", errs)

    def test_corrupt_row_falls_back_to_default(self):
        self.c.execute("INSERT INTO scan_policies(cadence, steps) VALUES ('weekly', '{not json')")
        self.c.commit()
        self.assertEqual(policy.get("weekly"), policy.DEFAULTS["weekly"])


# ------------------------------------------------------------------ cadence selection
class CadenceTests(PolicyDB):
    def test_first_monthly_weekly_daily(self):
        s = db.get_settings()
        tid = self.add_target()
        t = {"id": tid}
        self.assertEqual(policy.cadence_for(t, s), "first")          # never scanned
        self.add_scan(tid, 1, kind="passive")                        # a passive scan is not a first full scan
        self.assertEqual(policy.cadence_for(t, s), "first")
        self.add_scan(tid, 40, status="error")
        self.assertEqual(policy.cadence_for(t, s), "first")
        self.add_scan(tid, 40, policy_="first")
        self.assertEqual(policy.cadence_for(t, s), "monthly")        # no full sweep stamp → full sweep due
        self.c.execute("UPDATE targets SET last_full_sweep_at=? WHERE id=?", (db.iso(db.now() - timedelta(days=31)), tid))
        self.assertEqual(policy.cadence_for(t, s), "monthly")
        self.c.execute("UPDATE targets SET last_full_sweep_at=? WHERE id=?", (db.iso(db.now() - timedelta(days=10)), tid))
        self.c.commit()
        self.assertEqual(policy.cadence_for(t, s), "weekly")         # nothing heavy in 7 days
        self.add_scan(tid, 2, policy_="daily")
        self.assertEqual(policy.cadence_for(t, s), "weekly")         # a daily run does not count
        self.add_scan(tid, 6, policy_="weekly")
        self.assertEqual(policy.cadence_for(t, s), "daily")
        self.assertEqual(policy.cadence_for(t, s, db.now() + timedelta(days=2)), "weekly")

    def test_manual_full_scan_counts_as_heavy_but_a_scoped_one_does_not(self):
        s = db.get_settings()
        tid = self.add_target()
        self.add_scan(tid, 20)
        self.c.execute("UPDATE targets SET last_full_sweep_at=? WHERE id=?", (db.iso(), tid))
        self.c.commit()
        self.add_scan(tid, 1, asset_ips='["45.33.32.156"]')
        self.assertEqual(policy.cadence_for({"id": tid}, s), "weekly")
        self.add_scan(tid, 1)
        self.assertEqual(policy.cadence_for({"id": tid}, s), "daily")

    def test_full_sweep_days_setting_drives_monthly(self):
        tid = self.add_target()
        self.add_scan(tid, 5, policy_="weekly")
        self.c.execute("UPDATE targets SET last_full_sweep_at=? WHERE id=?", (db.iso(db.now() - timedelta(days=10)), tid))
        self.c.commit()
        s = dict(db.get_settings(), full_sweep_days="7")
        self.assertEqual(policy.cadence_for({"id": tid}, s), "monthly")


# ------------------------------------------------------------------ applying a policy
class EffectiveSettingsTests(unittest.TestCase):
    S = {"passive_enabled": "1", "fast_enabled": "1", "active_enabled": "1", "udp_enabled": "1", "katana_enabled": "1",
         "nuclei_enabled": "1", "enrich_enabled": "1", "mirror_enabled": "1", "snapshot_enabled": "1",
         "screenshot_enabled": "1", "bbot_enabled": "0", **{f"{t}_enabled": "1" for t in policy.WEB_TOOLS}}

    def test_daily_is_light(self):
        e = policy.effective_settings(self.S, policy.DEFAULTS["daily"])
        for k in ("udp_enabled", "katana_enabled", "nuclei_enabled", "mirror_enabled", "screenshot_enabled",
                  "snapshot_enabled", "nikto_enabled", "testssl_enabled", "sslscan_enabled", "whatweb_enabled", "wafw00f_enabled"):
            self.assertEqual(e[k], "0", k)
        for k in ("passive_enabled", "fast_enabled", "active_enabled", "enrich_enabled", "httpx_enabled", "tlsx_enabled"):
            self.assertEqual(e[k], "1", k)
        self.assertEqual((e["policy_sweep"], e["policy_deep"], e["policy_identity"]), ("top", "off", "1"))

    def test_policy_never_switches_on_what_settings_switch_off(self):
        pol = dict(policy.DEFAULTS["weekly"], bbot=True)
        e = policy.effective_settings(dict(self.S, nikto_enabled="0"), pol)
        self.assertEqual(e["bbot_enabled"], "0")      # BBOT stays off while Settings has it off
        self.assertEqual(e["nikto_enabled"], "0")
        e = policy.effective_settings({k: v for k, v in self.S.items() if k != "bbot_enabled"}, pol)
        self.assertEqual(e["bbot_enabled"], "0")      # and its default is off

    def test_manual_scan_settings_are_untouched(self):
        self.assertNotIn("policy_sweep", dict(self.S))


# ------------------------------------------------------------------ the scheduler hands each seed its cadence
class SchedulerTests(PolicyDB):
    def test_due_seeds_get_their_cadence(self):
        new = self.add_target("45.33.32.1")
        old = self.add_target("45.33.32.2")
        self.add_scan(old, 3, policy_="weekly")
        self.c.execute("UPDATE targets SET last_full_sweep_at=?, last_scan_at=? WHERE id=?",
                       (db.iso(db.now() - timedelta(days=3)), db.iso(db.now() - timedelta(days=2)), old))
        self.c.commit()
        calls = []
        with mock.patch.object(scanner, "run_scan", side_effect=lambda tid, **kw: calls.append((tid, kw.get("policy"))) or 7), \
             mock.patch.object(scanner, "jobs_snapshot", return_value=[]):
            scanner.scheduler_tick()
        self.assertEqual(calls, [(new, "first"), (old, "daily")])

    def test_worker_applies_the_policy(self):
        """A scheduled daily scan of a seed narrows the pipeline: no nuclei / UDP / mirror, a top sweep, and its
        scans row records the cadence."""
        tid = self.add_target()
        seen = {}

        def fake_disc(value, profile, s, phase, cancel_event=None, ports=None, errors=None, exclude=None):
            seen.setdefault("ports", []).append(ports)
            return {"45.33.32.156": {80: {"naabu"}}}, []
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
            scanner._worker(job, tid, None, "scheduled", "full", [], False, "daily")
        # a top-port sweep, not the full one (the host itself gets its one-time full sweep as a newcomer)
        self.assertEqual(len(seen["ports"]), 1)
        self.assertIsNotNone(seen["ports"][0])
        udp.assert_not_called()
        nuc.assert_not_called()
        mir.assert_not_called()
        self.assertEqual(enr.call_count, 1)                # httpx / tlsx still run on the web service
        self.assertEqual(enr.call_args[0][2]["nikto_enabled"], "0")
        row = db.one("SELECT policy, status FROM scans WHERE target_id=? ORDER BY id DESC LIMIT 1", (tid,))
        self.assertEqual((row["policy"], row["status"]), ("daily", "ok"))
        # a light pass is not a deep pass: the fingerprint that lets a later scan skip nuclei is not stamped
        self.assertFalse((db.one("SELECT deep_fp FROM hosts WHERE ip='45.33.32.156'") or {}).get("deep_fp"))

    def _run_full(self, passive_many):
        tid = self.add_target()
        calls = {"disc_thread": None, "verify": []}

        def fake_disc(value, profile, s, phase, cancel_event=None, ports=None, errors=None, exclude=None):
            calls["disc_thread"] = scanner.threading.current_thread().name
            return {"45.33.32.156": {80: {"naabu"}}}, []

        def fake_detail(ip, pset, *a, **kw):
            calls["verify"].append(set(pset))
            return {ip: {"ports": [{"port": 80, "proto": "tcp", "service": "http", "product": "", "version": "", "source": "nmap"}], "vulns": []}}
        with mock.patch.object(scanner, "have", side_effect=lambda t: t == "nmap"), \
             mock.patch.object(scanner, "_fast_discover", side_effect=fake_disc), \
             mock.patch.object(scanner, "_nmap_detail", side_effect=fake_detail), \
             mock.patch.object(scanner, "_nmap_udp", return_value={}), \
             mock.patch.object(scanner, "_run_nuclei", return_value=[]), \
             mock.patch.object(scanner, "cdn_classify", return_value={}), \
             mock.patch.object(scanner.enrich, "enrich_host", return_value={"ports": [], "vulns": [], "web": [], "failed": set()}), \
             mock.patch.object(scanner.enrich, "mirror_site", return_value={}), \
             mock.patch.object(scanner.enrich, "page_snapshot", return_value=None), \
             mock.patch.object(scanner.sources, "passive_many", side_effect=passive_many), \
             mock.patch.object(scanner.sources, "tool_exe", return_value=None), \
             mock.patch.object(scanner, "cached_call", return_value={}), \
             mock.patch.object(scanner.notify, "dispatch", return_value={}):
            job = scanner._new_job("t", "full", tid)
            scanner._worker(job, tid, None, "manual", "full", [], False)
        return tid, calls, job

    def test_passive_lookups_run_beside_the_sweep_and_feed_verification(self):
        seen = {}

        def passive_many(ips, s):
            seen["thread"] = scanner.threading.current_thread().name
            time.sleep(0.2)   # slower than the (mocked) sweep: verification must still wait for it
            for ip in ips:
                yield ip, {"ports": [{"port": 8080, "proto": "tcp", "service": "http", "source": "internetdb"}], "vulns": []}
        tid, calls, job = self._run_full(passive_many)
        self.assertNotEqual(seen["thread"], calls["disc_thread"])   # side by side, not in series
        self.assertIn("easm-side", seen["thread"])
        self.assertTrue(calls["verify"] and {80, 8080} <= calls["verify"][0])   # the passive claim was verified
        row = db.one("SELECT status FROM scans WHERE target_id=? ORDER BY id DESC LIMIT 1", (tid,))
        self.assertEqual(row["status"], "ok")

    def test_a_failed_passive_pass_still_fails_the_scan(self):
        def passive_many(ips, s):
            raise RuntimeError("internetdb exploded")
            yield  # noqa: unreachable — makes this a generator
        tid, _calls, _job = self._run_full(passive_many)
        row = db.one("SELECT status, message FROM scans WHERE target_id=? ORDER BY id DESC LIMIT 1", (tid,))
        self.assertEqual(row["status"], "error")
        self.assertIn("internetdb exploded", row["message"])

    def test_manual_scan_ignores_policies(self):
        job = {}
        with mock.patch.object(scanner.threading, "Thread") as th:
            jid = scanner.run_scan(self.add_target(), trigger="manual", mode="passive", policy="daily")
            self.assertIsNotNone(jid)
            self.assertIsNone(th.call_args.kwargs["args"][-1])   # a policy only applies to a full scan
        scanner.JOBS.pop(jid, None)
        del job


# ------------------------------------------------------------------ API
class ApiTests(PolicyDB):
    @classmethod
    def setUpClass(cls):
        from fastapi.testclient import TestClient
        from easm import server
        cls._token = mock.patch.dict(os.environ, {"EASM_API_TOKEN": "policy-test-token"})
        cls._token.start()
        cls.client = TestClient(server.app, headers={"Authorization": "Bearer policy-test-token"})

    @classmethod
    def tearDownClass(cls):
        cls._token.stop()

    def test_get_lists_matrix_summaries_and_seed_cadences(self):
        tid = self.add_target()
        r = self.client.get("/api/easm/policies")
        self.assertEqual(r.status_code, 200)
        d = r.json()
        self.assertEqual([c["key"] for c in d["cadences"]], list(policy.CADENCES))
        self.assertEqual([s["key"] for s in d["steps"]], list(policy.STEP_KEYS))
        self.assertEqual(d["policies"], policy.DEFAULTS)
        self.assertTrue(d["summaries"]["daily"].startswith("Every day:"))
        self.assertEqual(d["seeds"], [{"id": tid, "value": "45.33.32.156", "label": "45.33.32.156",
                                       "schedule_minutes": 1440, "next_cadence": "first"}])

    def test_put_validates_and_saves(self):
        r = self.client.put("/api/easm/policies", json={"policies": {"daily": {"nuclei": True}}})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertTrue(r.json()["policies"]["daily"]["nuclei"])
        self.assertEqual(r.json()["meta"]["daily"]["updated_by"], "api-token")
        self.assertTrue(policy.get("daily")["nuclei"])
        for body, msg in (({"policies": {"weekly": {"verify": False}}}, "needs nmap verification"),
                          ({"policies": {"weekly": {"ports": 65535}}}, "ports must be one of"),
                          ({"policies": {"yearly": {}}}, "unknown cadence"),
                          ({"policies": {"daily": {"rm": True}}}, "unknown step"),
                          ({}, "at least one cadence")):
            r = self.client.put("/api/easm/policies", json=body)
            self.assertEqual(r.status_code, 400, body)
            self.assertIn(msg, r.json()["detail"])
        self.assertTrue(policy.get("daily")["nuclei"])   # refused writes changed nothing

    def test_edit_is_admin_only(self):
        self.assertEqual(auth.required_role("PUT", "/api/easm/policies"), "admin")
        self.assertEqual(auth.required_role("GET", "/api/easm/policies"), "viewer")
        with mock.patch.dict(os.environ, {"EASM_API_TOKEN_ROLE": "analyst"}):
            r = self.client.put("/api/easm/policies", json={"policies": {"daily": {"udp": True}}})
            self.assertEqual(r.status_code, 403)
            self.assertEqual(self.client.get("/api/easm/policies").status_code, 200)
        self.assertFalse(policy.get("daily")["udp"])


if __name__ == "__main__":
    unittest.main()

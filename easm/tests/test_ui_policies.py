"""Scan Policies comparison / command preview and the Settings catalog (easm/ui_policies.py). Throw-away SQLite only."""
import inspect
import json
import os
import shutil
import tempfile
import time
import unittest
from unittest import mock

from easm import auth, db, policy, scanner, ui_policies

_TMP = None
_ORIG_DB = None


def setUpModule():
    global _TMP, _ORIG_DB
    _TMP = tempfile.mkdtemp(prefix="easm-ui-policies-test-")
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


def _scan_code():
    """The source of every module that reads a scan setting."""
    from easm import browsershot, enrich, osint
    return "\n".join(inspect.getsource(m) for m in (scanner, enrich, osint, browsershot, policy))


class SettingsKeysStay(unittest.TestCase):
    """The preview composes its wording and time limits from settings keys: if one disappears from the defaults or
    stops being read by the scan code, the page would show a stale limit. Fail loudly instead."""

    def test_time_limit_keys_exist_and_are_read_by_the_scan_code(self):
        code = _scan_code()
        for key, _tool, step, _what in ui_policies.TIME_LIMITS:
            self.assertIn(key, db.DEFAULT_SETTINGS, key)
            self.assertTrue(f'"{key}"' in code or f"'{key}'" in code, f"{key} is no longer read by the scan code")
            self.assertIn(step, policy.STEP_KEYS, step)

    def test_other_read_keys_exist(self):
        for key in ui_policies.READ_KEYS:
            self.assertIn(key, db.DEFAULT_SETTINGS, key)

    def test_preview_builders_keep_their_shape(self):
        self.assertIn("pol", inspect.signature(scanner.command_preview).parameters)
        self.assertEqual(list(inspect.signature(scanner._nmap_detail_cmd).parameters)[:4], ["value", "ports", "profile", "s"])

    def test_stages_cover_every_step_that_is_still_used(self):
        covered = {k for _key, _label, steps in ui_policies.STAGES for k in steps}
        self.assertEqual(covered, set(policy.STEP_KEYS) - set(policy.REMOVED_STEPS))


class Api(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from fastapi.testclient import TestClient
        from easm import server
        cls._token = mock.patch.dict(os.environ, {"EASM_API_TOKEN": "ui-policies-token"})
        cls._token.start()
        cls.client = TestClient(server.app, headers={"Authorization": "Bearer ui-policies-token"})

    @classmethod
    def tearDownClass(cls):
        cls._token.stop()

    def setUp(self):
        _close_conn()
        db.DB_PATH = os.path.join(_TMP, f"easm-{time.time_ns()}.db")
        db._FERNET["checked"] = False
        db.init_db()

    def test_preview_compares_the_three_profiles(self):
        r = self.client.get("/api/easm/policies/preview")
        self.assertEqual(r.status_code, 200, r.text)
        d = r.json()
        self.assertTrue(d["preview"])
        self.assertEqual([p["key"] for p in d["profiles"]], list(policy.PROFILES))
        by = {p["key"]: p for p in d["profiles"]}
        # both policies start on Standard
        self.assertEqual(sorted(by["standard"]["current_for"]), sorted(policy.CADENCES))
        self.assertEqual(by["basic"]["current_for"], [])
        self.assertEqual(by["basic"]["nmap_mode"], "fast")
        self.assertEqual(by["complete"]["nmap_mode"], "thorough")
        self.assertIn("65,535", by["complete"]["port_range"])
        self.assertIn("no full sweep", by["basic"]["port_range"])
        for p in d["profiles"]:
            self.assertEqual(p["time_1000_ips"], "not measured")   # nothing measured in code or docs
            self.assertEqual(set(p["cells"]), {s["key"] for s in d["stages"]})
        self.assertFalse(by["basic"]["cells"]["udp"]["on"])
        self.assertTrue(by["standard"]["cells"]["udp"]["on"])

    def test_commands_use_placeholders_and_carry_time_limits(self):
        d = self.client.get("/api/easm/policies/preview?profile=complete").json()
        (p,) = d["profiles"]
        cmds = p["commands"]
        flat = " ".join(c["cmd"] for lst in cmds.values() for c in lst)
        self.assertNotIn("198.51.100", flat)          # example addresses became placeholders
        self.assertIn("<host>", flat)
        self.assertIn("masscan <range>", flat)
        self.assertIn("-p 1-65535", cmds["ports"][0]["cmd"])
        nikto = next(c for c in cmds["web"] if c["tool"] == "nikto")
        self.assertEqual([x["key"] for x in nikto["limits"]], ["nikto_timeout"])
        verify = cmds["verify"][0]
        self.assertIn("<ports: discovered + major>", verify["cmd"])
        self.assertIn("host_timeout", [x["key"] for x in verify["limits"]])
        self.assertNotIn("engines", cmds)            # duplicates of ports / verify are dropped
        self.assertNotIn("nmap_mode", cmds)

    def test_nmap_modes_explain_the_flags_that_differ(self):
        modes = {m["key"]: m for m in self.client.get("/api/easm/policies/preview?profile=basic").json()["nmap_modes"]}
        self.assertEqual(list(modes), list(policy.NMAP_MODES))
        self.assertFalse(modes["fast"]["os_guess"])
        self.assertTrue(modes["standard"]["os_guess"])
        self.assertIn("light", modes["fast"]["version"])
        self.assertIn("full", modes["thorough"]["version"])
        self.assertEqual(modes["fast"]["script_timeout"], "30s")
        self.assertEqual(modes["thorough"]["script_timeout"], "90s")
        self.assertFalse(modes["fast"]["default_scripts"])
        self.assertIn("--script-timeout 90s", modes["thorough"]["cmd"])

    def test_time_limits_follow_settings(self):
        db.set_settings({"nikto_timeout": "55"})
        lim = {x["key"]: x for x in self.client.get("/api/easm/policies/preview?profile=basic").json()["time_limits"]}
        self.assertEqual(lim["nikto_timeout"]["value"], "55")
        self.assertTrue(lim["nikto_timeout"]["changed"])
        self.assertFalse(lim["curl_timeout"]["changed"])

    def test_cadence_and_unsaved_steps(self):
        policy.save({"weekly": policy.PROFILES["basic"]})
        d = self.client.get("/api/easm/policies/preview?profile=weekly").json()
        self.assertEqual(d["profiles"][0]["steps"], policy.PROFILES["basic"])
        self.assertEqual(d["current"]["weekly"], "basic")
        edited = {**policy.PROFILES["standard"], "udp": False}
        d = self.client.get("/api/easm/policies/preview", params={"steps": json.dumps(edited)}).json()
        self.assertNotIn("udp", d["profiles"][0]["commands"])
        self.assertEqual(policy.get("ondemand"), policy.PROFILES["standard"])   # a preview never stores anything

    def test_unsaved_profile_rates_reach_the_preview(self):
        steps = json.dumps(policy.PROFILES["fast"])
        d = self.client.get("/api/easm/policies/preview", params={"steps": steps, "tuning": json.dumps({"fast_rate": 120})}).json()
        cmds = " ".join(c["cmd"] for c in d["profiles"][0]["commands"].get("ports", []))
        self.assertIn("--rate", cmds)
        self.assertIn(str(max(120, ui_policies._floor() or 0)), cmds)
        self.assertEqual(self.client.get("/api/easm/policies/preview", params={"steps": steps, "tuning": "{x"}).status_code, 400)
        self.assertEqual(self.client.get("/api/easm/policies/preview", params={"steps": steps, "tuning": json.dumps({"fast_rate": 1})}).status_code, 400)

    def test_bad_requests(self):
        self.assertEqual(self.client.get("/api/easm/policies/preview?profile=nope").status_code, 400)
        self.assertEqual(self.client.get("/api/easm/policies/preview?steps=%7Bx").status_code, 400)
        bad = {**policy.PROFILES["standard"], "verify": False}
        r = self.client.get("/api/easm/policies/preview", params={"steps": json.dumps(bad)})
        self.assertEqual(r.status_code, 400)
        self.assertIn("needs nmap verification", r.json()["detail"])

    def test_catalog_lists_defaults_changes_and_masks_secrets(self):
        db.set_settings({"full_sweep_days": "14", "vt_key": "super-secret-key"})
        d = self.client.get("/api/easm/settings/catalog").json()
        rows = {r["key"]: r for r in d["settings"]}
        self.assertEqual(set(rows), set(db.DEFAULT_SETTINGS))
        self.assertEqual(rows["full_sweep_days"]["value"], "14")
        self.assertEqual(rows["full_sweep_days"]["default"], "30")
        self.assertTrue(rows["full_sweep_days"]["changed"])
        self.assertIn("full", rows["full_sweep_days"]["what"])
        self.assertEqual(rows["curl_timeout"]["group"], "Time limits")
        self.assertTrue(rows["vt_key"]["secret"])
        self.assertTrue(rows["vt_key"]["changed"])
        self.assertEqual(rows["vt_key"]["value"], db.SECRET_MASK)
        self.assertNotIn("super-secret-key", json.dumps(d))
        self.assertEqual(d["changed"], 2)

    def test_read_only_and_viewer_readable(self):
        for path in ("/api/easm/policies/preview", "/api/easm/settings/catalog"):
            self.assertEqual(auth.required_role("GET", path), "viewer")
            self.assertEqual(self.client.post(path).status_code, 405)
        with mock.patch.dict(os.environ, {"EASM_API_TOKEN_ROLE": "viewer"}):
            self.assertEqual(self.client.get("/api/easm/policies/preview").status_code, 200)


class ProfileBuilderApi(Api):
    """Saved profiles (profile builder), per-seed profiles and the packet-rate settings."""

    def _new(self, label="Home router", base="fast", steps=None, tuning=None):
        r = self.client.post("/api/easm/profiles", json={"label": label, "base": base, "steps": steps or {}, "tuning": tuning or {}})
        self.assertEqual(r.status_code, 200, r.text)
        return r.json()["profile"]

    def test_crud(self):
        d = self.client.get("/api/easm/profiles").json()
        self.assertEqual([p["key"] for p in d["builtin"]], list(policy.PROFILE_ORDER))
        self.assertEqual(d["custom"], [])
        self.assertTrue({"engines", "ports", "verify", "web"} <= {s["key"] for s in d["steps"]})
        self.assertEqual({c["key"] for c in d["cadences"]}, set(policy.CADENCES))
        p = self._new(steps={"udp": True, "nmap_mode": "standard"}, tuning={"fast_rate": 100, "rate_limit": ""})
        self.assertEqual(p["key"], "home-router")
        self.assertEqual(p["base"], "fast")
        self.assertTrue(p["steps"]["udp"])
        self.assertEqual(p["steps"]["web"], policy.PROFILES["fast"]["web"])   # untouched steps come from the base
        self.assertEqual(p["tuning"], {"fast_rate": "100"})                   # "" = use Settings
        # update steps + tuning, rename (the key stays), list, delete
        r = self.client.put("/api/easm/profiles/home-router", json={"steps": {**p["steps"], "udp": False}, "tuning": {"fast_rate": 50}})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertFalse(r.json()["profile"]["steps"]["udp"])
        self.assertEqual(r.json()["profile"]["tuning"], {"fast_rate": "50"})
        r = self.client.put("/api/easm/profiles/home-router", json={"label": "Home Wi-Fi"})
        self.assertEqual(r.json()["profile"]["label"], "Home Wi-Fi")
        self.assertEqual(r.json()["profile"]["key"], "home-router")
        self.assertEqual([c["label"] for c in self.client.get("/api/easm/profiles").json()["custom"]], ["Home Wi-Fi"])
        self.assertEqual(self.client.delete("/api/easm/profiles/home-router").status_code, 200)
        self.assertEqual(self.client.get("/api/easm/profiles").json()["custom"], [])
        self.assertEqual(self.client.delete("/api/easm/profiles/home-router").status_code, 404)

    def test_bad_profiles_are_refused(self):
        post = lambda body: self.client.post("/api/easm/profiles", json=body).status_code   # noqa: E731
        self.assertEqual(post({"label": "", "base": "fast"}), 400)
        self.assertEqual(post({"label": "Standard", "base": "fast"}), 400)            # a built-in name
        self.assertEqual(post({"label": "x" * 41, "base": "fast"}), 400)
        self.assertEqual(post({"label": "A", "base": "nope"}), 400)
        self.assertEqual(post({"label": "A", "base": "fast", "steps": {"bogus": 1}}), 400)
        self.assertEqual(post({"label": "A", "base": "fast", "steps": {"verify": False, "web": ["httpx"]}}), 400)   # web needs nmap
        self.assertEqual(post({"label": "A", "base": "fast", "tuning": {"fast_rate": 5}}), 400)
        self.assertEqual(post({"label": "A", "base": "fast", "tuning": {"host_timeout": 5}}), 400)
        self.assertEqual(post({"label": "A", "base": "fast", "tuning": {"fast_rate": "fast"}}), 400)
        self._new(label="Office")
        self.assertEqual(post({"label": "office", "base": "basic"}), 400)                # duplicate name
        self.assertEqual(self.client.put("/api/easm/profiles/standard", json={"label": "Mine"}).status_code, 400)
        self.assertEqual(self.client.delete("/api/easm/profiles/fast").status_code, 400)
        self.assertEqual(self.client.put("/api/easm/profiles/missing", json={"label": "Z"}).status_code, 404)
        # a name that slugs to a built-in key never takes it
        self.assertEqual(self._new(label="fast!")["key"], "my-fast")

    def test_a_saved_profile_runs_in_effective_settings(self):
        self._new(steps={"udp": True, "nmap_mode": "standard", "web": ["httpx", "tlsx", "sslscan"]},
                  tuning={"fast_rate": 100, "rate_limit": 200, "warm_top_ports": 50})
        self.assertEqual(policy.check_profile("Home-Router"), "home-router")
        with self.assertRaises(ValueError):
            policy.check_profile("nope")
        self.assertTrue(policy.is_profile("home-router") and policy.is_profile("fast") and not policy.is_profile("nope"))
        steps = policy.for_run("ondemand", "home-router")
        self.assertTrue(steps["udp"])
        self.assertEqual(steps["nmap_mode"], "standard")
        s = {**db.get_settings(), "fast_rate": "3000", "rate_limit": "1000", "warm_top_ports": "1000", "verify_workers": "4"}
        e = policy.effective_settings(s, steps, "home-router")
        self.assertEqual((e["fast_rate"], e["rate_limit"], e["warm_top_ports"]), ("100", "200", "50"))
        self.assertEqual((e["udp_enabled"], e["sslscan_enabled"], e["nmap_mode"]), ("1", "1", "standard"))
        self.assertEqual(e["verify_workers"], "32")     # the base (Fast) profile's tuning still applies
        # the same steps with no profile named and no policy switched to it: a custom policy finds its saved profile
        self.assertEqual(policy.effective_settings(s, steps, None)["fast_rate"], "100")
        # a built-in profile and an unrelated custom policy keep Settings' own rate
        self.assertEqual(policy.effective_settings(s, policy.for_run("ondemand", "standard"), "standard")["fast_rate"], "3000")
        # the Scan Console's picker lists it, and an unknown name falls back to the policy
        self.assertIn("home-router", [p["key"] for p in policy.profiles_brief()])
        self.assertEqual(policy.for_run("ondemand", "gone"), policy.get("ondemand"))

    def test_a_run_can_name_a_saved_profile(self):
        self._new()
        tid = self.client.post("/api/easm/targets", json={"value": "192.0.2.10", "autoscan": False}).json()["id"]
        with mock.patch.object(scanner, "run_scan", return_value=7) as rs:
            r = self.client.post("/api/easm/scan", json={"target_id": tid, "profile": "home-router"})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(rs.call_args.kwargs.get("scan_profile"), "home-router")
        self.assertEqual(self.client.post("/api/easm/scan", json={"target_id": tid, "profile": "nope"}).status_code, 400)

    def test_updating_a_profile_carries_over_to_a_policy_that_runs_it(self):
        p = self._new(tuning={"fast_rate": 100})   # Fast's steps, a gentler rate
        self.assertEqual(self.client.put("/api/easm/profiles/assign", json={"cadence": "weekly", "profile": "home-router"}).status_code, 200)
        for bad in ({"cadence": "daily", "profile": "fast"}, {"cadence": "weekly", "profile": "nope"}, {"cadence": "weekly"}):
            self.assertEqual(self.client.put("/api/easm/profiles/assign", json=bad).status_code, 400, bad)
        # a scheduled (weekly) run with no profile named runs the saved profile's rate, the On-demand one does not
        s = {**db.get_settings(), "fast_rate": "3000"}
        self.assertEqual(policy.effective_settings(s, policy.for_run("weekly"), None)["fast_rate"], "100")
        self.assertEqual(policy.effective_settings(s, policy.for_run("ondemand"), None)["fast_rate"], "3000")
        d = self.client.get("/api/easm/profiles").json()
        self.assertEqual({c["key"]: c["profile"] for c in d["cadences"]}["weekly"], "home-router")
        r = self.client.put("/api/easm/profiles/home-router", json={"steps": {**p["steps"], "screenshots": True}})
        self.assertEqual(r.json()["policies_updated"], ["weekly"])
        self.assertTrue(policy.get("weekly")["screenshots"])

    def test_per_seed_profile(self):
        self._new()
        tid = self.client.post("/api/easm/targets", json={"value": "192.0.2.20", "autoscan": False}).json()["id"]
        d = self.client.get("/api/easm/profiles/seeds").json()
        self.assertEqual(d["seeds"][str(tid)], "")
        self.assertIn("home-router", [o["key"] for o in d["options"]])
        self.assertEqual(d["default"]["weekly"], "standard")
        self.assertIn("scheduler_uses_seed_profile", d)
        r = self.client.put(f"/api/easm/targets/{tid}/profile", json={"profile": "Home-Router"})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(self.client.get("/api/easm/profiles/seeds").json()["seeds"][str(tid)], "home-router")
        self.assertEqual({c["key"]: c["seeds"] for c in self.client.get("/api/easm/profiles").json()["custom"]}["home-router"], 1)
        self.assertEqual(self.client.put(f"/api/easm/targets/{tid}/profile", json={"profile": "medium"}).json()["profile"], "medium")
        self.assertEqual(self.client.put(f"/api/easm/targets/{tid}/profile", json={"profile": "nope"}).status_code, 400)
        self.assertEqual(self.client.put("/api/easm/targets/99999/profile", json={"profile": "fast"}).status_code, 404)
        self.client.put(f"/api/easm/targets/{tid}/profile", json={"profile": "home-router"})
        self.assertEqual(self.client.delete("/api/easm/profiles/home-router").json()["seeds_reset"], 1)
        self.assertEqual(self.client.get("/api/easm/profiles/seeds").json()["seeds"][str(tid)], "")
        self.assertEqual(self.client.put(f"/api/easm/targets/{tid}/profile", json={"profile": ""}).json()["profile"], "")

    def test_scan_rate(self):
        d = self.client.get("/api/easm/scan-rate").json()
        self.assertEqual(d["fast_rate_default"], "300")      # safe for a home router on a new install
        self.assertEqual([p["value"] for p in d["presets"]], [50, 100, 300, 1000, 3000])
        self.assertEqual(d["scanner_floor"], ui_policies._floor())
        r = self.client.put("/api/easm/scan-rate", json={"fast_rate": 50, "rate_limit": "200"})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual((db.get_settings()["fast_rate"], db.get_settings()["rate_limit"]), ("50", "200"))
        if r.json()["scanner_floor"]:
            self.assertEqual(r.json()["effective_fast_rate"], max(50, r.json()["scanner_floor"]))
        for bad in ({"fast_rate": 5}, {"fast_rate": 200000}, {"fast_rate": "x"}, {"host_timeout": 5}, {}):
            self.assertEqual(self.client.put("/api/easm/scan-rate", json=bad).status_code, 400, bad)
        self.assertEqual(db.get_settings()["fast_rate"], "50")
        # Settings takes the lower rates too (it used to refuse anything under 100)
        self.assertEqual(self.client.put("/api/easm/settings", json={"fast_rate": "60"}).status_code, 200)

    def test_writes_are_admin_only(self):
        for method, path in (("POST", "/api/easm/profiles"), ("PUT", "/api/easm/profiles/x"), ("DELETE", "/api/easm/profiles/x"),
                             ("PUT", "/api/easm/targets/1/profile"), ("PUT", "/api/easm/scan-rate")):
            self.assertEqual(auth.required_role(method, path), "admin", path)
        for path in ("/api/easm/profiles", "/api/easm/profiles/seeds", "/api/easm/scan-rate"):
            self.assertEqual(auth.required_role("GET", path), "viewer")
        with mock.patch.dict(os.environ, {"EASM_API_TOKEN_ROLE": "viewer"}):
            self.assertEqual(self.client.post("/api/easm/profiles", json={"label": "V", "base": "fast"}).status_code, 403)

    def test_fast_on_a_large_inventory(self):
        c = db.get_conn()
        c.executemany("INSERT INTO targets(value, label, kind, enabled) VALUES (?,?,?,1)",
                      [(f"10.{i // 250}.{i % 250}.0/30", f"seed {i}", "cidr") for i in range(2000)])
        c.commit()
        t0 = time.perf_counter()
        self.assertEqual(len(self.client.get("/api/easm/profiles/seeds").json()["seeds"]), 2000)
        self.client.get("/api/easm/profiles")
        self.assertLess(time.perf_counter() - t0, 1.5)


if __name__ == "__main__":
    unittest.main()

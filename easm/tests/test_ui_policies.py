"""Scan Policies comparison / command preview and the Settings catalog (easm/ui_policies.py). Throw-away SQLite only."""
import inspect
import json
import os
import shutil
import tempfile
import time
import unittest
from unittest import mock

from easm import auth, db, policy, ratebudget, scanner, ui_policies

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
    """What the profile builder, the seed tables and Settings → Scan speed read on top of the backend's saved profiles
    (easm/ui_profiles.py, table scan_profiles) and packet budget (scan_rate_pps, easm/ratebudget.py)."""

    def _new(self, name="Home router", src="fast", **extra):
        r = self.client.post("/api/easm/profiles", json={"name": name, "from": src, **extra})
        self.assertEqual(r.status_code, 200, r.text)
        return r.json()["profile"]

    def _seed(self, value):
        r = self.client.post("/api/easm/targets", json={"value": value, "autoscan": False})
        self.assertEqual(r.status_code, 200, r.text)
        return r.json()["id"]

    def test_one_profile_table(self):
        tables = {r["name"] for r in db.rows("SELECT name FROM sqlite_master WHERE type='table'")}
        self.assertIn("scan_profiles", tables)
        self.assertNotIn("scan_profiles_custom", tables)   # the builder writes the backend's table, no copy of its own

    def test_seed_profiles_follow_the_backend(self):
        key = self._new()["key"]
        tid = self._seed("192.0.2.20")
        rows = {r["id"]: r for r in self.client.get("/api/easm/policies/seeds").json()["seeds"]}
        self.assertEqual(rows[tid]["scan_profile"], "")
        self.assertEqual(rows[tid]["scheduled_source"], "weekly_policy")
        self.assertEqual(rows[tid]["scheduled_profile"], "standard")
        self.assertNotIn("last_attempt_at", rows[tid])
        # the seed's own profile, set the way the Seeds page and the builder set it
        self.assertEqual(self.client.put(f"/api/easm/targets/{tid}", json={"scan_profile": key}).status_code, 200)
        row = {r["id"]: r for r in self.client.get("/api/easm/policies/seeds").json()["seeds"]}[tid]
        self.assertEqual((row["scan_profile"], row["scheduled_profile"], row["ondemand_profile"], row["scheduled_source"]),
                         (key, key, key, "seed"))
        self.assertEqual(row["scan_profile_name"], "Home router")
        self.assertEqual(self.client.get(f"/api/easm/profiles/{key}").json()["used_by"]["seed_count"], 1)
        # a cadence that follows a profile is what a default seed's scheduled run uses
        other = self._seed("192.0.2.30")
        self.assertEqual(self.client.put("/api/easm/policies", json={"cadence_profiles": {"weekly": "basic"}}).status_code, 200)
        row = {r["id"]: r for r in self.client.get("/api/easm/policies/seeds").json()["seeds"]}[other]
        self.assertEqual((row["scheduled_profile"], row["scheduled_profile_name"]), ("basic", "Basic"))
        # deleting the profile (reassign to the default) puts its seeds back on the cadence policy
        self.assertEqual(self.client.delete(f"/api/easm/profiles/{key}").status_code, 409)
        self.assertEqual(self.client.delete(f"/api/easm/profiles/{key}?reassign=").status_code, 200)
        row = {r["id"]: r for r in self.client.get("/api/easm/policies/seeds").json()["seeds"]}[tid]
        self.assertEqual((row["scan_profile"], row["scheduled_profile"]), ("", "basic"))

    def test_preview_of_a_saved_profile(self):
        key = self._new(steps={"udp": True}, tuning={"fast_rate": 120})["key"]
        d = self.client.get(f"/api/easm/policies/preview?profile={key}").json()
        self.assertEqual(d["profiles"][0]["key"], key)
        self.assertTrue(d["profiles"][0]["steps"]["udp"])
        self.assertTrue(d["nmap_modes"])

    def test_scan_rate(self):
        d = self.client.get("/api/easm/scan-rate").json()
        self.assertEqual(d["scan_rate_pps"], db.DEFAULT_SETTINGS["scan_rate_pps"])
        self.assertEqual(d["default"], db.DEFAULT_SETTINGS["scan_rate_pps"])
        self.assertEqual([p["value"] for p in d["presets"]], [50, 100, 300, 500, 1000])
        self.assertEqual((d["min"], d["max"]), (ratebudget.MIN_PPS, ratebudget.MAX_PPS))
        self.assertEqual(d["effective"]["total"], ratebudget.total(db.get_settings()))
        # the advanced rates carry the same limits PUT /settings enforces
        from easm import server
        for a in d["advanced"]:
            self.assertIn(a["key"], db.DEFAULT_SETTINGS)
            self.assertEqual((a["min"], a["max"]), server._NUM_SETTINGS[a["key"]], a["key"])
        self.assertEqual(self.client.put("/api/easm/settings", json={"scan_rate_pps": "100"}).status_code, 200)
        e = self.client.get("/api/easm/scan-rate").json()["effective"]
        self.assertEqual(e["total"], 100)
        self.assertLessEqual(e["discovery"], 100)
        self.assertLessEqual(e["probe"], 100)
        self.assertEqual(self.client.put("/api/easm/settings", json={"scan_rate_pps": "5"}).status_code, 400)

    def test_read_only_and_admin_writes(self):
        for path in ("/api/easm/policies/seeds", "/api/easm/scan-rate"):
            self.assertEqual(auth.required_role("GET", path), "viewer")
            self.assertEqual(self.client.post(path).status_code, 405)
        with mock.patch.dict(os.environ, {"EASM_API_TOKEN_ROLE": "viewer"}):
            self.assertEqual(self.client.get("/api/easm/policies/seeds").status_code, 200)
            self.assertEqual(self.client.post("/api/easm/profiles", json={"name": "V"}).status_code, 403)

    def test_fast_on_a_large_inventory(self):
        c = db.get_conn()
        c.executemany("INSERT INTO targets(value, label, kind, enabled) VALUES (?,?,?,1)",
                      [(f"10.{i // 250}.{i % 250}.0/30", f"seed {i}", "cidr") for i in range(2000)])
        c.commit()
        t0 = time.perf_counter()
        self.assertEqual(len(self.client.get("/api/easm/policies/seeds").json()["seeds"]), 2000)
        self.client.get("/api/easm/profiles")
        self.client.get("/api/easm/scan-rate")
        self.assertLess(time.perf_counter() - t0, 1.5)


if __name__ == "__main__":
    unittest.main()

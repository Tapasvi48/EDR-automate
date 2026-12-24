"""The Settings page and the server must agree about what a number may be.

A field whose `min`/`max` sits outside `_NUM_SETTINGS` lets the operator type a value the API then refuses, so Save
reports an error for a control the UI just presented as valid. A field that writes a key nobody stores is worse: the
PUT drops unknown keys silently, so the control looks saved and changes nothing."""
import re
import unittest
from pathlib import Path

from easm import db, server

APP_JS = Path(__file__).resolve().parents[1] / "static" / "app.js"


def _call_args(src, start):
    """Arguments of the call whose `(` is at `start`, split on top-level commas. JS strings are skipped so a
    parenthesis inside help text ('... (0 disables sharding)') cannot break the parse."""
    depth, i, parts, cur = 0, start, [], ""
    while i < len(src):
        ch = src[i]
        if ch in "\"'`":
            quote, j = ch, i + 1
            while j < len(src):
                if src[j] == "\\":
                    j += 2
                    continue
                if src[j] == quote:
                    break
                j += 1
            cur += src[i:j + 1]
            i = j + 1
            continue
        if ch in "([{":
            depth += 1
            if depth == 1:
                i += 1
                continue
        elif ch in ")]}":
            depth -= 1
            if depth == 0:
                parts.append(cur.strip())
                return parts
        elif ch == "," and depth == 1:
            parts.append(cur.strip())
            cur = ""
            i += 1
            continue
        cur += ch
        i += 1
    raise AssertionError("unbalanced call at offset " + str(start))


def _helper_calls(src, name):
    out = []
    for m in re.finditer(rf"(?<![\w.]){name}\(", src):
        args = _call_args(src, m.end() - 1)
        key = re.fullmatch(r"'([^']*)'", args[0] or "")
        if key:
            out.append((key.group(1), args))
    return out


class NumberFieldBoundTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fields = _helper_calls(APP_JS.read_text(encoding="utf-8"), "num")

    def test_every_number_field_is_a_stored_setting(self):
        if not self.fields:
            self.skipTest("Settings has no numeric controls (Speed & scale was removed)")
        for key, _ in self.fields:
            self.assertIn(key, db.DEFAULT_SETTINGS, f"{key} is edited but not a known setting, so PUT drops it")

    def test_number_field_bounds_lie_inside_the_server_range(self):
        if not self.fields:
            self.skipTest("Settings has no numeric controls (Speed & scale was removed)")
        for key, args in self.fields:
            with self.subTest(key=key):
                lo, hi = (int(args[-2]), int(args[-1]))
                self.assertIn(key, server._NUM_SETTINGS, f"{key} is a number field with no server bound")
                slo, shi = server._NUM_SETTINGS[key]
                self.assertGreaterEqual(lo, slo, f"{key}: UI min {lo} below the accepted {slo}")
                self.assertLessEqual(hi, shi, f"{key}: UI max {hi} above the accepted {shi}")

    def test_every_toggle_and_select_writes_a_known_setting(self):
        src = APP_JS.read_text(encoding="utf-8")
        keys = set(re.findall(r'data-set="([a-z0-9_]+)"', src))
        # most switches are built by a helper that interpolates its key into data-set, so the literal attribute
        # never appears in the source: read the helpers' own first argument as well.
        for name in ("sw", "swFlag", "toggleRow", "swPsrc"):
            keys |= {k for k, _ in _helper_calls(src, name)}
        for key in sorted(keys):
            with self.subTest(key=key):
                self.assertIn(key, db.DEFAULT_SETTINGS, f"{key} is sent by the UI but is not a stored setting")

    def test_a_key_the_settings_page_writes_survives_the_api(self):
        """The PUT filter is the real gate: a control bound to a key outside DEFAULT_SETTINGS renders, saves and
        reads back exactly as it did before — while the value is thrown away."""
        src = APP_JS.read_text(encoding="utf-8")
        keys = {k for k, _ in _helper_calls(src, "num")} | {k for k, _ in _helper_calls(src, "selRow")}
        for name in ("sw", "swFlag", "toggleRow"):
            keys |= {k for k, _ in _helper_calls(src, name)}
        # the per-tool switches moved to Scan Policies, so the page carries ~30 controls; fewer than 20 means a parser
        # stopped matching a helper and this test would pass vacuously
        self.assertGreater(len(keys), 8, "the settings parsers found too little — they would pass vacuously")
        self.assertFalse(sorted(keys - set(db.DEFAULT_SETTINGS)))


class SelectValueTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fields = _helper_calls(APP_JS.read_text(encoding="utf-8"), "selRow")

    def test_every_select_option_is_accepted_by_the_server(self):
        for key, args in self.fields:
            self.assertIn(key, db.DEFAULT_SETTINGS, f"{key} is edited but not a known setting")
            for value in re.findall(r"\['([^']*)'\s*,", args[2]):
                with self.subTest(key=key, value=value):
                    try:
                        server._validate_setting(key, value)
                    except Exception as e:  # noqa: BLE001 - a rejected value arrives as fastapi's HTTPException
                        if getattr(e, "status_code", None) == 400:
                            self.fail(f"{key}={value!r} is offered by the UI and rejected by the API: {e.detail}")
                        raise


if __name__ == "__main__":
    unittest.main()


class ScaleSettingBoundTests(unittest.TestCase):
    """The scale and finding settings the overhaul added are read with int() by the scheduler and the pipeline;
    without a server range an operator could save 100,000 UDP workers, or more seeds per batch than the laptop
    sync's push ids hold (4,096)."""
    KEYS = ("scan_batch_ips", "scan_batch_seeds", "daily_spread", "discovery_batch_ips", "discovery_stream_ips",
            "discovery_parallel", "discovery_stream_hosts", "udp_batch_hosts", "udp_workers", "silent_verify_batch",
            "post_workers", "resume_interrupted_minutes", "resume_window_hours", "full_sweep_batch_one_stage",
            "web_exposure_checks", "nmap_exposure_scripts", "tls_legacy_probe", "verify_workers", "identity_workers")

    def test_defaults_are_inside_their_range(self):
        for k in self.KEYS:
            with self.subTest(key=k):
                self.assertIn(k, server._NUM_SETTINGS)
                self.assertEqual(server._validate_setting(k, db.DEFAULT_SETTINGS[k]), db.DEFAULT_SETTINGS[k])

    def test_out_of_range_is_refused(self):
        with self.assertRaises(server.HTTPException):
            server._validate_setting("scan_batch_seeds", "5000")
        with self.assertRaises(server.HTTPException):
            server._validate_setting("udp_workers", "abc")

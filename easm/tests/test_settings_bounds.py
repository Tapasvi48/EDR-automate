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
        assert cls.fields, "the settings parser found no numeric fields — the helper changed shape"

    def test_every_number_field_is_a_stored_setting(self):
        for key, _ in self.fields:
            self.assertIn(key, db.DEFAULT_SETTINGS, f"{key} is edited but not a known setting, so PUT drops it")

    def test_number_field_bounds_lie_inside_the_server_range(self):
        for key, args in self.fields:
            with self.subTest(key=key):
                lo, hi = (int(args[-2]), int(args[-1]))
                self.assertIn(key, server._NUM_SETTINGS, f"{key} is a number field with no server bound")
                slo, shi = server._NUM_SETTINGS[key]
                self.assertGreaterEqual(lo, slo, f"{key}: UI min {lo} below the accepted {slo}")
                self.assertLessEqual(hi, shi, f"{key}: UI max {hi} above the accepted {shi}")

    def test_every_toggle_and_select_writes_a_known_setting(self):
        src = APP_JS.read_text(encoding="utf-8")
        for key in sorted(set(re.findall(r'data-set="([a-z0-9_]+)"', src))):
            with self.subTest(key=key):
                self.assertIn(key, db.DEFAULT_SETTINGS, f"{key} is sent by the UI but is not a stored setting")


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

"""SOC-operations layer (app/splunk_ops.py + the splunk_sync additions): SPL override safety, the detection
lifecycle (MTTR), and the SOAR auto-allocation (least-loaded available analyst, atomic). Runs on a throw-away copy
of the sample database — the real database is never opened. Run:
    .venv/bin/python -m unittest discover -s tests -t .
"""
import os
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
_TMP = tempfile.mkdtemp(prefix="edr-socops-test-")
os.environ["DEMO"] = "1"
os.environ["DB_PATH"] = str(Path(_TMP) / "unused.db")
os.environ["DEMO_DB_PATH"] = str(Path(_TMP) / "demo.db")
sys.path.insert(0, str(ROOT))

from app import config, db, splunk_ops as ops, splunk_sync as ss  # noqa: E402

# config is imported once per process; when several test modules run together another may have set the path first.
# Either way it must be a throw-away temp database, never the repo's real one. Schema setup happens in setUp (at test
# time, once the temp dirs are stable), not at import, so collection order with other test modules cannot break it.
assert str(Path(config.DB_PATH).resolve()).startswith(tempfile.gettempdir().rstrip("/")) or "edr-" in str(config.DB_PATH), \
    f"tests must not touch a real database (got {config.DB_PATH})"
ISO = "%Y-%m-%dT%H:%M:%SZ"
_DB = Path(_TMP) / "socops.db"          # this module's own throw-away database
_SCHEMA_READY = []


class SocOpsCase(unittest.TestCase):
    """Point config.DB_PATH at this module's own temp database for the duration of each test, so collection order with
    other test modules (which also set config at import) can't decide which database we use."""
    def setUp(self):
        self._saved_db = config.DB_PATH
        config.DB_PATH = _DB
        if not _SCHEMA_READY:
            db.init_db()
            _SCHEMA_READY.append(True)

    def tearDown(self):
        config.DB_PATH = self._saved_db


def iso(d):
    return d.strftime(ISO)


class ValidateSpl(SocOpsCase):
    def test_read_only_searches_pass(self):
        for ok in ("| tstats count WHERE index=* BY host",
                   "search index=notable | stats count BY rule_name",
                   "| rest /services/data/indexes count=0",
                   "index=win* | eval x=outputlookup_name | table x"):  # the word inside a field is fine
            self.assertIsNone(ops.ss.validate_spl(ok), ok)

    def test_writing_commands_are_rejected(self):
        for bad in ("| tstats count WHERE index=* BY host | outputlookup evil.csv",
                    "search index=x | collect index=summary",
                    "| inputlookup a | delete",
                    "index=x | sendemail to=a@b.c",
                    "| makeresults | script python bad.py"):
            self.assertIsNotNone(ops.ss.validate_spl(bad), bad)

    def test_empty_is_rejected(self):
        self.assertIsNotNone(ops.ss.validate_spl("   "))


def _reset(d):
    for t in ("splunk_notables", "splunk_analysts", "splunk_allocations"):
        d.execute(f"DELETE FROM {t}")


def _notable(d, eid, created, status="New", owner="", urgency="high", closed=None):
    d.execute("""INSERT INTO splunk_notables(event_id, created_at, rule, urgency, status, owner, fetched_at, first_fetch_at, closed_at)
                 VALUES (?,?,?,?,?,?,?,?,?)""", (eid, created, "r", urgency, status, owner, created, created, closed))


class Lifecycle(SocOpsCase):

    def test_mttr_is_measured_from_closed_at(self):
        now = datetime.now(timezone.utc)
        with db.get_conn() as d:
            ss.ensure(d)
            _reset(d)
            # two closed notables: 2 h and 4 h to resolve -> MTTR 3 h; one still open contributes nothing
            _notable(d, "a", iso(now - timedelta(hours=10)), "Closed", "Priya", closed=iso(now - timedelta(hours=8)))
            _notable(d, "b", iso(now - timedelta(hours=10)), "Resolved", "Priya", closed=iso(now - timedelta(hours=6)))
            _notable(d, "c", iso(now - timedelta(hours=1)), "New", "")
        import fastapi
        req = fastapi.Request({"type": "http", "query_string": b"days=7", "headers": []})
        out = ops.socops(req)
        self.assertEqual(out["detections"]["open"], 1)
        self.assertEqual(out["detections"]["closed"], 2)
        self.assertEqual(out["mttr_n"], 2)
        self.assertAlmostEqual(out["mttr_s"], 3 * 3600, delta=60)


class Allocation(SocOpsCase):
    def setUp(self):
        super().setUp()
        with db.get_conn() as d:
            ss.ensure(d)
            _reset(d)
        ops.soar_key()  # ensure a key exists (opens its own connection — never nest it inside the block above)

    def _add(self, name, status, max_load, load=0):
        with db.get_conn() as d:
            d.execute("""INSERT INTO splunk_analysts(name, status, max_load, active, splunk_owner, created_at, status_at)
                         VALUES (?,?,?,?,?,?,?)""", (name, status, max_load, 1, name, iso(datetime.now(timezone.utc)), iso(datetime.now(timezone.utc))))
            for i in range(load):  # seed open notables owned by this analyst
                _notable(d, f"{name}-{i}", iso(datetime.now(timezone.utc)), "In Progress", name)

    def test_picks_least_loaded_available_with_capacity(self):
        self._add("Busy", "available", 5, load=4)     # has spare 1
        self._add("Light", "available", 5, load=1)    # has spare 4  <- least loaded
        self._add("Away", "busy", 5, load=0)          # not available
        key = ops.soar_key()
        r = ops.soar_allocate({"incident": "INC-1", "urgency": "high"}, x_soar_key=key)
        self.assertTrue(r["allocated"])
        self.assertEqual(r["analyst"]["name"], "Light")

    def test_no_capacity_returns_unallocated(self):
        self._add("Full", "available", 2, load=2)     # at capacity
        self._add("Off", "offline", 9, load=0)        # not available
        r = ops.soar_allocate({"incident": "INC-2"}, x_soar_key=ops.soar_key())
        self.assertFalse(r["allocated"])
        self.assertIsNone(r["analyst"])

    def test_two_allocations_do_not_double_book_the_last_slot(self):
        self._add("One", "available", 1, load=0)      # exactly one slot across the team
        key = ops.soar_key()
        a = ops.soar_allocate({"incident": "INC-3"}, x_soar_key=key)
        b = ops.soar_allocate({"incident": "INC-4"}, x_soar_key=key)
        self.assertTrue(a["allocated"])
        self.assertFalse(b["allocated"])  # the first allocation consumed the only slot

    def test_bad_key_is_rejected(self):
        from fastapi import HTTPException
        with self.assertRaises(HTTPException) as e:
            ops.soar_allocate({"incident": "x"}, x_soar_key="wrong")
        self.assertEqual(e.exception.status_code, 401)


if __name__ == "__main__":
    unittest.main()

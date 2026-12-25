"""Regression tests for the round-8 UI bug sweep (logic bugs behind what a page shows or exports).
Throw-away SQLite only. Run:  python -m pytest -q easm/tests/test_ui_bugs8.py"""
import csv
import io
import os
import shutil
import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

from easm import db, server

_TMP = None
_ORIG_DB = None
_TOKEN = "bugs8-test-token"


def setUpModule():
    global _TMP, _ORIG_DB
    _TMP = tempfile.mkdtemp(prefix="easm-bugs8-test-")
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


def _iso(days=0):
    return (datetime.now(timezone.utc) + timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")


class Bugs8Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from fastapi.testclient import TestClient
        cls._env = mock.patch.dict(os.environ, {"EASM_API_TOKEN": _TOKEN, "EASM_API_TOKEN_ROLE": "admin"})
        cls._env.start()
        cls.client = TestClient(server.app, headers={"Authorization": f"Bearer {_TOKEN}"})

    @classmethod
    def tearDownClass(cls):
        cls._env.stop()

    def setUp(self):
        _close_conn()
        db.DB_PATH = os.path.join(_TMP, f"easm-{time.time_ns()}.db")
        db.init_db()
        self.c = db.get_conn()
        self.c.execute("""INSERT INTO targets(id,label,kind,value,authorized,enabled,created_at,created_by)
                          VALUES(1,'Core','cidr','198.18.0.0/24',1,1,?,'t')""", (_iso(-30),))
        for i in range(1, 8):
            ip = f"198.18.0.{i}"
            self.c.execute("""INSERT INTO hosts(ip, ip_num, target_id, up, hostname, first_seen, last_seen, open_ports, risk)
                              VALUES(?,?,1,1,?,?,?,1,?)""", (ip, db.ip_to_num(ip), f"h{i}.demo.example", _iso(-10), _iso(0), i))
            self.c.execute("""INSERT INTO ports(ip, port, proto, service, state, source, first_seen, last_seen)
                              VALUES(?,443,'tcp','https','open','nmap',?,?)""", (ip, _iso(-5), _iso(0)))
        self.c.commit()

    def get(self, path, **params):
        r = self.client.get(path, params=params)
        self.assertEqual(r.status_code, 200, r.text)
        return r

    def test_inventory_export_is_csv_with_every_matching_row(self):
        """Assets → Export CSV saved the JSON page (25 rows) as a .csv file; it is now every matching asset as CSV,
        with the table's filters applied."""
        page = self.get("/api/easm/explore/inventory", type="host", size=2).json()
        r = self.get("/api/easm/explore/inventory", type="host", size=2, format="csv")
        self.assertTrue(r.headers["content-type"].startswith("text/csv"))
        self.assertIn("attachment", r.headers.get("content-disposition", ""))
        rows = list(csv.reader(io.StringIO(r.text.lstrip("\ufeff"))))
        self.assertEqual(rows[0][:2], ["Asset", "Type"])
        self.assertEqual(len(rows) - 1, page["total"])           # not the 2-row page
        self.assertEqual(len(rows) - 1, 7)
        one = self.get("/api/easm/explore/inventory", type="host", cf_name="198.18.0.3", format="csv").text
        body = list(csv.reader(io.StringIO(one.lstrip("\ufeff"))))[1:]
        self.assertEqual([x[0] for x in body], ["198.18.0.3"])
        self.assertEqual(body[0][1], "Host")


if __name__ == "__main__":
    unittest.main()

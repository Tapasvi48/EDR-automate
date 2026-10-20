"""Startup smoke test: FastAPI import order silently allows a route function to shadow a module name, which
breaks the handler at runtime while every other test still passes. This runs the real startup handler against a
throw-away database with only the background schedulers mocked, so a crash like
`'function' object has no attribute 'ensure'` fails here instead of in production.
Run:  python -m unittest discover -s easm/tests -t ."""
import io
import os
import shutil
import tempfile
import unittest
from unittest import mock

from easm import db


class StartupTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="easm-startup-test-")
        cls.orig_db = db.DB_PATH
        db.DB_PATH = os.path.join(cls.tmp, "easm.db")

    @classmethod
    def tearDownClass(cls):
        conn = getattr(db._local, "conn", None)
        if conn is not None:
            conn.close()
            db._local.conn = None
        db.DB_PATH = cls.orig_db
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_startup_handler_runs(self):
        from easm import integrations, scanner, server

        with mock.patch.object(scanner, "start_scheduler") as scan_sched, \
                mock.patch.object(integrations, "start_scheduler") as int_sched, \
                mock.patch("sys.stdout", new_callable=io.StringIO) as out:   # keep the generated password out of CI logs
            server._startup()
            scan_sched.assert_called_once()
            int_sched.assert_called_once()
        self.assertIn("admin", out.getvalue())

    def test_module_names_used_at_startup_are_modules(self):
        from easm import integrations, server

        self.assertTrue(hasattr(integrations, "ensure"))
        self.assertIsNot(server.integrations, server.integrations_status)
        self.assertIs(server.integrations, integrations)


if __name__ == "__main__":
    unittest.main()

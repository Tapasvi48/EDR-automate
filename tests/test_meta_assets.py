"""Per-asset notes, tags and watchlist (app/asset_meta.py). Runs on a throw-away database."""
import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
_TMP = tempfile.mkdtemp(prefix="edr-ameta-test-")
os.environ["DEMO"] = "1"
os.environ["DB_PATH"] = str(Path(_TMP) / "unused.db")
os.environ["DEMO_DB_PATH"] = str(Path(_TMP) / "demo.db")
sys.path.insert(0, str(ROOT))

from app import config, db, asset_meta as am  # noqa: E402

assert "edr-" in str(config.DB_PATH) or str(Path(config.DB_PATH)).startswith(tempfile.gettempdir().rstrip("/"))
_DB = Path(_TMP) / "ameta.db"
_READY = []


class Case(unittest.TestCase):
    def setUp(self):
        self._saved = config.DB_PATH
        config.DB_PATH = _DB
        if not _READY:
            db.init_db()
            _READY.append(True)
        with db.get_conn() as c:
            am.ensure(c)
            for t in ("asset_notes", "asset_tags", "asset_watch"):
                c.execute(f"DELETE FROM {t}")

    def tearDown(self):
        config.DB_PATH = self._saved

    def test_notes_add_list_delete(self):
        am.add_note({"key": "10.0.0.1", "label": "h1", "body": "owner confirmed", "author": "Pat"})
        m = am.add_note({"key": "10.0.0.1", "body": "second"})
        self.assertEqual(len(m["notes"]), 2)
        self.assertEqual(m["notes"][0]["body"], "second")  # newest first
        nid = m["notes"][0]["id"]
        import fastapi
        m2 = am.delete_note(nid, fastapi.Request({"type": "http", "query_string": b"", "headers": []}))
        self.assertEqual(len(m2["notes"]), 1)

    def test_empty_note_rejected(self):
        from fastapi import HTTPException
        with self.assertRaises(HTTPException):
            am.add_note({"key": "10.0.0.1", "body": "   "})

    def test_tags_unique_and_removable(self):
        am.add_tag({"key": "10.0.0.2", "tag": "pci"})
        m = am.add_tag({"key": "10.0.0.2", "tag": "pci"})  # duplicate ignored
        self.assertEqual(m["tags"], ["pci"])
        import fastapi
        req = fastapi.Request({"type": "http", "query_string": b"key=10.0.0.2&tag=pci", "headers": []})
        self.assertEqual(am.delete_tag(req)["tags"], [])

    def test_watch_toggle_and_watchlist(self):
        am.set_watch({"key": "10.0.0.3", "label": "db1", "on": True, "note": "crown jewel"})
        self.assertTrue(am.asset_meta(_req("key=10.0.0.3"))["watched"])
        self.assertEqual([r["asset_key"] for r in am.watchlist()["rows"]], ["10.0.0.3"])
        am.set_watch({"key": "10.0.0.3", "on": False})
        self.assertFalse(am.asset_meta(_req("key=10.0.0.3"))["watched"])
        self.assertEqual(am.watchlist()["rows"], [])

    def test_key_required(self):
        from fastapi import HTTPException
        with self.assertRaises(HTTPException):
            am.asset_meta(_req(""))


def _req(qs):
    import fastapi
    return fastapi.Request({"type": "http", "query_string": qs.encode(), "headers": []})


if __name__ == "__main__":
    unittest.main()

"""Read-only installed API contracts against synthetic, throwaway SQLite records."""
import json
import os
from pathlib import Path
import sqlite3
import tempfile
import threading
import unittest
from contextlib import closing
from unittest.mock import patch

from fastapi.testclient import TestClient

from easm import attribution, db, integrations, server


class InstalledReadContractTests(unittest.TestCase):
    def setUp(self):
        directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.console = directory / "synthetic-console.sqlite"
        self.enterContext(patch.object(db, "DB_PATH", str(directory / "easm.sqlite")))
        self.enterContext(patch.object(db, "_local", threading.local()))
        self.enterContext(patch.dict(os.environ, {
            "EASM_API_TOKEN": "viewer-fixture-only", "EASM_API_TOKEN_ROLE": "viewer",
            "EASM_CONSOLE_DB": str(self.console),
        }))
        # These routes must use stored records, not enrich, dispatch, or inspect a live job.
        for name in ("socket.getaddrinfo", "socket.create_connection", "easm.attribution.propose",
                     "easm.integrations.send_report", "easm.scanner.jobs_snapshot"):
            guard = self.enterContext(patch(name, side_effect=AssertionError(name)))
            self.addCleanup(guard.assert_not_called)
        db.init_db()
        self.conn = db.get_conn()
        self.addCleanup(self.conn.close)
        for module in (attribution, integrations):
            self.addCleanup(module._ready.discard, db.DB_PATH)
        # No context manager: TestClient must not run ASGI lifespan/scheduled jobs.
        self.client = TestClient(server.app)
        self.addCleanup(self.client.close)
        self.viewer = {"Authorization": "Bearer viewer-fixture-only"}

    def read(self, path):
        response = self.client.get("/api/easm/" + path, headers=self.viewer)
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()

    def test_attribution_filters_keep_reviewed_records_and_counts_distinct(self):
        attribution.ensure()
        self.conn.execute("INSERT INTO targets(id,value,label) VALUES(7,'example.test','Fixture scope')")
        reason = [{"pivot": "brand", "weight": 0.15}]
        self.conn.executemany("""INSERT INTO attribution_candidates
            (seed_id, kind, value, score, confidence, reasons, status, reviewed_by)
            VALUES(7,'domain',?,?,?,?,?,?)""", [
            ("pending.example.test", 15, "low", json.dumps(reason), "pending", None),
            ("reviewed.example.test", 90, "high", "[]", "third-party", "fixture-reviewer"),
        ])
        queue = self.read("attribution/candidates?seed_id=7&kind=domain&min_score=15")
        self.assertEqual(queue["counts"], {"pending": 1, "third-party": 1})
        self.assertEqual(queue["total"], 1)
        row, = queue["rows"]
        self.assertEqual((row["value"], row["status"], row["reasons"], row["seed_label"], row["reviewed_by"]),
                         ("pending.example.test", "pending", reason, "Fixture scope", None))
        reviewed, = self.read("attribution/candidates?status=third-party&seed_id=7")["rows"]
        self.assertEqual((reviewed["value"], reviewed["reviewed_by"]), ("reviewed.example.test", "fixture-reviewer"))
        self.assertEqual(self.read("attribution/candidates?min_score=16")["rows"], [])

    def test_artifact_index_preserves_run_metadata_without_returning_output(self):
        stamp = "2025-01-01T00:00:00Z"
        self.conn.executemany("""INSERT INTO scan_artifacts
            (scan_id,phase,tool,exit_code,duration_ms,bytes_out,output,created_at)
            VALUES(41,'fixture',?,?,?,?,?,?)""", [
            ("reader", 0, 5, 5, "alpha", stamp), ("parser", 1, 8, 4, "beta", stamp),
        ])
        run, = self.read("scan/artifacts/runs")["rows"]
        self.assertEqual((run["scan_id"], run["scope"], run["n"], run["ms"], run["errors"], run["tools"]),
                         (41, None, 2, 13, 1, ["parser", "reader"]))
        self.assertEqual((run["first_at"], run["last_at"]), (stamp, stamp))
        self.assertNotIn("command", run)
        self.assertNotIn("output", run)

    def test_report_preview_counts_current_hosts_without_sending(self):
        self.conn.executemany("INSERT INTO hosts(ip,hostname,up,risk,open_ports) VALUES(?,?,?,?,?)", [
            ("192.0.2.20", "sample.example.test", 1, 4, 0),
            ("192.0.2.21", "retired.example.test", 0, 99, 0),
        ])
        attribution.ensure()
        self.conn.execute("""INSERT INTO attribution_candidates(seed_id,kind,value,status)
                             VALUES(1,'domain','review.example.test','pending')""")
        preview = self.read("report/preview?hours=24")
        report = preview["report"]
        self.assertEqual((report["period_hours"], report["hosts_up"], report["attribution_pending"]), (24, 1, 1))
        self.assertEqual(report["top_hosts"], [
            {"ip": "192.0.2.20", "hostname": "sample.example.test", "risk": 4, "open_ports": 0}])
        self.assertIn("Attribution candidates awaiting review: 1.", preview["text"])
        self.assertNotIn("retired.example.test", preview["text"])

    def test_context_distinguishes_unavailable_file_from_connected_inventory(self):
        unavailable = self.read("context")
        self.assertEqual((unavailable["connected"], unavailable["counts"]), (False, {}))
        with closing(sqlite3.connect(self.console)) as fixture:
            fixture.execute("CREATE TABLE asset_registry (exposed INTEGER, in_inventory INTEGER)")
            fixture.executemany("INSERT INTO asset_registry VALUES (?,?)", [(1, 1), (0, 1), (0, 0)])
            fixture.commit()
        connected = self.read("context")
        self.assertTrue(connected["connected"])
        self.assertEqual(connected["tables"], ["asset_registry"])
        self.assertEqual(connected["counts"], {"assets": {"n": 3, "exposed": 1, "in_inv": 2}})

    def test_reads_require_authentication_and_viewer_cannot_read_audit(self):
        for path in ("report/preview", "attribution/candidates", "scan/artifacts/runs", "context"):
            with self.subTest(path=path):
                response = self.client.get("/api/easm/" + path)
                self.assertEqual(response.status_code, 401)
                self.assertEqual(response.json()["code"], "unauthenticated")
        restricted = self.client.get("/api/easm/audit", headers=self.viewer)
        self.assertEqual(restricted.status_code, 403)
        self.assertEqual(restricted.json()["code"], "forbidden")

"""Installed Telecom report over stored fixtures, using real ASGI cookie roles."""
from datetime import datetime
import json
import os
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient

from easm import auth, db, server


class InstalledTelecomContractTests(unittest.TestCase):
    def test_signed_in_viewer_reads_evidence_and_renewals_without_acquisition(self):
        directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        as_of = "2026-12-19T19:10:00+00:00"
        first_seen = "2026-12-04T08:00:00Z"
        observed_at = "2026-12-18T08:00:00Z"
        scope = "inventory-fixture.example.test"
        observed, without_observation, unbound = "192.0.2.10", "192.0.2.20", "192.0.2.30"
        declarations = [
            dict(ip=ip, first_seen=first_seen, scope_id=7, scope_value=scope,
                 role="management", boundary="private", attested_on="2026-12-06", review_by="2026-12-19")
            for ip in (observed, without_observation, unbound)
        ]
        self.enterContext(patch.object(db, "DB_PATH", str(directory / "easm.sqlite")))
        self.enterContext(patch.object(db, "_local", threading.local()))
        self.enterContext(patch.object(db, "now", return_value=datetime.fromisoformat(as_of)))
        self.enterContext(patch.dict(os.environ, {
            "EASM_API_TOKEN": "", "EASM_CONSOLE_DB": "", "EASM_COOKIE_SECURE": "1",
            "EASM_TELECOM_ATTESTATIONS": json.dumps(declarations),
        }))
        # TestClient sends only in-process ASGI requests. Fail closed on network or worker use.
        for name in ("socket.getaddrinfo", "socket.gethostbyname", "socket.gethostbyname_ex",
                     "socket.gethostbyaddr", "socket.getnameinfo", "socket.socket.connect", "socket.socket.connect_ex",
                     "socket.socket.sendto", "subprocess.Popen", "easm.scanner.start_scheduler",
                     "easm.scanner._worker", "easm.scanner._warm_profiles"):
            guard = self.enterContext(patch(name, side_effect=AssertionError(name)))
            self.addCleanup(guard.assert_not_called)

        db.init_db()
        conn = db.get_conn()
        self.addCleanup(conn.close)
        conn.execute("INSERT INTO targets(id,value,surface,owner,authorized) VALUES(7,?,'internal','Fixture scope owner',0)", (scope,))
        conn.executemany("INSERT INTO hosts(ip,target_id,first_seen) VALUES(?,7,?)",
                         [(ip, first_seen) for ip in (observed, without_observation)])
        conn.execute("INSERT INTO scans(id,target_id,status) VALUES(11,7,'done')")
        conn.execute("""INSERT INTO ports(ip,port,proto,state,source,last_scan_id,last_seen)
                        VALUES(?,830,'tcp','open','nmap',11,?)""", (observed, observed_at))
        conn.execute("""INSERT INTO vulns(ip,port,vuln_id,name,severity,category,status,last_scan_id,last_seen)
                        VALUES(?,830,'fixture-record','Stored service hint','low','Telecom exposure','open',11,?)""",
                     (observed, observed_at))

        tables = ("targets", "hosts", "ports", "vulns", "scans")
        before = {table: conn.execute(f"SELECT * FROM {table}").fetchall() for table in tables}
        # Do not use TestClient as a context manager: lifespan would start scheduled workers.
        base = "https://inventory-fixture.example.test"
        guest = TestClient(server.app, base_url=base)
        self.addCleanup(guest.close)
        denied = guest.get("/api/easm/telecom")
        self.assertEqual((denied.status_code, denied.json()["code"]), (401, "unauthenticated"))
        reports = {}
        for role in ("viewer", "admin"):
            client = TestClient(server.app, base_url=base)
            self.addCleanup(client.close)
            username, password = f"telecom-fixture-{role}", "Fixture-only-mint-49!"
            auth.create_user(username, password, role, must_change=False)
            login = client.post("/api/easm/auth/login", json={"username": username, "password": password},
                                headers={"Origin": base})
            self.assertEqual(login.status_code, 200, login.text)
            self.assertIn(auth.SESSION_COOKIE, client.cookies)
            me = client.get("/api/easm/auth/me").json()
            self.assertEqual((me["username"], me["role"], me["via"]), (username, role, "session"))
            response = client.get("/api/easm/telecom")
            self.assertEqual(response.status_code, 200, response.text)
            reports[role] = response.json()

        viewer = reports["viewer"]
        self.assertEqual(viewer, reports["admin"])
        row, = viewer["rows"]
        self.assertEqual((row["ip"], row["surface"], row["basis"], row["scope_authorized"],
                          row["business_owner"], row["owner_basis"], row["attestation"]["status"]),
                         (observed, "internal", "observed", 0, "Fixture scope owner", "scope", "declared"))
        self.assertEqual(viewer["declaration_renewals"], {
            "as_of_utc": as_of, "status": "ready", "window_days": 30, "count": 2,
            "rows": [{"ip": ip, "review_by": "2026-12-19", "days_until_review": 0, "matching_observations": matches}
                     for ip, matches in ((observed, 1), (without_observation, 0))],
        })
        self.assertNotIn(unbound, json.dumps(viewer))
        self.assertEqual({table: conn.execute(f"SELECT * FROM {table}").fetchall() for table in tables}, before)

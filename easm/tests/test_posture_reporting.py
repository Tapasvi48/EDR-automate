"""API regression tests over synthetic inventory. No probes or scan workers run."""
import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient

from easm import db, evidence, server


class PostureReportingTests(unittest.TestCase):
    def setUp(self):
        tmp = self.enterContext(tempfile.TemporaryDirectory())
        self.enterContext(patch.object(db, "DB_PATH", str(Path(tmp) / "easm.db")))
        self.enterContext(patch.dict(os.environ, {"EASM_API_TOKEN": "fixture-token", "EASM_API_TOKEN_ROLE": "admin",
                                                  "EASM_CONSOLE_DB": "", "EASM_TELECOM_ATTESTATIONS": ""}))
        db.init_db()
        self.conn = db.get_conn()
        self.addCleanup(self.close_db)
        # Do not start the scheduler or background integrations in API fixture tests.
        self.client = TestClient(server.app, headers={"Authorization": "Bearer fixture-token"})
        self.addCleanup(self.client.close)

    def close_db(self):
        self.conn.close()
        db._local.conn = None

    def get(self, path):
        self.conn.commit()
        r = self.client.get("/api/easm/" + path)
        self.assertEqual(r.status_code, 200, r.text)
        return r.json()

    def port(self, ip, port, proto="tcp", service="", state="open", source="nmap", risk=0, first=None):
        stamp = first or db.iso()
        self.conn.execute("""INSERT INTO ports (ip,port,proto,service,state,source,risk,first_seen,last_seen)
                             VALUES (?,?,?,?,?,?,?,?,?)""", (ip, port, proto, service, state, source, risk, stamp, stamp))

    def finding(self, ip, port, vid, *, category="", info="{}", severity="critical", status="open", kev=0,
                remediation="", scan=None):
        self.conn.execute("""INSERT INTO vulns (ip,port,vuln_id,name,category,info,severity,status,kev,first_seen,last_seen,
                                                source,remediation,last_scan_id)
                             VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                          (ip, port, vid, vid, category, info, severity, status, kev, db.iso(), db.iso(),
                           "nmap", remediation, scan))

    def test_telecom_keeps_scope_distinct_from_evidence_and_tolerates_old_metadata(self):
        self.conn.executemany("INSERT INTO targets(id,value,surface,owner,authorized) VALUES(?,?,?,?,?)", [
            (1, "external.example", "external", "Roaming operations", 1),
            (2, "internal.example", "internal", "Core operations", 0),
        ])
        self.conn.execute("INSERT INTO hosts(ip,target_id,owner) VALUES('192.0.2.1',2,'Routing SRE')")
        self.conn.execute("INSERT INTO hosts(ip,target_id) VALUES('192.0.2.2',2)")
        self.conn.execute("INSERT INTO scans(id,target_id) VALUES(1,1)")
        category = "Telecom exposure"
        for i, raw in enumerate(('{"plane":"Routing","element":"Border router"}', '[]', '{broken', '{"plane":[]}', 'null', '{}'), 1):
            self.finding(f"192.0.2.{i}", 179, f"telco-exposure-{i}", category=category, info=raw, scan=1 if i == 1 else None)
        self.port("192.0.2.1", 179)
        self.port("192.0.2.2", 179)
        self.port("192.0.2.3", 179, source="shodan")
        self.port("192.0.2.4", 179, state="closed")
        self.port("192.0.2.5", 179)
        self.port("192.0.2.5", 179, proto="udp")
        d = self.get("telecom")
        self.assertEqual(d["totals"], {"exposures": 6, "hosts": 6, "critical": 6, "observed": 2,
                                       "external_observed": 1, "needs_evidence": 4, "review_needed": 5})
        rows = {r["ip"]: r for r in d["rows"]}
        self.assertEqual([r["basis"] for r in rows.values()], ["observed", "observed", "passive", "closed", "ambiguous", "missing"])
        self.assertEqual((rows["192.0.2.1"]["surface"], rows["192.0.2.1"]["scope_owner"]),
                         ("external", "Roaming operations"))
        self.assertEqual((rows["192.0.2.1"]["business_owner"], rows["192.0.2.1"]["owner_basis"]), ("Routing SRE", "asset"))
        self.assertEqual((rows["192.0.2.2"]["business_owner"], rows["192.0.2.2"]["owner_basis"]), ("Core operations", "scope"))
        self.assertEqual(rows["192.0.2.2"]["surface"], "internal")
        self.assertEqual(rows["192.0.2.6"]["surface"], "unknown")
        self.assertEqual(rows["192.0.2.4"]["plane"], "")
        self.assertIn("approved peers", rows["192.0.2.1"]["review"])

    def test_telecom_does_not_borrow_service_state_from_another_scope(self):
        self.conn.executemany("INSERT INTO targets(id,value,surface,owner,authorized) VALUES(?,?,?,?,1)", [
            (1, "edge.example", "external", "Edge operations"),
            (2, "core.example", "internal", "Core operations"),
        ])
        self.conn.executemany("INSERT INTO scans(id,target_id) VALUES(?,?)", [(10, 1), (11, 1), (20, 2), (30, None)])
        for i, service_scan in enumerate((10, 11, 20, None, 30, 20, 20), 1):
            ip = f"192.0.2.{i}"
            self.conn.execute("INSERT INTO hosts(ip,target_id) VALUES(?,1)", (ip,))
            self.finding(ip, 179, f"telco-exposure-{i}", category="Telecom exposure", scan=10 if i != 7 else None)
            self.port(ip, 179)
            self.conn.execute("UPDATE ports SET last_scan_id=? WHERE ip=?", (service_scan, ip))
            if i == 6:
                self.port(ip, 179, proto="udp")
                self.conn.execute("UPDATE ports SET last_scan_id=10 WHERE ip=? AND proto='udp'", (ip,))

        d = self.get("telecom")
        self.assertEqual([r["basis"] for r in d["rows"]], [
            "observed", "observed", "scope-mismatch", "observed", "observed", "ambiguous", "scope-mismatch",
        ])
        self.assertEqual(d["totals"]["external_observed"], 4)
        self.assertEqual(d["totals"]["needs_evidence"], 3)
        self.assertEqual(d["by_plane"][0]["observed"], 4)
        self.assertEqual(d["review_queues"], {"verify-evidence": 3, "review-evidence-scope": 2})
        row = d["rows"][2]
        self.assertEqual((row["surface"], row["business_owner"], row["scope_authorized"]), ("external", "Edge operations", 1))
        self.assertIsNone(row["service_last_seen"])
        self.assertIsNone(row["transport"])
        self.assertEqual(row["review_reasons"], ["reachability-unconfirmed", "evidence-scope-mismatch"])

        self.conn.execute("UPDATE ports SET state='closed' WHERE ip='192.0.2.3'")
        self.assertEqual(self.get("telecom")["rows"][2]["basis"], "scope-mismatch")
        self.conn.execute("UPDATE ports SET state='closed' WHERE ip='192.0.2.6'")
        self.assertEqual(self.get("telecom")["rows"][5]["basis"], "ambiguous")
        self.conn.execute("UPDATE ports SET last_scan_id=20 WHERE ip='192.0.2.6'")
        self.assertEqual(self.get("telecom")["rows"][5]["basis"], "scope-mismatch")

    def test_telecom_operator_queue_separates_staleness_from_recorded_reachability(self):
        self.conn.execute("INSERT INTO targets(id,value,surface,owner,authorized) VALUES(1,'core.example','external','Core operations',1)")
        for i, seen in enumerate((db.iso(db.now() - timedelta(days=31)), db.iso(), 'bad timestamp', db.iso(db.now() + timedelta(days=1))), 1):
            ip = f"192.0.2.{100+i}"
            self.conn.execute("INSERT INTO hosts(ip,target_id) VALUES(?,1)", (ip,))
            self.port(ip, 179, first=seen)
            self.finding(ip, 179, f"telco-exposure-{i}", category="Telecom exposure")
        d = self.get("telecom")
        self.assertEqual(d["totals"]["external_observed"], 4)
        self.assertEqual(d["totals"]["review_needed"], 3)
        self.assertEqual([r["review_reasons"] for r in d["rows"]], [["evidence-stale"], [], ["evidence-unknown"], ["evidence-unknown"]])
        self.assertEqual(d["review_queues"], {"verify-evidence": 3})
        self.assertEqual(d["rows"][1]["review_actions"], [])
        self.assertEqual(d["rows"][0]["review_actions"], ["verify-evidence"])
        self.conn.execute("UPDATE targets SET owner=NULL, authorized=0 WHERE id=1")
        changed = self.get("telecom")
        self.assertEqual(changed["review_queues"], {"verify-evidence": 3, "assign-owner": 4, "confirm-scope": 4})
        self.assertEqual(changed["rows"][0]["review_actions"], ["verify-evidence", "assign-owner", "confirm-scope"])
        self.assertEqual(changed["totals"]["review_needed"], 4)

    def test_telecom_overdue_declarations_are_a_separate_review_queue(self):
        stamp = "2026-12-01T00:00:00+00:00"
        self.conn.execute("INSERT INTO targets(id,value,surface,owner,authorized) VALUES(1,'core.example','external','Core operations',1)")
        self.conn.execute("INSERT INTO scans(id,target_id) VALUES(1,1)")
        declared = []
        for i, (signed, due) in enumerate([
            ("2026-12-05", "2026-12-16"), ("2026-12-05", "2026-12-17"),
            ("2026-12-18", "2026-12-19"), (None, None)
        ], 1):
            ip = f"192.0.2.{i}"
            self.conn.execute("INSERT INTO hosts(ip,target_id,first_seen) VALUES(?,1,?)", (ip, stamp))
            self.port(ip, 179, first="2026-12-15T00:00:00+00:00")
            self.conn.execute("UPDATE ports SET last_scan_id=1 WHERE ip=?", (ip,))
            self.finding(ip, 179, f"telco-exposure-{i}", category="Telecom exposure", scan=1)
            if signed:
                declared.append(dict(ip=ip, first_seen=stamp, scope_id=1, scope_value="core.example",
                                     role="core", boundary="private", attested_on=signed, review_by=due))
        self.conn.execute("UPDATE vulns SET first_seen='2026-12-15T00:00:00Z',last_seen='2026-12-15T00:00:00Z'")
        as_of = datetime(2026, 12, 17, 12, tzinfo=timezone.utc)
        with patch.object(db, "now", return_value=as_of):
            with patch.dict(os.environ, {"EASM_TELECOM_ATTESTATIONS": json.dumps(declared)}):
                data = self.get("telecom")
            with patch.dict(os.environ, {"EASM_TELECOM_ATTESTATIONS": "invalid"}):
                invalid = self.get("telecom")
        self.assertEqual([r["attestation"]["status"] for r in data["rows"]],
                         ["expired", "compare-boundary", "future", "undeclared"])
        self.assertTrue(all("asset_audience" not in r["attestation"] for r in data["rows"]))
        self.assertEqual([r["attestation"].get("renewal_due_soon") for r in data["rows"]],
                         [None, True, None, None])
        # Due-soon is additive metadata, not another overdue action or evidence alert.
        self.assertEqual([r["review_actions"] for r in data["rows"]], [["renew-declaration"], ["review-boundary"], [], []])
        self.assertEqual(data["review_queues"], {"renew-declaration": 1, "review-boundary": 1})
        self.assertEqual(data["totals"]["review_needed"], 2)
        self.assertEqual(data["totals"]["observed"], 4)
        self.assertEqual(invalid["attestation_config"], "invalid")
        self.assertNotIn("renew-declaration", invalid["review_queues"])
        self.assertTrue(all("renewal_due_soon" not in r["attestation"] for r in invalid["rows"]))

    def test_asset_declaration_renewals_include_unobserved_inventory_and_count_only_bound_observations(self):
        first = "2026-12-04T08:00:00Z"
        self.conn.executemany("INSERT INTO targets(id,value,surface) VALUES(?,?,'external')",
                              [(1, "core.example"), (2, "other.example")])
        self.conn.executemany("INSERT INTO scans(id,target_id) VALUES(?,?)", [(7, 1), (8, 2)])
        # .2 and .10 tie on date: sorting is numeric. .2 is marked down and has no finding.
        specs = [(2, "2026-12-31"), (10, "2026-12-31"), (30, "2027-01-30"), (31, "2027-01-31"),
                 (32, "2026-12-30"), (33, "2027-01-05"), (34, "2027-01-05"),
                 (35, "2027-01-05"), (36, "2027-01-05"), (37, "2027-01-05")]
        entries = []
        for i, due in specs:
            ip = f"192.0.2.{i}"
            if i != 37:  # never disclose a declaration that did not match an inventory record
                self.conn.execute("INSERT INTO hosts(ip,target_id,first_seen,up) VALUES(?,?,?,?)",
                                  (ip, 2 if i == 35 else 1, "2026-12-07T08:00:00Z" if i == 34 else first, int(i != 2)))
            entries.append(dict(ip=ip, first_seen=first, scope_id=1,
                                scope_value="renamed.example" if i == 36 else "core.example",
                                role="core", boundary="private", attested_on="2027-01-02" if i == 33 else "2026-12-06",
                                review_by=due))
        for vid, scan, state in [("one", 7, "open"), ("two", 7, "open"), ("old", 7, "open"),
                                 ("legacy", None, "open"), ("moved", 8, "open"), ("fixed", 7, "fixed")]:
            self.finding("192.0.2.10", 179, vid, category="Telecom exposure", scan=scan, status=state)
        self.conn.execute("UPDATE vulns SET last_seen='2026-12-28T08:00:00Z'")
        self.conn.execute("UPDATE vulns SET last_seen='2026-12-01T08:00:00Z' WHERE vuln_id='old'")
        # 00:59:59 in +01:00 is still the preceding UTC date.
        before = datetime.fromisoformat("2027-01-01T00:59:59+01:00")
        with patch.dict(os.environ, {"EASM_TELECOM_ATTESTATIONS": json.dumps(entries), "EASM_API_TOKEN_ROLE": "viewer"}):
            with patch.object(db, "now", return_value=before):
                payload = self.get("telecom")
            with patch.object(db, "now", return_value=before + timedelta(seconds=1)):
                tomorrow = self.get("telecom")["declaration_renewals"]
        report = payload["declaration_renewals"]
        self.assertEqual(report, {
            "as_of_utc": "2026-12-31T23:59:59+00:00", "status": "ready", "window_days": 30, "count": 3,
            "rows": [{"ip": "192.0.2.2", "review_by": "2026-12-31", "days_until_review": 0, "matching_observations": 0},
                     {"ip": "192.0.2.10", "review_by": "2026-12-31", "days_until_review": 0, "matching_observations": 2},
                     {"ip": "192.0.2.30", "review_by": "2027-01-30", "days_until_review": 30, "matching_observations": 0}]})
        self.assertEqual(sum(bool(r["attestation"].get("renewal_due_soon")) for r in payload["rows"]), 2)
        self.assertEqual([r["ip"] for r in tomorrow["rows"]], ["192.0.2.30", "192.0.2.31"])
        self.assertEqual([r["days_until_review"] for r in tomorrow["rows"]], [29, 30])
        self.assertEqual(tomorrow["count"], len(tomorrow["rows"]))
        self.assertNotIn("renamed.example", json.dumps(report))
        guest = TestClient(server.app)
        try:
            self.assertEqual(guest.get("/api/easm/telecom").status_code, 401)
        finally:
            guest.close()

    def test_asset_declaration_renewals_unavailable_is_not_a_verified_zero(self):
        for raw, status, count in [("", "disabled", None), ("{", "invalid", None), ("[]", "ready", 0)]:
            with self.subTest(raw=raw), patch.dict(os.environ, {"EASM_TELECOM_ATTESTATIONS": raw}):
                report = self.get("telecom")["declaration_renewals"]
                self.assertEqual((report["status"], report["count"], report["rows"]), (status, count, []))

    def test_attestation_is_bound_to_current_inventory_and_comparable_evidence(self):
        ip = "192.0.2.42"
        first = db.iso(db.now() - timedelta(days=10))
        today = db.now().date()
        entry = dict(ip=ip, first_seen=first, scope_id=1, scope_value="core.example", role="core",
                     boundary="private", asset_audience="partner-managed",
                     attested_on=(today - timedelta(days=2)).isoformat(),
                     review_by=(today + timedelta(days=5)).isoformat())
        self.conn.executemany("INSERT INTO targets(id,value,surface,authorized) VALUES(?,?,'external',0)",
                              [(1, "core.example"), (2, "other.example")])
        self.conn.execute("INSERT INTO hosts(ip,target_id,first_seen) VALUES(?,1,?)", (ip, first))
        self.conn.executemany("INSERT INTO scans(id,target_id) VALUES(?,?)", [(4, 1), (5, 2)])
        self.finding(ip, 179, "role-hint", category="Telecom exposure", scan=4)
        self.port(ip, 179)
        self.conn.execute("UPDATE ports SET last_scan_id=4")
        with patch.dict(os.environ, {"EASM_TELECOM_ATTESTATIONS": json.dumps([entry])}):
            d = self.get("telecom")
            row = d["rows"][0]
            self.assertEqual(d["attestation_config"], "ready")
            self.assertEqual(row["attestation"]["status"], "compare-boundary")
            self.assertEqual(row["attestation"]["role"], "core")
            self.assertEqual(row["attestation"]["asset_audience"], "partner-managed")
            self.assertEqual(row["scope_authorized"], 0)
            self.assertEqual(d["review_queues"]["review-boundary"], 1)
            self.conn.execute("UPDATE ports SET last_scan_id=5")
            mismatch = self.get("telecom")["rows"][0]
            self.assertEqual(mismatch["attestation"]["status"], "declared")
            self.assertEqual(mismatch["basis"], "scope-mismatch")
            self.conn.execute("UPDATE vulns SET last_scan_id=5")
            other = self.get("telecom")
            self.assertEqual(other["rows"][0]["attestation"], {"status": "undeclared"})
            self.assertNotIn("review-boundary", other["review_queues"])
            self.conn.execute("UPDATE vulns SET last_scan_id=4")
            self.conn.execute("UPDATE hosts SET first_seen=?", (db.iso(),))
            self.assertEqual(self.get("telecom")["rows"][0]["attestation"], {"status": "undeclared"})
        with patch.dict(os.environ, {"EASM_TELECOM_ATTESTATIONS": json.dumps([entry, entry])}):
            d = self.get("telecom")
            self.assertEqual(d["attestation_config"], "invalid")
            self.assertEqual(d["rows"][0]["attestation"], {"status": "undeclared"})

    def test_audience_is_hidden_for_older_or_unattributed_telecom_observations(self):
        current_host_first_seen = "2026-12-12T00:00:00Z"
        self.conn.execute("INSERT INTO targets(id,value,surface,authorized) VALUES(1,'core.example','external',0)")
        self.conn.execute("INSERT INTO hosts(ip,target_id,first_seen) VALUES('192.0.2.42',1,?)",
                          (current_host_first_seen,))
        self.conn.execute("INSERT INTO scans(id,target_id) VALUES(4,1)")
        self.finding("192.0.2.42", 179, "fixture", category="Telecom exposure", scan=4)
        self.conn.execute("UPDATE vulns SET last_seen='2026-12-11T00:00:00Z'")
        entry = dict(ip="192.0.2.42", first_seen=current_host_first_seen, scope_id=1, scope_value="core.example",
                     role="core", boundary="private", attested_on="2026-12-12", review_by="2026-12-31",
                     asset_audience="operator-infrastructure")
        with patch.object(db, "now", return_value=datetime(2026, 12, 17, tzinfo=timezone.utc)):
            with patch.dict(os.environ, {"EASM_TELECOM_ATTESTATIONS": json.dumps([entry])}):
                old = self.get("telecom")["rows"][0]
                self.conn.execute("UPDATE vulns SET last_seen='2026-12-13T00:00:00Z', last_scan_id=NULL")
                legacy = self.get("telecom")["rows"][0]
                self.conn.execute("UPDATE vulns SET last_scan_id=4")
                confirmed = self.get("telecom")["rows"][0]
        for row in (old, legacy):
            self.assertEqual(row["attestation"], {"status": "unbound"})
            self.assertNotIn("renew-declaration", row["review_actions"])
            self.assertNotIn("review-boundary", row["review_actions"])
        self.assertTrue(confirmed["attestation"]["renewal_due_soon"])
        self.assertEqual(confirmed["attestation"]["asset_audience"], "operator-infrastructure")
        self.assertEqual(confirmed["scope_authorized"], 0)

    def test_scan_history_reads_only_recent_terminal_runs_and_redacts_artifacts(self):
        now = db.now()
        self.conn.execute("INSERT INTO targets(id,value,label) VALUES (1,'demo.example','Fixture scope')")
        self.conn.executemany("""INSERT INTO scans(id,target_id,status,started_at,finished_at,ips_total,ips_up,tool,message)
                              VALUES (?,1,?,?,?,?,?,?,?)""", [
            (1, "ok", db.iso(now-timedelta(seconds=82)), db.iso(now-timedelta(seconds=12)), 4, 0, "engine", "private log"),
            (2, "error", "bad date", db.iso(now-timedelta(seconds=8)), None, None, "engine", "private log"),
            (3, "cancelled", db.iso(now), db.iso(now-timedelta(seconds=5)), 1, 0, "engine", "private log"),
            (4, "running", db.iso(now), db.iso(now), 1, 0, "engine", "private log"),
            (5, "ok", db.iso(now-timedelta(days=31)), db.iso(now-timedelta(days=31)), 1, 0, "engine", "private log"),
        ])
        for ip,status in (("192.0.2.22","failed"),("192.0.2.23","retrying"),("192.0.2.24","resolved")):
            self.conn.execute("INSERT INTO scan_engine_failures(scan_id,ip,engine,error,status) VALUES (2,?,'tool','private error',?)", (ip,status))
        limited = self.get("scan/history?days=30&limit=2")
        self.assertEqual([r["id"] for r in limited["rows"]], [3,2])
        self.assertTrue(limited["more"])
        d = self.get("scan/history")
        self.assertFalse(d["more"])
        cancelled, failed, ok = d["rows"]
        self.assertEqual([r["id"] for r in d["rows"]], [3,2,1])
        self.assertIsNone(cancelled["elapsed_seconds"])
        self.assertIsNone(failed["elapsed_seconds"])
        self.assertIsNone(failed["ips_up"])
        self.assertEqual(failed["diagnostics"], {"records":3,"outstanding":2,"resolved":1})
        self.assertEqual((ok["elapsed_seconds"], ok["ips_up"], ok["scope_label"]), (70,0,"Fixture scope"))
        self.assertIsNone(ok["diagnostics"])
        self.assertNotIn("private", str(d))
        self.assertNotIn("192.0.2.22", str(d))

    def test_scan_history_orders_instants_and_excludes_future_records(self):
        now = datetime(2026, 12, 17, 0, 0, tzinfo=timezone.utc)
        self.conn.executemany("INSERT INTO scans(id,status,finished_at) VALUES(?,'ok',?)", [
            (1, "2026-12-16T12:00:00Z"),
            (2, "2026-12-15T20:30:00-07:00"),  # within window despite the earlier local date
            (3, "2026-12-17T01:00:00Z"),       # future
            (4, "2026-12-16T22:00:00+13:00"),  # lexical order differs from instant order
            (5, "invalid"),
            (8, "now"),  # SQLite special literal is not stored completion evidence
            (6, "2026-12-16T00:00:00Z"),       # inclusive lower bound
            (7, "2026-12-17T00:45:00+01:00"),  # inside the window, not future
        ])
        with patch.object(db, "now", return_value=now):
            result = self.get("scan/history?days=1&limit=10")
            self.assertEqual([r["id"] for r in result["rows"]], [7, 1, 4, 2, 6])
            self.assertFalse(result["more"])

    def test_inventory_has_stable_ipv6_page_order_for_tied_risk(self):
        self.conn.executemany("INSERT INTO hosts(ip,ip_num,up,risk) VALUES(?,NULL,1,70)",
                              [("2001:db8::3",), ("2001:db8::1",), ("2001:db8::2",)])
        for extra in ("", "&sort=risk&dir=asc", "&sort=ip&dir=desc"):
            pages = [self.get(f"hosts?size=1&page={i}{extra}") for i in (1, 2, 3)]
            self.assertTrue(all(p["total"] == 3 for p in pages))
            self.assertEqual([p["rows"][0]["ip"] for p in pages],
                             ["2001:db8::1", "2001:db8::2", "2001:db8::3"])

    def test_read_only_views_and_admin_boundary(self):
        # Compare the two roles at one instant: Telecom includes a UTC report timestamp.
        self.enterContext(patch.object(db, "now", return_value=datetime(2026, 12, 19, tzinfo=timezone.utc)))
        endpoints = ("hosts", "telecom", "scan/history")
        expected = {name: self.get(name) for name in endpoints}
        with patch.dict(os.environ, {"EASM_API_TOKEN_ROLE": "viewer"}):
            for name in endpoints:
                self.assertEqual(self.get(name), expected[name])
                self.assertEqual(self.client.get("/api/easm/" + name,
                                                headers={"Authorization": "Bearer invalid"}).status_code, 401)
            self.assertEqual(self.client.get("/api/easm/auth/users").status_code, 403)
        self.assertEqual(self.client.get("/api/easm/auth/users").status_code, 200)

    def test_dashboards_use_matching_counts_and_window(self):
        ip = "192.0.2.10"
        self.conn.execute("INSERT INTO targets(id,value,surface) VALUES(1,'inside.example','internal')")
        self.conn.execute("INSERT INTO hosts(ip,target_id) VALUES(?,1)", (ip,))
        self.conn.execute("INSERT INTO targets(id,value,surface) VALUES(2,'outside.example','external')")
        self.conn.execute("INSERT INTO hosts(ip,target_id) VALUES('192.0.2.11',2)")
        self.conn.execute("INSERT INTO hosts(ip) VALUES('192.0.2.13')")
        self.port(ip, 9000, risk=85)
        self.port(ip, 9000, proto="udp", risk=30)
        self.port(ip, 9001, state="closed", risk=95)
        self.port(ip, 5900, service="vnc")
        self.port(ip, 6000, service="x11")
        self.port(ip, 3389, service="other")
        self.port(ip, 13389, service="ms-wbt-server")
        self.port(ip, 12345, first=db.iso(db.now() - timedelta(days=31)), risk=90)
        for port, vid in [(9000, "CVE-2099-0001"), (9001, "CVE-2099-0002"), (9002, "example-check")]:
            self.finding(ip, port, vid)
        d = self.get("dashboards")
        self.assertEqual(d["vuln"]["non_std"], 1)
        self.assertEqual(d["vuln"]["trend_cves"]["values"][-1], 2)
        self.assertEqual(len(d["vuln"]["critical_services"]), 2)
        self.assertEqual(d["risky"]["rdp"], 1)
        self.assertEqual(d["risky"]["total"], 2)
        self.assertEqual(d["risky"]["trend"]["values"][-1], 1)
        self.assertEqual(d["summary"]["trend_network_services"]["values"][-1], 6)
        self.assertEqual(d["summary"]["external_ips"], 1)
        self.assertEqual(d["summary"]["external_network_services"], 0)

    def test_dashboard_drilldowns_match_counts_at_threshold_and_scope_boundaries(self):
        ip = "192.0.2.42"
        self.port(ip, 9000, risk=74)
        self.port(ip, 9001, risk=75)
        self.port(ip, 9002, risk=79)
        self.port(ip, 9003, risk=80)
        self.port(ip, 22, risk=80, service="ssh")
        self.port(ip, 443, risk=79, state="closed")
        self.port(ip, 9004, risk=79, state="closed")
        self.port(ip, 9005, risk=95, state="claimed", source="shodan")
        self.port(ip, 3389, service="other")
        self.port("192.0.2.43", 3389, service="unknown")
        self.port(ip, 13389, service=" MS-WBT-SERVER ")
        self.port(ip, 23389, service="rdp", state="closed")
        self.port(ip, 80, risk=5)
        for port, vid, status in [
            (9001, "CVE-2099-0010", "open"),
            (9002, "CVE-2099-0011", "open"),
            (9003, "CVE-2099-0012", "fixed"),
            (9004, "CVE-2099-0013", "open"),
            (9005, "CVE-2099-0014", "open"),
            (80, "CVE-2099-0015", "open"),
            (443, "CVE-2099-0016", "open"),
            (9999, "CVE-2099-0017", "open"),
            (9001, "configuration-check", "open"),
        ]:
            self.finding(ip, port, vid, status=status)
        self.conn.execute("UPDATE vulns SET source='shodan' WHERE vuln_id='CVE-2099-0011'")
        d = self.get("dashboards")
        for key, slug, expected in (
            ("total", "risky", {22, 9001, 9002, 9003}),
            ("non_ssh", "non-ssh", {9001, 9002, 9003}),
            ("rdp", "rdp", {3389, 13389}),
        ):
            with self.subTest(key=key):
                out = self.get("ports?dashboard_filter=" + slug)
                self.assertEqual(d["risky"][key], len(expected))
                self.assertEqual(out["total"], d["risky"][key])
                self.assertEqual({r["port"] for r in out["rows"]}, expected)
        self.assertEqual({r["port"] for r in self.get("ports?risky=1")["rows"]}, {22, 9003})
        results = self.get("vulns?dashboard_filter=other-port-cves")
        self.assertEqual(results["total"], d["vuln"]["non_std"])
        self.assertEqual({r["vuln_id"] for r in results["rows"]}, {"CVE-2099-0010", "CVE-2099-0011"})

    def test_grouped_evidence_uses_one_classification_per_distinct_source(self):
        stamp = db.iso()
        ip = "192.0.2.91"
        raw_sources = [" nmap + shodan ", "nmap", "shodan", "unknown", None]
        self.conn.executemany("""INSERT INTO vulns(ip,port,vuln_id,name,severity,status,source,first_seen,last_seen)
                             VALUES (?,443,?,?,'medium','open',?,?,?)""",
                             [(ip, f"CVE-2099-{i:05}", "Grouped evidence sample", raw_sources[i % len(raw_sources)], stamp, stamp)
                              for i in range(1000)])
        self.finding(ip,443,"CVE-2099-09876",status="fixed")
        self.finding(ip,443,"telco-exposure-not-counted",category="Telecom exposure")
        expected = evidence.summary({"source": raw_sources[i % len(raw_sources)]} for i in range(1000))
        with patch.object(evidence,"summarize_counts",wraps=evidence.summarize_counts) as grouped:
            d = self.get("vulns?evidence=passive&q=Grouped%20evidence%20sample&size=2")
            self.assertEqual(d["evidence"], expected)
            self.assertEqual(d["total"], 200)
            groups = grouped.call_args.args[0]
            self.assertEqual(len(groups), 5)
            self.assertEqual(sum(r["n"] for r in groups), 1000)
        self.assertEqual(server._evidence_rollup()["vulns"], expected)

    def test_findings_count_distinct_hosts_and_highest_remediation_severity(self):
        for port, severity in [(80, "high"), (443, "critical")]:
            self.finding("192.0.2.12", port, "CVE-2099-0003", severity=severity, kev=1, remediation="Update package")
        d = self.get("findings")
        self.assertEqual(d["kev"][0]["hosts"], 1)
        self.assertEqual((d["remediation"][0]["hosts"], d["remediation"][0]["severity"]), (1, "critical"))

    def test_existing_crowdstrike_spotlight_context_works_without_detections_table(self):
        path = str(Path(db.DB_PATH).with_name("console.db"))
        with sqlite3.connect(path) as c:
            c.execute("""CREATE TABLE asset_registry (ip,name,lobs,msps,edr_status,edr_detail,edr_last_seen,exposed,
                exposure,node_type,os,in_inventory,aid,crit,high,last_scan)""")
            c.execute("INSERT INTO asset_registry (ip,name,aid) VALUES ('192.0.2.20','fixture endpoint','aid-20')")
            c.execute("CREATE TABLE spotlight_vulns (aid,status)")
            c.executemany("INSERT INTO spotlight_vulns VALUES('aid-20',?)", [("open",), ("closed",)])
        db.set_settings({"console_db": path})
        self.finding("192.0.2.20", 179, "telco-exposure-example", category="Telecom exposure")
        ctx = self.get("telecom")["rows"][0]["asset"]
        self.assertEqual(ctx["spotlight"], 1)
        self.assertIsNone(ctx["detections"])

    def test_posture_scope_and_source_aggregates_do_not_infer_external_or_measurement(self):
        self.conn.executemany("INSERT INTO targets(id,value,surface,owner) VALUES(?,?,?,?)", [
            (1, "outside.example", "external", "NetOps"), (2, "inside.example", "internal", None)])
        self.conn.executemany("INSERT INTO hosts(ip,target_id,owner,last_seen) VALUES(?,?,?,?)", [
            ("192.0.2.1", 1, None, db.iso()), ("192.0.2.2", 2, "Core", db.iso()), ("192.0.2.3", None, " ", db.iso())])
        self.port("192.0.2.1", 179)
        self.port("192.0.2.3", 80, state="claimed", source="shodan")
        self.port("192.0.2.2", 443, state="unverified", source="nmap")
        self.port("192.0.2.3", 21, state="closed", source="nmap")
        d = self.get("posture")
        self.assertEqual(d["scope"], {"external": 1, "internal": 1, "unknown": 1, "unassigned": 1, "external_unassigned": 0})
        self.assertEqual(d["services"], {"active": 1, "passive": 1, "unverified": 1})
        self.assertEqual(d["open_ports"], 1)
        for kind, total in d["services"].items():
            detail = self.get("ports?posture=1&evidence=" + kind)
            self.assertEqual(detail["total"], total)
            self.assertEqual({r["evidence"] for r in detail["rows"]}, {kind})
        with patch.object(server, "_edr_summary", side_effect=AssertionError("do not load inventory in a poll")):
            status = self.get("posture/status")
        self.assertEqual(status["hosts_up"], 3)
        self.assertNotIn("edr", status)

    def test_inventory_freshness_uses_actual_time_and_matches_current_inventory(self):
        as_of = datetime(2026, 12, 18, 12, tzinfo=timezone.utc)
        data = [
            ("2026-12-18T12:59:59+01:00", 1), ("2026-12-18T06:59:59.5-05:00", 1),
            ("2026-11-18T12:00:00Z", 1), ("2026-11-18T11:59:59.999999Z", 1),
            ("2026-12-18T12:00:00.001Z", 1), ("2026-12-18T12:00:00", 1),
            ("2026-11-31T10:00:00Z", 1), ("", 1), (None, 1),
            ("2026-12-18T12:00:00Z", 0),
        ]
        self.conn.executemany("INSERT INTO hosts(ip,last_seen,up) VALUES(?,?,?)",
                              [(f"192.0.2.{i}", seen, up) for i, (seen, up) in enumerate(data, 1)])
        with patch.object(db, "now", return_value=as_of):
            d = self.get("posture")
            self.assertEqual(d["inventory_freshness"], {"window_days": 30, "recent": 3, "stale": 1, "unknown": 5})
            self.assertEqual(d["inventory_last_seen"], "2026-12-18T11:59:59.500000Z")
            self.assertEqual(d["hosts_up"], 9)
            with patch.object(server, "_inventory_freshness", side_effect=AssertionError("not a polling calculation")):
                self.assertNotIn("inventory_freshness", self.get("posture/status"))
            self.conn.execute("UPDATE hosts SET last_seen=NULL")
            d = self.get("posture")
            self.assertEqual(d["inventory_freshness"]["unknown"], 9)
            self.assertIsNone(d["inventory_last_seen"])
            self.conn.execute("DELETE FROM hosts")
            d = self.get("posture")
            self.assertEqual(d["inventory_freshness"], {"window_days": 30, "recent": 0, "stale": 0, "unknown": 0})
            self.assertIsNone(d["inventory_last_seen"])

    def test_asset_owner_filter_and_dns_suffix_use_same_relation_as_total(self):
        self.conn.execute("INSERT INTO targets(id,value,surface,owner) VALUES(1,'edge.example','external','Network')")
        self.conn.executemany("INSERT INTO hosts(ip,target_id,hostname,owner) VALUES(?,?,?,?)", [
            ("192.0.2.1", 1, "EDGE.EXAMPLE.", "SRE"),
            ("192.0.2.2", 1, "gw.edge.example", None),
            ("192.0.2.3", None, "fakeedge.example", "  "),
        ])
        self.port("192.0.2.1", 443)
        self.port("192.0.2.1", 443, proto="udp")
        self.port("192.0.2.2", 80, state="closed")
        found = self.get("hosts?domain=EDGE.example.&size=1")
        self.assertEqual(found["total"], 2)
        self.assertEqual(found["rows"][0]["business_owner"], "SRE")
        self.assertIs(found["rows"][0]["global_address"], False)
        self.assertEqual([p["proto"] for p in found["rows"][0]["ports"]], ["tcp", "udp"])
        inherited = self.get("hosts?scope=external&owner_basis=scope")["rows"]
        self.assertEqual([(h["ip"], h["business_owner"], h["ports"]) for h in inherited], [("192.0.2.2", "Network", [])])
        unknown = self.get("hosts?scope=unknown&owner_basis=unassigned")["rows"]
        self.assertEqual([h["ip"] for h in unknown], ["192.0.2.3"])

    def test_external_owner_queue_matches_inventory_drilldown(self):
        self.conn.executemany("INSERT INTO targets(id,value,surface,owner) VALUES(?,?,?,?)", [
            (1, "edge.example", "external", "Network"), (2, "edge2.example", "external", " "),
            (3, "inside.example", "internal", None)])
        self.conn.executemany("INSERT INTO hosts(ip,target_id,owner,up) VALUES(?,?,?,?)", [
            ("192.0.2.1", 1, "SRE", 1), ("192.0.2.2", 1, None, 1), ("192.0.2.3", 2, " ", 1),
            ("192.0.2.4", 3, None, 1), ("192.0.2.5", 2, None, 0), ("192.0.2.6", None, None, 1)])
        scope = self.get("posture")["scope"]
        detail = self.get("hosts?scope=external&owner_basis=unassigned")
        self.assertEqual(scope["unassigned"], 3)
        self.assertEqual(scope["external_unassigned"], 1)
        self.assertEqual(detail["total"], scope["external_unassigned"])
        self.assertEqual([row["ip"] for row in detail["rows"]], ["192.0.2.3"])

    def test_host_evidence_does_not_double_count_passive_claims(self):
        self.port("192.0.2.1", 443, source="nmap")
        self.port("192.0.2.1", 8443, state="claimed", source="shodan")
        self.port("192.0.2.2", 443, state="claimed", source="shodan")
        self.port("192.0.2.2", 8443, state="closed", source="nmap")
        self.port("192.0.2.3", 443, source="nmap")
        self.assertEqual(server._evidence_rollup()["hosts"], {"active": 2, "passive": 1, "unverified": 0})

    def test_malformed_tls_does_not_break_posture_and_expiry_overrides_cached_days(self):
        for port, payload in [(100, '[]'), (101, '{"days_left":"soon"}'), (102, '{"days_left":true}'),
                              (103, '{"expires":"2000-01-01T00:00:00Z","days_left":120}'),
                              (104, '{"days_left":14}')]:
            self.port("192.0.2.9", port)
            self.conn.execute("UPDATE ports SET tls=? WHERE port=?", (payload, port))
        self.assertEqual(self.get("posture")["tls"], {"expired": 1, "month": 1, "quarter": 0, "healthy": 0, "total": 2})

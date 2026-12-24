"""Read-only API endpoints behind the console's Scan progress page and the Findings view (sort, group by finding,
CSV export). Throw-away SQLite per test; no scan runs and no packets are sent."""
import csv
import io
import os
import time
import unittest
from unittest import mock

from easm import db, scanner
from easm.tests.test_scan_pipeline import DBTestCase, setUpModule, tearDownModule  # noqa: F401 — shared temp DB


class ConsoleViewApiTests(DBTestCase):
    @classmethod
    def setUpClass(cls):
        from fastapi.testclient import TestClient
        from easm import server
        cls.server = server
        cls._token = mock.patch.dict(os.environ, {"EASM_API_TOKEN": "console-test-token"})
        cls._token.start()
        cls.client = TestClient(server.app, headers={"Authorization": "Bearer console-test-token"})

    @classmethod
    def tearDownClass(cls):
        cls._token.stop()

    # -------------------------------------------------------------- helpers
    def scan(self, status="ok", message=""):
        cur = self.c.execute("""INSERT INTO scans(target_id,scope,kind,profile,status,started_at,finished_at,message)
                                VALUES (1,'10.0.0.0/24','full','standard',?,?,?,?)""", (status, db.iso(), db.iso(), message))
        self.c.commit()
        return cur.lastrowid

    def art(self, sid, ip, tool, phase="active scan", code=0, ms=100, timed_out=0, out="", job=7):
        self.c.execute("""INSERT INTO scan_artifacts(scan_id,job_id,target_id,ip,phase,tool,command,exit_code,
                          duration_ms,bytes_out,truncated,timed_out,cancelled,output,created_at)
                          VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                       (sid, job, 1, ip, phase, tool, f"{tool} {ip}", code, ms, len(out), 0, timed_out, 0, out, db.iso()))
        self.c.commit()

    def vuln(self, ip, port, vid, sev="high", **kw):
        self.c.execute("""INSERT INTO vulns(ip,port,vuln_id,name,severity,cvss,source,status,first_seen,last_seen,
                          last_scan_id,kev,epss) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                       (ip, port, vid, kw.get("name", vid), sev, kw.get("cvss", 7.5), kw.get("source", "nmap"),
                        kw.get("status", "open"), kw.get("first", db.iso()), db.iso(), kw.get("sid"),
                        kw.get("kev", 0), kw.get("epss", 0.0)))
        self.c.commit()

    # -------------------------------------------------------------- scan progress
    def test_progress_needs_an_id_and_404s_an_unknown_scan(self):
        self.assertEqual(self.client.get("/api/easm/scan/progress").status_code, 400)
        r = self.client.get("/api/easm/scan/progress", params={"scan_id": 99999})
        self.assertEqual(r.status_code, 404)
        self.assertIn("Recent runs", r.json()["detail"], "an API 404 keeps the endpoint's own plain reason")
        self.assertEqual(self.client.get("/api/easm/no-such-endpoint").json()["detail"], "Not found")

    def test_progress_of_a_finished_scan_has_stages_tools_failures_and_notes(self):
        sid = self.scan(message="2 change(s) · DEGRADED: discovery failed (x); udp scan incomplete on 1 host(s) · "
                              "masscan is not installed: port discovery used nmap alone · 4 host(s) unchanged since the "
                              "last deep pass · slow engines skipped")
        self.art(sid, "10.0.0.0/24", "masscan", phase="fast port discovery", ms=4000)
        self.art(sid, "10.0.0.5", "nmap", ms=9000)
        self.art(sid, "10.0.0.5", "testssl.sh", ms=30000, timed_out=1, code=-9)
        self.art(sid, "10.0.0.6", "nmap", ms=7000)
        self.art(sid, "10.0.0.6", "curl", code=7, out="curl: (7) Failed to connect: Connection refused")
        self.c.execute("INSERT INTO ports(ip,port,proto,state,last_scan_id) VALUES ('10.0.0.5',443,'tcp','open',?)", (sid,))
        self.c.commit()
        self.vuln("10.0.0.5", 443, "CVE-2023-0001", source="cve-match", sid=sid)
        r = self.client.get("/api/easm/scan/progress", params={"scan_id": sid})
        self.assertEqual(r.status_code, 200, r.text)
        d = r.json()
        self.assertFalse(d["running"])
        self.assertEqual(d["commands"], 5)
        self.assertEqual(d["notes"], [
            {"text": "2 change(s)", "level": "result"},
            {"text": "discovery failed (x)", "level": "degraded"},
            {"text": "udp scan incomplete on 1 host(s)", "level": "degraded"},
            {"text": "masscan is not installed: port discovery used nmap alone", "level": "note"},
            {"text": "4 host(s) unchanged since the last deep pass · slow engines skipped", "level": "note"}])
        hosts = {h["ip"]: h for h in d["hosts"]}
        self.assertNotIn("10.0.0.0/24", hosts, "a range is not a host")
        self.assertEqual(hosts["10.0.0.5"]["stage"], "done")
        self.assertIn("cve", hosts["10.0.0.5"]["stages"])
        self.assertEqual(hosts["10.0.0.5"]["ports"], 1)
        self.assertEqual(hosts["10.0.0.5"]["cve_matches"], 1)
        tools = {t["tool"]: t for t in d["tools"]}
        self.assertEqual(tools["masscan"]["stage"], "discovery")
        self.assertEqual(tools["nmap"]["runs"], 2)
        self.assertEqual(tools["nmap"]["stages"], ["nmap"])
        self.assertEqual(tools["nmap"]["total_ms"], 16000)
        self.assertEqual(d["tools"][0]["tool"], "testssl.sh", "slowest tool first")
        reasons = {f["tool"]: f["reason"] for f in d["failed_commands"]}
        self.assertIn("time limit", reasons["testssl.sh"])
        self.assertIn("refused", reasons["curl"])
        self.assertEqual(d["failed_total"], 2)

    def test_progress_of_a_live_job_reports_each_host_current_stage(self):
        with scanner._JOBS_LOCK:
            job = scanner._new_job("live progress", "full", None)
        try:
            sid = self.scan(status="running")
            job["scan_id"] = sid
            job.update(phase="active scan · nmap 1/2 hosts")
            self.art(sid, "10.0.0.9", "nmap", job=job["job_id"])
            self.art(sid, "10.0.0.9", "whatweb", job=job["job_id"])
            self.art(sid, "10.0.0.10", "nmap", job=job["job_id"])
            d = self.client.get("/api/easm/scan/progress", params={"job_id": job["job_id"]}).json()
            self.assertTrue(d["running"])
            self.assertEqual(d["job"]["job_id"], job["job_id"])
            self.assertIn("phase_log", d["job"])
            hosts = {h["ip"]: h for h in d["hosts"]}
            self.assertEqual(hosts["10.0.0.9"]["stage"], "web")
            self.assertEqual(hosts["10.0.0.10"]["stage"], "nmap")
            self.assertEqual(d["by_stage"], {"nmap": 1, "web": 1})
            # the same run is found from its scan id too
            d2 = self.client.get("/api/easm/scan/progress", params={"scan_id": sid}).json()
            self.assertEqual(d2["job"]["job_id"], job["job_id"])
        finally:
            with scanner._JOBS_LOCK:
                scanner.JOBS.pop(job["job_id"], None)

    def test_tool_times_average_per_host_and_skip_ranges_and_cancelled(self):
        sid = self.scan()
        self.art(sid, "10.0.0.1", "curl", ms=1000)
        self.art(sid, "10.0.0.1", "curl", ms=3000)     # a second web port on the same host
        self.art(sid, "10.0.0.2", "curl", ms=2000)
        self.art(sid, "10.0.0.0/24", "masscan", ms=60000)
        self.c.execute("UPDATE scan_artifacts SET cancelled=1 WHERE ip='10.0.0.2'")
        self.c.commit()
        d = self.client.get("/api/easm/scan/tool-times").json()
        self.assertNotIn("masscan", d["tools"], "a range sweep has no per-host time")
        self.assertEqual(d["tools"]["curl"], {"runs": 2, "hosts": 1, "avg_ms": 2000, "max_ms": 3000, "per_host_ms": 4000,
                                              "timed_out": 0})

    # -------------------------------------------------------------- findings: sort, group, export
    def seed_findings(self):
        self.vuln("10.0.0.1", 443, "CVE-2024-1111", "critical", cvss=9.8, kev=1, epss=0.9)
        self.vuln("10.0.0.2", 443, "CVE-2024-1111", "critical", cvss=9.8, kev=1, epss=0.9)
        self.vuln("10.0.0.3", 22, "CVE-2024-1111", "critical", cvss=9.8, kev=1, epss=0.9)
        self.vuln("10.0.0.1", 80, "ssl-weak-cipher", "medium", cvss=5.0, name="=HYPERLINK(\"x\")")
        self.vuln("10.0.0.4", 8080, "CVE-2020-2222", "low", cvss=3.1, epss=0.2)

    def test_vulns_sort_by_epss_and_port_and_unknown_sort_is_ignored(self):
        self.seed_findings()
        rows = self.client.get("/api/easm/vulns", params={"sort": "epss", "dir": "asc"}).json()["rows"]
        self.assertEqual(rows[0]["vuln_id"], "ssl-weak-cipher")
        rows = self.client.get("/api/easm/vulns", params={"sort": "port", "dir": "desc"}).json()["rows"]
        self.assertEqual(rows[0]["port"], 8080)
        rows = self.client.get("/api/easm/vulns", params={"sort": "1;drop table vulns"}).json()["rows"]
        self.assertEqual(rows[0]["severity"], "critical")
        self.assertEqual(len(rows), 5)

    def test_grouped_findings_count_hosts_and_follow_filters(self):
        self.seed_findings()
        d = self.client.get("/api/easm/vulns/grouped").json()
        self.assertEqual(d["total"], 3)
        top = d["rows"][0]
        self.assertEqual(top["vuln_id"], "CVE-2024-1111")
        self.assertEqual((top["hosts"], top["instances"], top["kev"], top["severity"]), (3, 3, 1, "critical"))
        self.assertEqual(top["ports"], [22, 443])
        self.assertEqual(top["sample_ips"], ["10.0.0.1", "10.0.0.2", "10.0.0.3"])
        d = self.client.get("/api/easm/vulns/grouped", params={"port": 22}).json()
        self.assertEqual([(r["vuln_id"], r["hosts"]) for r in d["rows"]], [("CVE-2024-1111", 1)])
        d = self.client.get("/api/easm/vulns/grouped", params={"sort": "hosts", "dir": "asc"}).json()
        self.assertEqual(d["rows"][-1]["vuln_id"], "CVE-2024-1111")

    def test_findings_export_is_csv_of_the_filtered_set_and_neutralises_formulas(self):
        self.seed_findings()
        r = self.client.get("/api/easm/vulns/export", params={"severity": "critical|medium"})
        self.assertEqual(r.status_code, 200)
        self.assertIn("text/csv", r.headers["content-type"])
        self.assertIn("attachment", r.headers["content-disposition"])
        rows = list(csv.DictReader(io.StringIO(r.text)))
        self.assertEqual(len(rows), 4)
        self.assertEqual({x["severity"] for x in rows}, {"critical", "medium"})
        weak = next(x for x in rows if x["vuln_id"] == "ssl-weak-cipher")
        self.assertTrue(weak["name"].startswith("'="), "a formula cell must not run in a spreadsheet")
        g = list(csv.DictReader(io.StringIO(self.client.get("/api/easm/vulns/export", params={"group": "1"}).text)))
        self.assertEqual(len(g), 3)
        self.assertEqual(g[0]["hosts"], "3")
        self.assertEqual(g[0]["ports"], "22 443")


if __name__ == "__main__":
    unittest.main()

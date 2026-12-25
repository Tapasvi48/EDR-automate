"""The one definition of an "active" finding (easm/vulnview.py), the retirement of version-only CVEs, and the uniform
`?evidence=active|passive|all` (default active) of every endpoint that counts findings. Owner, Dec 24: a CVE claimed
from a product version is not a finding; totals show the active findings first, with the full total beside them."""
import os
import shutil
import tempfile
import time
import unittest
from unittest import mock

from easm import db, evidence, scanner, vulnview

_TMP = None
_ORIG = None
_TOK = mock.patch.dict(os.environ, {"EASM_API_TOKEN": "vv-test-token"})
IP, IP2 = "198.51.100.10", "198.51.100.11"


def setUpModule():
    global _TMP, _ORIG
    _TMP = tempfile.mkdtemp(prefix="easm-vulnview-")
    _ORIG = db.DB_PATH
    _TOK.start()


def tearDownModule():
    _TOK.stop()
    _close()
    db.DB_PATH = _ORIG
    shutil.rmtree(_TMP, ignore_errors=True)


def _close():
    c = getattr(db._local, "conn", None)
    if c is not None:
        c.close()
        db._local.conn = None


def _fresh():
    _close()
    db.DB_PATH = os.path.join(_TMP, f"easm-{time.time_ns()}.db")
    db._FERNET["checked"] = False
    db.init_db()


def _api():
    from fastapi.testclient import TestClient
    from easm import server
    server._OV_CACHE.update(at=0.0, data=None)
    return TestClient(server.app, headers={"Authorization": "Bearer vv-test-token"})


def _vuln(ip, port, vid, source, status="open", sev="high", kev=0, scan=None, confidence=None):
    db.get_conn().execute("""INSERT INTO vulns(ip, port, vuln_id, name, severity, cvss, source, status, kev, first_seen,
                             last_seen, last_scan_id, confidence) VALUES (?,?,?,?,?,7.5,?,?,?,?,?,?,?)""",
                          (ip, port, vid, vid, sev, source, status, kev, db.iso(), db.iso(), scan, confidence))


class Definition(unittest.TestCase):
    def setUp(self):
        _fresh()

    def test_python_and_sql_agree(self):
        rows = [("nuclei", None), ("nmap-nse", None), ("testssl+sslscan", None), ("nmap-udp", None), ("nessus", None),
                ("internetdb", None), ("shodan", None), ("nmap-vulners", None), ("cve-match", None), ("", None),
                ("simulated", None), ("internetdb", "likely"), ("internetdb", "possible"), ("masscan+internetdb", None)]
        for i, (src, conf) in enumerate(rows):
            _vuln(IP, 1000 + i, f"V{i}", src, confidence=conf)
        got = {r["vuln_id"] for r in db.rows(f"SELECT vuln_id FROM vulns v WHERE {vulnview.sql('active')}")}
        want = {r["vuln_id"] for r in db.rows("SELECT vuln_id, source, confidence FROM vulns") if vulnview.is_active(r)}
        self.assertEqual(got, want)
        self.assertEqual(got, {"V0", "V1", "V2", "V3", "V4", "V11", "V13"})
        # the version-only engines are not read as nmap
        self.assertEqual(evidence.classify("nmap-vulners"), "unverified")
        self.assertEqual(evidence.merge("internetdb+nmap-vulners", "cve-match"), "internetdb")
        # passive = open and not active; all = open
        t = vulnview.totals()
        self.assertEqual((t["active"], t["passive"], t["all"]), (7, 7, 14))

    def test_status_and_telco_rows(self):
        for i, st in enumerate(("open", "in-progress", "accepted", "fixed", "retired")):
            _vuln(IP, 10 + i, f"S{i}", "nuclei", status=st)
        _vuln(IP, 23, "telco-exposure-ss7", "telecom")
        self.assertEqual(vulnview.totals(), {"active": 2, "passive": 0, "all": 2})

    def test_kind_parameter(self):
        self.assertEqual(vulnview.kind({}), "active")
        self.assertEqual(vulnview.kind({"evidence": "ALL"}), "all")
        self.assertEqual(vulnview.kind({"evidence": "bogus"}), "active")
        self.assertEqual(vulnview.kind({"evidence": "active", "vuln_evidence": "passive"}), "passive")
        self.assertEqual(vulnview.kind({"evidence": "passive"}, key="vuln_evidence"), "active")


class Retirement(unittest.TestCase):
    def setUp(self):
        _fresh()
        _vuln(IP, 22, "CVE-2023-38408", "nmap-vulners")                    # version only -> retired
        _vuln(IP, 80, "CVE-2021-41773", "cve-match", status="in-progress")  # version only -> retired
        _vuln(IP, 81, "CVE-2021-0001", "cve-match", status="accepted")      # closed by a person -> kept as it is
        _vuln(IP, 443, "CVE-2014-0160", "nmap-nse+nmap-vulners")            # a probe proved it -> stays, token dropped
        _vuln(IP, 0, "CVE-2020-0001", "internetdb+cve-match")               # a third-party claim stays passive
        db.get_conn().commit()

    def test_init_db_retires_with_a_reason_and_keeps_history(self):
        db.init_db(recover=False)
        rows = {r["vuln_id"]: r for r in db.rows("SELECT vuln_id, status, source, remark, confidence FROM vulns")}
        self.assertEqual(len(rows), 5)                                     # nothing deleted
        for vid in ("CVE-2023-38408", "CVE-2021-41773"):
            self.assertEqual(rows[vid]["status"], "retired")
            self.assertIn("version", rows[vid]["remark"])
            self.assertEqual(rows[vid]["confidence"], "possible")
        self.assertIn("vulners", rows["CVE-2023-38408"]["remark"])
        self.assertEqual(rows["CVE-2021-0001"]["status"], "accepted")
        self.assertEqual((rows["CVE-2014-0160"]["status"], rows["CVE-2014-0160"]["source"]), ("open", "nmap-nse"))
        self.assertEqual(rows["CVE-2020-0001"]["source"], "internetdb")
        self.assertEqual(vulnview.totals(), {"active": 1, "passive": 1, "all": 2})
        self.assertEqual(vulnview.retire_version_only(), {"retired": 0, "cleaned": 0})   # idempotent

    def test_api_hides_retired_rows_but_lists_them_on_request(self):
        db.init_db(recover=False)
        c = _api()
        d = c.get("/api/easm/vulns").json()
        self.assertEqual({r["vuln_id"] for r in d["rows"]}, {"CVE-2014-0160"})
        self.assertEqual(d["evidence_kind"], "active")
        self.assertEqual(d["totals"], {"active": 1, "passive": 1, "all": 2})
        d = c.get("/api/easm/vulns", params={"evidence": "passive"}).json()
        self.assertEqual({r["vuln_id"] for r in d["rows"]}, {"CVE-2020-0001"})
        d = c.get("/api/easm/vulns", params={"status": "retired", "evidence": "all"}).json()
        self.assertEqual({r["vuln_id"] for r in d["rows"]}, {"CVE-2023-38408", "CVE-2021-41773"})
        wf = c.get("/api/easm/workflow/findings", params={"status": "retired", "evidence": "all"}).json()
        self.assertEqual({r["workflow_status"] for r in wf["rows"]}, {"retired"})

    def test_a_scan_drops_version_only_records(self):
        """An older remote scanner may still send vulners / CVE-matcher findings: they are not stored."""
        db.get_conn().execute("INSERT INTO targets(id, label, kind, value, authorized, enabled, created_at) VALUES (1,'s','ip',?,1,1,?)",
                              (IP2, db.iso()))
        rec = {"ports": [{"port": 22, "proto": "tcp", "service": "ssh", "product": "OpenSSH", "version": "7.4", "source": "nmap"}],
               "vulns": [{"port": 22, "vuln_id": "CVE-2016-10009", "name": "x", "severity": "high", "cvss": 7.8,
                          "source": "nmap-vulners", "kev": 0, "epss": 0},
                         {"port": 22, "vuln_id": "CVE-2016-10010", "name": "y", "severity": "high", "cvss": 7.0,
                          "source": "nuclei+nmap-vulners", "kev": 0, "epss": 0}], "web": [], "hostname": ""}
        with mock.patch.object(scanner.notify, "dispatch", return_value={}):
            scanner._apply_host(1, IP2, rec, db.get_settings(), True, target_id=1)
        rows = {r["vuln_id"]: r["source"] for r in db.rows("SELECT vuln_id, source FROM vulns WHERE ip=?", (IP2,))}
        self.assertNotIn("CVE-2016-10009", rows)
        self.assertEqual(rows["CVE-2016-10010"], "nuclei")


class Endpoints(unittest.TestCase):
    """Every count is active by default, switches with ?evidence=, and a total carries active and all beside it."""

    def setUp(self):
        _fresh()
        c = db.get_conn()
        c.execute("INSERT INTO targets(id, label, kind, value, authorized, enabled, created_at) VALUES (1,'seed','cidr','198.51.100.0/24',1,1,?)",
                  (db.iso(),))
        c.execute("INSERT INTO scans(id, target_id, status, started_at, finished_at) VALUES (5, 1, 'ok', ?, ?)", (db.iso(), db.iso()))
        for ip in (IP, IP2):
            c.execute("INSERT INTO hosts(ip, ip_num, target_id, up, first_seen, last_seen, last_scan_id) VALUES (?,?,1,1,?,?,5)",
                      (ip, db.ip_to_num(ip), db.iso(), db.iso()))
            c.execute("INSERT INTO ports(ip, port, proto, service, state, source, risk, first_seen, last_seen) "
                      "VALUES (?,443,'tcp','https','open','nmap',30,?,?)", (ip, db.iso(), db.iso()))
        _vuln(IP, 443, "CVE-2024-0001", "nuclei", sev="critical", kev=1, scan=5)    # active
        _vuln(IP, 443, "CVE-2019-0002", "internetdb", sev="critical", kev=1, scan=5)  # passive claim
        _vuln(IP2, 443, "CVE-2019-0003", "internetdb", scan=5)                        # passive claim
        c.commit()
        self.c = _api()

    def get(self, path, **p):
        r = self.c.get("/api/easm/" + path, params=p)
        self.assertEqual(r.status_code, 200, r.text)
        return r.json()

    def test_overview_dashboards_exposure_findings(self):
        o = self.get("overview")
        self.assertEqual((o["vulns"]["total"], o["vulns"]["total_active"], o["vulns"]["total_all"]), (1, 1, 3))
        self.assertEqual((o["vulns_total_active"], o["vulns_total_all"], o["evidence_kind"]), (1, 3, "active"))
        self.assertEqual(o["vulns"]["kev"], 1)
        self.assertEqual(self.get("overview", evidence="all")["vulns"]["total"], 3)
        self.assertEqual(self.get("overview", evidence="passive")["vulns"]["total"], 2)
        self.assertEqual(o["evidence"]["vulns"]["active"], 1)
        d = self.get("dashboards")["vuln"]
        self.assertEqual((d["total_cves"], d["total_cves_active"], d["total_cves_all"], d["kev"]), (1, 1, 3, 1))
        e = self.get("exposure")["findings"]
        self.assertEqual((e["total"], e["total_active"], e["total_all"]), (1, 1, 3))
        self.assertEqual(self.get("exposure", evidence="all")["findings"]["total"], 3)
        f = self.get("findings")
        self.assertEqual((f["totals"]["vulns"], f["totals"]["vulns_active"], f["totals"]["vulns_all"]), (1, 1, 3))
        ins = self.get("overview/insights")
        self.assertEqual((ins["findings_active"], ins["findings_all"]), (1, 3))
        self.assertEqual({s["id"]: s["findings"] for s in ins["seeds"]}, {1: 1})
        self.assertEqual(ins["seeds"][0]["findings_all"], 3)
        self.assertTrue(self.get("logic/consistency")["ok"])
        self.assertTrue(self.get("logic/consistency", evidence="all")["ok"])

    def test_assets_hosts_ports_and_host_page(self):
        h = {r["ip"]: r for r in self.get("hosts")["rows"]}
        self.assertEqual((h[IP]["vulns"], h[IP]["vulns_active"], h[IP]["vulns_all"], h[IP]["vulns_critical"]), (1, 1, 2, 1))
        self.assertEqual((h[IP2]["vulns"], h[IP2]["vulns_all"]), (0, 1))
        h = {r["ip"]: r for r in self.get("hosts", evidence="all")["rows"]}
        self.assertEqual((h[IP]["vulns"], h[IP]["vulns_critical"]), (2, 2))
        x = {r["ip"]: r for r in self.get("explore/hosts")["rows"]}
        self.assertEqual((x[IP]["vulns"], x[IP]["vulns_active"], x[IP]["vulns_all"]), (1, 1, 2))
        p = {r["ip"]: r for r in self.get("ports")["rows"]}
        self.assertEqual((p[IP]["findings"], p[IP]["findings_active"], p[IP]["findings_all"]), (1, 1, 2))
        p = {r["ip"]: r for r in self.get("ports", vuln_evidence="all")["rows"]}
        self.assertEqual(p[IP]["findings"], 2)
        s = {r["ip"]: r for r in self.get("explore/services")["rows"]}
        self.assertEqual((s[IP]["findings"], s[IP]["findings_active"], s[IP]["findings_all"]), (1, 1, 2))
        hd = self.get(f"host/{IP}")
        self.assertEqual({v["vuln_id"] for v in hd["vulns"]}, {"CVE-2024-0001"})
        self.assertEqual(hd["vuln_totals"], {"active": 1, "passive": 1, "all": 2})
        self.assertEqual({v["vuln_id"]: v["vuln_kind"] for v in self.get(f"host/{IP}", evidence="all")["vulns"]},
                         {"CVE-2024-0001": "active", "CVE-2019-0002": "passive"})
        ex = self.get(f"host/{IP}/detail")["counts"]
        self.assertEqual((ex["vulns_open"], ex["vulns_open_active"], ex["vulns_open_all"]), (1, 1, 2))

    def test_scans_risks_reports_workflow(self):
        t = self.get("scan/5/targets")["targets"][0]
        self.assertEqual((t["vulns"], t["vulns_active"], t["vulns_all"]), (1, 1, 3))
        r = {x["key"]: x for x in self.get("risks", kind="finding")["rows"]}
        self.assertEqual(set(r), {"f:CVE-2024-0001"})
        self.assertEqual((r["f:CVE-2024-0001"]["endpoints_active"], r["f:CVE-2024-0001"]["endpoints_all"]), (1, 1))
        self.assertEqual(len(self.get("risks", kind="finding", evidence="all")["rows"]), 3)
        sla = self.get("workflow/sla")
        self.assertEqual((sla["open"], sla["open_active"], sla["open_all"]), (1, 1, 3))
        self.assertEqual(self.get("workflow/sla", evidence="all")["open"], 3)
        x = self.get("reports/executive", format="json")["kpi"]
        self.assertEqual((x["open_findings"], x["open_findings_active"], x["open_findings_all"]), (1, 1, 3))
        dg = self.get("reports/digest", period="daily")["summary"]
        self.assertEqual((dg["new_findings"], dg["new_findings_active"], dg["new_findings_all"]), (1, 1, 3))
        tab = self.get("dashboards/tabs/vulns")
        self.assertEqual((tab["kpis"]["open"], tab["kpis"]["open_active"], tab["kpis"]["open_all"]), (1, 1, 3))
        self.assertEqual(self.get("dashboards/tabs/vulns", evidence="all")["kpis"]["open"], 3)
        self.assertEqual(self.get("dashboards/tabs/summary")["kpis"]["open_findings"], 1)


if __name__ == "__main__":
    unittest.main()

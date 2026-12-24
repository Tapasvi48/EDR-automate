"""Run timing endpoint (easm/ui_scanlive.py): GET /api/easm/scan/{sid}/timeline aggregates the command ledger per
stage, tool and host, pages the host table, lists the slowest commands and, for a running scan, gives progress and
an estimate of the time left. Throw-away SQLite only. Run:
    python -m pytest -q easm/tests/test_ui_scanlive.py
"""
import os
import shutil
import tempfile
import time
import unittest
from datetime import timedelta
from unittest import mock

from easm import db, scanner, server, ui_scanlive

_TMP = None
_ORIG_DB = None
_TOKEN = "scanlive-test-token"


def setUpModule():
    global _TMP, _ORIG_DB
    _TMP = tempfile.mkdtemp(prefix="easm-scanlive-test-")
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


class TimelineTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from fastapi.testclient import TestClient
        cls._token = mock.patch.dict(os.environ, {"EASM_API_TOKEN": _TOKEN})
        cls._token.start()
        cls.client = TestClient(server.app, headers={"Authorization": f"Bearer {_TOKEN}"})   # no `with`: no scheduler

    @classmethod
    def tearDownClass(cls):
        cls._token.stop()

    def setUp(self):
        _close_conn()
        db.DB_PATH = os.path.join(_TMP, f"easm-{time.time_ns()}.db")
        db._FERNET["checked"] = False
        db.init_db()
        self.c = db.get_conn()
        self.t0 = db.now() - timedelta(hours=1)
        self.c.execute("INSERT INTO scans(id,target_id,scope,kind,status,started_at,finished_at) VALUES (1,1,'192.0.2.0/24','full','ok',?,?)",
                       (db.iso(self.t0), db.iso(self.t0 + timedelta(minutes=10))))

    def art(self, sid, tool, cmd, ip, end_s, dur_ms, rc=0, timed_out=0, phase=""):
        self.c.execute("INSERT INTO scan_artifacts(scan_id,ip,phase,tool,command,exit_code,duration_ms,timed_out,output,created_at)"
                       " VALUES (?,?,?,?,?,?,?,?,?,?)", (sid, ip, phase, tool, cmd, rc, dur_ms, timed_out, "stdout:\nx\n",
                                                        db.iso(self.t0 + timedelta(seconds=end_s))))

    def seed_run(self):
        self.art(1, "nmap", "nmap -sn -n -oX - 192.0.2.0/24", "192.0.2.0/24", 20, 15000)
        self.art(1, "masscan", "masscan 192.0.2.0/24 -p 1-65535 -oL -", "192.0.2.0/24", 200, 170000)
        self.art(1, "nmap", "nmap -sV -Pn -p 22,443 192.0.2.10", "192.0.2.10", 260, 50000)
        self.art(1, "nmap", "nmap -sV -Pn -p 80 192.0.2.11", "192.0.2.11", 300, 300000, rc=None, timed_out=1)
        self.art(1, "nmap", "nmap -sN -Pn 192.0.2.12", "192.0.2.12", 240, 20000)        # -sN is a null scan, not -sn
        self.art(1, "nmap", "nmap -sU -p 161 192.0.2.10", "192.0.2.10", 280, 40000)
        self.art(1, "curl", "curl -sk https://192.0.2.10/", "192.0.2.10", 320, 1200, rc=7)
        self.art(1, "sslscan", "sslscan 192.0.2.10:443", "192.0.2.10", 330, 9000)
        self.art(1, "nuclei", "nuclei -u 192.0.2.10", "192.0.2.10", 500, 120000)
        self.art(1, "chromium", "chromium --headless --screenshot https://192.0.2.10/", "192.0.2.10", 510, 3000)
        self.art(1, "dig", "dig +short -x 192.0.2.10", "192.0.2.10", 520, 300, phase="identity · ASN / whois · 3 hosts")
        self.art(1, "mystery", "mystery 192.0.2.11", "192.0.2.11", 530, 1000, phase="passive · internet databases")

    def get(self, path, code=200):
        r = self.client.get("/api/easm" + path)
        self.assertEqual(r.status_code, code, r.text)
        return r.json()

    def test_unknown_scan_is_404(self):
        self.get("/scan/999/timeline", 404)

    def test_requires_sign_in(self):
        from fastapi.testclient import TestClient
        self.assertEqual(TestClient(server.app).get("/api/easm/scan/1/timeline").status_code, 401)

    def test_stages_tools_and_overall(self):
        self.seed_run()
        d = self.get("/scan/1/timeline")
        st = {s["stage"]: s for s in d["stages"]}
        self.assertEqual(st["hosts"]["n"], 1)
        self.assertEqual(st["ports"]["n"], 1)
        self.assertEqual(st["verify"]["n"], 3)               # -sV twice plus the -sN null scan
        self.assertEqual(st["udp"]["n"], 1)
        self.assertEqual(st["web"]["n"], 2)
        self.assertEqual(st["vuln"]["n"], 1)
        self.assertEqual(st["shots"]["n"], 1)
        self.assertEqual(st["identity"]["n"], 1)
        self.assertEqual(st["recon"]["n"], 1)                 # an unknown tool falls back to the phase label
        self.assertEqual(st["verify"]["timeouts"], 1)
        self.assertEqual(st["verify"]["errors"], 1)          # the time-out counts as a problem
        self.assertEqual(st["web"]["errors"], 1)
        # wall time: first start (260-50=210 s; 300-300=0 s) to last end (300 s)
        self.assertAlmostEqual(st["verify"]["wall_s"], 300.0, delta=1)
        self.assertAlmostEqual(st["verify"]["tool_s"], 370.0, delta=0.1)
        self.assertEqual(d["stages"][0]["stage"], "verify")   # ordered by when they started
        tools = {t["tool"]: t for t in d["tools"]}
        self.assertEqual(tools["nmap"]["n"], 5)
        self.assertEqual(tools["nmap"]["max_ms"], 300000)
        self.assertEqual(tools["nmap"]["timeouts"], 1)
        self.assertEqual(set(tools["nmap"]["stages"]), {"hosts", "verify", "udp"})
        self.assertEqual(d["tools"][0]["tool"], "nmap")        # most tool time first
        o = d["overall"]
        self.assertEqual(o["commands"], 12)
        self.assertEqual(o["timeouts"], 1)
        self.assertEqual(o["errors"], 2)
        self.assertEqual(o["hosts"], 3)                        # CIDR sweeps are not hosts
        self.assertAlmostEqual(o["elapsed_s"], 600, delta=1)
        self.assertIsNone(d["live"])
        self.assertEqual(d["slowest"][0]["tool"], "nmap")
        self.assertEqual(d["slowest"][0]["duration_ms"], 300000)
        self.assertLessEqual(len(d["slowest"]), 10)
        self.assertEqual({f["tool"] for f in d["failures"]}, {"nmap", "curl"})

    def test_hosts_sort_filter_and_paging(self):
        self.seed_run()
        d = self.get("/scan/1/timeline")
        self.assertEqual(d["hosts_total"], 3)
        h = {x["ip"]: x for x in d["hosts"]}
        self.assertNotIn("192.0.2.0/24", h)
        self.assertEqual(h["192.0.2.10"]["n"], 7)
        self.assertEqual(h["192.0.2.10"]["slowest_tool"], "nuclei")
        self.assertEqual(h["192.0.2.10"]["errors"], 1)
        self.assertEqual(d["hosts"][0]["ip"], "192.0.2.11")       # default: most tool time
        self.assertEqual([x["ip"] for x in self.get("/scan/1/timeline?sort=ip")["hosts"]], ["192.0.2.10", "192.0.2.11", "192.0.2.12"])
        self.assertEqual(self.get("/scan/1/timeline?sort=commands")["hosts"][0]["ip"], "192.0.2.10")
        self.assertEqual(self.get("/scan/1/timeline?sort=timeouts")["hosts"][0]["ip"], "192.0.2.11")
        q = self.get("/scan/1/timeline?q=2.12")
        self.assertEqual((q["hosts_total"], [x["ip"] for x in q["hosts"]]), (1, ["192.0.2.12"]))
        p = self.get("/scan/1/timeline?sort=ip&limit=1&offset=1")
        self.assertEqual([x["ip"] for x in p["hosts"]], ["192.0.2.11"])
        self.assertEqual(p["hosts_total"], 3)
        self.assertEqual(self.get("/scan/1/timeline?sort=bogus")["hosts_sort"], "time")
        self.assertEqual(self.get("/scan/1/timeline?limit=99999")["limit"], 500)

    def test_running_scan_estimates_from_previous_run(self):
        self.c.execute("INSERT INTO scans(id,target_id,scope,kind,status,started_at) VALUES (2,1,'192.0.2.0/24','full','running',?)",
                       (db.iso(db.now() - timedelta(minutes=4)),))
        d = self.get("/scan/2/timeline")                      # no commands yet: still answers
        self.assertEqual(d["overall"]["status"], "running")
        self.assertEqual(d["live"]["eta_basis"], "previous run")
        self.assertEqual(d["live"]["typical_s"], 600)
        self.assertAlmostEqual(d["live"]["eta_s"], 360, delta=5)
        self.assertEqual(d["stages"], [])

    def test_running_scan_with_live_job(self):
        self.c.execute("INSERT INTO scans(id,target_id,scope,kind,status,started_at) VALUES (3,1,'192.0.2.0/24','full','running',?)",
                       (db.iso(db.now() - timedelta(minutes=2)),))
        now = time.time()
        job = scanner._PhaseJob({"job_id": 77, "running": True, "scan_id": 3, "started_at": db.iso(db.now() - timedelta(minutes=2)),
                                 "phase": "starting", "done": 0, "total": 0})
        job.update(phase="fast port discovery")
        job.update(phase="active scan · nmap 5/10 hosts · ", done=5, total=10)
        job["phase_log"][0]["start"] = now - 100
        job["phase_log"][0]["end"] = now - 40
        job["phase_log"][1]["start"] = now - 40
        with mock.patch.object(scanner, "jobs_snapshot", return_value=[job]):
            d = self.get("/scan/3/timeline")
        L = d["live"]
        self.assertTrue(L["job"])
        self.assertEqual((L["done"], L["total"]), (5, 10))
        self.assertEqual(L["eta_basis"], "progress")
        self.assertIsNotNone(L["eta_s"])
        self.assertEqual([p["stage"] for p in L["phases"]], ["ports", "verify"])
        self.assertTrue(L["phases"][1]["open"])
        self.assertFalse(L["phases"][0]["open"])

    def test_stage_of_phase(self):
        f = ui_scanlive.stage_of_phase
        self.assertEqual(f("passive · internet databases"), "recon")
        self.assertEqual(f("fast ports · masscan · shard 2/8"), "ports")
        self.assertEqual(f("active scan · nmap 120/600 hosts · "), "verify")
        self.assertEqual(f("udp scan · 4 host(s)"), "udp")
        self.assertEqual(f("nuclei 192.0.2.1"), "vuln")
        self.assertEqual(f("page screenshots · 12 pages"), "shots")
        self.assertEqual(f("identity · ASN / whois · 3 hosts"), "identity")
        self.assertEqual(f("diffing against baseline"), "diff")
        self.assertEqual(f("something new"), "other")

    def test_artifacts_before_id_pages_older_rows(self):
        self.seed_run()
        first = self.get("/scan/artifacts?scan_id=1&limit=5")["rows"]
        self.assertEqual(len(first), 5)
        older = self.get(f"/scan/artifacts?scan_id=1&limit=100&before_id={min(r['id'] for r in first)}")["rows"]
        self.assertEqual(len(older), 7)
        self.assertTrue(all(r["id"] < min(x["id"] for x in first) for r in older))

    def test_fast_on_a_large_run(self):
        rows = []
        for i in range(6000):
            ip = f"198.18.{i // 250}.{i % 250 + 1}" if i % 3 else f"198.18.{(i // 3) // 250}.{(i // 3) % 250 + 1}"
            rows.append((1, ip, "", ("nmap", "curl", "nuclei")[i % 3], f"tool {ip}", 0, 1000 + i, 0, "",
                         db.iso(self.t0 + timedelta(seconds=i % 600))))
        self.c.executemany("INSERT INTO scan_artifacts(scan_id,ip,phase,tool,command,exit_code,duration_ms,timed_out,output,created_at)"
                           " VALUES (?,?,?,?,?,?,?,?,?,?)", rows)
        t = time.time()
        d = self.get("/scan/1/timeline?limit=100&sort=max")
        self.assertLess(time.time() - t, 2.0)
        self.assertEqual(len(d["hosts"]), 100)
        self.assertGreater(d["hosts_total"], 1000)


if __name__ == "__main__":
    unittest.main()

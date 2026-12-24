"""Exposure dashboard API (easm/ui_exposure.py): empty console, seeded rows, the seed filter, and sign-in.
Run:  python -m pytest -q easm/tests/test_ui_exposure.py"""
import json
import os
import shutil
import tempfile
import time
import unittest
from datetime import timedelta
from unittest import mock

from easm import ui_active  # noqa: E402
from easm import auth, db

PW = "correct-horse-battery"
_TMP = None
_ORIG_DB = None


def setUpModule():
    # These tests predate the Active / Passive / All switch (easm/ui_active.py) and check counts over every finding,
    # so they run with the "all" default; test_ui_active.py covers the active default and the three modes.
    global _MODE_PATCH
    _MODE_PATCH = mock.patch.object(ui_active, "DEFAULT", "all")
    _MODE_PATCH.start()
    global _TMP, _ORIG_DB
    _TMP = tempfile.mkdtemp(prefix="easm-exposure-test-")
    _ORIG_DB = db.DB_PATH


def tearDownModule():
    _MODE_PATCH.stop()
    _close()
    db.DB_PATH = _ORIG_DB
    shutil.rmtree(_TMP, ignore_errors=True)


def _close():
    c = getattr(db._local, "conn", None)
    if c is not None:
        c.close()
        db._local.conn = None


def _fresh_db():
    _close()
    db.DB_PATH = os.path.join(_TMP, f"easm-{time.time_ns()}.db")
    db._FERNET["checked"] = False
    db.init_db()


def _tls(days):
    return json.dumps({"subject": "CN=x", "expires": db.iso(db.now() + timedelta(days=days, hours=12)), "days_left": 999})


def _seed():
    """Two seeds. Seed 1: two hosts, risky telnet + https with certs, findings of every severity; its scans #1 (old)
    and #2 (latest, ended) plus a running #3. Seed 2: one host, one finding, one scan."""
    c = db.get_conn()
    x = c.execute
    x("INSERT INTO targets(id,label,kind,value,enabled,last_scan_id) VALUES (1,'Core','cidr','10.0.0.0/30',1,2)")
    x("INSERT INTO targets(id,label,kind,value,enabled,last_scan_id) VALUES (2,'Edge','cidr','10.0.1.0/30',1,4)")
    x("INSERT INTO scans(id,target_id,status,started_at,finished_at) VALUES (1,1,'ok','2026-12-01T00:00:00Z','2026-12-01T01:00:00Z')")
    x("INSERT INTO scans(id,target_id,status,started_at,finished_at) VALUES (2,1,'ok','2026-12-02T00:00:00Z','2026-12-02T01:00:00Z')")
    x("INSERT INTO scans(id,target_id,status,started_at,finished_at) VALUES (3,1,'running','2026-12-03T00:00:00Z',NULL)")
    x("INSERT INTO scans(id,target_id,status,started_at,finished_at) VALUES (4,2,'error','2026-12-02T05:00:00Z','2026-12-02T06:00:00Z')")
    for ip, num, tid, risk, op in (("10.0.0.1", 167772161, 1, 90, 2), ("10.0.0.2", 167772162, 1, 40, 1),
                                   ("10.0.1.1", 167772417, 2, 20, 1), ("10.0.0.3", 167772163, 1, 99, 0)):
        x("INSERT INTO hosts(ip,ip_num,target_id,up,risk,open_ports) VALUES (?,?,?,?,?,?)", (ip, num, tid, 0 if ip.endswith(".3") else 1, risk, op))
    ports = [("10.0.0.1", 23, "telnet", 85, "open", None), ("10.0.0.1", 443, "https", 10, "open", _tls(-3)),
             ("10.0.0.2", 443, "https", 10, "open", _tls(20)), ("10.0.0.2", 8443, "https-alt", 10, "closed", _tls(-50)),
             ("10.0.1.1", 443, "https", 10, "open", _tls(200))]
    for ip, port, svc, risk, st, tls in ports:
        x("INSERT INTO ports(ip,port,proto,service,risk,state,tls) VALUES (?,?,'tcp',?,?,?,?)", (ip, port, svc, risk, st, tls))
    x("INSERT INTO web(ip,port,url) VALUES ('10.0.0.1',443,'https://10.0.0.1/')")
    vulns = [("10.0.0.1", 23, "CVE-1", "critical", "open", 1), ("10.0.0.1", 443, "CVE-2", "high", "open", 0),
             ("10.0.0.2", 443, "CVE-3", "medium", "open", 0), ("10.0.0.2", 443, "CVE-4", "low", "open", 0),
             ("10.0.0.2", 443, "X-5", "info", "open", 0), ("10.0.0.2", 443, "CVE-6", "critical", "fixed", 1),
             ("10.0.0.1", 23, "telco-exposure-ss7", "critical", "open", 0), ("10.0.1.1", 443, "CVE-7", "high", "open", 1)]
    for ip, port, vid, sev, st, kev in vulns:
        x("INSERT INTO vulns(ip,port,vuln_id,name,severity,status,kev) VALUES (?,?,?,?,?,?,?)", (ip, port, vid, vid + " name", sev, st, kev))
    changes = [(1, "10.0.0.2", None, "new_host"),                               # old scan: not counted
               (2, "10.0.0.1", 23, "new_port"), (2, "10.0.0.2", 22, "closed_port"), (2, "10.0.0.2", 21, "port_closed"),
               (2, "10.0.0.1", 23, "new_vuln"), (2, "10.0.0.1", 443, "cert_expiring"), (2, "10.0.0.2", None, "web-page-changed"),
               (3, "10.0.0.1", 80, "new_port"),                                # running scan: not counted yet
               (4, "10.0.1.1", None, "new_host")]
    for sid, ip, port, kind in changes:
        x("INSERT INTO changes(at,ip,port,kind,severity,detail,scan_id) VALUES (?,?,?,?,'medium',?,?)", (db.iso(), ip, port, kind, kind, sid))


class ExposureApiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from fastapi.testclient import TestClient
        from easm import server
        cls.TestClient = TestClient
        cls.app = server.app

    def setUp(self):
        _fresh_db()
        auth.reset_rate_limits()
        self._env = mock.patch.dict(os.environ, {"EASM_API_TOKEN": "", "EASM_COOKIE_SECURE": "auto"})
        self._env.start()
        auth.create_user("viewer1", PW, "viewer", must_change=False)

    def tearDown(self):
        self._env.stop()

    def login(self):
        c = self.TestClient(self.app)
        r = c.post("/api/easm/auth/login", json={"username": "viewer1", "password": PW})
        self.assertEqual(r.status_code, 200, r.text)
        return c

    def test_needs_sign_in(self):
        r = self.TestClient(self.app).get("/api/easm/exposure")
        self.assertEqual(r.status_code, 401)

    def test_empty_console(self):
        r = self.login().get("/api/easm/exposure")
        self.assertEqual(r.status_code, 200, r.text)
        d = r.json()
        self.assertTrue(d["empty"])
        self.assertEqual(d["totals"], {"hosts": 0, "open_ports": 0, "services": 0, "risky_ports": 0, "web": 0})
        self.assertEqual(d["findings"]["total"], 0)
        self.assertEqual(d["certs"]["total"], 0)
        self.assertEqual(d["since"]["total"], 0)
        self.assertEqual(d["services"], [])
        self.assertEqual(d["risky_hosts"], [])
        self.assertEqual(d["seeds"], [])
        self.assertIsNone(d["last_scan"])

    def test_seeded_totals(self):
        _seed()
        d = self.login().get("/api/easm/exposure").json()
        self.assertFalse(d["empty"])
        self.assertEqual(d["totals"]["hosts"], 3)              # 10.0.0.3 is down
        self.assertEqual(d["totals"]["open_ports"], 4)         # the closed 8443 is not counted
        self.assertEqual(d["totals"]["services"], 2)           # telnet, https
        self.assertEqual(d["totals"]["risky_ports"], 1)
        self.assertEqual(d["totals"]["web"], 1)
        f = d["findings"]
        # fixed and telco-exposure roll-up rows are left out, like the Vulnerabilities page
        self.assertEqual((f["critical"], f["high"], f["medium"], f["low"], f["info"], f["total"]), (1, 2, 1, 1, 1, 6))
        self.assertEqual(f["kev"], 2)
        # certificates on open ports only, days from the expiry date (not the stale days_left)
        self.assertEqual(d["certs"], {"total": 3, "expired": 1, "d7": 0, "d30": 1, "d90": 0, "later": 1, "unknown": 0})
        s = d["since"]
        # latest ended scan per seed: #2 for Core (the running #3 is not counted yet) and #4 for Edge
        self.assertEqual(s["scan_ids"], [2, 4])
        self.assertEqual((s["new_ports"], s["closed_ports"], s["new_findings"], s["cert_changes"], s["new_hosts"], s["other"]),
                         (1, 2, 1, 1, 1, 1))
        self.assertEqual(s["total"], 7)
        self.assertEqual(d["last_scan"]["id"], 4)
        # risky services first
        self.assertEqual(d["services"][0]["port"], 23)
        self.assertEqual(d["services"][1]["n"], 3)
        rh = d["risky_hosts"]
        self.assertEqual([h["ip"] for h in rh], ["10.0.0.1", "10.0.0.2", "10.0.1.1"])
        self.assertEqual(rh[0]["worst"]["vuln_id"], "CVE-1")
        self.assertTrue(rh[0]["worst"]["kev"])
        self.assertEqual(rh[0]["findings"], 2)
        self.assertEqual(rh[1]["worst"]["severity"], "medium")
        seeds = {s["id"]: s for s in d["seeds"]}
        self.assertEqual((seeds[1]["hosts"], seeds[1]["ports"], seeds[1]["critical"], seeds[1]["high"]), (2, 3, 1, 1))
        self.assertEqual((seeds[2]["hosts"], seeds[2]["ports"], seeds[2]["critical"], seeds[2]["high"]), (1, 1, 0, 1))
        self.assertEqual(seeds[1]["last_scan"]["status"], "running")   # the seed's newest scan, whatever its state
        self.assertEqual(seeds[2]["last_scan"]["status"], "error")
        self.assertEqual(d["scans_running"], 1)

    def test_target_filter(self):
        _seed()
        c = self.login()
        d = c.get("/api/easm/exposure?target_id=2").json()
        self.assertEqual(d["target_id"], 2)
        self.assertEqual(d["totals"]["hosts"], 1)
        self.assertEqual(d["totals"]["open_ports"], 1)
        self.assertEqual(d["findings"]["high"], 1)
        self.assertEqual(d["findings"]["critical"], 0)
        self.assertEqual(d["certs"]["later"], 1)
        self.assertEqual(d["certs"]["total"], 1)
        self.assertEqual(d["since"]["scan_ids"], [4])
        self.assertEqual(d["since"]["total"], 1)
        self.assertEqual([h["ip"] for h in d["risky_hosts"]], ["10.0.1.1"])
        d1 = c.get("/api/easm/exposure?target_id=1").json()
        self.assertEqual(d1["since"]["scan_ids"], [2])
        self.assertEqual(d1["since"]["total"], 6)
        self.assertEqual(d1["totals"]["hosts"], 2)
        self.assertEqual(c.get("/api/easm/exposure?target_id=99").status_code, 404)
        self.assertEqual(c.get("/api/easm/exposure?target_id=abc").status_code, 400)

    def test_fast_on_many_rows(self):
        """2,000 hosts and 6,000 ports aggregate well under the 300 ms budget."""
        c = db.get_conn()
        c.execute("INSERT INTO targets(id,label,kind,value,enabled) VALUES (1,'Big','cidr','10.1.0.0/20',1)")
        c.execute("BEGIN")
        for i in range(2000):
            ip = f"10.1.{i // 256}.{i % 256}"
            c.execute("INSERT INTO hosts(ip,ip_num,target_id,up,risk,open_ports) VALUES (?,?,1,1,?,3)", (ip, 167837696 + i, i % 100))
            for port in (22, 443, 6379):
                c.execute("INSERT INTO ports(ip,port,proto,service,risk,state,tls) VALUES (?,?,'tcp','svc',?,'open',?)",
                          (ip, port, 85 if port == 6379 else 10, _tls(i % 120) if port == 443 else None))
            if i % 3 == 0:
                c.execute("INSERT INTO vulns(ip,port,vuln_id,name,severity,status) VALUES (?,443,'CVE-X','x','high','open')", (ip,))
        c.execute("COMMIT")
        from easm import ui_exposure
        t = time.perf_counter()
        d = ui_exposure.build()
        self.assertLess(time.perf_counter() - t, 0.3)
        self.assertEqual(d["totals"]["open_ports"], 6000)
        self.assertEqual(d["certs"]["total"], 2000)


if __name__ == "__main__":
    unittest.main()

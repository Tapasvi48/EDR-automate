"""Overview insights API (easm/ui_overview.py), the evidence roll-up behind the Overview's "Source" strip, and the
/changes deep-link filters the Overview's numbers link to. Throw-away SQLite only.
Run:  python -m pytest -q easm/tests/test_ui_overview.py"""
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
    _TMP = tempfile.mkdtemp(prefix="easm-overview-test-")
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


def _ago(days=0, hours=0):
    return db.iso(db.now() - timedelta(days=days, hours=hours))


def _tls(days, **kw):
    t = {"subject": "CN=x.example", "issuer": "Demo CA", "serial": f"s{days}{kw.get('serial', '')}",
         "expires": db.iso(db.now() + timedelta(days=days, hours=12)), "protocols": ["TLSv1.2"]}
    t.update(kw)
    return json.dumps(t)


def _seed():
    """Two seeds, three ended scans (#1 four days ago, #2 two days ago, #3 an hour ago) and a running #4.
    Hosts: .1 (since 10 d, telnet + https with an expired cert + RDP), .2 (since 3 d, MySQL + https expiring in 10 d
    on TLS 1.0 + a login page), .3 (cloud, since 1 h), .4 (down since 3 d; was up at scan #1)."""
    c = db.get_conn()
    x = c.execute
    x("INSERT INTO targets(id,label,kind,value,enabled,last_scan_id) VALUES (1,'Core','cidr','10.0.0.0/29',1,3)")
    x("INSERT INTO targets(id,label,kind,value,enabled,last_scan_id) VALUES (2,'Web','domain','demo.example',1,2)")
    for sid, tid, st, start, end in ((1, 1, "ok", _ago(4, 1), _ago(4)), (2, 2, "ok", _ago(2, 1), _ago(2)),
                                     (3, 1, "ok", _ago(0, 2), _ago(0, 1)), (4, 1, "running", _ago(0, 0), None)):
        x("INSERT INTO scans(id,target_id,status,started_at,finished_at,scope,ips_up,ports_found,vulns_found) VALUES (?,?,?,?,?,?,?,?,?)",
          (sid, tid, st, start, end, "10.0.0.0/29", 3, 5, 2))
    hosts = [("10.0.0.1", 1, 1, _ago(10), _ago(0), "Demo Telco", ""), ("10.0.0.2", 1, 1, _ago(3), _ago(0), "Demo Telco", ""),
             ("10.0.0.3", 2, 1, _ago(0, 0.5), _ago(0), "", "AMAZON-02"), ("10.0.0.4", 1, 0, _ago(10), _ago(3), "", "")]
    for i, (ip, tid, up, first, last, org, holder) in enumerate(hosts, 1):
        x("INSERT INTO hosts(ip,ip_num,target_id,up,first_seen,last_seen,org,asn_holder) VALUES (?,?,?,?,?,?,?,?)",
          (ip, 167772160 + i, tid, up, first, last, org, holder))
    ports = [("10.0.0.1", 23, "telnet", "open", None, "masscan+nmap", _ago(10), _ago(0)),
             ("10.0.0.1", 443, "https", "open", _tls(-5), "masscan+nmap", _ago(10), _ago(0)),
             ("10.0.0.1", 3389, "ms-wbt-server", "open", None, "nmap", _ago(3), _ago(0)),
             ("10.0.0.2", 3306, "mysql", "open", None, None, _ago(3), _ago(0)),                       # no engine recorded
             ("10.0.0.2", 443, "https", "open", _tls(10, protocols=["TLSv1.0", "TLSv1.2"]), "nmap", _ago(3), _ago(0)),
             ("10.0.0.3", 80, "http", "claimed", None, "internetdb", _ago(0, 0.5), _ago(0)),         # passive claim
             ("10.0.0.4", 22, "ssh", "closed", None, "nmap", _ago(10), _ago(3, -0.5))]               # closed after scan #1
    for ip, port, svc, st, tls, src, first, last in ports:
        x("INSERT INTO ports(ip,port,proto,service,state,tls,source,risk,first_seen,last_seen) VALUES (?,?,'tcp',?,?,?,?,10,?,?)",
          (ip, port, svc, st, tls, src, first, last))
    x("INSERT INTO web(ip,port,scheme,url,status,title,source) VALUES ('10.0.0.2',443,'https','https://10.0.0.2/',200,'Router Login','curl')")
    x("INSERT INTO web(ip,port,scheme,url,status,title,source) VALUES ('10.0.0.1',80,'http','http://10.0.0.1/',200,'Welcome','curl')")
    vulns = [("10.0.0.1", 23, "CVE-1", "critical", "open", 1, _ago(10), _ago(0)),
             ("10.0.0.1", 443, "CVE-1", "critical", "open", 1, _ago(3), _ago(0)),
             ("10.0.0.2", 3306, "CVE-2", "critical", "open", 0, _ago(3), _ago(0)),
             ("10.0.0.2", 443, "CVE-3", "medium", "fixed", 1, _ago(10), _ago(1)),     # fixed a day ago: open at #1, #2
             ("10.0.0.1", 23, "telco-exposure-ss7", "critical", "open", 0, _ago(10), _ago(0))]
    for ip, port, vid, sev, st, kev, first, last in vulns:
        x("INSERT INTO vulns(ip,port,vuln_id,name,severity,status,kev,source,first_seen,last_seen) VALUES (?,?,?,?,?,?,?,'nmap',?,?)",
          (ip, port, vid, vid, sev, st, kev, first, last))
    for sid, kind in ((1, "new_host"), (3, "new_port"), (3, "port_open"), (3, "closed_port"), (3, "new_vuln"),
                      (2, "vuln_fixed"), (2, "cert_change"), (4, "new_port")):
        x("INSERT INTO changes(at,ip,port,kind,severity,detail,scan_id) VALUES (?,?,?,?,'medium',?,?)",
          (_ago(0), "10.0.0.1", 23, kind, kind + " on 10.0.0.1", sid))
    x("INSERT INTO subdomains(target_id,host,ips,source) VALUES (2,'www.demo.example','[]','crtsh')")
    x("INSERT INTO subdomains(target_id,host,ips,source) VALUES (2,'vpn.demo.example','[]','crtsh')")
    x("INSERT INTO identities(target_id,value,type,source) VALUES (2,'admin@demo.example','email','theharvester')")
    x("INSERT INTO identities(target_id,value,type,source) VALUES (2,'j.doe@demo.example','email','theharvester')")
    x("INSERT INTO leaked_creds(account,domain,source) VALUES ('ADMIN@demo.example','demo.example','breach')")   # same person
    c.commit()


class OverviewInsightsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from fastapi.testclient import TestClient
        from easm import server
        cls.TestClient = TestClient
        cls.server = server

    def setUp(self):
        _fresh_db()
        auth.reset_rate_limits()
        self._env = mock.patch.dict(os.environ, {"EASM_API_TOKEN": "", "EASM_COOKIE_SECURE": "auto"})
        self._env.start()
        auth.create_user("viewer1", PW, "viewer", must_change=False)
        self.server._OV_CACHE.update(at=0, data=None)

    def tearDown(self):
        self._env.stop()

    def login(self):
        c = self.TestClient(self.server.app)
        r = c.post("/api/easm/auth/login", json={"username": "viewer1", "password": PW})
        self.assertEqual(r.status_code, 200, r.text)
        return c

    def get(self, path):
        r = self.login().get("/api/easm" + path)
        self.assertEqual(r.status_code, 200, r.text)
        return r.json()

    # ------------------------------------------------------------------ insights endpoint
    def test_needs_sign_in(self):
        self.assertEqual(self.TestClient(self.server.app).get("/api/easm/overview/insights").status_code, 401)

    def test_empty_console(self):
        d = self.get("/overview/insights")
        self.assertEqual(d["insights"], [])
        self.assertEqual(d["trend"]["points"], [])
        self.assertEqual(d["trend"]["now"], {"hosts": 0, "ports": 0, "findings": 0})
        self.assertIsNone(d["since"]["last_scan"])
        self.assertEqual(d["since"]["total"], 0)
        self.assertEqual(d["inventory"]["hosts"], 0)
        self.assertEqual(d["seeds"], [])

    def test_insights_counts_and_links(self):
        _seed()
        ins = {r["key"]: r for r in self.get("/overview/insights")["insights"]}
        # KEV: open, non-telco rows only (the fixed CVE-3 and the telco roll-up are left out)
        self.assertEqual((ins["kev"]["count"], ins["kev"]["assets"]), (2, 1))
        self.assertEqual(ins["kev"]["href"], "#vulns?kev=1&mode=all")
        self.assertIn("1 CVE on", ins["kev"]["detail"])
        self.assertEqual((ins["critical"]["count"], ins["critical"]["assets"]), (3, 2))
        self.assertEqual(ins["critical"]["href"], "#vulns?severity=critical&mode=all")
        # risky services: link names only the ports that are actually open
        self.assertEqual((ins["svc-telnet"]["count"], ins["svc-telnet"]["href"]), (1, "#qservices?port=23"))
        self.assertEqual((ins["svc-remote"]["count"], ins["svc-remote"]["href"]), (1, "#qservices?port=3389"))
        self.assertEqual((ins["svc-db"]["count"], ins["svc-db"]["href"]), (1, "#qservices?port=3306"))
        self.assertNotIn("svc-cache", ins)                       # nothing open: no row
        # certificates come from the Certificates page's own loader
        self.assertEqual((ins["cert-expired"]["count"], ins["cert-expired"]["href"]), (1, "#certificates?bucket=expired"))
        self.assertEqual((ins["cert-soon"]["count"], ins["cert-soon"]["href"]), (1, "#certificates?bucket=soon"))
        self.assertEqual((ins["cert-weak"]["count"], ins["cert-weak"]["href"]), (1, "#certificates?weak=1"))
        self.assertEqual((ins["web-panels"]["count"], ins["web-panels"]["href"]), (1, "#webexposure?panel=1"))
        self.assertEqual((ins["web-cleartext"]["count"], ins["web-cleartext"]["href"]), (1, "#webexposure?cleartext=1"))
        # ordered by severity, KEV first among the criticals
        order = [r["severity"] for r in self.get("/overview/insights")["insights"]]
        rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        self.assertEqual(order, sorted(order, key=rank.get))
        self.assertEqual(self.get("/overview/insights")["insights"][0]["key"], "kev")

    def test_insight_counts_match_list_endpoints(self):
        _seed()
        c = self.login()
        ins = {r["key"]: r for r in c.get("/api/easm/overview/insights").json()["insights"]}
        certs = c.get("/api/easm/certificates?bucket=expired").json()
        self.assertEqual(certs["total"], ins["cert-expired"]["count"])
        web = c.get("/api/easm/web/exposure?panel=1").json()
        self.assertEqual(web["total"], ins["web-panels"]["count"])
        svc = c.get("/api/easm/explore/services?port=23&facets=0").json()
        self.assertEqual(svc["total"], ins["svc-telnet"]["count"])

    def test_trend_rebuilt_per_scan(self):
        _seed()
        T = self.get("/overview/insights")["trend"]
        pts = T["points"]
        self.assertEqual([p["id"] for p in pts], [1, 2, 3])      # ended scans, oldest first; the running #4 is left out
        # scan #1 (4 days ago): .1 and .4 existed (.4 still up then); .2 and .3 not yet
        self.assertEqual((pts[0]["hosts"], pts[0]["ports"], pts[0]["findings"]), (2, 3, 2))   # CVE-1 on .1:23 + the since-fixed CVE-3
        # scan #3 (an hour ago): .4 is down, .3 not yet seen; the fixed CVE-3 was last seen a day ago
        self.assertEqual((pts[2]["hosts"], pts[2]["ports"], pts[2]["findings"]), (2, 5, 3))
        self.assertEqual(T["now"], {"hosts": 3, "ports": 5, "findings": 3})
        self.assertEqual(pts[0]["target_label"], "Core")

    def test_since_last_scan(self):
        _seed()
        s = self.get("/overview/insights")["since"]
        self.assertEqual(s["scan_ids"], [2, 3])                  # each seed's latest ended scan
        G = s["groups"]
        self.assertEqual(G["new_ports"]["n"], 2)                 # new_port + port_open, the running #4 not yet
        self.assertEqual(G["new_ports"]["kinds"], ["new_port", "port_open"])
        self.assertEqual((G["closed_ports"]["n"], G["new_findings"]["n"], G["fixed_findings"]["n"], G["cert_changes"]["n"]), (1, 1, 1, 1))
        self.assertEqual(G["new_hosts"]["n"], 0)                 # scan #1's new host is older
        self.assertEqual(s["total"], 6)
        self.assertEqual(s["last_scan"]["id"], 3)

    def test_inventory_and_seeds(self):
        _seed()
        d = self.get("/overview/insights")
        inv = d["inventory"]
        self.assertEqual((inv["hosts"], inv["cloud"], inv["on_prem"]), (3, 1, 2))
        self.assertEqual((inv["services"], inv["web"], inv["certificates"]), (5, 2, 2))
        self.assertEqual((inv["domains"], inv["subdomains"]), (1, 2))
        self.assertEqual((inv["identities"], inv["privileged_identities"]), (2, 1))   # admin@ counted once
        seeds = {s["id"]: s for s in d["seeds"]}
        self.assertEqual((seeds[1]["hosts"], seeds[1]["services"], seeds[1]["findings"], seeds[1]["critical"], seeds[1]["kev"]),
                         (2, 5, 3, 3, 2))
        self.assertEqual(seeds[2]["hosts"], 1)

    def test_fast_on_many_rows(self):
        c = db.get_conn()
        c.execute("INSERT INTO targets(id,label,kind,value,enabled) VALUES (1,'Big','cidr','10.1.0.0/16',1)")
        c.execute("INSERT INTO scans(id,target_id,status,started_at,finished_at) VALUES (1,1,'ok',?,?)", (_ago(1), _ago(1)))
        for i in range(2000):
            ip = f"10.1.{i // 250}.{i % 250 + 1}"
            c.execute("INSERT INTO hosts(ip,ip_num,target_id,up,first_seen,last_seen) VALUES (?,?,1,1,?,?)", (ip, 167837952 + i, _ago(5), _ago(0)))
            for port in (443, 22, 3389):
                c.execute("INSERT INTO ports(ip,port,proto,service,state,tls,source,first_seen,last_seen) VALUES (?,?,'tcp','x','open',?,'nmap',?,?)",
                          (ip, port, _tls(i % 90 - 10) if port == 443 else None, _ago(5), _ago(0)))
            c.execute("INSERT INTO vulns(ip,port,vuln_id,name,severity,status,kev,first_seen,last_seen) VALUES (?,443,'CVE-9','n','high','open',?,?,?)",
                      (ip, i % 2, _ago(5), _ago(0)))
        c.commit()
        cl = self.login()
        t = time.time()
        r = cl.get("/api/easm/overview/insights")
        took = time.time() - t
        self.assertEqual(r.status_code, 200)
        self.assertLess(took, 1.5)   # ~0.1 s here; generous for slow CI
        self.assertEqual(r.json()["trend"]["now"]["ports"], 6000)

    # ------------------------------------------------------------------ evidence roll-up (Source strip)
    def test_evidence_rollup_counts_unrecorded_rows(self):
        _seed()
        ev = self.server._evidence_rollup()
        # 5 open ports: 4 measured, 1 with no engine recorded; the claimed port is passive
        self.assertEqual(ev["ports"], {"active": 4, "passive": 1, "unverified": 1})
        self.assertEqual(ev["ports"]["active"] + ev["ports"]["unverified"], 5)
        # hosts: .1 proved live; .2 has a measured https port too; .3 only claimed; none left unconfirmed
        self.assertEqual(ev["hosts"], {"active": 2, "passive": 1, "unverified": 0})
        db.get_conn().execute("UPDATE ports SET source=NULL WHERE ip='10.0.0.2'")
        db.get_conn().commit()
        self.assertEqual(self.server._evidence_rollup()["hosts"], {"active": 1, "passive": 1, "unverified": 1})

    def test_evidence_rollup_matches_sql_clause(self):
        """The Python roll-up agrees with evidence.clause(), which the Network Services evidence filter uses."""
        from easm import evidence
        _seed()
        db.get_conn().execute("INSERT INTO ports(ip,port,proto,state,source) VALUES ('10.0.0.1',8080,'tcp','open','masscan')")
        db.get_conn().execute("INSERT INTO ports(ip,port,proto,state,source) VALUES ('10.0.0.1',8081,'tcp','open','masscan+shodan')")
        db.get_conn().commit()
        ev = self.server._evidence_rollup()["ports"]
        for kind in ("active", "passive", "unverified"):
            sql, prm = evidence.clause("source", kind)
            n = db.one(f"SELECT COUNT(*) n FROM ports WHERE state IN ('open','claimed') AND {sql}", prm)["n"]
            self.assertEqual(ev[kind], n, kind)

    def test_overview_endpoint_carries_rollup(self):
        _seed()
        d = self.get("/overview")
        self.assertEqual(d["evidence"]["ports"]["unverified"], 1)
        self.assertIn("unverified", d["evidence"]["hosts"])

    # ------------------------------------------------------------------ /changes deep-link filters
    def test_changes_filters(self):
        _seed()
        c = self.login()
        tot = lambda q: c.get("/api/easm/changes?" + q).json()["total"]   # noqa: E731
        self.assertEqual(tot("scan=2|3"), 6)
        self.assertEqual(tot("scan=2|3&kind=new_port|port_open"), 2)
        self.assertEqual(tot("scan=4"), 1)
        self.assertEqual(tot("scan=abc"), 8)                     # junk ignored, not an error
        self.assertEqual(tot("days=7"), 8)
        db.get_conn().execute("UPDATE changes SET at=? WHERE scan_id=1", (_ago(30),))
        db.get_conn().commit()
        self.assertEqual(tot("days=7"), 7)
        # the search box used to fail with "ambiguous column name: ip" (changes joined to hosts)
        r = c.get("/api/easm/changes?q=10.0.0.1")
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(r.json()["total"], 8)


if __name__ == "__main__":
    unittest.main()

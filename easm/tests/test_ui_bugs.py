"""Regression tests for UI logic bugs found in the round-6 bug sweep (numbers on one page that disagreed with the list
they link to). Throw-away SQLite only.
Run:  python -m pytest -q easm/tests/test_ui_bugs.py"""
import os
import shutil
import tempfile
import time
import unittest
from unittest import mock

from easm import auth, db

PW = "correct-horse-battery"
_TMP = None
_ORIG_DB = None


def setUpModule():
    global _TMP, _ORIG_DB
    _TMP = tempfile.mkdtemp(prefix="easm-bugs-test-")
    _ORIG_DB = db.DB_PATH


def tearDownModule():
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


def _seed():
    """A CIDR seed (#1) that scanned every host, and a domain seed (#2) that scanned none of them itself: two of the
    hosts carry a name under its domain, so every list counts them as the domain seed's assets. Host .3 is in a
    cloud provider's network."""
    c = db.get_conn()
    x = c.execute
    x("INSERT INTO targets(id,label,kind,value,enabled) VALUES (1,'Core','cidr','10.0.0.0/29',1)")
    x("INSERT INTO targets(id,label,kind,value,enabled) VALUES (2,'Web','domain','demo.example',1)")
    now = db.iso()
    for i, (name, org, holder) in enumerate((("a.demo.example", "Demo Telco", ""), ("demo.example", "Demo Telco", ""),
                                             ("other.test", "", "AMAZON-02")), 1):
        x("INSERT INTO hosts(ip,ip_num,target_id,up,hostname,first_seen,last_seen,org,asn_holder) VALUES (?,?,1,1,?,?,?,?,?)",
          (f"10.0.0.{i}", 167772160 + i, name, now, now, org, holder))
        x("INSERT INTO ports(ip,port,proto,service,state,source,risk,first_seen,last_seen) VALUES (?,443,'tcp','https','open','nmap',10,?,?)",
          (f"10.0.0.{i}", now, now))
        x("INSERT INTO vulns(ip,port,vuln_id,name,severity,status,kev,source,first_seen,last_seen) VALUES (?,443,?,?,'critical','open',1,'nuclei',?,?)",
          (f"10.0.0.{i}", f"CVE-{i}", f"CVE-{i}", now, now))
    c.commit()


class BugSweepTests(unittest.TestCase):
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
        _seed()
        self.c = self.TestClient(self.server.app)
        r = self.c.post("/api/easm/auth/login", json={"username": "viewer1", "password": PW})
        self.assertEqual(r.status_code, 200, r.text)

    def tearDown(self):
        self._env.stop()

    def get(self, path):
        r = self.c.get("/api/easm" + path)
        self.assertEqual(r.status_code, 200, r.text)
        return r.json()

    def test_overview_by_seed_counts_match_the_lists_they_link_to(self):
        """The Overview's "By seed" card counted hosts by target_id alone, so a domain seed showed 0 hosts while
        #qips?target= (which also counts names under the domain) listed 2."""
        seeds = {s["id"]: s for s in self.get("/overview/insights")["seeds"]}
        for sid in (1, 2):
            s = seeds[sid]
            self.assertEqual(s["hosts"], self.get(f"/explore/hosts?size=1&target={sid}")["total"], sid)
            self.assertEqual(s["services"], self.get(f"/explore/services?size=1&target={sid}")["total"], sid)
            self.assertEqual(s["findings"], self.get(f"/explore/findings?size=1&target={sid}&evidence=all")["total"], sid)
        self.assertEqual(seeds[2]["hosts"], 2)
        self.assertEqual(seeds[2]["critical"], 2)
        self.assertEqual(seeds[2]["kev"], 2)

    def test_cloud_filter_matches_the_overview_split(self):
        """The Overview's On-Premises / Cloud numbers linked to unfiltered lists; ?cloud=0|1 now narrows the host
        list to exactly the hosts each number counts."""
        inv = self.get("/overview/insights")["inventory"]
        self.assertEqual(inv["cloud"], 1)
        self.assertEqual(self.get("/explore/hosts?size=1&cloud=1")["total"], inv["cloud"])
        self.assertEqual(self.get("/explore/hosts?size=1&cloud=0")["total"], inv["on_prem"])
        self.assertEqual([r["ip"] for r in self.get("/explore/hosts?cloud=1")["rows"]], ["10.0.0.3"])
        self.assertEqual(self.get("/explore/hosts?size=1")["total"], 3)   # any other value: no filter

    def test_overview_last_scan_is_the_newest_run_not_the_highest_id(self):
        """The header's "Last scan 5d ago" read the scan with the highest id; a run synced in later (or imported)
        with an older start time made the console look idle for days."""
        c = db.get_conn()
        c.execute("INSERT INTO scans(id,target_id,status,started_at,finished_at) VALUES (1,1,'ok',?,?)",
                  ("2026-12-24T10:00:00Z", "2026-12-24T10:30:00Z"))
        c.execute("INSERT INTO scans(id,target_id,status,started_at,finished_at) VALUES (2,1,'ok',?,?)",
                  ("2026-12-19T10:00:00Z", "2026-12-19T10:30:00Z"))
        c.commit()
        self.assertEqual(self.get("/overview")["last_scan"]["id"], 1)

    def test_overview_domains_card_counts_the_domains_list(self):
        """The Domains card added seeds + sub-domains (62 on the demo) while the Domains list it opens also lists the
        live hosts' own names (702)."""
        inv = self.get("/overview/insights")["inventory"]
        tabs = self.get("/explore/inventory?size=1")["tabs"]
        self.assertEqual(inv["dns_names"], tabs["domain"])
        self.assertEqual(inv["dns_names"], 3)   # demo.example (seed + host name, merged), a.demo.example, other.test

    def test_seeds_summary_certificates_match_the_certificates_list(self):
        """Discovery Seeds counted certificates by distinct serial (409 on the demo) next to a link to the
        Certificates list, which holds one row per certificate on an open TLS port (449)."""
        import json as _j
        c = db.get_conn()
        tls = _j.dumps({"subject": "CN=a.demo.example", "issuer": "CA", "serial": "same", "expires": "2030-01-01T00:00:00Z"})
        c.execute("UPDATE ports SET tls=? WHERE port=443", (tls,))   # one certificate served on three hosts
        c.commit()
        disc = self.get("/discovery/seeds")["summary"]["discovered"]
        self.assertEqual(disc["certificates"], self.get("/certificates?size=1")["total"])
        self.assertEqual(disc["certificates"], 3)

    def test_seed_asset_count_matches_its_list_with_resolved_subdomains(self):
        """Discovery Seeds also counted hosts a sub-domain of the seed resolves to; the lists (and the Overview) did
        not, so the seed said 689 assets and its list opened 662."""
        c = db.get_conn()
        c.execute("INSERT INTO subdomains(target_id,host,ips,source) VALUES (2,'cdn.demo.example','[\"10.0.0.3\"]','crtsh')")
        c.commit()
        row = next(r for r in self.get("/discovery/seeds")["rows"] if r["id"] == 2)
        lst = self.get("/explore/hosts?size=1&target=2")["total"]
        ov = next(s for s in self.get("/overview/insights")["seeds"] if s["id"] == 2)
        self.assertEqual((row["assets"], lst, ov["hosts"]), (3, 3, 3))

    def test_program_rings_link_to_lists_holding_their_numbers(self):
        """Overview "Your Security Program": the verified-hosts ring counted hosts but linked to service lists, and
        "untriaged" counted retired (version-only) rows, so 671 untriaged opened a list of 495 open findings."""
        c = db.get_conn()
        c.execute("UPDATE ports SET source='internetdb' WHERE ip='10.0.0.3'")      # .3 known only from a database
        c.execute("""INSERT INTO vulns(ip,port,vuln_id,name,severity,status,kev,source,first_seen,last_seen)
                     VALUES ('10.0.0.1',443,'CVE-OLD','old','high','retired',0,'nmap-vulners',?,?)""", (db.iso(), db.iso()))
        c.commit()
        p = self.get("/overview/home")["program"]
        hv = p["hosts_verified"]
        self.assertEqual(hv["rest_href"], "#qips?verified=0")
        self.assertEqual(self.get("/explore/hosts?size=1&verified=1")["total"], hv["n"])
        self.assertEqual(self.get("/explore/hosts?size=1&verified=0")["total"], hv["rest"])
        self.assertEqual((hv["n"], hv["rest"]), (2, 1))
        ft = p["findings_triaged"]
        self.assertEqual(ft["untriaged"], self.get("/explore/findings?size=1&status=open&evidence=all")["total"])

    def test_exposure_seed_scope_matches_the_seed_list(self):
        """Exposure's per-seed table and ?target_id= scope counted target_id only (17 hosts on a domain seed whose
        list holds 689)."""
        d = self.get("/exposure")
        s2 = next(s for s in d["seeds"] if s["id"] == 2)
        self.assertEqual(s2["hosts"], self.get("/explore/hosts?size=1&target=2")["total"])
        self.assertEqual(s2["hosts"], 2)
        scoped = self.get("/exposure?target_id=2")
        self.assertEqual(scoped["totals"]["hosts"] if "totals" in scoped else scoped["hosts"], 2)


if __name__ == "__main__":
    unittest.main()

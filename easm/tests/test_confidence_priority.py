"""Finding confidence (confirmed / likely / possible) and the 0-100 priority model, on recorded finding shapes the
engines emit (nmap NSE, the retired version-only engines, InternetDB, Nessus import, service exposure)."""
import json
import os
import shutil
import tempfile
import time
import unittest
from unittest import mock

from easm import confidence, db, priority, scanner

_TMP = None
_ORIG = None


def setUpModule():
    global _TMP, _ORIG
    _TMP = tempfile.mkdtemp(prefix="easm-conf-")
    _ORIG = db.DB_PATH
    _TOK.start()


_TOK = mock.patch.dict(os.environ, {"EASM_API_TOKEN": "conf-test-token"})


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


def api():
    from fastapi.testclient import TestClient
    from easm import server
    return TestClient(server.app, headers={"Authorization": "Bearer conf-test-token"})   # no `with`: no scheduler


def cve_match(vid="CVE-2023-38408", cpe="cpe:2.3:a:openbsd:openssh:8.2p1:*:*:*:*:*:*:*", kev=0, **kw):
    return {"vuln_id": vid, "source": "cve-match", "kev": kev, "severity": "high", "cvss": 7.5, "name": f"OpenSSH: {vid}",
            "info": {"cpe": cpe, "matched_by": "vulners", "version_match": True}, **kw}


class ConfidenceTests(unittest.TestCase):
    def test_version_only_cves_are_never_likely(self):
        """A CVE claimed from a product version is not evidence (owner, Dec 24): exact version, KEV or not, nmap vulners
        or the CVE matcher, it is `possible` and its why says it is not counted."""
        ports = ({"product": "OpenSSH", "version": "8.2p1", "extrainfo": "protocol 2.0"},
                 {"product": "Apache httpd", "version": "2.4.41", "extrainfo": "(Ubuntu)"}, {})
        for port in ports:
            for v in (cve_match(), cve_match(kev=1),
                      {"vuln_id": "CVE-2021-41773", "source": "nmap-vulners", "kev": 1,
                       "info": json.dumps({"cpe": "cpe:/a:apache:http_server:2.4.49", "product": "Apache httpd 2.4.49"})}):
                conf, why = confidence.assess(v, port)
                self.assertEqual(conf, "possible", (v, port))
                self.assertIn("Version match only", why)
                self.assertIn("not counted", why)
                self.assertEqual(priority.score(dict(v, confidence=conf)), 0)

    def test_probes_are_confirmed(self):
        cases = [
            {"vuln_id": "CVE-2014-0160", "source": "nmap-nse", "info": {"script": "ssl-heartbleed"}},
            {"vuln_id": "http-git-exposed", "source": "nmap-nse", "info": {"script": "http-git"}},
            {"vuln_id": "CVE-2017-0143", "source": "nmap-nse", "info": {"script": "smb-vuln-ms17-010", "state": "VULNERABLE"}},
            {"vuln_id": "ssl-proto-tls10", "source": "sslscan+testssl"},
            {"vuln_id": "exposed-rdp", "source": "nmap", "category": "Service exposure"},
            {"vuln_id": "CVE-2021-41773", "source": "cve-match+nuclei"},   # version match later proved by a template
        ]
        for v in cases:
            self.assertEqual(confidence.assess(v)[0], "confirmed", v)

    def test_likely_vulnerable_nse_state_is_likely(self):
        v = {"vuln_id": "CVE-2015-1635", "source": "nmap-nse", "info": {"script": "http-vuln-cve2015-1635", "state": "LIKELY VULNERABLE"}}
        self.assertEqual(confidence.assess(v)[0], "likely")

    def test_scanner_import_is_likely_and_passive_is_possible(self):
        self.assertEqual(confidence.assess({"vuln_id": "nessus-12345", "source": "nessus"})[0], "likely")
        conf, why = confidence.assess({"vuln_id": "CVE-2020-1", "source": "internetdb", "kev": 1})
        self.assertEqual(conf, "possible")
        self.assertIn("internetdb", why)
        self.assertEqual(confidence.assess({"vuln_id": "x", "source": "simulated"})[0], "possible")

    def test_version_precision(self):
        self.assertEqual(confidence.version_precision("8.2p1"), "exact")
        self.assertEqual(confidence.version_precision("1.0.2k"), "exact")
        self.assertEqual(confidence.version_precision("10.0"), "exact")
        self.assertEqual(confidence.version_precision("2"), "range")
        self.assertEqual(confidence.version_precision(""), "none")


class PriorityTests(unittest.TestCase):
    def _v(self, **kw):
        base = {"severity": "high", "cvss": 7.5, "kev": 0, "epss": 0, "confidence": "likely"}
        base.update(kw)
        return base

    def test_kev_and_confidence_order(self):
        kev = priority.score(self._v(cvss=9.8, kev=1, confidence="confirmed"), 40)
        plain = priority.score(self._v(cvss=9.8), 40)
        possible = priority.score(self._v(cvss=9.8, confidence="possible"), 40)
        self.assertGreater(kev, plain)
        self.assertGreater(plain, possible)
        self.assertGreaterEqual(kev, 80)
        self.assertEqual(priority.band(kev), "critical")

    def test_kev_floor_only_for_confirmed_or_likely(self):
        low = self._v(cvss=4.0, kev=1)
        self.assertGreaterEqual(priority.score(low, 15), 70)
        self.assertLess(priority.score({**low, "confidence": "possible"}, 15), 70)

    def test_exposure_epss_and_exploit_raise_priority(self):
        self.assertGreater(priority.score(self._v(), 95), priority.score(self._v(), 15))
        self.assertGreater(priority.score(self._v(epss=0.9), 40), priority.score(self._v(epss=0.01), 40))
        self.assertGreater(priority.score(self._v(info={"exploit_public": True}), 40), priority.score(self._v(), 40))
        unauth = self._v(vuln_id="redis-unauthenticated", category="Unauthenticated service", cvss=9.8, confidence="confirmed")
        self.assertGreaterEqual(priority.score(unauth, 75), 70)

    def test_criticality_surface_and_weights(self):
        v = self._v()
        self.assertGreater(priority.score(v, 40, "high"), priority.score(v, 40, "normal"))
        self.assertGreater(priority.score(v, 40, "normal"), priority.score(v, 40, "low"))
        self.assertLess(priority.score(v, 40, surface="internal"), priority.score(v, 40))
        # only the CVSS weight: priority is the CVSS x 10 times the confidence factor
        s = dict(priority.DEFAULTS, prio_w_threat="0", prio_w_exposure="0")
        self.assertEqual(priority.score(v, 40, s=s), round(75 * 0.85))
        sc, parts = priority.score(v, 40, s=s, explain=True)
        self.assertEqual(parts["confidence_factor"], 0.85)
        self.assertEqual(parts["severity"], 75)

    def test_rollup(self):
        r = priority.rollup([90, 70, 65, 20])
        self.assertEqual(r["priority"], 94)
        self.assertEqual((r["critical"], r["high"], r["low"]), (1, 2, 1))
        self.assertEqual(priority.rollup([])["priority"], 0)

    def test_possible_findings_do_not_make_a_host_critical(self):
        from easm import findings
        v = {"severity": "critical", "cvss": 9.8, "kev": 0, "epss": 0, "source": "cve-match"}
        self.assertGreater(findings.host_risk([15], [{**v, "confidence": "likely"}]),
                           findings.host_risk([15], [{**v, "confidence": "possible"}]))
        self.assertLess(findings.host_risk([15], [{**v, "confidence": "possible"}]), 60)

    def test_defaults_match_db_settings(self):
        for k, v in priority.DEFAULTS.items():
            self.assertEqual(db.DEFAULT_SETTINGS[k], v, k)


class StoredModelTests(unittest.TestCase):
    IP = "198.51.100.7"

    def setUp(self):
        _fresh()
        db.set_settings({"vuln_priority_enabled": "1"})   # the scorer is off by default; these tests exercise it
        self.s = db.get_settings()
        self.n = mock.patch.object(scanner.notify, "dispatch", return_value={})
        self.n.start()
        c = db.get_conn()
        c.execute("INSERT INTO targets(id, label, kind, value, authorized, enabled, created_at) VALUES (1,'s','ip',?,1,1,?)",
                  (self.IP, db.iso()))
        c.commit()

    def tearDown(self):
        self.n.stop()

    def apply(self, sid, ports, vulns, first=False):
        rec = {"ports": [dict(p) for p in ports], "vulns": [dict(v) for v in vulns], "web": [], "hostname": ""}
        return scanner._apply_host(sid, self.IP, rec, self.s, first, target_id=1)

    def test_scan_stores_confidence_priority_and_default_view_shows_active_only(self):
        web = {"port": 80, "proto": "tcp", "service": "http", "product": "Apache httpd", "version": "2.4.49", "source": "nmap"}
        cm = dict(cve_match("CVE-2021-41773", "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"), port=80)
        nse = {"port": 80, "vuln_id": "CVE-2011-3192", "name": "Apache byterange DoS", "severity": "high", "cvss": 7.8,
               "source": "nmap-nse", "kev": 0, "epss": 0, "info": {"script": "http-vuln-cve2011-3192", "state": "VULNERABLE"}}
        idb = {"port": 0, "vuln_id": "CVE-2020-1", "name": "claimed", "severity": "high", "cvss": 7.5, "source": "internetdb",
               "kev": 0, "epss": 0}
        self.apply(1, [web], [cm, nse, idb])
        rows = {r["vuln_id"]: r for r in db.rows("SELECT * FROM vulns")}
        self.assertEqual(rows["CVE-2011-3192"]["confidence"], "confirmed")
        self.assertEqual(rows["CVE-2020-1"]["confidence"], "possible")
        self.assertGreater(rows["CVE-2011-3192"]["priority"], rows["CVE-2020-1"]["priority"])
        # the API's default view is active: the probe-proved finding only
        d = api().get("/api/easm/vulns").json()
        self.assertEqual({r["vuln_id"] for r in d["rows"]}, {"CVE-2011-3192"})
        self.assertEqual(d["evidence_kind"], "active")
        row = d["rows"][0]
        for k in ("confidence", "confidence_why", "priority", "priority_band", "shown_by_default"):
            self.assertIn(k, row)
        allv = api().get("/api/easm/vulns", params={"evidence": "all"}).json()
        self.assertIn("CVE-2020-1", {r["vuln_id"] for r in allv["rows"]})

    def test_criticality_raises_stored_priority(self):
        web = {"port": 80, "proto": "tcp", "service": "http", "product": "Apache httpd", "version": "2.4.49", "source": "nmap"}
        nse = {"port": 80, "vuln_id": "CVE-2011-3192", "name": "Apache byterange DoS", "severity": "high", "cvss": 7.8,
               "source": "nmap-nse", "kev": 0, "epss": 0, "info": {"script": "http-vuln-cve2011-3192", "state": "VULNERABLE"}}
        self.apply(1, [web], [nse])
        before = db.one("SELECT priority FROM vulns")["priority"]
        db.get_conn().execute("UPDATE targets SET criticality='high'")
        priority.refresh([self.IP])
        self.assertGreater(db.one("SELECT priority FROM vulns")["priority"], before)
        self.assertEqual(priority.seed_rollups()[0]["priority"], db.one("SELECT priority FROM vulns")["priority"])

    def test_init_db_backfills_old_rows(self):
        c = db.get_conn()
        c.execute("INSERT INTO vulns(ip, port, vuln_id, source, status, severity, cvss, info) VALUES (?,?,?,?,?,?,?,?)",
                  (self.IP, 0, "CVE-2020-1", "internetdb", "open", "high", 7.5, "{}"))
        c.commit()
        db.init_db(recover=False)
        r = db.one("SELECT confidence, priority FROM vulns")
        self.assertEqual(r["confidence"], "possible")
        self.assertIsNotNone(r["priority"])


if __name__ == "__main__":
    unittest.main()


class PriorityOffByDefault(unittest.TestCase):
    def test_scoring_is_off_unless_enabled(self):
        _fresh()
        from easm import priority
        self.assertEqual(db.DEFAULT_SETTINGS["vuln_priority_enabled"], "0")
        self.assertFalse(priority.enabled())
        self.assertEqual(priority.refresh(), 0)


"""Finding confidence (confirmed / likely / possible) and the 0-100 priority model, on recorded finding shapes the
engines emit (nmap NSE, nmap vulners, the console's CVE matcher, InternetDB, Nessus import, service exposure)."""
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
    def test_exact_version_match_is_likely(self):
        conf, why = confidence.assess(cve_match(), {"product": "OpenSSH", "version": "8.2p1", "extrainfo": "protocol 2.0"})
        self.assertEqual(conf, "likely")
        self.assertIn("exact version", why)

    def test_distro_build_is_possible_and_says_backport(self):
        for port in ({"product": "OpenSSH", "version": "8.2p1 Ubuntu 4ubuntu0.11", "extrainfo": "Ubuntu Linux; protocol 2.0"},
                     {"product": "Apache httpd", "version": "2.4.41", "extrainfo": "(Ubuntu)"},
                     {"product": "OpenSSH", "version": "7.9p1 Debian 10+deb10u2"},
                     {"product": "Apache httpd", "version": "2.4.6", "extrainfo": "(CentOS) OpenSSL/1.0.2k-fips"},
                     {"product": "OpenSSH", "version": "7.4", "extrainfo": "protocol 2.0; el7"}):
            conf, why = confidence.assess(cve_match(), port)
            self.assertEqual(conf, "possible", port)
            self.assertIn("backport", why)

    def test_kev_lifts_a_distro_match_to_likely_but_keeps_the_caveat(self):
        conf, why = confidence.assess(cve_match(kev=1), {"product": "Apache httpd", "version": "2.4.41", "extrainfo": "(Ubuntu)"})
        self.assertEqual(conf, "likely")
        self.assertIn("KEV", why)
        self.assertIn("backport", why)

    def test_imprecise_version_is_possible(self):
        for ver in ("2", "5.X", "2.0 - 2.6", "< 1.2", "1.x or later"):
            conf, _ = confidence.assess(cve_match(cpe=""), {"product": "Apache httpd", "version": ver})
            self.assertEqual(conf, "possible", ver)

    def test_nmap_vulners_uses_its_own_product_text(self):
        v = {"vuln_id": "CVE-2021-41773", "source": "nmap-vulners", "kev": 0,
             "info": json.dumps({"cpe": "cpe:/a:apache:http_server:2.4.49", "product": "Apache httpd 2.4.49"})}
        self.assertEqual(confidence.assess(v)[0], "likely")
        v["info"] = json.dumps({"cpe": "cpe:/a:apache:http_server:2.4.41", "product": "Apache httpd 2.4.41 (Ubuntu)"})
        self.assertEqual(confidence.assess(v)[0], "possible")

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

    def test_scan_stores_confidence_priority_and_default_view_shows_likely(self):
        ssh = {"port": 22, "proto": "tcp", "service": "ssh", "product": "OpenSSH", "version": "8.2p1 Ubuntu 4ubuntu0.11",
               "extrainfo": "Ubuntu Linux; protocol 2.0", "source": "nmap"}
        web = {"port": 80, "proto": "tcp", "service": "http", "product": "Apache httpd", "version": "2.4.49", "source": "nmap"}
        cm = dict(cve_match("CVE-2021-41773", "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"), port=80)
        ssh_cm = dict(cve_match(), port=22)
        self.apply(1, [ssh, web], [cm, ssh_cm])
        rows = {r["vuln_id"]: r for r in db.rows("SELECT * FROM vulns")}
        self.assertEqual(rows["CVE-2021-41773"]["confidence"], "likely")
        self.assertEqual(rows["CVE-2023-38408"]["confidence"], "possible")
        self.assertTrue(rows["CVE-2021-41773"]["confidence_why"])
        self.assertGreater(rows["CVE-2021-41773"]["priority"], rows["CVE-2023-38408"]["priority"])
        # A CVE matched by product version only is not active proof (the user's rule, easm/ui_active.py): the default
        # (active) view lists neither version match; the passive view lists both, the exact-version one still "likely".
        d = api().get("/api/easm/vulns", params={"evidence": "active"}).json()
        self.assertEqual({r["vuln_id"] for r in d["rows"]}, set())
        self.assertEqual(api().get("/api/easm/vulns").json()["total"], 0)
        d = api().get("/api/easm/vulns", params={"mode": "passive"}).json()
        ids = {r["vuln_id"] for r in d["rows"]}
        self.assertEqual(ids, {"CVE-2021-41773", "CVE-2023-38408"})
        self.assertEqual(d["modes"], {"active": 0, "passive": 2, "all": 2})
        self.assertEqual(d["confidence"], {"confirmed": 0, "likely": 1, "possible": 1})
        self.assertEqual(d["evidence"]["active"], 1)
        self.assertTrue(all(r["fmode"] == "passive" and r["fmode_why"] == "version_match" for r in d["rows"]))
        row = d["rows"][0]
        for k in ("confidence", "confidence_why", "priority", "priority_band", "shown_by_default"):
            self.assertIn(k, row)

    def test_criticality_raises_stored_priority(self):
        web = {"port": 80, "proto": "tcp", "service": "http", "product": "Apache httpd", "version": "2.4.49", "source": "nmap"}
        cm = dict(cve_match("CVE-2021-41773", "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"), port=80)
        self.apply(1, [web], [cm])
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

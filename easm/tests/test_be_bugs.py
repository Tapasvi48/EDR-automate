"""Regression tests for the round-8 backend / logic bug sweep. Throw-away SQLite only, no network.
Run:  python -m pytest -q easm/tests/test_be_bugs.py"""
import os
import shutil
import socket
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
    _TMP = tempfile.mkdtemp(prefix="easm-bebugs-test-")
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


def _no_net(*a, **k):
    raise AssertionError(f"network call made: {a[:2]}")


OFFLINE = {"EASM_OFFLINE": "1"}


# ------------------------------------------------------------------ EASM_OFFLINE gaps
class OfflineGateTests(unittest.TestCase):
    def setUp(self):
        _fresh_db()

    def test_ptr_lookup_never_leaves_an_offline_install(self):
        from easm import attribution
        with mock.patch.dict(os.environ, OFFLINE), mock.patch.object(socket, "gethostbyaddr", side_effect=_no_net):
            self.assertEqual(attribution._ptr("8.8.8.8"), "")

    def test_ptr_lookup_skips_non_global_addresses(self):
        from easm import attribution
        with mock.patch.dict(os.environ, {"EASM_OFFLINE": "0"}), \
                mock.patch.object(socket, "gethostbyaddr", side_effect=_no_net):
            for ip in ("10.0.0.1", "198.18.0.5", "192.168.1.1", "100.64.0.1", "not-an-ip"):
                self.assertEqual(attribution._ptr(ip), "", ip)
        with mock.patch.dict(os.environ, {"EASM_OFFLINE": "0"}), \
                mock.patch.object(socket, "gethostbyaddr", return_value=("mail.example.org", [], [])) as m:
            self.assertEqual(attribution._ptr("8.8.8.8"), "mail.example.org")
            m.assert_called_once()

    def test_interception_check_is_off_and_contacts_nothing_offline(self):
        from easm import nettrust
        with mock.patch.dict(os.environ, {**OFFLINE, "EASM_NETCHECK": "strict"}):
            self.assertEqual(nettrust.mode(), "off")
            res = nettrust.check_interception(leaf=_no_net, trusted=_no_net, tcp_open=_no_net)
        self.assertEqual(res["verdict"], "unknown")
        self.assertTrue(res.get("offline"))
        self.assertEqual(res["tcp"], [])

    def test_webhooks_refuse_public_endpoints_offline(self):
        from easm import integrations, notify
        with mock.patch.dict(os.environ, OFFLINE), mock.patch("urllib.request.urlopen", side_effect=_no_net):
            ok, why = notify._post("https://8.8.8.8/hook", {"text": "x"})
            self.assertFalse(ok)
            self.assertIn("EASM_OFFLINE", why)
            st, data = integrations._http("POST", "https://1.1.1.1/rest/api/2/issue", {"a": 1})
            self.assertEqual(st, 0)
            self.assertIn("EASM_OFFLINE", data)
            # a name the local resolver cannot place on an internal address is refused too
            with mock.patch.object(socket, "getaddrinfo", side_effect=socket.gaierror("no")):
                self.assertFalse(notify._post("https://hooks.slack.com/services/x", {"text": "x"})[0])
            with mock.patch.object(socket, "getaddrinfo", return_value=[(2, 1, 6, "", ("52.1.2.3", 443))]):
                self.assertIn("public", notify._post("https://hooks.slack.com/services/x", {"text": "x"})[1])

    def test_webhooks_to_on_premises_endpoints_still_work_offline(self):
        from easm import outside
        with mock.patch.dict(os.environ, OFFLINE):
            self.assertIsNone(outside.offline_destination_refusal("https://10.1.2.3:8088/services/collector"))
            with mock.patch.object(socket, "getaddrinfo", return_value=[(2, 1, 6, "", ("10.9.9.9", 443))]):
                self.assertIsNone(outside.offline_destination_refusal("https://jira.corp.internal/rest"))
        with mock.patch.dict(os.environ, {"EASM_OFFLINE": "0"}):
            self.assertIsNone(outside.offline_destination_refusal("https://8.8.8.8/hook"))

    def test_cdn_range_refresh_reads_the_same_offline_switch(self):
        from easm import cdnranges
        with mock.patch.dict(os.environ, {"EASM_OFFLINE": "on"}):
            self.assertTrue(cdnranges.offline())


# ------------------------------------------------------------------ API tests
def _seed_vulns():
    c = db.get_conn()
    now = db.iso()
    c.execute("INSERT INTO targets(id,label,kind,value,enabled) VALUES (1,'Core','cidr','10.0.0.0/29',1)")
    c.execute("INSERT INTO hosts(ip,ip_num,target_id,up,first_seen,last_seen) VALUES ('10.0.0.1',167772161,1,1,?,?)", (now, now))
    c.execute("INSERT INTO ports(ip,port,proto,service,state,source,risk,first_seen,last_seen) VALUES ('10.0.0.1',443,'tcp','https','open','nmap',10,?,?)", (now, now))
    for i, st in enumerate(("open", "open", "in-progress", "accepted", "accepted", "accepted", "fixed"), 1):
        c.execute("INSERT INTO vulns(ip,port,vuln_id,name,severity,status,source,confidence,first_seen,last_seen) "
                  "VALUES ('10.0.0.1',443,?,?,'high',?,'nuclei','confirmed',?,?)", (f"chk-{i}", f"Check {i}", st, now, now))
    c.commit()


class ApiBase(unittest.TestCase):
    role = "admin"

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
        auth.create_user("u1", PW, self.role, must_change=False)
        _seed_vulns()
        self.c = self.TestClient(self.server.app)
        r = self.c.post("/api/easm/auth/login", json={"username": "u1", "password": PW})
        self.assertEqual(r.status_code, 200, r.text)
        self.csrf = r.json().get("csrf") or ""
        self.c.headers.update({"X-CSRF-Token": self.csrf})

    def tearDown(self):
        self._env.stop()

    def get(self, path):
        r = self.c.get("/api/easm" + path)
        self.assertEqual(r.status_code, 200, r.text)
        return r.json()


class StatusFilterTests(ApiBase):
    def test_each_status_filter_returns_only_its_status(self):
        """status=in-progress also listed every risk-accepted finding (106 on the demo database)."""
        for path in ("/vulns?evidence=all&status=", "/explore/findings?evidence=all&status="):
            for st, n in (("open", 2), ("in-progress", 1), ("accepted", 3), ("fixed", 1)):
                d = self.get(path + st)
                self.assertEqual(d["total"], n, (path, st))
                self.assertEqual({r["status"] for r in d["rows"]}, {st}, (path, st))

    def test_default_status_is_vulnviews_open(self):
        """No status given = open + in progress, the number every dashboard tile shows."""
        modes = self.get("/findings/modes?evidence=all")
        for path in ("/vulns?evidence=all", "/explore/findings?evidence=all"):
            self.assertEqual(self.get(path)["total"], 3, path)
            self.assertEqual(self.get(path)["total"], modes["all"], path)
        self.assertEqual(self.get("/explore/findings?evidence=all&status=open|in-progress")["total"], 3)

    def test_status_column_filter_names_the_real_status(self):
        """The Status column filter offered risk-accepted findings as "in-progress" (and filtering on it then
        returned accepted rows)."""
        d = self.get("/explore/findings?evidence=all&status=all&values=status")
        got = {e["value"]: e["n"] for e in d["values"]}
        self.assertEqual(got.get("accepted"), 3)
        self.assertEqual(got.get("in-progress"), 1)
        d = self.get("/explore/findings?evidence=all&status=all&cf_status=in-progress")
        self.assertEqual({r["status"] for r in d["rows"]}, {"in-progress"})

if __name__ == "__main__":
    unittest.main()


class ViewerWriteWalkTests(ApiBase):
    role = "viewer"

    def test_every_write_route_refuses_a_viewer(self):
        """Walk every POST / PUT / PATCH / DELETE route the app serves as a signed-in viewer (valid CSRF): each must
        answer 403, except signing out / changing their own password, the public sign-in, and the scanner nodes' own
        token-authenticated routes."""
        from fastapi.routing import APIRoute
        from easm import auth as A
        import re
        skip = {"/api/easm/auth/logout", "/api/easm/auth/password", "/api/easm/auth/login"}
        checked, bad = 0, []

        def flat(routes, prefix=""):
            for r in routes:
                sub = getattr(r, "original_router", None)
                if sub is not None:   # newer FastAPI keeps an included router whole
                    ctx = getattr(r, "include_context", None)
                    yield from flat(sub.routes, prefix + (getattr(ctx, "prefix", "") or ""))
                elif isinstance(r, APIRoute):
                    yield prefix, r

        for prefix, r in flat(self.server.app.routes):
            full = prefix + r.path
            if not full.startswith("/api/"):
                continue
            path = re.sub(r"\{[^}:]+(:[^}]+)?\}", "1", full)
            for m in sorted(r.methods - {"GET", "HEAD", "OPTIONS"}):
                if path in skip or (m == "POST" and A._NODE_AGENT_RX.match(path)):
                    continue
                if path.startswith("/api/easm/pentest") and "vector" in A.hidden_modules():
                    continue
                resp = self.c.request(m, path, json={})
                checked += 1
                if resp.status_code != 403:
                    bad.append(f"{m} {full} -> {resp.status_code}")
        self.assertGreater(checked, 50)
        self.assertEqual(bad, [])
        # nothing a viewer sent changed a finding
        self.assertEqual(db.one("SELECT COUNT(*) n FROM vulns WHERE status='open'")["n"], 2)


class InputValidationTests(ApiBase):
    def test_out_of_range_numbers_are_400_not_500(self):
        """Ids and day counts past SQLite / datetime limits raised OverflowError: a 500 on ~20 endpoints."""
        big = "99999999999999999999"
        for path in (f"/targets/{big}", f"/targets/{big}/assets", f"/scan/{big}/targets",
                     f"/workflow/findings/{big}/history", f"/vulns?first_days={big}", f"/explore/findings?last_days={big}",
                     f"/workflow/findings?since_days={big}", f"/ports?target={big}&port={big}"):
            r = self.c.get("/api/easm" + path)
            self.assertLess(r.status_code, 500, path)

    def test_non_numeric_port_filter_is_400(self):
        self.assertEqual(self.c.get("/api/easm/vulns?port=abc").status_code, 400)

    def test_host_tags_reject_a_non_list(self):
        r = self.c.put("/api/easm/host/10.0.0.1/tags", json={"tags": 5})
        self.assertEqual(r.status_code, 400)
        r = self.c.put("/api/easm/host/10.0.0.1/tags", json={"tags": ["a", "b", "a"]})
        self.assertEqual(r.json()["tags"], "a,b")


class OfflineSyncTests(unittest.TestCase):
    def setUp(self):
        _fresh_db()

    def test_sync_to_a_public_console_is_refused_offline_but_internal_is_allowed(self):
        from easm import sync
        cfg = {"url": "https://8.8.8.8", "node_id": "1", "token": "t", "insecure": False}
        with mock.patch.dict(os.environ, OFFLINE), mock.patch("urllib.request.urlopen", side_effect=_no_net):
            with self.assertRaises(ConnectionError):
                sync._post("/api/easm/nodes/1/push", {}, cfg=cfg)
        sent = []
        with mock.patch.dict(os.environ, OFFLINE), \
                mock.patch("easm.agent._post", side_effect=lambda *a, **k: sent.append(a[0]) or {"ok": True}):
            sync._post("/api/easm/nodes/1/push", {}, cfg={**cfg, "url": "https://10.20.30.40"})
        self.assertEqual(sent, ["https://10.20.30.40"])

    def test_asn_lookup_is_refused_offline(self):
        from fastapi.testclient import TestClient
        from easm import server
        auth.reset_rate_limits()
        with mock.patch.dict(os.environ, {**OFFLINE, "EASM_API_TOKEN": "", "EASM_COOKIE_SECURE": "auto"}), \
                mock.patch("requests.Session.request", side_effect=_no_net):
            auth.create_user("adm", PW, "admin", must_change=False)
            c = TestClient(server.app)
            r = c.post("/api/easm/auth/login", json={"username": "adm", "password": PW})
            c.headers["X-CSRF-Token"] = r.json()["csrf"]
            r = c.post("/api/easm/asn/resolve", json={"asn": "AS64500"})
            self.assertEqual(r.status_code, 503)
            self.assertIn("EASM_OFFLINE", r.json()["detail"])

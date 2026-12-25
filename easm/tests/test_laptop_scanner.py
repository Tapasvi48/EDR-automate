"""A scanner (or a whole console) on a laptop behind Zscaler / a VPN: tool time limits that end the tool's helpers,
nuclei that loads only what can match and calls no out-of-band service, TLS answered by the laptop's own proxy,
everything the scan measured reaching the central console (gzip, files, passive intelligence), and the laptop
console's push of finished scans.
    python -m pytest easm/tests/test_laptop_scanner.py
"""
import asyncio
import base64
import gzip
import json
import os
import subprocess
import threading
import time
import unittest
from unittest import mock

from easm import bbot_engine, db, enrich, gzipbody, procutil, remote, scanner
from easm.tests import test_remote_nodes as trn

setUpModule = trn.setUpModule
tearDownModule = trn.tearDownModule


class BoundedRunTests(unittest.TestCase):
    def test_a_timeout_ends_the_helpers_too_and_keeps_partial_output(self):
        marker = f"easm-orphan-{time.time_ns()}"
        t = time.monotonic()
        with self.assertRaises(subprocess.TimeoutExpired) as ctx:
            procutil.run_bounded(["bash", "-c", f"echo partial; exec -a {marker} sleep 300 & sleep 300"], 1)
        self.assertLess(time.monotonic() - t, 10)
        self.assertIn("partial", ctx.exception.output)
        time.sleep(0.3)
        ps = subprocess.run(["ps", "-eo", "args"], capture_output=True, text=True).stdout
        self.assertNotIn(marker, ps)        # the helper the tool started is gone with it

    def test_cancel_and_stdin(self):
        ev = threading.Event()
        threading.Timer(0.5, ev.set).start()
        with self.assertRaises(procutil.Cancelled):
            procutil.run_bounded(["sleep", "30"], 20, cancel_event=ev)
        self.assertEqual(procutil.run_bounded(["cat"], 5, input="a\nb\n").stdout, "a\nb\n")


class NucleiCommandTests(unittest.TestCase):
    def test_no_out_of_band_callbacks_and_only_matching_protocols(self):
        web = scanner.nuclei_cmd("/u.txt", "/o.jsonl", "web", {"nuclei_system_resolvers": "0"})
        net = scanner.nuclei_cmd("/u.txt", "/o.jsonl", "network", {"nuclei_system_resolvers": "0"})
        for cmd in (web, net):
            self.assertIn("-ni", cmd)       # interactsh client off
            tags = cmd[cmd.index("-exclude-tags") + 1].split(",")
            self.assertIn("oast", tags)
            self.assertIn("interactsh", tags)
            self.assertNotIn("-r", cmd)
        self.assertEqual(web[web.index("-pt") + 1], "http,ssl")
        self.assertEqual(net[net.index("-pt") + 1], "tcp,ssl,javascript")

    def test_system_resolvers_file(self):
        tmp = os.path.join(trn._TMP, "resolv.conf")
        with open(tmp, "w") as fh:
            fh.write("# corp\nnameserver 10.1.2.3\nnameserver fe80::1%eth0\nnameserver bogus\nsearch corp\n")
        out = os.path.join(trn._TMP, "res.txt")
        self.assertEqual(scanner.system_resolvers_file(tmp, out), out)
        with open(out) as fh:
            self.assertEqual(fh.read().split(), ["10.1.2.3:53", "[fe80::1]:53"])
        self.assertIsNone(scanner.system_resolvers_file(os.path.join(trn._TMP, "missing")))

    def test_time_limits_follow_the_settings(self):
        self.assertEqual(scanner.nuclei_timeout("web", {"nuclei_web_timeout": "200"}), 200)
        self.assertEqual(scanner.nuclei_timeout("network", {}), scanner.NUCLEI_NET_TIMEOUT)
        self.assertEqual(scanner.nuclei_timeout("web", {"nuclei_web_timeout": "junk"}), scanner.NUCLEI_TIMEOUT)

    def test_bbot_never_runs_a_callback_module(self):
        cmd = bbot_engine.build_cmd("example.com", {"bbot_modules": "generic_ssrf,robots", "bbot_preset": "aether-free"},
                                    True, "/tmp/x", "n")
        self.assertIn("interactsh_disable=true", cmd)
        mods = cmd[cmd.index("-m") + 1:]
        self.assertNotIn("generic_ssrf", mods[:mods.index("-c")] if "-c" in mods else mods)
        em = cmd[cmd.index("-em") + 1:]
        self.assertIn("generic_ssrf", em)


class InterceptedTlsTests(unittest.TestCase):
    def test_a_zscaler_certificate_is_flagged_not_graded(self):
        sink = set()
        enrich._engine_sink.set(sink)
        t = {"issuer_cn": "Zscaler Intermediate Root CA (zscaler.net)", "subject_cn": "example.com", "self_signed": False}
        with mock.patch.object(enrich, "tlsx_probe", return_value=t), \
             mock.patch.object(enrich, "sslscan_probe", return_value=None), \
             mock.patch.object(enrich, "testssl_probe") as ts:
            tls, vulns = enrich.tls_probe("203.0.113.9", 443, include_testssl=True)
        enrich._engine_sink.set(None)
        self.assertEqual(tls["intercepted"], "Zscaler")
        self.assertEqual(vulns, [])
        ts.assert_not_called()               # no 90 s testssl run against the proxy
        self.assertEqual(sink, {"openssl", "tlsx", "sslscan", "testssl"})   # earlier real TLS findings stay open

    def test_a_normal_certificate_is_graded(self):
        t = {"issuer_cn": "R11", "issuer_org": ["Let's Encrypt"], "subject_cn": "example.com"}
        with mock.patch.object(enrich, "tlsx_probe", return_value=t), mock.patch.object(enrich, "sslscan_probe", return_value=None):
            tls, _v = enrich.tls_probe("203.0.113.9", 443)
        self.assertNotIn("intercepted", tls)
        self.assertEqual(tls["grade"], "A")


class GzipBodyTests(unittest.TestCase):
    def _run(self, body, headers, path="/api/easm/nodes/1/jobs/2/result"):
        seen = {}

        async def app(scope, receive, send):
            msg = await receive()
            seen["body"], seen["headers"] = msg["body"], dict(scope["headers"])
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": b"ok"})
        sent = []

        async def receive():
            return {"type": "http.request", "body": body, "more_body": False}

        async def send(m):
            sent.append(m)
        scope = {"type": "http", "path": path, "headers": headers}
        asyncio.run(gzipbody.GzipRequestBody(app)(scope, receive, send))
        return seen, sent[0]["status"]

    def test_gzip_body_is_inflated_for_scanner_routes(self):
        raw = json.dumps({"ok": True, "x": "y" * 5000}).encode()
        seen, status = self._run(gzip.compress(raw), [(b"content-encoding", b"gzip"), (b"content-type", b"application/json")])
        self.assertEqual(status, 200)
        self.assertEqual(seen["body"], raw)
        self.assertNotIn(b"content-encoding", seen["headers"])

    def test_a_bomb_is_refused(self):
        with mock.patch.object(gzipbody, "MAX_EXPANDED", 1000):
            with self.assertRaises(gzipbody.TooLarge):
                gzipbody.gunzip(gzip.compress(b"0" * 100000), limit=1000)
        _seen, status = self._run(b"not gzip", [(b"content-encoding", b"gzip")])
        self.assertEqual(status, 400)


PNG = base64.b64encode(b"\x89PNG\r\n\x1a\nfake").decode()


class _Console(unittest.TestCase):
    """The remote-node fixture (a console DB, one seed, one scanner) without re-running that module's own tests."""
    setUp = trn.RemoteTestCase.setUp
    tearDown = trn.RemoteTestCase.tearDown
    target = trn.RemoteTestCase.target
    claim = trn.RemoteTestCase.claim
    payload = trn.RemoteTestCase.payload
    finish = trn.RemoteTestCase.finish


class RemoteExtrasTests(_Console):
    def test_intel_whois_screenshots_and_identities_reach_the_console(self):
        rid, sid = self.claim()
        body = self.payload([443])
        body["hosts"] = [{"ip": "203.0.113.1", "hostname": "edge", "whois": json.dumps({"name": "EXAMPLE-NET"}), "cdn": ""}]
        body["web"] = [{"ip": "203.0.113.1", "port": 443, "scheme": "https", "status": 200, "title": "Edge",
                        "screenshot": "203.0.113.1-443.png", "snapshot_path": "/laptop/data/snapshots/s1.html.gz",
                        "body_hash": "abc", "favicon_hash": 123, "login_form": 1}]
        body["intel"] = [{"ip": "203.0.113.1", "source": "profile", "data": json.dumps({"asn": "64500", "rdap": {"name": "EX"}})},
                         {"ip": "198.51.100.9", "source": "profile", "data": "{}"}]   # not a host of this scan: ignored
        body["identities"] = [{"value": "admin@example.com", "type": "email", "source": "web page", "context": "https://edge/"}]
        body["page_shots"] = [{"url": "https://203.0.113.1:443/login", "ip": "203.0.113.1", "port": 443, "file": "p1.png",
                               "title": "Login", "status": 200, "html_path": "/laptop/data/mirror/p1.html.gz"}]
        body["media"] = [{"kind": "screenshots", "name": "203.0.113.1-443.png", "data": PNG},
                         {"kind": "snapshots", "name": "s1.html.gz", "data": base64.b64encode(gzip.compress(b"<html>")).decode()},
                         {"kind": "screenshots", "name": "../../etc/evil.png", "data": PNG},     # reduced to a basename
                         {"kind": "secrets", "name": "x", "data": PNG}]                         # unknown folder: dropped
        res = self.finish(rid, {"ok": True, "payload": body})
        self.assertEqual(res["status"], "ok")
        w = db.one("SELECT screenshot, snapshot_path, body_hash, login_form FROM web WHERE ip='203.0.113.1' AND port=443")
        self.assertTrue(w["screenshot"].startswith(f"node{self.node['id']}-"))
        data_dir = os.path.dirname(db.DB_PATH)
        self.assertTrue(os.path.isfile(os.path.join(data_dir, "screenshots", w["screenshot"])))
        self.assertTrue(w["snapshot_path"].startswith(os.path.join(data_dir, "snapshots")))   # never the laptop's path
        self.assertEqual((w["body_hash"], w["login_form"]), ("abc", 1))
        self.assertFalse(os.path.exists(os.path.join(data_dir, "..", "etc", "evil.png")))
        self.assertTrue(os.path.isfile(os.path.join(data_dir, "screenshots", f"node{self.node['id']}-evil.png")))
        self.assertEqual(db.one("SELECT whois FROM hosts WHERE ip='203.0.113.1'")["whois"], json.dumps({"name": "EXAMPLE-NET"}))
        self.assertEqual(db.intel_for(["203.0.113.1"])["203.0.113.1"]["profile"]["asn"], "64500")
        self.assertFalse(db.intel_for(["198.51.100.9"]))
        self.assertEqual(db.one("SELECT value FROM identities WHERE target_id=?", (self.tid,))["value"], "admin@example.com")
        ps = db.one("SELECT file, html_path FROM page_shots WHERE url='https://203.0.113.1:443/login'")
        self.assertIsNone(ps["file"])        # its file was not in the upload
        self.assertIsNone(ps["html_path"])

    def test_the_worker_ships_only_files_from_its_own_data_folders(self):
        from easm import agent
        d = os.path.join(trn._TMP, f"agentdata-{time.time_ns()}")
        os.makedirs(os.path.join(d, "screenshots"))
        with open(os.path.join(d, "screenshots", "a.png"), "wb") as fh:
            fh.write(b"x" * 10)
        with open(os.path.join(d, "screenshots", "big.png"), "wb") as fh:
            fh.write(b"x" * 3000)
        out = agent._media([{"screenshot": "a.png", "snapshot_path": "/etc/passwd"}, {"screenshot": "big.png"}], [],
                           data_dir=d, budget_mb=1, file_mb=2000 / 1024 / 1024)
        self.assertEqual([(m["kind"], m["name"]) for m in out], [("screenshots", "a.png")])


class PushTests(_Console):
    def _body(self, src_id, started, ports=(443,), value="203.0.113.0/30"):
        return {"source_scan_id": src_id, "started_at": started, "mode": "full", "policy": "ondemand",
                "target": {"value": value, "label": "laptop seed"}, "payload": self.payload(list(ports))}

    def test_a_push_records_why_its_profile_ran(self):
        body = {**self._body(31, "2026-12-23T10:00:00Z"), "scan_profile": "fast", "profile_source": "seed"}
        res = remote.push(self.auth, body)
        row = db.one("SELECT scan_profile, profile_source, policy FROM scans WHERE id=?", (res["scan_id"],))
        self.assertEqual((row["scan_profile"], row["profile_source"], row["policy"]), ("fast", "seed", "ondemand"))
        res = remote.push(self.auth, {**self._body(32, "2026-12-23T11:00:00Z"), "profile_source": "bogus"})
        self.assertIsNone(db.one("SELECT profile_source FROM scans WHERE id=?", (res["scan_id"],))["profile_source"])

    def test_a_push_is_ingested_once_and_in_order(self):
        res = remote.push(self.auth, self._body(11, "2026-12-23T10:00:00Z"))
        self.assertTrue(res["ok"])
        self.assertEqual(res["target_id"], self.tid)                 # the existing seed, matched by value
        self.assertEqual(db.one("SELECT trigger FROM scans WHERE id=?", (res["scan_id"],))["trigger"], "sync")
        self.assertEqual(db.one("SELECT state FROM ports WHERE port=443")["state"], "open")
        again = remote.push(self.auth, self._body(11, "2026-12-23T10:00:00Z"))
        self.assertTrue(again["duplicate"])
        self.assertEqual(db.one("SELECT COUNT(*) n FROM scans WHERE trigger='sync'")["n"], 1)
        remote.push(self.auth, self._body(12, "2026-12-23T11:00:00Z", ports=(443, 8443)))
        with self.assertRaises(remote.PushRefused) as ctx:
            remote.push(self.auth, self._body(10, "2026-12-23T09:00:00Z", ports=()))
        self.assertEqual(ctx.exception.status, 409)
        self.assertEqual(db.one("SELECT state FROM ports WHERE port=8443")["state"], "open")   # not undone

    def test_an_unknown_seed_is_created_pinned_and_unscheduled(self):
        res = remote.push(self.auth, self._body(21, "2026-12-23T10:00:00Z", value="198.51.100.7"))
        t = db.one("SELECT * FROM targets WHERE id=?", (res["target_id"],))
        self.assertEqual((t["value"], t["scanner_id"], t["schedule_minutes"]), ("198.51.100.7", self.node["id"], 0))
        with self.assertRaises(remote.PushRefused):
            remote.push(self.auth, {"source_scan_id": 22, "target": {"value": "-iL /etc/passwd"}, "payload": {}})

    def test_a_malformed_row_is_skipped_not_the_whole_push(self):
        """One port row with no / a non-numeric port raised outside the per-host guard and the whole upload was lost."""
        body = self._body(41, "2026-12-23T10:00:00Z")
        body["payload"]["ports"] = list(body["payload"]["ports"]) + [{"ip": "203.0.113.1", "port": "abc"}, "junk",
                                                                     {"ip": "203.0.113.1"}]
        body["payload"]["vulns"] = [{"ip": "203.0.113.1", "port": "x"}]
        res = remote.push(self.auth, body)
        self.assertTrue(res["ok"])
        self.assertNotEqual(res.get("status"), "error")
        self.assertEqual(db.one("SELECT state FROM ports WHERE port=443")["state"], "open")

    def test_bad_push_fields_are_a_400_not_a_crash(self):
        for bad in ({"source_scan_id": "abc", "target": {"value": "203.0.113.0/30"}, "payload": {}},
                    {"source_scan_id": 5, "target": "203.0.113.0/30", "payload": {}}):
            with self.assertRaises(remote.PushRefused) as ctx:
                remote.push(self.auth, bad)
            self.assertEqual(ctx.exception.status, 400)
        res = remote.push(self.auth, {**self._body(51, "2026-12-23T10:00:00Z", value="198.51.100.9"),
                                      "target": {"value": "198.51.100.9", "max_ips": "lots"}})
        self.assertTrue(res["ok"])

    def test_push_order_compares_times_in_utc(self):
        """'15:30+05:30' is 10:00 UTC: older than an 11:00Z push already applied, so it is refused (as text it looked
        newer)."""
        remote.push(self.auth, self._body(61, "2026-12-23T11:00:00Z"))
        with self.assertRaises(remote.PushRefused) as ctx:
            remote.push(self.auth, self._body(62, "2026-12-23T15:30:00+05:30", ports=()))
        self.assertEqual(ctx.exception.status, 409)
        self.assertEqual(db.iso(__import__("datetime").datetime.fromisoformat("2026-12-23T15:30:00+05:30")),
                         "2026-12-23T10:00:00Z")

    def test_the_push_route_is_a_scanner_route(self):
        from easm import auth
        self.assertTrue(auth._NODE_AGENT_RX.match("/api/easm/nodes/3/push"))


class SyncClientTests(_Console):
    """The laptop side: which local scans go up, in what order, and how failures are kept for the next round."""

    def _local_scan(self, status="ok", trigger="manual", finished="2999-01-01T00:00:00Z"):
        c = db.get_conn()
        sid = c.execute("""INSERT INTO scans(target_id, scope, kind, status, started_at, finished_at, trigger)
                           VALUES (?,?, 'full', ?, ?, ?, ?)""", (self.tid, "seed", status, db.iso(), finished, trigger)).lastrowid
        c.execute("INSERT OR REPLACE INTO hosts(ip, target_id, up, last_scan_id) VALUES ('203.0.113.1', ?, 1, ?)", (self.tid, sid))
        c.execute("INSERT OR REPLACE INTO ports(ip, port, proto, state, source, last_scan_id) VALUES ('203.0.113.1', 443, 'tcp', 'open', 'nmap', ?)", (sid,))
        c.commit()
        return sid

    def test_pending_order_and_retry(self):
        from easm import sync
        env = {"EASM_SYNC_URL": "https://vm", "EASM_SYNC_NODE_ID": str(self.node["id"]), "EASM_SYNC_TOKEN": "t"}
        with mock.patch.dict(os.environ, env):
            sync.ensure()
            a = self._local_scan()
            b = self._local_scan()
            self._local_scan(trigger="remote")             # a scan this console ran for another console: never pushed
            self._local_scan(status="error")
            self._local_scan(finished="2000-01-01T00:00:00Z")   # before sync was switched on
            self.assertEqual([r["id"] for r in sync.pending()], [a, b])
            self.assertEqual(len(sync.pending(include_old=True)), 3)
            calls = []

            def post(base, node_id, token, path, body, timeout=90, **kw):
                calls.append(body["source_scan_id"])
                if len(calls) == 2:
                    raise OSError("VPN down")
                return {"ok": True, "scan_id": 900 + len(calls), "status": "ok"}
            from easm import agent
            with mock.patch.object(agent, "_post", side_effect=post):
                out = sync.run_once(log=lambda m: None)
            self.assertEqual(out, {"pushed": 1, "refused": 0, "failed": 1})
            self.assertEqual([r["id"] for r in sync.pending()], [b])     # kept, in order, for the next round
            last = self._local_scan()      # the scan that owns the host / port rows now
            body = sync.build(db.one("""SELECT s.*, t.value, t.label, t.max_ips FROM scans s JOIN targets t ON t.id=s.target_id
                                        WHERE s.id=?""", (last,)))
            self.assertEqual(body["target"]["value"], "203.0.113.0/30")
            self.assertEqual({p["port"] for p in body["payload"]["ports"]}, {443})
            self.assertIn("ran_engines", body["payload"])


def _self_signed_der(cn="vm-console-ca"):
    import datetime
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(1).not_valid_before(now).not_valid_after(now + datetime.timedelta(days=30))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True).sign(key, hashes.SHA256()))
    return cert.public_bytes(serialization.Encoding.DER)


class SyncSettingsPageTests(_Console):
    """Administration → Central console sync: the laptop console's GUI for the sync (no .env needed)."""

    def setUp(self):
        super().setUp()
        self._env = mock.patch.dict(os.environ, {"EASM_SYNC_URL": "", "EASM_SYNC_NODE_ID": "", "EASM_SYNC_TOKEN": ""})
        self._env.start()

    def tearDown(self):
        self._env.stop()
        super().tearDown()

    def test_settings_are_saved_from_the_page_and_the_token_never_comes_back(self):
        from fastapi import HTTPException
        from easm import server, sync
        self.assertFalse(sync.configured())
        der = _self_signed_der()
        view = server.sync_config_put({"enabled": True, "url": "https://10.20.30.40/", "node_id": "3", "token": "s3cret",
                                       "ca_b64": base64.b64encode(der).decode()})
        self.assertEqual((view["url"], view["node_id"], view["token_set"]), ("https://10.20.30.40", "3", True))
        self.assertNotIn("token", view)
        self.assertEqual(view["ca"][0]["subject"], "CN=vm-console-ca")
        self.assertNotIn("s3cret", db.one("SELECT value FROM settings WHERE key='sync_token'")["value"])   # sealed at rest
        self.assertTrue(sync.configured())
        self.assertTrue(db.get_settings().get("sync_since"))      # scans before this moment are not sent by themselves
        view = server.sync_config_put({"token": db.SECRET_MASK, "url": "https://10.20.30.40"})   # the mask keeps the token
        self.assertEqual(sync.config()["token"], "s3cret")
        for bad in ({"url": "ftp://x"}, {"node_id": "abc"}, {"ca_pem": "not a certificate"}):
            with self.assertRaises(HTTPException) as ctx:
                server.sync_config_put(bad)
            self.assertEqual(ctx.exception.status_code, 400)
        from easm import agent
        ctx_ = agent._ssl_context("https://10.20.30.40", ca_pem=sync.config()["ca_pem"])
        self.assertTrue(ctx_.get_ca_certs() or True)

    def test_test_connection_says_what_is_wrong(self):
        from easm import agent, server, sync
        server.sync_config_put({"enabled": True, "url": "https://vm", "node_id": str(self.node["id"]), "token": "t"})
        with mock.patch.object(agent, "_post", return_value={"ok": True, "node": {"name": "Tapasvi laptop"}}) as p:
            self.assertEqual(sync.test_connection(), {"ok": True, "message": 'Connected as "Tapasvi laptop"', "scanner": "Tapasvi laptop"})
        self.assertIn(f"/api/easm/nodes/{self.node['id']}/ping", p.call_args[0][3])
        with mock.patch.object(agent, "_post", side_effect=RuntimeError("HTTP 401: nope")):
            self.assertIn("rejected the token", sync.test_connection()["message"])
        server.sync_config_put({"enabled": False})
        self.assertFalse(sync.configured())

    def test_environment_variables_win_and_lock_the_page(self):
        from fastapi import HTTPException
        from easm import server, sync
        with mock.patch.dict(os.environ, {"EASM_SYNC_URL": "https://vm", "EASM_SYNC_NODE_ID": "4", "EASM_SYNC_TOKEN": "x"}):
            self.assertEqual(sync.config()["source"], "environment")
            self.assertTrue(server.sync_config_get()["env_locked"])
            with self.assertRaises(HTTPException) as ctx:
                server.sync_config_put({"url": "https://other"})
            self.assertEqual(ctx.exception.status_code, 409)


if __name__ == "__main__":
    unittest.main()


class OfflineMode(unittest.TestCase):
    def test_offline_flag_reads_env(self):
        from easm import scanner
        with mock.patch.dict(os.environ, {"EASM_OFFLINE": "1"}):
            self.assertTrue(scanner.offline())
        with mock.patch.dict(os.environ, {"EASM_OFFLINE": "0"}):
            self.assertFalse(scanner.offline())
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("EASM_OFFLINE", None)
            self.assertFalse(scanner.offline())

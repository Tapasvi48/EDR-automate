"""Outside lookups fail fast on a network that blocks them, and one failure backs that service off for every caller."""
import socket
import threading
import time
import unittest
from unittest import mock

import requests

from easm import intel, outside, sources


class _Blackhole:
    """A local TCP listener that accepts and never answers: a firewall / proxy that drops the request."""

    def __init__(self):
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(64)
        self.port = self.sock.getsockname()[1]
        self.conns = []
        self.accepted = 0
        threading.Thread(target=self._loop, daemon=True).start()

    def _loop(self):
        while True:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            self.accepted += 1
            self.conns.append(c)

    def close(self):
        for c in self.conns:
            c.close()
        self.sock.close()


class _Refuser:
    """A local proxy that answers every CONNECT with 403 at once (a proxy deny list)."""

    def __init__(self):
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(64)
        self.port = self.sock.getsockname()[1]
        self.seen = 0
        threading.Thread(target=self._loop, daemon=True).start()

    def _loop(self):
        while True:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            self.seen += 1
            try:
                c.recv(4096)
                c.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            finally:
                c.close()

    def close(self):
        self.sock.close()


class OutsideBackoffTests(unittest.TestCase):
    def setUp(self):
        outside.reset()
        self._cfg = dict(outside._CFG)
        outside._CFG.update(at=time.monotonic() + 3600, connect=0.5, backoff=300.0)

    def tearDown(self):
        outside.reset()
        outside._CFG.clear()
        outside._CFG.update(self._cfg)

    def test_a_proxy_that_never_answers_costs_one_connect_limit_then_nothing(self):
        bh = _Blackhole()
        try:
            s = outside.Session()
            proxies = {"https": f"http://127.0.0.1:{bh.port}"}
            t = time.monotonic()
            with self.assertRaises(requests.exceptions.RequestException):
                s.get("https://rdap.example.test/ip/192.0.2.1", timeout=20, proxies=proxies)
            first = time.monotonic() - t
            self.assertLess(first, 3.0)   # the connect limit (0.5 s), not the caller's 20 s
            t = time.monotonic()
            with self.assertRaises(outside.Blocked) as cm:
                s.get("https://rdap.example.test/ip/192.0.2.2", timeout=20, proxies=proxies)
            self.assertLess(time.monotonic() - t, 0.2)
            self.assertIn("rdap.example.test", str(cm.exception))
            self.assertEqual(bh.accepted, 1)   # the second lookup never touched the network
        finally:
            bh.close()

    def test_a_refusing_proxy_backs_the_service_off_and_sources_get_does_not_retry(self):
        rf = _Refuser()
        try:
            with mock.patch.dict("os.environ", {"HTTPS_PROXY": f"http://127.0.0.1:{rf.port}",
                                                "https_proxy": f"http://127.0.0.1:{rf.port}", "NO_PROXY": "",
                                                "no_proxy": ""}):
                sources._tls.s = None
                data, err = sources._get("https://api.example.test/one", timeout=10, retries=3)
                self.assertIsNone(data)
                self.assertTrue(err)
                self.assertEqual(rf.seen, 1)   # one attempt, no retry after a refused connection
                t = time.monotonic()
                data, err = sources._get("https://api.example.test/two", timeout=10, retries=3)
                self.assertIsNone(data)
                self.assertLess(time.monotonic() - t, 0.2)
                self.assertEqual(rf.seen, 1)
                # another service is not affected
                sources._get("https://other.example.test/x", timeout=10, retries=1)
                self.assertEqual(rf.seen, 2)
        finally:
            sources._tls.s = None
            rf.close()

    def test_an_answer_opens_the_service_again_and_backoff_doubles(self):
        outside.trip("a.example.test", "timed out")
        self.assertTrue(outside.blocked("a.example.test"))
        first = outside._STATE["a.example.test"]["until"] - time.monotonic()
        outside.trip("a.example.test", "timed out")
        second = outside._STATE["a.example.test"]["until"] - time.monotonic()
        self.assertGreater(second, first * 1.8)
        outside.ok("a.example.test")
        self.assertIsNone(outside.blocked("a.example.test"))

    def test_http_statuses_do_not_back_off(self):
        resp = requests.Response()
        resp.status_code = 503
        with mock.patch.object(requests.Session, "request", return_value=resp):
            r = outside.Session().get("https://busy.example.test/", timeout=5)
        self.assertEqual(r.status_code, 503)
        self.assertIsNone(outside.blocked("busy.example.test"))

    def test_connect_limit_caps_the_callers_timeout(self):
        self.assertEqual(outside.timeouts(30), (0.5, 30))
        self.assertEqual(outside.timeouts((10, 40)), (0.5, 40))
        self.assertEqual(outside.timeouts(0.2), (0.2, 0.2))
        self.assertEqual(outside.timeouts(None), (0.5, 20))

    def test_intel_get_does_not_retry_a_failed_connection(self):
        sess = mock.Mock()
        sess.get.side_effect = requests.exceptions.ConnectionError("refused")
        with mock.patch.object(intel, "_session", return_value=sess), mock.patch.object(intel.time, "sleep") as slp:
            data, err = intel._get("https://rdap.example.test/ip/192.0.2.1", retries=2)
        self.assertIsNone(data)
        self.assertEqual(sess.get.call_count, 1)
        slp.assert_not_called()


if __name__ == "__main__":
    unittest.main()

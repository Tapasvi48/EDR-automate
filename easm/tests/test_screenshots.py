"""Landing-page screenshots (owner, Dec 24: "the screenshot is not saved, check why"): the picture lands where the
console serves it from and on the web row; Chromium connects to the scanned address even when the URL carries a
reverse-DNS name; a run that leaves no picture keeps the previous one and says why in the scan notes."""
import os
import stat
import sys
import tempfile
import unittest
from unittest import mock

from easm import browsershot, db, enrich, scanner
from easm.tests import test_scan_pipeline as _tsp

setUpModule, tearDownModule = _tsp.setUpModule, _tsp.tearDownModule

_PNG = ("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==")


def _fake_chrome(folder, ok=True):
    """A stand-in for Chromium: logs its arguments; writes a PNG where --screenshot= says (ok) or fails like a
    browser that cannot start (not ok)."""
    path = os.path.join(folder, "chromium")
    log = os.path.join(folder, "argv.log")
    with open(path, "w") as fh:
        fh.write(f"""#!{sys.executable}
import base64, sys
open({log!r}, "a").write("\\x1f".join(sys.argv[1:]) + "\\n")
if {ok!r}:
    for a in sys.argv[1:]:
        if a.startswith("--screenshot="):
            open(a.split("=", 1)[1], "wb").write(base64.b64decode({_PNG!r}))
else:
    sys.stderr.write("[0101/000000.000:ERROR:bus.cc(407)] Failed to connect to the bus\\n")
    sys.stderr.write("[0101/000000.000:FATAL:zygote_host_impl_linux.cc(127)] No usable sandbox! cannot start\\n")
    sys.exit(1)
""")
    os.chmod(path, os.stat(path).st_mode | stat.S_IEXEC)
    return path, log


class ScreenshotTests(_tsp.DBTestCase):
    IP = "198.51.100.30"

    def setUp(self):
        super().setUp()
        self.tmp = tempfile.mkdtemp(prefix="easm-shot-")
        self.shots = enrich._shots_dir()

    def args(self, log):
        with open(log) as fh:
            return [ln.rstrip("\n").split("\x1f") for ln in fh if ln.strip()]

    def test_picture_saved_where_the_console_serves_it(self):
        exe, log = _fake_chrome(self.tmp)
        with mock.patch.object(browsershot, "chrome_exe", return_value=exe):
            why = {}
            got = enrich.screenshot_probe(self.IP, [(443, "https")], hostname="www.example.com", why=why)
        self.assertEqual(got, {443: f"{self.IP}_443.png"})
        self.assertEqual(why, {})
        self.assertEqual(os.path.dirname(os.path.join(self.shots, got[443])), os.path.join(os.path.dirname(db.DB_PATH), "screenshots"))
        self.assertGreater(os.path.getsize(os.path.join(self.shots, got[443])), 0)
        self.assertFalse([f for f in os.listdir(self.shots) if ".part" in f])
        argv = self.args(log)[0]
        self.assertEqual(argv[-1], "https://www.example.com:443/")
        # the name is resolved to the scanned address by Chromium itself, never through DNS
        rules = next(a for a in argv if a.startswith("--host-resolver-rules="))
        self.assertIn(f"MAP www.example.com {self.IP}", rules)
        self.assertIn("MAP * ~NOTFOUND", rules)
        # and the web row keeps it
        rec = {"ports": [{"port": 443, "proto": "tcp", "service": "https", "source": "nmap"}], "vulns": [],
               "web": [{"port": 443, "scheme": "https", "status": 200, "title": "t", "screenshot": got[443], "source": "curl"}]}
        scanner._apply_host(1, self.IP, rec, self.s, True, target_id=1)
        self.assertEqual(db.one("SELECT screenshot FROM web WHERE ip=?", (self.IP,))["screenshot"], f"{self.IP}_443.png")

    def test_failed_run_keeps_the_old_picture_and_says_why(self):
        old = os.path.join(self.shots, f"{self.IP}_80.png")
        with open(old, "wb") as fh:
            fh.write(b"old picture")
        exe, _log = _fake_chrome(self.tmp, ok=False)
        with mock.patch.object(browsershot, "chrome_exe", return_value=exe):
            why = {}
            got = enrich.screenshot_probe(self.IP, [(80, "http")], why=why)
        self.assertEqual(got, {})
        with open(old, "rb") as fh:
            self.assertEqual(fh.read(), b"old picture")
        reason = why[f"http://{self.IP}:80/"]
        self.assertIn("exited 1", reason)
        self.assertIn("No usable sandbox", reason)
        self.assertFalse([f for f in os.listdir(self.shots) if ".part" in f])
        self.assertIn("no screenshot of 1 web page(s)", scanner.screenshot_note(why))

    def test_missing_chromium_is_a_scan_note(self):
        with mock.patch.object(browsershot, "chrome_exe", return_value=None):
            why = {}
            self.assertEqual(enrich.screenshot_probe(self.IP, [(80, "http"), (443, "https")], why=why), {})
        self.assertEqual(scanner.screenshot_note(why), "no screenshots: Chromium is not installed in this image (2 web page(s))")

    def test_ip_url_keeps_the_dead_proxy_and_bypass(self):
        flags = browsershot._host_flags(f"http://{self.IP}:8080/", False, pin_ip=self.IP)
        self.assertIn("--proxy-server=http://127.0.0.1:9", flags)
        self.assertIn(f"--proxy-bypass-list={self.IP}", flags)
        self.assertIn("--host-resolver-rules=MAP * ~NOTFOUND", flags)
        self.assertEqual(browsershot._host_flags("http://www.example.com/", True, pin_ip=self.IP),
                         [f"--host-resolver-rules=MAP www.example.com {self.IP}"])

    def test_remote_scanner_ships_the_picture(self):
        from easm import agent, remote
        with open(os.path.join(self.shots, f"{self.IP}_443.png"), "wb") as fh:
            fh.write(b"\x89PNG data")
        media = agent._media([{"screenshot": f"{self.IP}_443.png"}], [])
        self.assertEqual([(m["kind"], m["name"]) for m in media], [("screenshots", f"{self.IP}_443.png")])
        files = remote.store_media(media, "node7")
        w = remote._web({"port": 443, "screenshot": f"{self.IP}_443.png"}, files)
        self.assertEqual(w["screenshot"], f"node7-{self.IP}_443.png")
        self.assertTrue(os.path.isfile(os.path.join(self.shots, w["screenshot"])))


if __name__ == "__main__":
    unittest.main()

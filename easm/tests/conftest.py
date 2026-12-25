"""Test-suite network guard: no test reaches the internet.

The scan pipeline and the host drawer ask outside services (RDAP, RIPEstat, Shodan InternetDB, CVE feeds, OSINT
sources) about the addresses they meet. Tests run scans and API calls against made-up inventories, so without this
guard the suite sent real lookups through whatever proxy the machine has (seen as blocked rdap.arin.net / stat.ripe.net
/ internetdb.shodan.io connections). Every HTTP request through `requests` or `urllib` to anything but this machine
(loopback) or a reserved test name (*.test, *.invalid, *.example, *.localhost) now fails at once with a connection
error, the same thing a blocked network gives, so the code under test takes its no-network path. A test that needs an
answer mocks the session or the function, as before; a test's own mock.patch of these layers wins over this guard.
"""
import ipaddress
import urllib.request
from urllib.parse import urlsplit

import requests
import requests.adapters

_RESERVED_TLDS = (".test", ".invalid", ".example", ".localhost")
ATTEMPTS = []   # (url) of every outside request the guard stopped, for tests that assert on it


def local_url(url):
    host = (urlsplit(str(url)).hostname or "").lower().rstrip(".")
    if host in ("localhost", "testserver") or host.endswith(_RESERVED_TLDS):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


class OutsideNetworkBlocked(requests.exceptions.ConnectionError):
    pass


_orig_send = requests.adapters.HTTPAdapter.send
_orig_do_open = urllib.request.AbstractHTTPHandler.do_open


def _guarded_send(self, request, *args, **kwargs):
    if not local_url(request.url):
        ATTEMPTS.append(request.url)
        raise OutsideNetworkBlocked(f"test suite: no outside network ({urlsplit(request.url).hostname})", request=request)
    return _orig_send(self, request, *args, **kwargs)


def _guarded_do_open(self, http_class, req, **kwargs):
    if not local_url(req.full_url):
        ATTEMPTS.append(req.full_url)
        raise urllib.error.URLError(f"test suite: no outside network ({req.host})")
    return _orig_do_open(self, http_class, req, **kwargs)


requests.adapters.HTTPAdapter.send = _guarded_send
urllib.request.AbstractHTTPHandler.do_open = _guarded_do_open

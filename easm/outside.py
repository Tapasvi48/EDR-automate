"""Fail fast on outside lookups a network blocks (RDAP, RIPEstat, InternetDB, CVEDB, CISA KEV, FIRST EPSS, NVD,
vulners, the CDN range lists, the OSINT and reputation sources).

On a network that blocks them, every lookup used to wait out its own timeout, and again for the next address, CVE or
CPE: one host's Standard scan measured 97 s with a proxy that refuses and 283 s with one that drops the connection
(RDAP + routing 127 s, CVE match 62 s, InternetDB 10 s), all of it on the host's own pipeline.

Now:
  * every outside session (`Session` below; sources._session and intel._session hand these out) connects with a short
    limit, `outside_connect_timeout` (5 s); the read limit stays the caller's own
  * the first connection-level failure for a service (proxy refused / 403, connection refused or reset, no DNS, a
    certificate the network re-signed, a connect or read timeout) closes that service for `outside_backoff_seconds`
    (300 s, doubling on every further failure up to 30 minutes), process-wide, so every other lookup to it in this scan
    (and in any scan running beside it) fails at once with the same reason instead of waiting again
  * an answer from the service (any HTTP status) opens it again

HTTP statuses (404, 429, 5xx) are the callers' business: they mean the service answered.
"""
import threading
import time
from urllib.parse import urlsplit

import requests

_LOCK = threading.Lock()
_STATE = {}                  # host -> {"until": monotonic, "fails": n, "why": str, "at": wall time}
_CFG = {"at": 0.0, "connect": 5.0, "backoff": 300.0}
MAX_BACKOFF = 1800.0


class Blocked(requests.exceptions.ConnectionError):
    """Raised without any network I/O while a service is backing off."""


def _cfg():
    if time.monotonic() - _CFG["at"] > 30:
        try:
            from . import db
            s = db.get_settings()
            _CFG["connect"] = max(0.5, float(s.get("outside_connect_timeout") or 5))
            _CFG["backoff"] = max(0.0, float(s.get("outside_backoff_seconds") or 300))
        except Exception:  # noqa: BLE001 - no database (import time, tests): keep the defaults
            pass
        _CFG["at"] = time.monotonic()
    return _CFG


def host_of(url):
    try:
        return (urlsplit(str(url)).hostname or "").lower()
    except ValueError:
        return ""


def is_network_failure(exc):
    """True for a failure that will repeat for the next request to the same service: the connection itself failed
    (refused, reset, proxy deny, DNS, TLS) or nothing answered in time."""
    return isinstance(exc, (requests.exceptions.ConnectionError, requests.exceptions.Timeout))


def blocked(host):
    """The reason a service is backing off, or None when it may be asked."""
    host = (host or "").lower()
    with _LOCK:
        st = _STATE.get(host)
        if not st or time.monotonic() >= st["until"]:
            return None
        left = int(st["until"] - time.monotonic()) + 1
        return f"{st['why']} ({host} failed {int(time.time() - st['at'])} s ago; next try in {left} s)"


def check(url):
    """Raise Blocked when the URL's service is backing off."""
    why = blocked(host_of(url))
    if why:
        raise Blocked(why)


def trip(host, why):
    """Close a service after a connection-level failure."""
    host = (host or "").lower()
    if not host:
        return
    base = _cfg()["backoff"]
    if base <= 0:
        return
    with _LOCK:
        st = _STATE.get(host) or {"fails": 0}
        fails = st["fails"] + 1
        _STATE[host] = {"fails": fails, "why": str(why or "request failed")[:200], "at": time.time(),
                        "until": time.monotonic() + min(MAX_BACKOFF, base * 2 ** (fails - 1))}


def ok(host):
    """The service answered: open it again."""
    host = (host or "").lower()
    with _LOCK:
        _STATE.pop(host, None)


def reset():
    with _LOCK:
        _STATE.clear()


def status():
    """{host: reason} for the services backing off now (Connectors page, scan notes)."""
    with _LOCK:
        hosts = list(_STATE)
    return {h: w for h in hosts if (w := blocked(h))}


def timeouts(timeout):
    """The (connect, read) pair for a caller's timeout: connect never longer than outside_connect_timeout."""
    conn = _cfg()["connect"]
    if isinstance(timeout, (tuple, list)) and len(timeout) == 2:
        c, r = timeout
        return (min(conn, c) if c else conn, r)
    if timeout is None:
        return (conn, 20)
    return (min(conn, float(timeout)), timeout)


def _reason(exc):
    try:
        from .sources import net_reason
        return net_reason(exc)
    except Exception:  # noqa: BLE001
        return str(exc)[:160]


class Session(requests.Session):
    """A requests session for outside lookups: short connect limit, per-service back-off."""

    def request(self, method, url, *args, **kwargs):
        check(url)
        kwargs["timeout"] = timeouts(kwargs.get("timeout"))
        host = host_of(url)
        try:
            resp = super().request(method, url, *args, **kwargs)
        except Blocked:
            raise
        except Exception as e:  # noqa: BLE001
            if is_network_failure(e):
                trip(host, _reason(e))
            raise
        ok(host)
        return resp

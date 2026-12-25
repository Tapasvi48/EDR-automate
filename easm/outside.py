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

Two hard stops, checked before any I/O (no back-off is recorded for them, nothing reaches the network):
  * EASM_OFFLINE=1 (an offline VM install): no outside lookup is made at all
  * a lookup ABOUT an address that is not globally routable (private, loopback, link-local, CGNAT 100.64.0.0/10,
    benchmarking 198.18.0.0/15, documentation, multicast, reserved): no registry or internet database has a record
    of it, so asking only leaks the inventory and waits on a timeout. `is_global_address` is the one test for that
    (intel.is_public uses it), and Session refuses a URL whose path or query names such an address.
"""
import ipaddress
import os
import threading
import time
from urllib.parse import parse_qsl, urlsplit

import requests

_LOCK = threading.Lock()
_STATE = {}                  # host -> {"until": monotonic, "fails": n, "why": str, "at": wall time}
_CFG = {"at": 0.0, "connect": 5.0, "backoff": 300.0}
MAX_BACKOFF = 1800.0


class Blocked(requests.exceptions.ConnectionError):
    """Raised without any network I/O while a service is backing off."""


class NotAllowed(Blocked):
    """Raised without any network I/O for a lookup that must never leave the box (offline install, or a question
    about an address that is not globally routable). Never trips the service's back-off."""


# not globally routable, on top of what ipaddress itself calls non-global: spelled out so the rule does not depend on
# the Python version's registry tables (older ones treated 198.18.0.0/15 and 100.64.0.0/10 inconsistently)
_NOT_GLOBAL = tuple(ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24",
    "192.0.2.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4",
    "240.0.0.0/4", "255.255.255.255/32", "::/128", "::1/128", "64:ff9b:1::/48", "100::/64", "2001:db8::/32",
    "fc00::/7", "fe80::/10", "ff00::/8"))


def offline():
    """EASM_OFFLINE=1: this console has no internet (offline VM install). No outside lookup is made."""
    return os.environ.get("EASM_OFFLINE", "0").strip().lower() in ("1", "true", "yes", "on")


def is_global_address(value):
    """True only for a globally routable IP address. False for anything that is not an address, and for private,
    loopback, link-local, CGNAT, benchmarking (198.18.0.0/15), documentation, multicast and reserved addresses."""
    try:
        a = ipaddress.ip_address(str(value).strip().strip("[]"))
    except ValueError:
        return False
    if a.version == 6 and a.ipv4_mapped:
        a = a.ipv4_mapped
    if any(a.version == n.version and a in n for n in _NOT_GLOBAL):
        return False
    return bool(a.is_global)


def _addresses_in(url, params=None):
    """IP literals the URL's path and query (and a params dict / list) name: the address a lookup is ABOUT."""
    out = []
    try:
        parts = urlsplit(str(url))
    except ValueError:
        return out
    vals = [seg for seg in parts.path.split("/") if seg]
    vals += [v for _, v in parse_qsl(parts.query, keep_blank_values=True)]
    if isinstance(params, dict):
        vals += [v for v in params.values() if isinstance(v, (str, int))]
    elif isinstance(params, (list, tuple)):
        vals += [p[1] for p in params if isinstance(p, (list, tuple)) and len(p) == 2]
    for v in vals:
        for piece in str(v).split(","):
            piece = piece.strip()
            try:
                ipaddress.ip_address(piece.strip("[]"))
            except ValueError:
                continue
            out.append(piece)
    return out


def refuse_reason(url, params=None):
    """Why this outside lookup must not be made (offline install, or it asks about a non-global address), or None."""
    if offline():
        return "offline install (EASM_OFFLINE=1): outside lookups are switched off"
    bad = [a for a in _addresses_in(url, params) if not is_global_address(a)]
    if bad:
        return f"{bad[0]} is not a public address: no registry or internet database has a record of it"
    return None


def offline_destination_refusal(url):
    """Why a call to an admin-configured endpoint (webhook, Teams, Splunk HEC, Jira, ServiceNow, SIEM) must not be
    made from an offline install, or None. On EASM_OFFLINE=1 only on-premises endpoints are allowed: a URL whose host
    is a private / internal address, or a name the local resolver maps to internal addresses only. A public address,
    or a name that does not resolve here, is refused before any connection is attempted (the lookup itself goes to the
    install's own resolver, never past it)."""
    if not offline():
        return None
    host = host_of(url)
    if not host:
        return "offline install (EASM_OFFLINE=1): the endpoint has no host"
    try:
        ipaddress.ip_address(host.strip("[]"))
        addrs = [host.strip("[]")]
    except ValueError:
        import socket
        try:
            addrs = sorted({i[4][0] for i in socket.getaddrinfo(host, None)})
        except (OSError, UnicodeError):
            addrs = []
        if not addrs:
            return f"offline install (EASM_OFFLINE=1): {host} does not resolve to an internal address"
    pub = [a for a in addrs if is_global_address(a)]
    if pub:
        return f"offline install (EASM_OFFLINE=1): {host} is a public address ({pub[0]}), outside calls are switched off"
    return None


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
        why = refuse_reason(url, kwargs.get("params"))
        if why:
            raise NotAllowed(why)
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

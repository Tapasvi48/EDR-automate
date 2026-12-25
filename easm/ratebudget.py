"""One packet-rate ceiling for every active scanner this process starts (Settings -> scan_rate_pps).

Before, each tool took its own rate: masscan --rate fast_rate (3,000), every nmap verify --min-rate rate_limit (1,000)
with up to 16-32 of them at once, and the UDP pass another --min-rate 1,000. On a home laptop behind a consumer router
that was well over 10,000 packets/s at peak, and every probe to a new port is a new entry in the router's (and Docker
Desktop's) NAT table: the router dropped every connection and the laptop hung (user report, Dec 24, a /26 seed).

Now every masscan / naabu / nmap run reserves its share of `scan_rate_pps` before it starts and gives it back when it
ends, and its command line is rewritten to that share (masscan --rate, naabu -rate, nmap --max-rate, with nmap's
--min-rate lowered to fit). The sum of the rates of everything running at once therefore never exceeds the setting.

* discovery sweeps (masscan, naabu, nmap without -sV / -sU) ask for the rate their command carries (fast_rate split
  across lanes, itself capped by scan_rate_pps) and start once at least a quarter of it is free;
* every other nmap (service / version verify, UDP, identification, ping sweep) asks for scan_rate_pps divided by
  the verify pool size, so a full verify pool fits the budget exactly.

Requests are served first come, first served, so a sweep waiting for a quarter of the budget is not starved by a
stream of short verifies.
"""
import os
import threading
from collections import deque

DEFAULT_PPS = 1000      # total packets/s for all scanners at once: safe for a laptop on a home / office router
MIN_PPS = 10            # the lowest total the setting accepts
MAX_PPS = 100000
_RATE_FLAGS = {"masscan": ("--rate", "--max-rate"), "naabu": ("-rate",), "nmap": ("--max-rate",)}


def total(s):
    """The configured ceiling (packets/s), clamped to MIN_PPS..MAX_PPS."""
    try:
        v = int(float(str((s or {}).get("scan_rate_pps") or DEFAULT_PPS)))
    except (TypeError, ValueError):
        v = DEFAULT_PPS
    return max(MIN_PPS, min(MAX_PPS, v))


def discovery_rate(s):
    """Packets/s all discovery lanes of one sweep share: fast_rate, never above scan_rate_pps."""
    try:
        fast = int(float(str((s or {}).get("fast_rate") or total(s))))
    except (TypeError, ValueError):
        fast = total(s)
    return max(1, min(fast, total(s)))


def probe_rate(s):
    """--max-rate of one nmap verify / UDP / identification run: the ceiling split over the verify pool."""
    try:
        pool = int((s or {}).get("verify_workers") or 16)
    except (TypeError, ValueError):
        pool = 16
    t = total(s)
    # an even split over the whole pool left a lone host at 1/16 of the ceiling (62 packets/s at 1,000: a single-host
    # verify took 46 s instead of 13). Each run now asks for at least 250/s (or the whole ceiling when it is lower); the
    # shared Budget still keeps the sum under scan_rate_pps, so with many hosts fewer run at once instead.
    return max(1, max(t // max(1, min(64, pool)), min(t, 250)))


def masscan_wait(s):
    """masscan --wait (seconds after the last probe for late answers)."""
    try:
        return max(1, min(60, int(float(str((s or {}).get("masscan_wait") or 5)))))
    except (TypeError, ValueError):
        return 5


def _tool(cmd):
    return os.path.basename(str(cmd[0])) if cmd else ""


def _flag_value(cmd, flag):
    try:
        i = cmd.index(flag)
        return float(cmd[i + 1])
    except (ValueError, IndexError, TypeError):
        return None


def _set_flag(cmd, flag, value):
    if flag in cmd:
        i = cmd.index(flag)
        if i + 1 < len(cmd):
            cmd[i + 1] = value
            return cmd
    # insert right after the tool name so the target list stays last
    return [cmd[0], flag, value, *cmd[1:]]


def role(cmd):
    """'discovery' for a port sweep, 'probe' for any other packet-sending nmap, None for a tool not rated here."""
    tool = _tool(cmd)
    if tool in ("masscan", "naabu"):
        return "discovery"
    if tool == "nmap":
        toks = {str(x) for x in cmd}
        if toks & {"-sV", "-sU", "-sn", "-O", "--script"}:
            return "probe"
        return "discovery"
    return None


def asked(cmd):
    """The packets/s the command itself carries (its rate flag), or None."""
    tool = _tool(cmd)
    toks = [str(x) for x in cmd]
    vals = [v for f in _RATE_FLAGS.get(tool, ()) + (("--min-rate",) if tool == "nmap" else ())
            for v in [_flag_value(toks, f)] if v is not None]
    return min(vals) if vals else None


def wanted(cmd, s):
    """(packets/s this command asks for, the least it may start with)."""
    r = role(cmd)
    t = total(s)
    if r == "discovery":
        own = asked(cmd)
        want = max(1, min(t, int(own) if own else discovery_rate(s)))
        return want, max(1, want // 4)
    own = _flag_value([str(x) for x in cmd], "--max-rate")   # a profile's larger verify pool asks for a smaller share
    want = max(1, min(t, int(own) if own else probe_rate(s)))
    return want, max(1, want // 4)


def apply(cmd, granted):
    """The command with its rate flags set to `granted` packets/s (nmap: --max-rate added, --min-rate lowered to fit)."""
    cmd = [str(x) for x in cmd]
    tool = _tool(cmd)
    g = str(max(1, int(granted)))
    if tool == "masscan":
        cmd = _set_flag(cmd, "--rate", g)
        if "--max-rate" in cmd:
            cmd = _set_flag(cmd, "--max-rate", g)
    elif tool == "naabu":
        cmd = _set_flag(cmd, "-rate", g)
    elif tool == "nmap":
        cmd = _set_flag(cmd, "--max-rate", g)
        mn = _flag_value(cmd, "--min-rate")
        if mn is not None and mn > int(g):
            cmd = _set_flag(cmd, "--min-rate", g)
    return cmd


class Budget:
    """A counting budget of packets/s. acquire() blocks (cancellably) until the request is at the head of the queue
    and at least `minimum` is free, then takes min(want, free)."""

    def __init__(self):
        self._cv = threading.Condition()
        self._used = 0
        self._queue = deque()

    @property
    def used(self):
        with self._cv:
            return self._used

    def acquire(self, want, minimum, limit, cancel_event=None, poll=0.5):
        want = max(1, int(want))
        minimum = max(1, min(int(minimum), want))
        ticket = object()
        with self._cv:
            self._queue.append(ticket)
            try:
                while True:
                    lim = max(1, int(limit() if callable(limit) else limit))
                    free = lim - self._used
                    # a request bigger than the whole budget (setting lowered meanwhile) still runs once alone
                    if self._queue[0] is ticket and (free >= min(minimum, lim) or self._used == 0):
                        got = max(1, min(want, free if free > 0 else lim))
                        self._used += got
                        return got
                    if cancel_event is not None and cancel_event.is_set():
                        raise _Cancelled()
                    self._cv.wait(poll)
            finally:
                try:
                    self._queue.remove(ticket)
                except ValueError:
                    pass
                self._cv.notify_all()

    def release(self, n):
        with self._cv:
            self._used = max(0, self._used - int(n))
            self._cv.notify_all()


class _Cancelled(Exception):
    pass


Cancelled = _Cancelled
BUDGET = Budget()


def eta_secs(n_addrs, n_ports, rate, wait=0):
    """Seconds a sweep of n_addrs x n_ports probes at `rate` packets/s needs (plus masscan's wait)."""
    return max(0.0, float(n_addrs) * float(n_ports) / max(1.0, float(rate))) + float(wait)



# ------------------------------------------------------------------ nmap time limit at a low packet rate
# At a low ceiling (scan_rate_pps 50-100 for a home router) a verify / UDP / identification nmap sends its probes so
# slowly that its fixed --host-timeout (45-300 s) fired before it got through the port list, and the host was left
# "verification incomplete". Once its rate is granted, the per-host limit is stretched to what the probes need at that
# rate (owner approval, Dec 24); at the default ceiling a run is granted 250/s or more and nothing changes.
LOW_RATE = 250          # below this granted rate a probe run's --host-timeout may be stretched
STRETCH_SAFETY = 2.0    # packets sent twice as slowly as planned (RTT waits, nmap's own pacing)
STRETCH_OVERHEAD = 60   # seconds for version probes, scripts and the OS guess, which the rate does not bound
STRETCH_CAP = 1800      # never more than 30 minutes per host
_NMAP_VALUE_FLAGS = {"-oX", "-oN", "-oG", "-oA", "-p", "--top-ports", "--host-timeout", "--min-rate", "--max-rate",
                     "--max-retries", "--max-rtt-timeout", "--initial-rtt-timeout", "--min-rtt-timeout",
                     "--min-parallelism", "--max-parallelism", "--script", "--script-args", "--script-timeout",
                     "--version-intensity", "--max-os-tries", "--exclude", "--excludefile", "-iL", "-e", "-S",
                     "--source-port", "-g", "--data-length", "--ttl", "--scan-delay", "--max-scan-delay",
                     "--min-hostgroup", "--max-hostgroup", "--dns-servers"}


def _secs(text):
    """nmap time text ("120s", "2m", "1h", "500ms", "90") -> seconds, or None."""
    t = str(text or "").strip().lower()
    for suf, mul in (("ms", 0.001), ("s", 1), ("m", 60), ("h", 3600)):
        if t.endswith(suf):
            t, scale = t[:-len(suf)], mul
            break
    else:
        scale = 1
    try:
        return float(t) * scale
    except ValueError:
        return None


def _nmap_ports(cmd):
    """How many ports this nmap probes per host (-p list / -p- / --top-ports N / -F; nmap's 1,000 otherwise)."""
    if "-p-" in cmd:
        return 65535
    if "-p" in cmd and cmd.index("-p") + 1 < len(cmd):
        n = 0
        for part in cmd[cmd.index("-p") + 1].split(","):
            part = part.split(":")[-1]          # T:80 / U:53
            lo, sep, hi = part.partition("-")
            try:
                n += (int(hi or 65535) - int(lo or 1) + 1) if sep else 1
            except ValueError:
                continue
        return max(1, n)
    top = _flag_value(cmd, "--top-ports")
    if top:
        return int(top)
    return 100 if "-F" in cmd else 1000


def _nmap_hosts(cmd):
    """Addresses named at the end of the command (an nmap run shares its rate across all of them)."""
    import ipaddress
    n = 0
    for i in range(len(cmd) - 1, 0, -1):
        tok, prev = cmd[i], cmd[i - 1]
        if tok.startswith("-") or prev in _NMAP_VALUE_FLAGS:
            break
        try:
            n += ipaddress.ip_network(tok, strict=False).num_addresses if "/" in tok else 1
        except ValueError:
            n += 1
    return max(1, n)


def host_timeout_needed(cmd, granted):
    """Seconds one host of this nmap needs at `granted` packets/s:
    hosts x ports x (1 + max_retries) / granted x STRETCH_SAFETY + STRETCH_OVERHEAD, capped at STRETCH_CAP."""
    cmd = [str(x) for x in cmd]
    retries = _flag_value(cmd, "--max-retries")
    retries = 6 if retries is None else max(0, int(retries))   # -T4's own default
    packets = _nmap_hosts(cmd) * _nmap_ports(cmd) * (1 + retries)
    return int(min(STRETCH_CAP, packets / max(1, int(granted)) * STRETCH_SAFETY + STRETCH_OVERHEAD))


def stretch(cmd, granted):
    """(cmd with --host-timeout raised, old seconds, new seconds) when a probe nmap granted less than LOW_RATE packets/s
    needs longer than its --host-timeout; None when it is left as it is."""
    cmd = [str(x) for x in cmd]
    if _tool(cmd) != "nmap" or role(cmd) != "probe" or "--host-timeout" not in cmd or int(granted) >= LOW_RATE:
        return None
    i = cmd.index("--host-timeout")
    cur = _secs(cmd[i + 1]) if i + 1 < len(cmd) else None
    if cur is None:
        return None
    need = host_timeout_needed(cmd, granted)
    if need <= cur:
        return None
    cmd[i + 1] = f"{need}s"
    return cmd, int(cur), need

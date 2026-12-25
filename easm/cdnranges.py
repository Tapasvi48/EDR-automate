"""CDN / cloud-edge check from the providers' own published IP range lists (replaced ProjectDiscovery cdncheck).

An address on a CDN or shared cloud edge fronts many tenants: a 65,535-port sweep of it measures the provider, not the
seed's owner, and is the traffic a provider's abuse desk complains about. scanner.cdn_classify() asks this module which
addresses are such edges, so they get the top-port sweep only and are recorded as CDN-fronted.

The lists are the ones each provider publishes for exactly this purpose:
  Cloudflare   https://api.cloudflare.com/client/v4/ips  (and the plain-text https://www.cloudflare.com/ips-v4 / ips-v6)
  Fastly       https://api.fastly.com/public-ip-list
  CloudFront   https://ip-ranges.amazonaws.com/ip-ranges.json  (service CLOUDFRONT only, not the rest of AWS)
  Google       https://www.gstatic.com/ipranges/goog.json  minus  https://www.gstatic.com/ipranges/cloud.json
               (goog.json also holds the Google Cloud ranges customers rent; those are not a shared edge)
  Akamai       Akamai publishes no list of its edge addresses, so the prefixes its own networks announce are used
               (RIPEstat announced-prefixes for AS20940, AS16625, AS21342, AS35994 and the Prolexic AS32787; not
               Linode's AS63949, whose addresses are rented servers).

No packet goes to the scanned addresses: the check is a local look-up in easm/ranges/cdn_ranges.json. That file ships
with the code (a small seed of each provider's best-known ranges, so the check works offline), the image build
refreshes it (`python -m easm.cdnranges refresh --out easm/ranges/cdn_ranges.json`, keeping the shipped file when the
build has no internet), and a running scanner refreshes its own copy next to its database at most once every
`cdn_ranges_refresh_days` (7) days, in the background. Nothing is fetched when EASM_OFFLINE=1 or the setting is 0.
A provider whose list cannot be fetched keeps its previous ranges."""
from __future__ import annotations

import ipaddress
import json
import os
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
# not easm/data/: that is the database folder, which git and the Docker build both leave out
SHIPPED = os.path.join(HERE, "ranges", "cdn_ranges.json")

CLOUDFLARE_JSON = "https://api.cloudflare.com/client/v4/ips"
CLOUDFLARE_V4 = "https://www.cloudflare.com/ips-v4"
CLOUDFLARE_V6 = "https://www.cloudflare.com/ips-v6"
FASTLY = "https://api.fastly.com/public-ip-list"
AWS = "https://ip-ranges.amazonaws.com/ip-ranges.json"
GOOGLE = "https://www.gstatic.com/ipranges/goog.json"
GOOGLE_CLOUD = "https://www.gstatic.com/ipranges/cloud.json"
RIPESTAT_PREFIXES = "https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS{asn}"
AKAMAI_ASNS = (20940, 16625, 21342, 35994, 32787)

LABELS = {"cloudflare": "Cloudflare", "fastly": "Fastly", "cloudfront": "Amazon CloudFront", "google": "Google",
          "akamai": "Akamai"}
# fewest ranges a fresh list must hold to replace the one in use: a truncated or empty answer must not wipe a provider
MIN_RANGES = {"cloudflare": 5, "fastly": 5, "cloudfront": 10, "google": 10, "akamai": 10}

_LOCK = threading.Lock()
_STATE = {"index": None, "key": None, "refreshing": False, "attempt": 0.0}
_RETRY_FAILED = 6 * 3600   # a refresh that failed is not tried again for six hours


# ------------------------------------------------------------------ where the lists live
def runtime_path():
    """The scanner's own refreshed copy, next to its database (the package directory may be read-only)."""
    base = os.environ.get("EASM_CDN_RANGES_PATH")
    if base:
        return base
    dbp = os.environ.get("EASM_DB_PATH") or os.path.join(HERE, "data", "easm.db")
    return os.path.join(os.path.dirname(os.path.abspath(dbp)), "cdn_ranges.json")


def offline():
    from . import outside   # one reading of EASM_OFFLINE (this copy missed "on")
    return outside.offline()


def _read(path):
    try:
        with open(path) as fh:
            d = json.load(fh)
        return d if isinstance(d, dict) and isinstance(d.get("providers"), dict) else None
    except (OSError, ValueError):
        return None


def load_data():
    """The newest valid list: the scanner's refreshed copy when it is newer than the shipped file, else the shipped
    file (seed or build-time refresh). Never raises; with neither readable the result has no providers."""
    shipped, rt = _read(SHIPPED), _read(runtime_path())
    if rt and (not shipped or str(rt.get("updated") or "") >= str(shipped.get("updated") or "")):
        return rt
    return shipped or {"version": 1, "updated": "", "providers": {}}


def _clean(ranges):
    out = []
    for r in ranges or []:
        try:
            out.append(str(ipaddress.ip_network(str(r).strip(), strict=False)))
        except ValueError:
            continue
    return list(dict.fromkeys(out))


# ------------------------------------------------------------------ look-up
class Index:
    """Longest-prefix look-up: {family: {prefix length: {network number: provider}}}, plus each provider's
    exclusions (Google Cloud inside goog.json). One dict probe per prefix length in use, so a lakh addresses take
    well under a second."""

    def __init__(self, data):
        self.inc = {4: {}, 6: {}}
        self.exc = {4: {}, 6: {}}
        for name, p in (data.get("providers") or {}).items():
            if not isinstance(p, dict):
                continue
            for table, key in ((self.inc, "ranges"), (self.exc, "exclude")):
                for r in p.get(key) or []:
                    try:
                        net = ipaddress.ip_network(r, strict=False)
                    except ValueError:
                        continue
                    bits = net.max_prefixlen
                    slot = table[net.version].setdefault(net.prefixlen, {})
                    k = int(net.network_address) >> (bits - net.prefixlen)
                    if table is self.inc:
                        slot.setdefault(k, name)
                    else:
                        slot.setdefault(k, set()).add(name)
        self.inc_lens = {f: sorted(t, reverse=True) for f, t in self.inc.items()}
        self.exc_lens = {f: sorted(t, reverse=True) for f, t in self.exc.items()}

    def _excluded(self, name, fam, n, bits):
        for plen in self.exc_lens[fam]:
            if name in self.exc[fam][plen].get(n >> (bits - plen), ()):
                return True
        return False

    def lookup(self, ip):
        try:
            a = ipaddress.ip_address(str(ip).strip())
        except ValueError:
            return None
        if a.version == 6 and a.ipv4_mapped:
            a = a.ipv4_mapped
        fam, n, bits = a.version, int(a), a.max_prefixlen
        for plen in self.inc_lens[fam]:
            name = self.inc[fam][plen].get(n >> (bits - plen))
            if name and not self._excluded(name, fam, n, bits):
                return name
        return None


def _index():
    data_key = (_mtime(SHIPPED), _mtime(runtime_path()))
    with _LOCK:
        if _STATE["index"] is None or _STATE["key"] != data_key:
            _STATE["index"] = Index(load_data())
            _STATE["key"] = data_key
        return _STATE["index"]


def _mtime(path):
    try:
        return os.path.getmtime(path)
    except OSError:
        return 0.0


def provider_of(ip):
    """'cloudflare' / 'fastly' / 'cloudfront' / 'google' / 'akamai', or None."""
    return _index().lookup(ip)


def classify(ips):
    """{ip: provider} for the addresses inside a published CDN / edge range."""
    idx = _index()
    out = {}
    for ip in ips or []:
        p = idx.lookup(ip)
        if p:
            out[ip] = p
    return out


# ------------------------------------------------------------------ fetching the published lists
def _json(url, timeout):
    from . import sources
    data, err = sources._get(url, timeout=timeout, retries=2)
    if err:
        raise RuntimeError(err)
    return data or {}


def _text(url, timeout):
    from . import sources
    r = sources._session().get(url, timeout=timeout)
    if r.status_code != 200:
        raise RuntimeError(f"HTTP {r.status_code}")
    return r.text


def fetch_cloudflare(timeout):
    try:
        res = (_json(CLOUDFLARE_JSON, timeout).get("result") or {})
        rng = list(res.get("ipv4_cidrs") or []) + list(res.get("ipv6_cidrs") or [])
        if rng:
            return {"ranges": rng, "source": CLOUDFLARE_JSON}
    except Exception:  # noqa: BLE001 - fall back to the plain-text lists
        pass
    rng = []
    for url in (CLOUDFLARE_V4, CLOUDFLARE_V6):
        rng += [ln.strip() for ln in _text(url, timeout).splitlines() if ln.strip()]
    return {"ranges": rng, "source": CLOUDFLARE_V4 + " " + CLOUDFLARE_V6}


def fetch_fastly(timeout):
    d = _json(FASTLY, timeout)
    return {"ranges": list(d.get("addresses") or []) + list(d.get("ipv6_addresses") or []), "source": FASTLY}


def fetch_cloudfront(timeout):
    d = _json(AWS, timeout)
    rng = [p.get("ip_prefix") for p in d.get("prefixes") or [] if p.get("service") == "CLOUDFRONT"]
    rng += [p.get("ipv6_prefix") for p in d.get("ipv6_prefixes") or [] if p.get("service") == "CLOUDFRONT"]
    return {"ranges": [r for r in rng if r], "source": AWS + " (service CLOUDFRONT)"}


def _gstatic(d):
    return [p.get("ipv4Prefix") or p.get("ipv6Prefix") for p in (d.get("prefixes") or [])
            if p.get("ipv4Prefix") or p.get("ipv6Prefix")]


def fetch_google(timeout):
    goog = _gstatic(_json(GOOGLE, timeout))
    cloud = _gstatic(_json(GOOGLE_CLOUD, timeout))   # both or nothing: without the exclusions GCP tenants would match
    if not cloud:
        raise RuntimeError("cloud.json empty")
    return {"ranges": goog, "exclude": cloud, "source": GOOGLE + " minus " + GOOGLE_CLOUD}


def fetch_akamai(timeout):
    rng = []
    for asn in AKAMAI_ASNS:
        d = _json(RIPESTAT_PREFIXES.format(asn=asn), timeout)
        rng += [p.get("prefix") for p in ((d.get("data") or {}).get("prefixes") or []) if p.get("prefix")]
    return {"ranges": rng, "source": "RIPEstat announced prefixes of AS" + ", AS".join(map(str, AKAMAI_ASNS))}


FETCHERS = {"cloudflare": fetch_cloudflare, "fastly": fetch_fastly, "cloudfront": fetch_cloudfront,
            "google": fetch_google, "akamai": fetch_akamai}


def _now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def refresh(out=None, timeout=20, base=None):
    """Fetch every provider's list (in parallel), merge into the current data and write it to `out` (default: the
    scanner's runtime copy). A provider that fails or answers too few ranges keeps what it had. Returns
    (data, {provider: count | 'error: ...'}); nothing is written when no provider answered."""
    out = out or runtime_path()
    data = json.loads(json.dumps(base if base is not None else (_read(out) or load_data())))
    data.setdefault("providers", {})
    report, got = {}, 0

    def one(name):
        try:
            return name, FETCHERS[name](timeout), None
        except Exception as e:  # noqa: BLE001 - one provider failing never stops the others
            return name, None, str(e)[:160]
    with ThreadPoolExecutor(max_workers=len(FETCHERS)) as ex:
        results = list(ex.map(one, FETCHERS))
    for name, res, err in results:
        if err or not res:
            report[name] = "error: " + (err or "no answer")
            continue
        rng = _clean(res.get("ranges"))
        if len(rng) < MIN_RANGES.get(name, 1):
            report[name] = f"error: only {len(rng)} range(s) in the answer"
            continue
        data["providers"][name] = {"label": LABELS.get(name, name), "ranges": rng, "exclude": _clean(res.get("exclude")),
                                   "source": res.get("source", ""), "updated": _now(), "seed": False}
        report[name] = len(rng)
        got += 1
    if got:
        data["updated"] = _now()
        data["seed"] = all(p.get("seed") for p in data["providers"].values())
        _write(out, data)
    return data, report


def _write(path, data):
    os.makedirs(os.path.dirname(os.path.abspath(path)) or ".", exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".cdn_ranges.", dir=os.path.dirname(os.path.abspath(path)) or ".")
    with os.fdopen(fd, "w") as fh:
        json.dump(data, fh, indent=1, sort_keys=True)
        fh.write("\n")
    os.replace(tmp, path)


def _age_days(data):
    try:
        t = datetime.strptime(str(data.get("updated") or ""), "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        return 1e9
    return (datetime.now(timezone.utc) - t).total_seconds() / 86400


def _int(v, default):
    try:
        n = int(float(v))
        return n if n >= 0 else default
    except (TypeError, ValueError):
        return default


def refresh_due(s=None):
    """True when a runtime refresh should run now: online, switched on, the list in use older than
    cdn_ranges_refresh_days, and no failed attempt in the last six hours."""
    s = s or {}
    days = _int(s.get("cdn_ranges_refresh_days"), 7)
    if offline() or days == 0 or str(s.get("cdncheck_enabled", "1")) != "1":
        return False
    if time.time() - _STATE["attempt"] < _RETRY_FAILED:
        return False
    return _age_days(load_data()) >= days


def maybe_refresh(s=None, background=True):
    """Refresh the runtime copy when due (see refresh_due), at most one refresh at a time. In the background by
    default: the scan classifies with the list it has and the next scan uses the new one. Returns True when started."""
    s = s or {}
    with _LOCK:
        if _STATE["refreshing"] or not refresh_due(s):
            return False
        _STATE["refreshing"] = True
        _STATE["attempt"] = time.time()
    timeout = _int(s.get("cdn_ranges_timeout"), 20) or 20

    def run():
        try:
            refresh(timeout=timeout)
        except Exception:  # noqa: BLE001 - the shipped list stays in use
            pass
        finally:
            _STATE["refreshing"] = False
    if background:
        threading.Thread(target=run, name="cdn-ranges-refresh", daemon=True).start()
    else:
        run()
    return True


def summary():
    """{provider: {label, ranges, updated, seed}} for the Connectors page / CLI."""
    d = load_data()
    return {k: {"label": p.get("label", k), "ranges": len(p.get("ranges") or []), "updated": p.get("updated", ""),
                "seed": bool(p.get("seed"))} for k, p in (d.get("providers") or {}).items()}


def _main(argv):
    if argv and argv[0] == "refresh":
        out = argv[argv.index("--out") + 1] if "--out" in argv[:-1] else None
        base = _read(out) if out else None
        _data, report = refresh(out=out, base=base)
        for k, v in report.items():
            print(f"{k:12} {v}")
        return 0 if any(isinstance(v, int) for v in report.values()) else 1
    if argv and argv[0] == "lookup":
        for ip in argv[1:]:
            print(ip, provider_of(ip) or "-")
        return 0
    if argv and argv[0] == "summary":
        print(json.dumps(summary(), indent=1))
        return 0
    sys.stderr.write("usage: python -m easm.cdnranges refresh [--out FILE] | lookup IP ... | summary\n")
    return 2


if __name__ == "__main__":
    sys.exit(_main(sys.argv[1:]))

"""Free passive OSINT sources for sub-domain / asset discovery, plus theHarvester and recon-ng runners.

Everything here is passive (public APIs or CT logs) and used only to widen discovery breadth beyond
subfinder + amass + crt.sh. Keyless sources run by default; a few accept a genuinely-free API key for
higher limits (OTX, SecurityTrails, Chaos, urlscan). Results are merged into enrich.subdomains().
"""
from __future__ import annotations

import json
import re
import subprocess

from . import sources
from .cache import cached_call

_DOM_RE = re.compile(r"^[a-z0-9.-]+\.[a-z]{2,}$")


def _names_from(text_or_list, domain):
    """Keep only valid hostnames that belong to the domain."""
    out = set()
    items = text_or_list if isinstance(text_or_list, (list, set)) else re.split(r"[\s,]+", str(text_or_list or ""))
    for n in items:
        n = str(n or "").strip().lower().lstrip("*.").rstrip(".")
        n = n.split("/")[0].split(":")[0]
        if n and (n == domain or n.endswith("." + domain)) and _DOM_RE.match(n):
            out.add(n)
    return out


# ------------------------------------------------------------------ keyless sources
def hackertarget(domain):
    data, err = sources._get(f"https://api.hackertarget.com/hostsearch/?q={domain}", timeout=15, retries=2)
    # hackertarget returns CSV "host,ip" as text/plain, not JSON — _get gives non-JSON error; fetch raw instead
    try:
        r = sources._session().get(f"https://api.hackertarget.com/hostsearch/?q={domain}", timeout=15)
        if r.status_code == 200 and "API count exceeded" not in r.text:
            return _names_from([ln.split(",")[0] for ln in r.text.splitlines()], domain)
    except Exception:  # noqa: BLE001
        pass
    return set()


def wayback(domain):
    """Historical hostnames from the Wayback Machine CDX index (keyless)."""
    try:
        r = sources._session().get(
            f"https://web.archive.org/cdx/search/cdx?url=*.{domain}/*&output=json&fl=original&collapse=urlkey&limit=5000",
            timeout=25)
        if r.status_code != 200:
            return set()
        rows = r.json()
        hosts = set()
        for row in rows[1:] if rows and isinstance(rows[0], list) else []:
            m = re.search(r"https?://([^/:]+)", row[0])
            if m:
                hosts |= _names_from([m.group(1)], domain)
        return hosts
    except Exception:  # noqa: BLE001
        return set()


def certspotter(domain):
    data, err = sources._get(
        f"https://api.certspotter.com/v1/issuances?domain={domain}&include_subdomains=true&expand=dns_names",
        timeout=20, retries=2)
    out = set()
    for cert in data or []:
        out |= _names_from(cert.get("dns_names") or [], domain)
    return out


def anubis(domain):
    data, _ = sources._get(f"https://jldc.me/anubis/subdomains/{domain}", timeout=15, retries=2)
    return _names_from(data or [], domain)


def alienvault(domain, key=""):
    if not key:
        return set()  # OTX answers anonymous requests with HTTP 429 — the call can only fail, so don't make it
    data, _ = sources._get(f"https://otx.alienvault.com/api/v1/indicators/domain/{domain}/passive_dns",
                           timeout=20, retries=2, headers={"X-OTX-API-KEY": key})
    return _names_from([r.get("hostname") for r in (data or {}).get("passive_dns", [])], domain)


# ------------------------------------------------------------------ free-tier keyed sources
def securitytrails(domain, key):
    if not key:
        return set()
    data, _ = sources._get(f"https://api.securitytrails.com/v1/domain/{domain}/subdomains?children_only=false",
                           timeout=20, retries=2, headers={"APIKEY": key})
    return _names_from([f"{sub}.{domain}" for sub in (data or {}).get("subdomains", [])], domain)


def chaos(domain, key):
    if not key:
        return set()
    data, _ = sources._get(f"https://dns.projectdiscovery.io/dns/{domain}/subdomains",
                           timeout=20, retries=2, headers={"Authorization": key})
    return _names_from([f"{sub}.{domain}" for sub in (data or {}).get("subdomains", [])], domain)


def urlscan(domain, key=""):
    headers = {"API-Key": key} if key else None
    data, _ = sources._get(f"https://urlscan.io/api/v1/search/?q=domain:{domain}&size=1000",
                           timeout=20, retries=2, headers=headers)
    out = set()
    for r in (data or {}).get("results", []):
        out |= _names_from([(r.get("page") or {}).get("domain")], domain)
    return out


# ------------------------------------------------------------------ aggregator
def gather_subdomains(domain, s, phase=lambda m: None):
    """Run every enabled free passive source concurrently; return {host: 'source'}. Cached per domain for a day."""
    from concurrent.futures import ThreadPoolExecutor, as_completed
    jobs = []
    if s.get("osint_hackertarget", "1") == "1":
        jobs.append(("hackertarget", lambda: hackertarget(domain)))
    if s.get("osint_wayback", "1") == "1":
        jobs.append(("wayback", lambda: wayback(domain)))
    if s.get("osint_certspotter", "1") == "1":
        jobs.append(("certspotter", lambda: certspotter(domain)))
    if s.get("osint_anubis", "1") == "1":
        jobs.append(("anubis", lambda: anubis(domain)))
    if s.get("osint_alienvault", "1") == "1" and s.get("otx_key"):
        jobs.append(("alienvault", lambda: alienvault(domain, s.get("otx_key", ""))))
    if s.get("securitytrails_key"):
        jobs.append(("securitytrails", lambda: securitytrails(domain, s["securitytrails_key"])))
    if s.get("chaos_key"):
        jobs.append(("chaos", lambda: chaos(domain, s["chaos_key"])))
    if s.get("urlscan_key") or True:
        jobs.append(("urlscan", lambda: urlscan(domain, s.get("urlscan_key", ""))))
    if not jobs:
        return {}
    phase("passive OSINT · " + " + ".join(n for n, _ in jobs))
    found = {}

    def _one(name, fn):
        try:
            return name, cached_call(f"osint-{name}", domain, 86400, fn)
        except Exception:  # noqa: BLE001
            return name, set()
    with ThreadPoolExecutor(max_workers=min(8, len(jobs))) as ex:
        for fut in as_completed([ex.submit(_one, n, fn) for n, fn in jobs]):
            name, names = fut.result()
            for h in names:
                found.setdefault(h, name)
    return found


# ------------------------------------------------------------------ CLI OSINT tools
def theharvester(domain, timeout=180):
    """theHarvester passive OSINT. Returns (set(hosts), [emails]). Uses only passive, keyless sources."""
    exe = sources.tool_exe("theHarvester") or sources.tool_exe("theharvester")
    if not exe:
        return set(), []
    import os
    import tempfile
    out_base = os.path.join(tempfile.gettempdir(), f"th_{re.sub(r'[^a-z0-9]', '_', domain.lower())}")
    try:
        subprocess.run([exe, "-d", domain, "-b", "crtsh,hackertarget,otx,rapiddns,anubis,duckduckgo",
                        "-f", out_base], capture_output=True, text=True, timeout=timeout)
    except (subprocess.TimeoutExpired, OSError):
        return set(), []
    hosts, emails = set(), []
    jf = out_base + ".json"
    if os.path.exists(jf):
        try:
            with open(jf) as fh:
                d = json.load(fh)
            hosts = _names_from(d.get("hosts") or [], domain)
            emails = [e for e in (d.get("emails") or []) if "@" in str(e)]
        except (ValueError, OSError):
            pass
        finally:
            try:
                os.remove(jf)
            except OSError:
                pass
    return hosts, emails


def recon_ng(domain, timeout=180):
    """Best-effort recon-ng run via a resource script (recon/domains-hosts/hackertarget). Opt-in; returns set(hosts)."""
    exe = sources.tool_exe("recon-ng") or sources.tool_exe("recon_ng")
    if not exe:
        return set()
    import os
    import tempfile
    rc = os.path.join(tempfile.gettempdir(), f"rng_{re.sub(r'[^a-z0-9]', '_', domain.lower())}.rc")
    script = "\n".join([
        "marketplace install recon/domains-hosts/hackertarget",
        "modules load recon/domains-hosts/hackertarget",
        f"options set SOURCE {domain}", "run",
        "show hosts", "exit",
    ])
    try:
        with open(rc, "w") as fh:
            fh.write(script)
        out = subprocess.run([exe, "-r", rc], capture_output=True, text=True, timeout=timeout).stdout
        return _names_from(re.findall(r"[a-z0-9.-]+\." + re.escape(domain), out or ""), domain)
    except (subprocess.TimeoutExpired, OSError):
        return set()
    finally:
        try:
            os.remove(rc)
        except OSError:
            pass

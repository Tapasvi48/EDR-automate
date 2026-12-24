"""Finding confidence: how sure we are that a finding is real, in the style of the commercial EASM products.

The evidence class (easm/evidence.py) answers "who observed this" — our own engine (active), a third-party database
(passive) or nobody we can name (unverified). It cannot tell a CVE an nmap NSE script proved from a CVE that was only
looked up for the product version a banner printed: both are `active`, or — for the console's own CVE matcher
(source `cve-match`) — `unverified`, which kept every version-matched CVE out of the default view.

Confidence answers "is it real", on three levels, each with a plain-English `why`:

  confirmed   a probe proved it: an NSE vulnerability script answered VULNERABLE, Heartbleed leaked memory, a .git
              directory was served, a database answered without authentication, a TLS weakness was negotiated,
              a dangerous service was measured open.
  likely      a version match on an exact version (the banner / CPE names a precise release that is in the affected
              range), a CVE on CISA KEV matched by version, a probe that only says LIKELY VULNERABLE, or a finding a
              vulnerability scanner reported (Nessus / OpenVAS / Qualys import).
  possible    a version match that cannot be trusted on its own: an imprecise version (2.4, 5.x, a range), or a build
              from a Linux distribution. Distributions (Ubuntu, Debian, RHEL / CentOS / Rocky / Alma, Amazon Linux,
              SUSE ...) backport security fixes into the same upstream version string, so "OpenSSH 8.2p1 Ubuntu
              4ubuntu0.11" or "Apache httpd 2.4.41 (Ubuntu)" is usually patched against CVEs that the upstream 8.2p1 /
              2.4.41 carry. Third-party database claims (InternetDB / Shodan) and findings with no engine we can
              attribute are possible too.

The default "active" view of the Vulnerabilities page shows confirmed + likely; possible stays one filter away. The
module is pure (records in, records out) except for `refresh`, which re-assesses stored rows."""
import json
import re

from . import evidence

LEVELS = ("confirmed", "likely", "possible")
RANK = {"confirmed": 3, "likely": 2, "possible": 1}
SHOWN_BY_DEFAULT = ("confirmed", "likely")

# Engines that infer a CVE from the product version instead of testing for it.
VERSION_ONLY = {"nmap-vulners", "cve-match", "vulners"}
# Vulnerability scanners whose exports we import or drive: they ran real checks, but we did not re-test them here.
SCANNERS = {"nessus", "openvas", "greenbone", "osp", "qualys", "import", "sn1per"}
_SCANNER_NAME = {"nessus": "Nessus", "openvas": "OpenVAS", "greenbone": "Greenbone", "osp": "OpenVAS", "qualys": "Qualys",
                 "import": "an imported scanner report", "sn1per": "Sn1per"}
_PROBE_NAME = {"nmap-nse": "an nmap NSE check", "nmap": "nmap", "nuclei": "a nuclei template", "testssl": "testssl.sh",
               "sslscan": "sslscan", "openssl": "openssl", "nikto": "Nikto", "zap": "OWASP ZAP", "curl": "the web probe",
               "httpx": "the web probe", "telecom": "the port scan", "whatweb": "WhatWeb", "snapshot": "the page snapshot",
               "tlsx": "the TLS probe", "hakrawler": "the crawler", "bbot_active": "BBOT", "katana": "the crawler",
               "wafw00f": "wafw00f", "nmap-udp": "nmap (UDP)"}

# A banner from a distribution package. Matched on product + version + extra-info (+ the CPE and the finding's own
# product text), case-insensitive. "deb10u3", "+deb11u1", "el8", "amzn2", "4ubuntu0.11" are the package suffixes.
_DISTRO = (
    ("Ubuntu", r"ubuntu"), ("Debian", r"debian|[+~.]deb\d+u\d+|\bdeb\d+u\d+"), ("Raspbian", r"raspbian"),
    ("Red Hat", r"red ?hat|\brhel\b"), ("CentOS", r"centos"), ("Rocky Linux", r"rocky"), ("AlmaLinux", r"almalinux|\balma\b"),
    ("Oracle Linux", r"oracle linux|\.el\d+uek"), ("Fedora", r"fedora|\.fc\d{2}\b"), ("Amazon Linux", r"amazon ?linux|\bamzn\d"),
    ("SUSE", r"suse|\bsles\b"), ("Enterprise Linux", r"\.el[5-9](_\d+)?\b|\bel[5-9]\b"), ("Gentoo", r"gentoo"),
    ("Alpine", r"alpine"), ("Arch Linux", r"arch linux"),
)
_DISTRO_RX = [(name, re.compile(rx, re.I)) for name, rx in _DISTRO]
# a version nmap could not pin down: "2.4", "5.X", "2.0 - 2.6", "< 1.2", "1.x or later"
_RANGE_RX = re.compile(r"(?i)\d\s*-\s*\d|\.x\b|\bx\b|\*|[<>]|\bor (later|earlier|newer|older)\b|\bto\b|\bbefore\b")
_VER_RX = re.compile(r"\d+(?:\.\d+)*[a-z0-9]*", re.I)


def _info(v):
    raw = v.get("info")
    if isinstance(raw, dict):
        return raw
    try:
        out = json.loads(raw) if raw else {}
    except (TypeError, ValueError):
        return {}
    return out if isinstance(out, dict) else {}


def _cpe_version(cpe):
    c = str(cpe or "").strip().lower()
    if c.startswith("cpe:2.3:"):
        f = re.split(r"(?<!\\):", c[8:])
    elif c.startswith("cpe:/"):
        f = c[5:].split(":")
    else:
        return ""
    v = f[3] if len(f) > 3 else ""
    return "" if v in ("", "*", "-") else v.replace("\\", "")


def distro_of(*texts):
    """Name of the Linux distribution a banner names ("Ubuntu"), or ""."""
    blob = " ".join(str(t or "") for t in texts)
    for name, rx in _DISTRO_RX:
        if rx.search(blob):
            return name
    return ""


def version_precision(version):
    """exact | range | none for a version string as nmap / a CPE gave it.

    exact: a concrete release ("2.4.49", "8.2p1", "1.0.2k", "10.0"); range: a span or wildcard ("2.0 - 2.6", "5.X",
    "< 1.2") or a bare major ("2"); none: no version at all."""
    v = str(version or "").strip()
    if not v:
        return "none"
    if _RANGE_RX.search(v):
        return "range"
    m = _VER_RX.search(v)
    if not m:
        return "none"
    return "range" if re.fullmatch(r"\d+", m.group(0)) else "exact"


def _engines(v):
    """(raw tokens, normalised tokens): a transport suffix ("nmap-udp") reads as its engine, but the version-only
    and NSE tokens keep their full name because they mean something different from plain nmap."""
    raw = evidence.tokens(v.get("source"))
    known = evidence.ACTIVE | evidence.PASSIVE
    out = set()
    for t in raw:
        base = t.split("-", 1)[0]
        out.add(t if (t in known or t in VERSION_ONLY or t == "nmap-nse" or base not in known) else base)
    return raw, out


def assess(v, port=None):
    """(confidence, why) for one finding. `v`: a finding dict or vulns row (source, vuln_id, kev, info, name ...);
    `port`: the port record it sits on (product, version, extrainfo, service), when known."""
    port = port or {}
    info = _info(v)
    raw, toks = _engines(v)
    kev = bool(v.get("kev"))
    vid = str(v.get("vuln_id") or "")
    probes = {t for t in toks if (t in evidence.ACTIVE - evidence.DISCOVERY or t == "nmap-nse")
              and t not in VERSION_ONLY and t not in SCANNERS}
    # 1. a probe measured it
    if probes:
        eng = sorted(probes, key=lambda t: (t != "nmap-nse", t))[0]
        what = _PROBE_NAME.get(eng, eng)
        script = info.get("script") or info.get("template") or ""
        state = str(info.get("state") or "").upper()
        if eng == "nmap-nse" and "LIKELY" in state and len(probes) == 1:
            return "likely", (f"{what} ({script}) answered LIKELY VULNERABLE: the service behaves like a vulnerable "
                              "build, but the check could not prove it.")
        src = f"{what} ({script})" if script else what
        if str(v.get("category") or "").lower().startswith("service exposure"):
            return "confirmed", f"Measured: {src} found the service open and answering on this port."
        return "confirmed", f"Proved by a probe: {src} tested the service and saw the weakness in its answer."
    # 2. a vulnerability scanner reported it (its own checks; not re-tested by this console)
    scanners = sorted(t for t in toks if t in SCANNERS)
    if scanners:
        return "likely", f"Reported by {_SCANNER_NAME.get(scanners[0], scanners[0])}; this console did not re-test it."
    # 3. a version match
    if any(t in VERSION_ONLY for t in raw):
        product = " ".join(x for x in (port.get("product") or "", port.get("version") or "") if x).strip() \
            or str(info.get("product") or "").strip()
        cv = _cpe_version(info.get("cpe"))
        ver = str(port.get("version") or "").strip() or cv
        precision = version_precision(ver or info.get("product"))
        distro = distro_of(port.get("product"), port.get("version"), port.get("extrainfo"), info.get("product"),
                           info.get("cpe"), v.get("name"))
        label = product or "the detected version"
        backport = (f" The banner shows a {distro} package build; {distro} backports security fixes without changing "
                    "the upstream version number, so the installed package may already be patched — check the "
                    "package changelog (or an authenticated scan) before acting.") if distro else ""
        if kev:
            return "likely", (f"Version match: {label} is in the affected range of {vid or 'this CVE'}, which CISA lists "
                              "as exploited in the wild (KEV). Not exploited by this scan." + backport)
        if distro:
            return "possible", f"Version match only on {label}." + backport
        if precision != "exact":
            return "possible", (f"Version match on an imprecise version ({ver or 'none reported'}): the exact build "
                                "is unknown, so the CVE may not apply.")
        return "likely", (f"Version match: {label} (an exact version from the service banner / CPE) is in the affected "
                          f"range of {vid or 'this CVE'}. Not exploited by this scan to prove it.")
    # 4. a third-party claim
    passive = sorted(t for t in toks if t in evidence.PASSIVE)
    if passive:
        return "possible", (f"Reported by {passive[0]} (a third-party database, from its own banner grab); "
                            "not measured by our scans." + (" The CVE is on CISA KEV." if kev else ""))
    disc = sorted(t for t in toks if t in evidence.DISCOVERY)
    if disc:
        return "possible", f"Only seen by port discovery ({disc[0]}): no service-level engine confirmed it."
    return "possible", "No engine we can attribute reported this finding."


def view_class(evidence_class, confidence):
    """The evidence bucket a finding is listed under on the Vulnerabilities page: `active` holds everything we
    measured plus every confirmed / likely finding (a version match on an exact version is a work item, even though
    its source token is our own CVE matcher rather than a packet engine)."""
    return "active" if confidence in SHOWN_BY_DEFAULT else evidence_class


def sql_shown(col="confidence"):
    """SQL predicate: the finding is confirmed or likely."""
    return f"COALESCE({col},'') IN ('confirmed','likely')"


def _port_map(ip):
    from . import db
    return {r["port"]: r for r in db.rows("SELECT port, service, product, version, extrainfo FROM ports WHERE ip=? "
                                          "ORDER BY CASE WHEN state='open' THEN 0 ELSE 1 END", (ip,))[::-1]}


def refresh(ips=None, commit=True):
    """Re-assess stored findings (all, or those of `ips`) and write confidence + why. -> rows changed."""
    from . import db
    c = db.get_conn()
    if ips is None:
        hosts = [r["ip"] for r in db.rows("SELECT DISTINCT ip FROM vulns")]
    else:
        hosts = sorted({str(x) for x in ips if x})
    n = 0
    for ip in hosts:
        pm = _port_map(ip)
        for r in db.rows("SELECT id, port, vuln_id, name, source, kev, info, category, confidence, confidence_why "
                         "FROM vulns WHERE ip=?", (ip,)):
            conf, why = assess(r, pm.get(r["port"]))
            if conf != r["confidence"] or why != r["confidence_why"]:
                c.execute("UPDATE vulns SET confidence=?, confidence_why=? WHERE id=?", (conf, why, r["id"]))
                n += 1
    if commit:
        c.commit()
    return n

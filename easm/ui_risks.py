"""Risks view (read-only): every finding and exposure grouped by risk type instead of one row per host.

GET /api/easm/risks                    one row per risk type, with how many assets it touches
GET /api/easm/risks/{key}/assets       the affected assets of one risk type (paged; `ids=1` for finding ids; csv)

Risk types come from two kinds of data the console already holds:
  * findings      vulns rows grouped by vuln_id (CVE or check id); triage happens on the findings themselves
                  (POST /api/easm/vulns/bulk). Telecom exposure roll-ups are left out, as everywhere else.
  * exposures     derived from the inventory, never stored: risky services on open ports (RDP, Telnet, SMB,
                  databases, Redis, Elasticsearch, SNMP, ...), certificates (expired, expiring, self-signed, weak
                  signature or key), weak TLS (deprecated protocol, grade F), web services (missing security
                  headers, login / admin panels, cleartext HTTP, default pages, directory listings) and dangling
                  sub-domains (takeover candidates, triaged on the Takeover Risk page).

Finding risks count the findings of ?evidence= (easm/vulnview.py): active by default | passive | all; each finding
risk also carries endpoints_active / endpoints_all (its open findings of each kind). Retired version-only CVEs never
show.

Keys: f:<vuln_id> · svc:<slug> · cert:<check> · tls:<check> · web:<check> (web:hdr:<header>) · dns:<check>.

Status per risk: open / in progress / accepted / fixed counts of its affected items. Exposures from ports count a
closed port as fixed; certificate and web checks have no history, so only open counts there. "New" counts open items
first seen in (or, for an expired certificate, expired since) the latest finished scan of the item's seed.
Everything is aggregated in SQL per source (ports and vulns) or over the few thousand certificate / web rows in one
pass, so the list answers in tens of milliseconds on thousands of hosts."""
import csv
import hashlib
import io
import re
import time
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import Response

from . import db, table_mem, ui_certweb, vulnview
from . import table_query as tq
from .ui_exposure import _ended

router = APIRouter()

SEV_RANK = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}
SEV_ORDER = ["critical", "high", "medium", "low", "info"]
CATEGORIES = [("vulnerability", "Vulnerability"), ("misconfiguration", "Misconfiguration"),
              ("service", "Exposed service"), ("certificate", "Certificate"), ("tls", "Weak TLS"),
              ("web", "Web"), ("dns", "DNS")]
CAT_LABEL = dict(CATEGORIES)
SLA_DAYS = {"critical": 7, "high": 14, "medium": 30, "low": 90, "info": 90}   # same targets as the remediation hub
_NOT_TELCO = "v.vuln_id NOT LIKE 'telco-exposure-%'"
_SIZE_MAX = 500

# ------------------------------------------------------------------ exposure catalogue (risky services on open ports)
# slug, name, severity, ports, service names, why it matters, what to do. The first entry that matches a port wins.
SERVICES = [
    ("smb", "SMB / NetBIOS file sharing exposed", "critical", (445, 139), ("microsoft-ds", "netbios-ssn", "smb"),
     "Windows file sharing on the internet is the classic worm and ransomware entry point (EternalBlue-class bugs, "
     "relay and brute-force attacks).", "Block TCP 139/445 at the edge; share files over a VPN or a managed transfer service."),
    ("docker", "Docker or container API exposed", "critical", (2375, 2376), ("docker",),
     "An open Docker API hands over the host: anyone can start a privileged container.",
     "Bind the Docker socket locally, require TLS client certificates and block TCP 2375/2376 at the edge."),
    ("rdp", "Remote Desktop (RDP) exposed", "high", (3389,), ("ms-wbt-server", "rdp", "ms-term-serv"),
     "RDP is a top ransomware entry point: password spraying and RDP vulnerabilities (BlueKeep-class).",
     "Put RDP behind a VPN or a remote-desktop gateway with MFA, and block TCP 3389 at the edge."),
    ("telnet", "Telnet exposed", "high", (23, 2323), ("telnet",),
     "Clear-text remote administration: passwords and sessions can be read on the path, and devices are brute-forced.",
     "Disable Telnet and manage the device over SSH from the management network only."),
    ("vnc", "VNC remote control exposed", "high", (5900, 5901, 5902, 5903), ("vnc",),
     "Remote control of a desktop, often with a weak or no password.", "Remove VNC from the internet; reach it over a VPN."),
    ("winrm", "Windows Remote Management exposed", "high", (5985, 5986), ("wsman", "winrm"),
     "Remote PowerShell on the internet invites password spraying against domain accounts.",
     "Allow WinRM only from management addresses or a VPN."),
    ("kubernetes", "Kubernetes API or kubelet exposed", "high", (6443, 10250, 10255), ("kubernetes", "kubelet"),
     "A reachable cluster API or kubelet can leak workloads and secrets or allow code execution.",
     "Restrict the API server to known addresses and disable anonymous kubelet access."),
    ("ipmi", "IPMI / BMC management exposed", "high", (623,), ("ipmi", "asf-rmcp"),
     "Out-of-band management with known protocol weaknesses (password hash disclosure).",
     "Move BMC interfaces to an isolated management network."),
    ("mysql", "MySQL database exposed", "high", (3306,), ("mysql",),
     "A database listener on the internet is brute-forced and exploited directly.",
     "Bind the database to internal addresses and block TCP 3306 at the edge; reach it through the application tier or a VPN."),
    ("postgresql", "PostgreSQL database exposed", "high", (5432,), ("postgresql", "postgres"),
     "A database listener on the internet is brute-forced and exploited directly.",
     "Bind PostgreSQL to internal addresses (listen_addresses), tighten pg_hba.conf and block TCP 5432 at the edge."),
    ("mssql", "Microsoft SQL Server exposed", "high", (1433,), ("ms-sql-s", "mssql"),
     "A database listener on the internet is brute-forced and exploited directly.",
     "Block TCP 1433 at the edge and allow SQL Server only from the application tier."),
    ("oracle", "Oracle database listener exposed", "high", (1521,), ("oracle", "oracle-tns"),
     "An Oracle listener on the internet is brute-forced and exploited directly (often billing or subscriber data).",
     "Allow the listener only from the application tier (valid node checking) and block TCP 1521 at the edge."),
    ("mongodb", "MongoDB exposed", "high", (27017, 27018), ("mongodb", "mongod"),
     "Internet-facing MongoDB instances are routinely wiped and ransomed.",
     "Bind MongoDB to internal addresses, enable authentication and block TCP 27017 at the edge."),
    ("redis", "Redis exposed", "high", (6379,), ("redis",),
     "Redis usually runs without authentication; an open instance leaks data and can be turned into code execution.",
     "Bind Redis to internal addresses, enable ACLs / requirepass and block TCP 6379 at the edge."),
    ("elasticsearch", "Elasticsearch exposed", "high", (9200, 9300), ("elasticsearch",),
     "Open Elasticsearch clusters are a frequent source of large data leaks.",
     "Enable security (authentication and TLS), bind to internal addresses and block TCP 9200/9300 at the edge."),
    ("memcached", "Memcached exposed", "high", (11211,), ("memcache", "memcached"),
     "Leaks cached data and is abused for UDP amplification attacks.", "Bind Memcached to localhost / internal addresses and disable UDP."),
    ("snmp", "SNMP exposed", "medium", (161,), ("snmp",),
     "SNMP v1/v2c leaks device configuration and is abused for amplification; default communities are guessed.",
     "Allow SNMP only from the management network and use SNMPv3 with authentication."),
    ("ftp", "FTP exposed", "medium", (21,), ("ftp",),
     "Clear-text file transfer: credentials and files can be read on the path; anonymous access is common.",
     "Replace FTP with SFTP / FTPS and disable anonymous login."),
    ("ldap", "LDAP directory exposed", "medium", (389,), ("ldap",),
     "A directory on the internet can leak accounts and is used for amplification and password spraying.",
     "Allow LDAP only from internal networks; use LDAPS where it must be reachable."),
    ("nfs", "NFS / RPC portmapper exposed", "medium", (111, 2049), ("rpcbind", "nfs"),
     "Remote file systems and the portmapper leak shares and are abused for amplification.", "Block TCP/UDP 111 and 2049 at the edge."),
    ("rsync", "rsync exposed", "medium", (873,), ("rsync",),
     "Unauthenticated rsync modules often expose backups.", "Require authentication on every module or remove rsync from the internet."),
    ("mqtt", "MQTT broker exposed", "medium", (1883,), ("mqtt",),
     "Brokers without authentication leak device telemetry and accept commands.", "Require authentication and TLS (8883), or restrict to known clients."),
    ("pptp", "PPTP VPN exposed", "medium", (1723,), ("pptp",),
     "PPTP's MS-CHAPv2 authentication is broken; captured handshakes can be cracked.",
     "Retire PPTP and move users to IKEv2/IPsec, WireGuard or an SSL VPN with MFA."),
    ("bgp", "BGP speaker reachable from the internet", "medium", (179,), ("bgp",),
     "A routing session port open to everyone invites session resets and hijack attempts.",
     "Allow TCP 179 only from configured peers (infrastructure ACLs, GTSM, TCP-AO / MD5)."),
    ("tftp", "TFTP exposed", "medium", (69,), ("tftp",),
     "Unauthenticated file transfer, often holding device configurations.", "Remove TFTP from the internet."),
]
SVC_BY_SLUG = {s[0]: s for s in SERVICES}

CERT_CHECKS = {
    "cert:expired": ("Expired TLS certificate", "high", "certificate",
                     "Browsers and clients reject the service or users learn to click through warnings.",
                     "Renew the certificate and install the full chain on every endpoint that serves it; automate renewal."),
    "cert:expiring": ("TLS certificate expires within 30 days", "medium", "certificate",
                      "The service breaks for every client the day the certificate expires.",
                      "Renew before the expiry date and automate renewal (ACME) so it does not recur."),
    "cert:self_signed": ("Self-signed TLS certificate", "medium", "certificate",
                         "Clients cannot verify the server, so the connection can be intercepted.",
                         "Replace with a certificate from a trusted public CA (or the internal CA, for internal-only services)."),
    "cert:weak_signature": ("Certificate signed with SHA-1 or MD5", "medium", "certificate",
                            "Collisions against these hashes are practical; clients distrust such certificates.",
                            "Reissue the certificate with a SHA-256 (or stronger) signature."),
    "cert:weak_key": ("Certificate with a key shorter than 2048 bits", "medium", "certificate",
                      "Short RSA keys can be factored; clients reject them.", "Reissue with an RSA 2048+ or ECDSA P-256 key."),
    "tls:weak_protocol": ("Deprecated TLS / SSL protocol enabled", "medium", "tls",
                          "SSLv3, TLS 1.0 and TLS 1.1 have known attacks and are rejected by modern clients and PCI DSS.",
                          "Disable SSLv3, TLS 1.0 and TLS 1.1; offer TLS 1.2 and 1.3 only."),
    "tls:grade_f": ("TLS configuration graded F", "high", "tls",
                    "The grade combines certificate, protocol and cipher problems that make the connection untrustworthy.",
                    "Fix the certificate chain and disable weak protocols and ciphers, then re-test the endpoint."),
}
_HEADERS = {   # missing header -> (display name, severity, why, fix)
    "strict-transport-security": ("Strict-Transport-Security", "low",
                                  "Without HSTS a first plain-HTTP request can be downgraded and intercepted.",
                                  "Send Strict-Transport-Security: max-age=31536000; includeSubDomains on every HTTPS response."),
    "content-security-policy": ("Content-Security-Policy", "low",
                                "Without a CSP an injected script runs with the page's full privileges.",
                                "Send a Content-Security-Policy that limits script sources (start in report-only mode)."),
    "x-frame-options": ("X-Frame-Options", "low", "The page can be framed by another site (clickjacking).",
                        "Send X-Frame-Options: DENY (or CSP frame-ancestors 'none')."),
    "x-content-type-options": ("X-Content-Type-Options", "info", "Browsers may MIME-sniff responses into executable types.",
                               "Send X-Content-Type-Options: nosniff."),
}
DEFAULT_PAGE_RE = re.compile(r"(?i)(welcome to nginx|apache2? (ubuntu|debian|centos)? ?default page|it works!|iis windows server|"
                             r"test page for the (apache|nginx)|default web site page|welcome to centos|plesk default page)")
DIRLIST_RE = re.compile(r"(?i)^\s*(index of /|directory listing for)")
WEB_CHECKS = {
    "web:cleartext_login": ("Login or admin page served over plain HTTP", "high", "web",
                            "Credentials typed into this page cross the network unencrypted.",
                            "Serve the page over HTTPS only and redirect HTTP to HTTPS; consider taking admin panels off the internet."),
    "web:panel": ("Login or admin panel exposed", "medium", "web",
                  "Internet-facing login and administration pages are brute-forced and are the first target for product exploits.",
                  "Restrict administration interfaces to a VPN or allow-listed addresses and require MFA on the rest."),
    "web:dir_listing": ("Directory listing enabled", "medium", "web",
                        "Listing files lets anyone browse and download what the server holds.",
                        "Disable automatic indexes (autoindex off / Options -Indexes)."),
    "web:cleartext": ("Web service without HTTPS", "low", "web",
                      "Content and cookies cross the network unencrypted and can be modified on the path.",
                      "Serve the site over HTTPS and redirect HTTP to HTTPS."),
    "web:default_page": ("Default web server page", "low", "web",
                         "A default page usually marks an unmanaged or forgotten server that nobody patches.",
                         "Decommission the server or deploy the intended site; remove the default content."),
}
for _h, (_n, _s, _w, _f) in _HEADERS.items():
    WEB_CHECKS["web:hdr:" + _h] = (f"Missing security header: {_n}", _s, "web", _w, _f)
DNS_CHECKS = {
    "dns:takeover": ("Sub-domain takeover (dangling DNS, confirmed)", "high", "dns",
                     "The sub-domain points at a third-party resource nobody owns any more; whoever claims it serves "
                     "content (and can get certificates) under your domain.",
                     "Remove or repoint the CNAME, or reclaim the resource at the provider."),
    "dns:takeover_potential": ("Sub-domain points at a takeover-prone service", "low", "dns",
                               "The CNAME targets a provider where unclaimed resources can be registered by anyone; "
                               "the scan could not prove it is claimed.",
                               "Confirm the resource is yours at the provider; remove the record if it is not used."),
}
_WEAK_SIG_RE = re.compile(r"(?<![a-z0-9])(sha-?1|md5|md2)(?![0-9])")
_TAKEOVER_STATUS = {"open": "open", "acknowledged": "in_progress", "resolved": "fixed", "ignored": "accepted"}


# ------------------------------------------------------------------ helpers
def _int(v, default, lo, hi):
    try:
        n = int(str(v).strip())
    except (TypeError, ValueError):
        return default
    return max(lo, min(hi, n))


def _sev(s):
    s = str(s or "").strip().lower()
    return s if s in SEV_RANK else "info"


def _ip_key(ip):
    try:
        return (0,) + tuple(int(x) for x in str(ip).split("."))
    except ValueError:
        return (1, str(ip))


def finding_category(vid, name):
    """Risk category of a finding from its id and name."""
    v, n = str(vid or "").upper(), str(name or "").lower()
    if v.startswith("CVE-"):
        return "vulnerability"
    if "CERT" in v or "certificate" in n or "EXPIRED" in v:
        return "certificate"
    if any(x in v for x in ("TLS", "SSL")) or any(x in n for x in ("tls", "ssl", "cipher")):
        return "tls"
    if v.startswith("HTTP") or v.startswith("WEB") or "header" in n or "http" in n:
        return "web"
    return "misconfiguration"


def _generic_fix(vid):
    if str(vid or "").upper().startswith("CVE-"):
        return f"Apply the vendor fix for {vid} (upgrade to a patched release) or the mitigation in the vendor advisory."
    return "Review the finding on each affected asset and fix the configuration that triggers it."


def _thresholds(c):
    """Seed id -> start time of that seed's latest finished scan (also via targets.last_scan_id, as Exposure does)."""
    out = {}
    for tid, st in c.execute(f"SELECT target_id, MAX(started_at) FROM scans WHERE {_ended()} AND target_id IS NOT NULL GROUP BY target_id"):
        if st:
            out[tid] = st
    for tid, st in c.execute(f"SELECT t.id, s.started_at FROM targets t JOIN scans s ON s.id=t.last_scan_id WHERE {_ended('s.')}"):
        if st and st > out.get(tid, ""):
            out[tid] = st
    return out


def _thr_cte(thr):
    """A VALUES table thr(tid, st) for SQL joins (an empty one when no scan has finished yet)."""
    if not thr:
        return "thr(tid, st) AS (SELECT NULL, NULL WHERE 0)", []
    prm = []
    for k, v in thr.items():
        prm += [k, v]
    return "thr(tid, st) AS (VALUES " + ",".join(["(?,?)"] * len(thr)) + ")", prm


def _svc_case(alias="p"):
    """SQL CASE that names the catalogue slug of a port row (NULL when the service is not a risky one)."""
    parts, prm = [], []
    for slug, _n, _s, ports, names, _w, _f in SERVICES:
        parts.append(f"WHEN {alias}.port IN ({','.join('?' * len(ports))}) OR LOWER(COALESCE({alias}.service,'')) IN "
                     f"({','.join('?' * len(names))}) THEN ?")
        prm += list(ports) + list(names) + [slug]
    return "CASE " + " ".join(parts) + " END", prm


def _scope(p):
    """(target id or None, set of the target's addresses or None)."""
    t = str(p.get("target") or p.get("target_id") or "").strip()
    if not t.isdigit():
        return None, None
    tid = int(t)
    msql, mprm = db.seed_host_sql(tid, "h")   # the seed's hosts, its range / domain included, as the seed list counts
    return tid, {r["ip"] for r in db.rows(f"SELECT h.ip FROM hosts h WHERE {msql}", mprm)}


def _seed_scope(tid, col=None):
    """(" AND ...", params) keeping rows of seed `tid`'s hosts: on the hosts alias h, or on an ip column `col`."""
    msql, mprm = db.seed_host_sql(tid, "sh")
    if col:
        return f" AND {col} IN (SELECT sh.ip FROM hosts sh WHERE {msql})", list(mprm)
    return f" AND h.ip IN (SELECT sh.ip FROM hosts sh WHERE {msql})", list(mprm)


def _risk(key, name, severity, category, kind, source, why="", fix="", generic=False):
    return {"key": key, "name": name, "severity": severity, "category": category, "category_label": CAT_LABEL[category],
            "kind": kind, "source": source, "vuln_id": "", "affected": 0, "endpoints": 0, "open": 0, "in_progress": 0,
            "accepted": 0, "fixed": 0, "new": 0, "kev": 0, "epss": None, "cvss": None, "first_seen": None, "last_seen": None,
            "description": why, "remediation": fix, "remediation_generic": generic, "triage": kind == "finding",
            "sla_days": SLA_DAYS[severity], "sla_due": None, "overdue": False, "owner": "", "ports": []}


def _mm(r, first, last):
    if first and (r["first_seen"] is None or first < r["first_seen"]):
        r["first_seen"] = first
    if last and (r["last_seen"] is None or last > r["last_seen"]):
        r["last_seen"] = last


# ------------------------------------------------------------------ sources
def _kind_sql(kind):
    """Rows of the finding kind at any status (the status filters are the page's own), never a retired row."""
    return f"v.status<>'{vulnview.RETIRED}' AND {vulnview.evidence_sql(kind, 'v')}"


def _finding_risks(c, thr, tid, kind="active"):
    cte, cprm = _thr_cte(thr)
    scope, sprm = ("", [])
    if tid is not None:
        scope, sprm = _seed_scope(tid)
    act = "v.status IN ('open','in-progress')"
    actv = vulnview.active_evidence_sql("v")
    rows = c.execute(f"""WITH {cte}
        SELECT v.vuln_id, MAX(v.name) name, MAX(CASE LOWER(v.severity) WHEN 'critical' THEN 5 WHEN 'high' THEN 4 WHEN 'medium' THEN 3
                 WHEN 'low' THEN 2 ELSE 1 END) sev, MAX(COALESCE(v.kev,0)) kev, MAX(v.epss) epss, MAX(v.cvss) cvss,
               COUNT(DISTINCT CASE WHEN {act} THEN v.ip END) affected, SUM({act}) endpoints,
               SUM(v.status='open') open_n, SUM(v.status='in-progress') prog, SUM(v.status='accepted') acc, SUM(v.status='fixed') fixed,
               SUM(CASE WHEN {act} AND thr.st IS NOT NULL AND v.first_seen>=thr.st THEN 1 ELSE 0 END) new_n,
               MIN(v.first_seen) first_seen, MAX(v.last_seen) last_seen, MIN(CASE WHEN {act} THEN v.first_seen END) active_first,
               MAX(NULLIF(TRIM(v.remediation),'')) remediation, MAX(v.category) vcat
        FROM vulns v LEFT JOIN hosts h ON h.ip=v.ip LEFT JOIN thr ON thr.tid=h.target_id
        WHERE COALESCE(v.vuln_id,'')<>'' AND {_NOT_TELCO} AND {_kind_sql(kind)}{scope} GROUP BY v.vuln_id""", cprm + sprm).fetchall()
    both = {r[0]: (r[1] or 0, r[2] or 0) for r in c.execute(f"""SELECT v.vuln_id, SUM(CASE WHEN {actv} THEN 1 ELSE 0 END), COUNT(*)
        FROM vulns v LEFT JOIN hosts h ON h.ip=v.ip WHERE {vulnview.open_sql('v')}{scope} GROUP BY v.vuln_id""", sprm)}
    hub = {r[0]: r for r in c.execute("SELECT sig, owner, status FROM remediation")}
    out = []
    for r in rows:
        sev = SEV_ORDER[5 - (r["sev"] or 1)]
        vid, name = r["vuln_id"], r["name"] or r["vuln_id"]
        x = _risk("f:" + vid, name, sev, finding_category(vid, name), "finding", "finding",
                  fix=r["remediation"] or _generic_fix(vid), generic=not r["remediation"])
        x.update({"vuln_id": vid, "affected": r["affected"] or 0, "endpoints": r["endpoints"] or 0, "open": r["open_n"] or 0,
                  "in_progress": r["prog"] or 0, "accepted": r["acc"] or 0, "fixed": r["fixed"] or 0, "new": r["new_n"] or 0,
                  "kev": int(r["kev"] or 0), "epss": r["epss"], "cvss": r["cvss"], "first_seen": r["first_seen"],
                  "last_seen": r["last_seen"], "engine_category": r["vcat"] or "",
                  "endpoints_active": both.get(vid, (0, 0))[0], "endpoints_all": both.get(vid, (0, 0))[1]})
        if r["active_first"]:
            x["_active_first"] = r["active_first"]
        sig = hashlib.sha1(f"{sev}|{r['remediation'] or name}".encode()).hexdigest()[:16]   # the remediation hub's key
        if sig in hub:
            x["owner"] = hub[sig]["owner"] or ""
            x["hub_status"] = hub[sig]["status"] or ""
        x["hub_sig"] = sig
        out.append(x)
    return out


def _service_risks(c, thr, tid):
    cte, cprm = _thr_cte(thr)
    case, kprm = _svc_case()
    scope, sprm = ("", [])
    if tid is not None:
        scope, sprm = _seed_scope(tid)
    rows = c.execute(f"""WITH {cte}, m AS (SELECT {case} k, p.ip, p.port, p.state, p.first_seen, p.last_seen, thr.st
                                       FROM ports p LEFT JOIN hosts h ON h.ip=p.ip LEFT JOIN thr ON thr.tid=h.target_id
                                       WHERE 1=1{scope})
        SELECT k, COUNT(DISTINCT CASE WHEN state='open' THEN ip END) affected, SUM(state='open') open_n,
               SUM(state<>'open') fixed, SUM(CASE WHEN state='open' AND st IS NOT NULL AND first_seen>=st THEN 1 ELSE 0 END) new_n,
               MIN(first_seen) first_seen, MAX(last_seen) last_seen, MIN(CASE WHEN state='open' THEN first_seen END) active_first,
               GROUP_CONCAT(DISTINCT port) ports
        FROM m WHERE k IS NOT NULL GROUP BY k""", cprm + kprm + sprm).fetchall()
    out = []
    for r in rows:
        slug, name, sev, _ports, _names, why, fix = SVC_BY_SLUG[r["k"]]
        x = _risk("svc:" + slug, name, sev, "service", "exposure", "service", why, fix)
        x.update({"affected": r["affected"] or 0, "endpoints": r["open_n"] or 0, "open": r["open_n"] or 0, "fixed": r["fixed"] or 0,
                  "new": r["new_n"] or 0, "first_seen": r["first_seen"], "last_seen": r["last_seen"],
                  "ports": sorted({int(p) for p in str(r["ports"] or "").split(",") if p.strip().isdigit()})})
        if r["active_first"]:
            x["_active_first"] = r["active_first"]
        out.append(x)
    return out


def _cert_items(ips, thr_ip):
    """(key, cert, is_new) for every certificate problem on an open TLS endpoint."""
    certs, _g, _i = ui_certweb._load_certs()
    now = datetime.now(timezone.utc)
    for ct in certs:
        if ips is not None and ct["ip"] not in ips:
            continue
        st = thr_ip.get(ct["ip"])
        new = bool(st and (ct.get("first") or "") >= st)
        keys = []
        if ct["days"] is not None and ct["days"] < 0:
            dt = ui_certweb._parse_dt(ct.get("expires"))
            exp_new = bool(st and dt is not None and dt >= (ui_certweb._parse_dt(st) or now))
            keys.append(("cert:expired", new or exp_new))
        elif ct["days"] is not None and ct["days"] < 30:
            keys.append(("cert:expiring", new))
        if ct["self_signed"]:
            keys.append(("cert:self_signed", new))
        sig = str(ct.get("sig") or "").lower()
        if _WEAK_SIG_RE.search(sig):
            keys.append(("cert:weak_signature", new))
        m = re.search(r"(?i)\brsa\D*(\d{3,5})", str(ct.get("ksize") or ""))
        if m and int(m.group(1)) < 2048:
            keys.append(("cert:weak_key", new))
        if ct["weak"]:
            keys.append(("tls:weak_protocol", new))
        if str(ct.get("grade") or "").upper() == "F":
            keys.append(("tls:grade_f", new))
        for k, n in keys:
            yield k, ct, n


def _cert_risks(ips, thr_ip):
    acc = {}
    for k, ct, new in _cert_items(ips, thr_ip):
        name, sev, cat, why, fix = CERT_CHECKS[k]
        x = acc.get(k)
        if x is None:
            x = acc[k] = _risk(k, name, sev, cat, "exposure", "certificate", why, fix)
            x["_ips"] = set()
        x["_ips"].add(ct["ip"])
        x["open"] += 1
        x["new"] += 1 if new else 0
        _mm(x, ct.get("first"), ct.get("last"))
    for x in acc.values():
        x["affected"], x["endpoints"] = len(x.pop("_ips")), x["open"]
        x["_active_first"] = x["first_seen"]
    return list(acc.values())


def _web_rows(ips):
    rows = db.rows("SELECT ip, port, scheme, url, status, title, server, missing_headers, tls_grade, first_seen, last_seen FROM web")
    return [r for r in rows if ips is None or r["ip"] in ips]


def _web_keys(r):
    keys = []
    title, scheme = str(r.get("title") or ""), str(r.get("scheme") or "").lower()
    try:
        status = int(r.get("status") or 0)
    except (TypeError, ValueError):
        status = 0
    panel = bool(title.strip()) and bool(ui_certweb.PANEL_RE.search(title))
    if panel:
        keys.append("web:panel")
        if scheme == "http" and status < 300:   # an HTTP page that redirects to HTTPS is fine
            keys.append("web:cleartext_login")
    if DIRLIST_RE.search(title):
        keys.append("web:dir_listing")
    if DEFAULT_PAGE_RE.search(title):
        keys.append("web:default_page")
    if scheme == "http" and 200 <= status < 300:
        keys.append("web:cleartext")
    for h in ui_certweb._jlist(r.get("missing_headers")):
        h = str(h).strip().lower()
        if h not in _HEADERS or (h == "strict-transport-security" and scheme != "https"):
            continue   # HSTS only means something on an HTTPS response
        if status >= 300:
            continue   # a redirect or an error page is not the page the headers protect
        keys.append("web:hdr:" + h)
    return keys


def _web_risks(ips, thr_ip):
    acc = {}
    for r in _web_rows(ips):
        st = thr_ip.get(r["ip"])
        new = bool(st and (r.get("first_seen") or "") >= st)
        for k in _web_keys(r):
            name, sev, cat, why, fix = WEB_CHECKS[k]
            x = acc.get(k)
            if x is None:
                x = acc[k] = _risk(k, name, sev, cat, "exposure", "web", why, fix)
                x["_ips"] = set()
            x["_ips"].add(r["ip"])
            x["open"] += 1
            x["new"] += 1 if new else 0
            _mm(x, r.get("first_seen"), r.get("last_seen"))
    for x in acc.values():
        x["affected"], x["endpoints"] = len(x.pop("_ips")), x["open"]
        x["_active_first"] = x["first_seen"]
    return list(acc.values())


def _takeover_rows(tid):
    w, prm = "", []
    if tid is not None:
        w, prm = " WHERE target_id=?", [tid]
    return db.rows(f"SELECT id, target_id, host, cname, service, severity, status, confidence, COALESCE(state,'open') state, evidence, "
                   f"first_seen, last_seen FROM takeovers{w}", prm)


def _takeover_key(r):
    return "dns:takeover" if str(r.get("confidence") or "") == "confirmed" else "dns:takeover_potential"


def _dns_risks(tid, thr):
    acc = {}
    for r in _takeover_rows(tid):
        k = _takeover_key(r)
        name, sev, cat, why, fix = DNS_CHECKS[k]
        x = acc.get(k)
        if x is None:
            x = acc[k] = _risk(k, name, sev, cat, "exposure", "dns", why, fix)
            x["_hosts"], x["_af"] = set(), None
        bucket = _TAKEOVER_STATUS.get(r["state"], "open")
        x[bucket] += 1
        if bucket in ("open", "in_progress"):
            x["_hosts"].add(r["host"])
            st = thr.get(r.get("target_id"))
            if st and (r.get("first_seen") or "") >= st:
                x["new"] += 1
            if r.get("first_seen") and (x["_af"] is None or r["first_seen"] < x["_af"]):
                x["_af"] = r["first_seen"]
        _mm(x, r.get("first_seen"), r.get("last_seen"))
    for x in acc.values():
        x["affected"] = len(x.pop("_hosts"))
        x["endpoints"] = x["open"] + x["in_progress"]
        af = x.pop("_af")
        if af:
            x["_active_first"] = af
    return list(acc.values())


def _sla(x, now):
    af = x.pop("_active_first", None)
    if not af or not (x["open"] or x["in_progress"]):
        return
    d = ui_certweb._parse_dt(af)
    if d is None:
        return
    due = d + timedelta(days=x["sla_days"])
    x["sla_due"] = due.strftime("%Y-%m-%dT%H:%M:%SZ")
    x["overdue"] = now > due


def _thr_ip(c, thr):
    return {r[0]: thr.get(r[1]) for r in c.execute("SELECT ip, target_id FROM hosts")} if thr else {}


def build(tid=None, ips=None, kind="active"):
    """Every risk type over the whole surface (or one seed): (rows, latest scan start, ip -> threshold). Finding risks
    count the findings of `kind` (easm/vulnview.py)."""
    c = db.get_conn()
    thr = _thresholds(c)
    thr_ip = _thr_ip(c, thr)
    out = _finding_risks(c, thr, tid, kind) + _service_risks(c, thr, tid) + _cert_risks(ips, thr_ip) + _web_risks(ips, thr_ip) + _dns_risks(tid, thr)
    now = datetime.now(timezone.utc)
    for x in out:
        _sla(x, now)
    return out, (max(thr.values()) if thr else None), thr_ip


# ------------------------------------------------------------------ filters, sorting, summary
_STATUS_TEST = {
    "open": lambda x: (x["open"] + x["in_progress"]) > 0,
    "in-progress": lambda x: x["in_progress"] > 0,
    "accepted": lambda x: x["accepted"] > 0,
    "fixed": lambda x: x["fixed"] > 0,
    "all": lambda x: True,
}
_SORTS = {
    "severity": lambda x: (SEV_RANK[x["severity"]], x["kev"], x["affected"], x["epss"] or 0),
    "name": lambda x: x["name"].lower(), "category": lambda x: (x["category_label"], -SEV_RANK[x["severity"]]),
    "affected": lambda x: (x["affected"], SEV_RANK[x["severity"]]), "open": lambda x: (x["open"] + x["in_progress"], x["affected"]),
    "fixed": lambda x: x["fixed"], "accepted": lambda x: x["accepted"], "new": lambda x: (x["new"], SEV_RANK[x["severity"]]),
    "epss": lambda x: (x["epss"] or -1, x["kev"]), "cvss": lambda x: x["cvss"] or -1, "kev": lambda x: (x["kev"], SEV_RANK[x["severity"]]),
    "first_seen": lambda x: x["first_seen"] or "", "last_seen": lambda x: x["last_seen"] or "",
    "sla": lambda x: (x["sla_due"] is None, x["sla_due"] or ""),
    "vuln_id": lambda x: (x["vuln_id"] or "").lower(), "owner": lambda x: (x["owner"] or "").lower(),
    "kind": lambda x: x["kind"], "endpoints": lambda x: x["endpoints"],
}
_DEFAULT_DIR = {"name": "asc", "category": "asc", "sla": "asc"}


def _lst(v):
    return [x.strip().lower() for x in str(v or "").split("|") if x.strip()]


def _match_q(x, q):
    hay = " ".join([x["key"], x["name"], x["vuln_id"], x["category_label"], x["description"], x["remediation"],
                    " ".join(str(p) for p in x["ports"])]).lower()
    return all(t in hay for t in q.split())


def apply_filters(rows, p, skip=()):
    st = str(p.get("status") or "open").strip().lower()
    test = _STATUS_TEST.get(st, _STATUS_TEST["open"])
    rows = [x for x in rows if test(x)]
    sev = _lst(p.get("severity"))
    if sev and "severity" not in skip:
        rows = [x for x in rows if x["severity"] in sev]
    cat = _lst(p.get("category"))
    if cat and "category" not in skip:
        rows = [x for x in rows if x["category"] in cat]
    kind = str(p.get("kind") or "").strip().lower()
    if kind in ("finding", "exposure"):
        rows = [x for x in rows if x["kind"] == kind]
    if str(p.get("kev") or "") in ("1", "true"):
        rows = [x for x in rows if x["kev"]]
    if str(p.get("new") or "") in ("1", "true"):
        rows = [x for x in rows if x["new"]]
    if str(p.get("overdue") or "") in ("1", "true"):
        rows = [x for x in rows if x["overdue"]]
    q = str(p.get("q") or "").strip().lower()
    if q:
        rows = [x for x in rows if _match_q(x, q)]
    return rows


def sort_rows(rows, p):
    sort = p.get("sort") if p.get("sort") in _SORTS else "severity"
    d = str(p.get("dir") or _DEFAULT_DIR.get(sort, "desc")).lower()
    rows = sorted(rows, key=lambda x: x["name"].lower())                           # stable tie-break
    rows = sorted(rows, key=lambda x: (SEV_RANK[x["severity"]], x["affected"]), reverse=True)
    return sorted(rows, key=_SORTS[sort], reverse=(d != "asc")), sort, ("asc" if d == "asc" else "desc")


def _assets_at_risk(rows, tid, kind="active"):
    """Distinct addresses (and sub-domains) affected by at least one of these risks."""
    c = db.get_conn()
    keys = {x["key"] for x in rows}
    seen = set()
    fids = [k[2:] for k in keys if k.startswith("f:")]
    scope, sprm = ("", [])
    if tid is not None:
        scope, sprm = _seed_scope(tid, "ip")
    for i in range(0, len(fids), 500):
        part = fids[i:i + 500]
        seen |= {r[0] for r in c.execute(f"SELECT DISTINCT ip FROM vulns v WHERE {vulnview.sql(kind, 'v')} AND vuln_id IN "
                                         f"({','.join('?' * len(part))}){scope}", part + sprm)}
    slugs = {k[4:] for k in keys if k.startswith("svc:")}
    if slugs:
        case, kprm = _svc_case()
        sc, scp = _seed_scope(tid, "p.ip") if tid is not None else ("", [])
        seen |= {r[0] for r in c.execute(f"SELECT DISTINCT ip FROM (SELECT {case} k, p.ip FROM ports p WHERE p.state='open'{sc}) "
                                         f"WHERE k IN ({','.join('?' * len(slugs))})", kprm + scp + list(slugs))}
    return seen


def _extra_assets(rows, ips, thr_ip):
    keys = {x["key"] for x in rows}
    seen = set()
    if any(k.startswith(("cert:", "tls:")) for k in keys):
        seen |= {ct["ip"] for k, ct, _n in _cert_items(ips, thr_ip) if k in keys}
    if any(k.startswith("web:") for k in keys):
        seen |= {r["ip"] for r in _web_rows(ips) if keys.intersection(_web_keys(r))}
    return seen


def _public(x):
    return {k: v for k, v in x.items() if not k.startswith("_")}


_CSV_COLS = [("key", "Risk key"), ("name", "Risk"), ("severity", "Severity"), ("category_label", "Category"), ("kind", "Kind"),
             ("vuln_id", "Finding id"), ("affected", "Affected assets"), ("endpoints", "Affected endpoints"), ("open", "Open"),
             ("in_progress", "In progress"), ("accepted", "Accepted"), ("fixed", "Fixed"), ("new", "New since last scan"),
             ("kev", "Known exploited (KEV)"), ("epss", "EPSS"), ("cvss", "CVSS"), ("first_seen", "First seen"),
             ("last_seen", "Last seen"), ("sla_due", "SLA due"), ("overdue", "Overdue"), ("owner", "Owner"),
             ("remediation", "Remediation")]


def _csv(name, cols, rows):
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow([label for _k, label in cols])
    for r in rows:
        w.writerow([_cell(r.get(k)) for k, _l in cols])
    return Response("\ufeff" + buf.getvalue(), media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="{name}"'})


def _cell(v):
    if v is None:
        return ""
    if isinstance(v, bool):
        return "yes" if v else "no"
    if isinstance(v, (list, tuple, set)):
        return ", ".join(str(x) for x in v)
    s = str(v)
    return "'" + s if s[:1] in ("=", "+", "-", "@") else s   # no spreadsheet formulas from scanned text


# the Risks table's columns (static/risks.js) over the per-request mem table: every one filters on the server
_RISK_TYPES = {"i": "INTEGER", "key": "TEXT", "name": "TEXT", "vuln_id": "TEXT", "severity": "TEXT", "category": "TEXT",
               "category_label": "TEXT", "kind": "TEXT", "affected": "INTEGER", "endpoints": "INTEGER", "open_n": "INTEGER",
               "accepted": "INTEGER", "fixed": "INTEGER", "new": "INTEGER", "kev": "INTEGER", "epss_pct": "REAL",
               "cvss": "REAL", "first_seen": "TEXT", "last_seen": "TEXT", "sla_due": "TEXT", "overdue": "INTEGER",
               "owner": "TEXT", "ports": "JSON"}
RISK_COLS = {
    "severity": tq.Col("c.severity", legacy="severity"),
    "name": tq.Col("c.name", text="c.name || ' ' || COALESCE(c.vuln_id,'') || ' ' || COALESCE(c.ports,'')"),
    "vuln_id": tq.Col("c.vuln_id"),
    "category": tq.Col("c.category", label="c.category_label", legacy="category"),
    "kind": tq.Col("c.kind"),
    "affected": tq.Col("c.affected"),
    "endpoints": tq.Col("c.endpoints"),
    "open": tq.Col("c.open_n"),
    "accepted": tq.Col("c.accepted"),
    "fixed": tq.Col("c.fixed"),
    "new": tq.Col("c.new"),
    "kev": tq.Col("CASE WHEN c.kev THEN 'yes' ELSE 'no' END"),
    "epss": tq.Col("c.epss_pct"),
    "cvss": tq.Col("c.cvss"),
    "first_seen": tq.Col("c.first_seen"),
    "last_seen": tq.Col("c.last_seen"),
    "sla": tq.Col("c.sla_due"),
    "owner": tq.Col("c.owner"),
    "port": tq.Col("c.ports", sortable=False, many=table_mem.json_many("ports")),
}


def _risk_where(p):
    """The page's severity / category pills as named clauses (a column's value list ignores its own) + column filters."""
    w = tq.Where()
    sev = _lst(p.get("severity"))
    if sev:
        w.add("severity", f"c.severity IN ({','.join('?' * len(sev))})", sev)
    cat = _lst(p.get("category"))
    if cat:
        w.add("category", f"c.category IN ({','.join('?' * len(cat))})", cat)
    tq.apply(w, RISK_COLS, p)
    return w


def _mem_risk(i, x):
    return {**x, "i": i, "open_n": x["open"] + x["in_progress"],
            "epss_pct": None if x["epss"] is None else round(float(x["epss"]) * 100, 2)}


@router.get("/api/easm/risks")
def risks(request: Request):
    """One row per risk type. Filters: evidence (active [default] | passive | all: which findings the finding risks
    count), status (open [default] | in-progress | accepted | fixed | all), severity
    (critical|high|..., | for several), category (vulnerability|misconfiguration|service|certificate|tls|web|dns),
    kind (finding|exposure), kev=1, new=1, overdue=1, q (name, CVE / check id, port), target (seed id).
    Column filters (easm/table_query.py) on every table column: severity, name, vuln_id, category, kind, affected,
    endpoints, open, accepted, fixed, new (numbers), kev (yes|no), epss (percent), cvss, first_seen / last_seen / sla
    (dates), owner, port — f_/q_/min_/max_/from_/to_<col>; values=<col> answers a column's value list (counted over
    every other filter).
    Sort: sort (severity [default] | affected | open | new | epss | cvss | kev | name | category | first_seen |
    last_seen | sla | fixed | accepted | vuln_id | owner | kind | endpoints) + dir. format=csv downloads every matching
    row."""
    t0 = time.perf_counter()
    p = dict(request.query_params)
    if p.get("values") and p["values"] not in RISK_COLS:
        raise HTTPException(400, f"unknown column {p['values']!r}")
    tid, ips = _scope(p)
    vk = vulnview.kind(p)
    all_rows, since, thr_ip = build(tid, ips, vk)
    # status / kind / KEV / new / past-SLA toggles and the search box narrow the list before the column filters
    base = apply_filters(all_rows, p, skip=("severity", "category"))
    frm = table_mem.load("risks", [_mem_risk(i, x) for i, x in enumerate(base)], _RISK_TYPES)
    w = _risk_where(p)
    if p.get("values"):
        return tq.values(RISK_COLS, p, frm, w, key="c.i")

    def keep(exclude=()):
        s_, prm_ = w.sql(exclude=exclude)
        return [base[r["i"]] for r in db.rows(f"SELECT c.i {frm} WHERE {s_}", prm_)]

    rows = keep()
    rows, sort, d = sort_rows(rows, p)
    if p.get("format") == "csv":
        return _csv("risks.csv", _CSV_COLS, rows)
    # facet counts: severity counts ignore the severity filters, category counts the category filters
    by_sev = {x: {"risks": 0, "affected": 0} for x in SEV_ORDER}
    for x in keep(("severity", "c:severity")):
        by_sev[x["severity"]]["risks"] += 1
        by_sev[x["severity"]]["affected"] += x["affected"]
    by_cat = {k: {"risks": 0, "affected": 0, "label": l} for k, l in CATEGORIES}
    for x in keep(("category", "c:category")):
        by_cat[x["category"]]["risks"] += 1
        by_cat[x["category"]]["affected"] += x["affected"]
    assets = _assets_at_risk(rows, tid, vk) | _extra_assets(rows, ips, thr_ip)
    sub = sum(x["affected"] for x in rows if x["key"].startswith("dns:"))
    size = _int(p.get("size"), _SIZE_MAX, 1, _SIZE_MAX)
    pages = max(1, -(-len(rows) // size))
    page = _int(p.get("page"), 1, 1, pages)
    targets = db.rows("SELECT id, label, value FROM targets ORDER BY id")
    return {
        "rows": [_public(x) for x in rows[(page - 1) * size: page * size]], "total": len(rows), "page": page, "size": size,
        "sort": sort, "dir": d, "status": str(p.get("status") or "open").lower(), "evidence_kind": vk,
        "summary": {"risks": len(rows), "assets": len(assets) + sub, "new": sum(x["new"] for x in rows),
                    "new_risks": sum(1 for x in rows if x["new"]), "kev": sum(1 for x in rows if x["kev"]),
                    "overdue": sum(1 for x in rows if x["overdue"]),
                    "findings": sum(1 for x in rows if x["kind"] == "finding"),
                    "finding_endpoints_active": sum(x.get("endpoints_active", 0) for x in rows if x["kind"] == "finding"),
                    "finding_endpoints_all": sum(x.get("endpoints_all", 0) for x in rows if x["kind"] == "finding"),
                    "exposures": sum(1 for x in rows if x["kind"] == "exposure"),
                    "severity": by_sev, "category": by_cat},
        "categories": [{"key": k, "label": l} for k, l in CATEGORIES],
        "targets": targets, "since": since, "took_ms": round((time.perf_counter() - t0) * 1000, 1),
    }


# ------------------------------------------------------------------ affected assets of one risk
def _status_where(col, st, mapping):
    """SQL for the status filter of an asset list; mapping turns UI statuses into stored values."""
    if st == "all":
        return "1=1", []
    vals = mapping.get(st)
    if not vals:
        raise HTTPException(400, "status must be open, in-progress, accepted, fixed or all")
    return f"{col} IN ({','.join('?' * len(vals))})", list(vals)


_FINDING_SORT = {"asset": "h.ip_num, v.ip, v.port", "port": "v.port, h.ip_num", "status": "v.status, h.ip_num",
                 "first_seen": "v.first_seen", "last_seen": "v.last_seen", "epss": "v.epss", "cvss": "v.cvss",
                 "target": "t.label, h.ip_num"}


def _page(p, total):
    size = _int(p.get("size"), 25, 1, _SIZE_MAX)
    pages = max(1, -(-total // size))
    return size, _int(p.get("page"), 1, 1, pages)


def _finding_assets(vid, p, tid):
    st = str(p.get("status") or "open").lower()
    w, prm = _status_where("v.status", st, {"open": ("open", "in-progress"), "in-progress": ("in-progress",),
                                             "accepted": ("accepted",), "fixed": ("fixed",)})
    where = [f"v.vuln_id=?", w, _kind_sql(vulnview.kind(p))]
    prm = [vid] + prm
    if tid is not None:
        ssql, sprm_ = _seed_scope(tid)
        where.append(ssql[len(" AND "):])
        prm += sprm_
    q = str(p.get("q") or "").strip()
    if q:
        where.append("(v.ip LIKE ? OR h.hostname LIKE ? OR h.asn LIKE ? OR CAST(v.port AS TEXT)=?)")
        prm += [f"%{q}%", f"%{q}%", f"%{q}%", q]
    base = f"FROM vulns v LEFT JOIN hosts h ON h.ip=v.ip LEFT JOIN targets t ON t.id=h.target_id WHERE {' AND '.join(where)}"
    c = db.get_conn()
    if not c.execute("SELECT 1 FROM vulns WHERE vuln_id=? LIMIT 1", (vid,)).fetchone():
        raise HTTPException(404, "No such risk")
    if str(p.get("ids") or "") == "1":
        return {"ids": [r[0] for r in c.execute(f"SELECT v.id {base} LIMIT 10000", prm)]}
    total = c.execute(f"SELECT COUNT(*) {base}", prm).fetchone()[0]
    order = _FINDING_SORT.get(p.get("sort"), _FINDING_SORT["asset"])
    d = "DESC" if p.get("dir") == "desc" else "ASC"
    order = ", ".join(f"{o.strip()} {d}" for o in order.split(","))
    sql = f"""SELECT v.id, v.ip, v.port, v.name, v.severity, v.status, v.cvss, v.epss, COALESCE(v.kev,0) kev, v.source,
                     v.first_seen, v.last_seen, v.remark, h.hostname, h.asn, h.target_id, t.label target {base} ORDER BY {order}"""
    return _rows_out(c, sql, prm, p, total, lambda r: {
        **r, "asset": r["ip"],
        "detail": " · ".join(x for x in ((f"reported by {r['source']}" if r.get("source") else ""), (r.get("remark") or "")) if x),
        "status": "in_progress" if r["status"] == "in-progress" else (r["status"] or "open")})


def _rows_out(c, sql, prm, p, total, conv):
    if p.get("format") == "csv":
        return [conv(dict(r)) for r in c.execute(sql, prm)]
    size, page = _page(p, total)
    rows = [conv(dict(r)) for r in c.execute(f"{sql} LIMIT ? OFFSET ?", prm + [size, (page - 1) * size])]
    return {"rows": rows, "total": total, "page": page, "size": size}


def _service_assets(slug, p, tid):
    if slug not in SVC_BY_SLUG:
        raise HTTPException(404, "No such risk")
    st = str(p.get("status") or "open").lower()
    case, kprm = _svc_case()
    if st == "all":
        sw, sp = "1=1", []
    elif st == "open":
        sw, sp = "p.state='open'", []
    elif st == "fixed":
        sw, sp = "p.state<>'open'", []
    elif st in ("in-progress", "accepted"):
        sw, sp = "0", []
    else:
        raise HTTPException(400, "status must be open, in-progress, accepted, fixed or all")
    where, prm = [sw], list(sp)
    if tid is not None:
        ssql, sprm_ = _seed_scope(tid)
        where.append(ssql[len(" AND "):])
        prm += sprm_
    q = str(p.get("q") or "").strip()
    if q:
        where.append("(p.ip LIKE ? OR h.hostname LIKE ? OR p.product LIKE ? OR CAST(p.port AS TEXT)=?)")
        prm += [f"%{q}%", f"%{q}%", f"%{q}%", q]
    base = f"""FROM (SELECT {case} k, p.* FROM ports p) p LEFT JOIN hosts h ON h.ip=p.ip LEFT JOIN targets t ON t.id=h.target_id
               WHERE p.k=? AND {' AND '.join(where)}"""
    prm = kprm + [slug] + prm
    c = db.get_conn()
    total = c.execute(f"SELECT COUNT(*) {base}", prm).fetchone()[0]
    order = {"port": "p.port", "first_seen": "p.first_seen", "last_seen": "p.last_seen", "status": "p.state",
             "target": "t.label"}.get(p.get("sort"), "h.ip_num")
    d = "DESC" if p.get("dir") == "desc" else "ASC"
    sql = f"""SELECT p.ip, p.port, p.proto, p.service, p.product, p.version, p.state, p.first_seen, p.last_seen,
                     h.hostname, h.asn, h.target_id, t.label target {base} ORDER BY {order} {d}, h.ip_num, p.port"""
    return _rows_out(c, sql, prm, p, total, lambda r: {
        **r, "asset": r["ip"], "status": "open" if r["state"] == "open" else "fixed",
        "detail": " ".join(x for x in (r.get("service") or "", r.get("product") or "", r.get("version") or "") if x).strip()})


def _py_assets(items, p):
    """Sort, search, status-filter and page a Python list of asset rows."""
    st = str(p.get("status") or "open").lower()
    if st not in ("open", "all", "in-progress", "accepted", "fixed"):
        raise HTTPException(400, "status must be open, in-progress, accepted, fixed or all")
    if st == "open":
        items = [r for r in items if r["status"] in ("open", "in_progress")]
    elif st != "all":
        items = [r for r in items if r["status"] == st.replace("-", "_")]
    q = str(p.get("q") or "").strip().lower()
    if q:
        items = [r for r in items if q in " ".join(str(r.get(k) or "") for k in ("asset", "ip", "port", "hostname", "detail", "target")).lower()]
    sort = p.get("sort")
    desc = p.get("dir") == "desc"
    items.sort(key=lambda r: (_ip_key(r.get("ip") or r.get("asset")), r.get("port") or 0))
    if sort in ("port", "first_seen", "last_seen", "status", "target", "detail"):
        items.sort(key=lambda r: (r.get(sort) is None, r.get(sort) or ""), reverse=desc)
    elif desc:
        items.reverse()
    if p.get("format") == "csv":
        return items
    size, page = _page(p, len(items))
    return {"rows": items[(page - 1) * size: page * size], "total": len(items), "page": page, "size": size}


def _host_ctx(ips):
    if not ips:
        return {}
    out = {}
    ips = list(ips)
    for i in range(0, len(ips), 900):
        part = ips[i:i + 900]
        for r in db.rows(f"""SELECT h.ip, h.hostname, h.asn, h.target_id, t.label target FROM hosts h LEFT JOIN targets t ON t.id=h.target_id
                             WHERE h.ip IN ({','.join('?' * len(part))})""", part):
            out[r["ip"]] = r
    return out


def _cert_assets(key, p, ips):
    if key not in CERT_CHECKS:
        raise HTTPException(404, "No such risk")
    c = db.get_conn()
    thr_ip = _thr_ip(c, _thresholds(c))
    hits = [(ct, n) for k, ct, n in _cert_items(ips, thr_ip) if k == key]
    ctx = _host_ctx({ct["ip"] for ct, _n in hits})
    items = []
    for ct, new in hits:
        h = ctx.get(ct["ip"], {})
        days = ct["days"]
        detail = f"{ct['cn']} · {ct['issuer']}"
        if key in ("cert:expired", "cert:expiring") and days is not None:
            detail += f" · {'expired ' + str(-days) + ' d ago' if days < 0 else str(days) + ' d left'}"
        elif key == "tls:weak_protocol":
            detail += " · " + ", ".join(ct["weak_protocols"])
        elif key in ("cert:weak_signature", "cert:weak_key"):
            detail += f" · {ct['sig'] if key == 'cert:weak_signature' else ct['ksize']}"
        items.append({"asset": ct["ip"], "ip": ct["ip"], "port": ct["port"], "status": "open", "detail": detail, "new": new,
                      "cn": ct["cn"], "issuer": ct["issuer"], "expires": ct["expires"], "days": days, "grade": ct["grade"],
                      "protocols": ct["protocols"], "first_seen": ct.get("first"), "last_seen": ct.get("last"),
                      "hostname": h.get("hostname") or ct.get("hostname") or "", "asn": h.get("asn") or ct.get("asn") or "",
                      "target_id": h.get("target_id"), "target": h.get("target") or ""})
    return _py_assets(items, p)


def _web_assets(key, p, ips):
    if key not in WEB_CHECKS:
        raise HTTPException(404, "No such risk")
    hits = [r for r in _web_rows(ips) if key in _web_keys(r)]
    ctx = _host_ctx({r["ip"] for r in hits})
    items = []
    for r in hits:
        h = ctx.get(r["ip"], {})
        items.append({"asset": r["ip"], "ip": r["ip"], "port": r["port"], "status": "open", "url": r["url"],
                      "detail": " · ".join(str(x) for x in (r.get("url") or "", r.get("status") or "", r.get("title") or "") if x),
                      "title": r.get("title") or "", "http_status": r.get("status"), "server": r.get("server") or "",
                      "first_seen": r.get("first_seen"), "last_seen": r.get("last_seen"), "hostname": h.get("hostname") or "",
                      "asn": h.get("asn") or "", "target_id": h.get("target_id"), "target": h.get("target") or ""})
    return _py_assets(items, p)


def _dns_assets(key, p, tid):
    if key not in DNS_CHECKS:
        raise HTTPException(404, "No such risk")
    labels = {r["id"]: r["label"] for r in db.rows("SELECT id, label FROM targets")}
    items = []
    for r in _takeover_rows(tid):
        if _takeover_key(r) != key:
            continue
        items.append({"id": r["id"], "asset": r["host"], "ip": "", "port": None, "hostname": r["host"], "cname": r["cname"],
                      "service": r["service"], "confidence": r["confidence"], "state": r["state"],
                      "status": _TAKEOVER_STATUS.get(r["state"], "open"), "detail": f"CNAME {r['cname']} · {r['service']}",
                      "evidence": r.get("evidence") or "", "first_seen": r.get("first_seen"), "last_seen": r.get("last_seen"),
                      "target_id": r.get("target_id"), "target": labels.get(r.get("target_id"), "")})
    return _py_assets(items, p)


_ASSET_CSV = [("asset", "Asset"), ("port", "Port"), ("hostname", "Host name"), ("target", "Seed"), ("status", "Status"),
              ("detail", "Detail"), ("first_seen", "First seen"), ("last_seen", "Last seen")]


# a risk's affected-assets table (static/risks.js) over the per-request mem table
_ASSET_TYPES = {"i": "INTEGER", "id": "INTEGER", "asset": "TEXT", "ip": "TEXT", "addr": "INTEGER", "port": "INTEGER",
                "hostname": "TEXT", "asn": "TEXT", "target": "TEXT", "detail": "TEXT", "status": "TEXT",
                "first_seen": "TEXT", "last_seen": "TEXT", "new": "INTEGER"}
ASSET_COLS = {
    "asset": tq.Col("c.asset", sort="c.addr", text="c.asset || ' ' || COALESCE(c.hostname,'')"),
    "port": tq.Col("c.port"),
    "hostname": tq.Col("c.hostname"),
    "asn": tq.Col("c.asn"),
    "target": tq.Col("c.target", sort="LOWER(c.target)"),
    "detail": tq.Col("c.detail", sort="LOWER(c.detail)"),
    "status": tq.Col("c.status"),
    "first_seen": tq.Col("c.first_seen"),
    "last_seen": tq.Col("c.last_seen"),
    "new": tq.Col("CASE WHEN c.new THEN 'yes' ELSE 'no' END"),
}


def _addr(ip):
    k = _ip_key(ip)
    if len(k) == 4 and all(isinstance(x, int) for x in k):
        return ((k[0] * 256 + k[1]) * 256 + k[2]) * 256 + k[3]
    return 1 << 40


@router.get("/api/easm/risks/{key:path}/assets")
def risk_assets(key: str, request: Request):
    """The affected assets of one risk type. status: open [default: open + in progress] | in-progress | accepted |
    fixed | all; q; target; page, size. Column filters (easm/table_query.py) on every table column: asset, port,
    hostname, asn, target (seed), detail, status, first_seen / last_seen (dates), new (yes|no) — f_/q_/min_/max_/
    from_/to_<col>; values=<col> answers a column's value list. Sort: sort (asset | port | status | first_seen |
    last_seen | target | detail | hostname | asn) + dir. For finding risks ids=1 returns the finding ids that match
    every filter (at most 10,000) for bulk triage (POST /api/easm/vulns/bulk). format=csv downloads every matching row."""
    p = dict(request.query_params)
    if p.get("values") and p["values"] not in ASSET_COLS:
        raise HTTPException(400, f"unknown column {p['values']!r}")
    tid, ips = _scope(p)
    full = {k: v for k, v in p.items() if k not in ("ids", "page", "size", "sort", "dir")}
    full["format"] = "csv"          # every row of the status / seed / search scope; the columns narrow it below
    if key.startswith("f:") and len(key) > 2:
        items = _finding_assets(key[2:], full, tid)
    elif key.startswith("svc:"):
        items = _service_assets(key[4:], full, tid)
    elif key.startswith(("cert:", "tls:")):
        items = _cert_assets(key, full, ips)
    elif key.startswith("web:"):
        items = _web_assets(key, full, ips)
    elif key.startswith("dns:"):
        items = _dns_assets(key, full, tid)
    else:
        raise HTTPException(404, "No such risk")
    frm = table_mem.load("risk_assets", [{**r, "i": i, "addr": _addr(r.get("ip") or r.get("asset"))} for i, r in enumerate(items)],
                         _ASSET_TYPES)
    w = tq.Where()
    tq.apply(w, ASSET_COLS, p)
    if p.get("values"):
        return tq.values(ASSET_COLS, p, frm, w, key="c.i")
    s, prm = w.sql()
    order = tq.order_by(ASSET_COLS, p)
    order = (order + ", " if order else "") + "c.addr, c.port, c.i"
    if key.startswith("f:") and str(p.get("ids") or "") == "1":
        return {"ids": [r["id"] for r in db.rows(f"SELECT c.id {frm} WHERE {s} AND c.id IS NOT NULL ORDER BY {order} LIMIT 10000", prm)]}
    if p.get("format") == "csv":
        safe = re.sub(r"[^A-Za-z0-9._-]+", "_", key)[:80]
        return _csv(f"risk_{safe}_assets.csv", _ASSET_CSV, [items[r["i"]] for r in db.rows(f"SELECT c.i {frm} WHERE {s} ORDER BY {order}", prm)])
    total = db.one(f"SELECT COUNT(*) n {frm} WHERE {s}", prm)["n"]
    size, page = _page(p, total)
    rows = [items[r["i"]] for r in db.rows(f"SELECT c.i {frm} WHERE {s} ORDER BY {order} LIMIT ? OFFSET ?", prm + [size, (page - 1) * size])]
    return {"rows": rows, "total": total, "page": page, "size": size, "key": key}

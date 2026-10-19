"""EASM scanner engine — external attack-surface discovery for the address space you add.

Scope & safety
  * Packets go only to the address space in the target list — the scanner never widens a seed on its own.
  * Discovery / vulnerability-assessment only: open ports, service + version, TLS certificate, HTTP banner, and
    known-CVE / template lookups. No exploitation, no password attempts, no denial-of-service, no internal pivoting.
  * Intrusive nmap script categories (exploit, dos, brute) are never enabled.

Tools (used automatically when present on PATH; a missing engine is logged as skipped, never substituted):
  nmap     port scan + -sV service/version + safe default scripts (-sC) + ssl-cert; parsed from -oX.
  nuclei   non-intrusive templates against discovered services, web and bare ip:port (severity-tagged JSON).
  masscan / naabu / mapcidr  fast stateless port discovery, with CIDR sharding for very large seeds.
  httpx / tlsx / sslscan / testssl.sh / nikto / whatweb / wafw00f / cdncheck / katana  web, TLS and tech detail.

Each scan diffs against the stored baseline and writes changes + alerts (new open port, new/again-seen vulnerability,
certificate nearing expiry). Runs in a background thread with live progress.
"""
import hashlib
import json
import math
import random
import os
import re
import shutil
import signal
import socket
import subprocess
import tempfile
import threading
import time
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone

from concurrent.futures import ThreadPoolExecutor, as_completed

from . import db, enrich, evidence, intel, notify, sources, takeover
from .cache import cached_call

# ---- port risk weighting: which exposed services matter most on the public internet ----
RISKY = {
    3389: ("rdp", 90, "Remote Desktop exposed to the internet"),
    445: ("smb", 95, "SMB / file sharing exposed"),
    139: ("netbios", 80, "NetBIOS exposed"),
    23: ("telnet", 85, "Telnet (clear-text admin) exposed"),
    21: ("ftp", 60, "FTP exposed"),
    3306: ("mysql", 80, "MySQL database exposed"),
    5432: ("postgresql", 80, "PostgreSQL database exposed"),
    1433: ("ms-sql", 80, "MS SQL database exposed"),
    27017: ("mongodb", 85, "MongoDB exposed"),
    6379: ("redis", 85, "Redis exposed (often unauthenticated)"),
    9200: ("elasticsearch", 80, "Elasticsearch exposed"),
    5900: ("vnc", 85, "VNC remote control exposed"),
    2375: ("docker", 95, "Docker API exposed"),
    25: ("smtp", 40, "SMTP exposed"),
    161: ("snmp", 60, "SNMP exposed"),
    8080: ("http-alt", 35, "Alternate HTTP service"),
    8443: ("https-alt", 35, "Alternate HTTPS service"),
    22: ("ssh", 30, "SSH exposed"),
    80: ("http", 20, "Web service"),
    443: ("https", 15, "Web service (TLS)"),
    53: ("domain", 30, "DNS exposed"),
}
COMMON_PORTS = sorted(RISKY) + [110, 143, 993, 995, 587, 465, 3000, 5000, 8000, 8888, 9000, 1521, 11211, 4444, 5601, 15672]

# ---- telecom signalling / core intelligence --------------------------------------------------------------------
# Ports that carry mobile-core, signalling, voice or OAM traffic. On a telecom's INTERNET-facing surface these must
# never be reachable (they belong on private signalling / OAM networks, GRX/IPX or behind SEG/firewalls); if a scan
# finds them exposed it is a critical telecom finding. Each: port -> (proto, short, plane, element, note).
TELCO = {
    2123: ("udp", "GTP-C", "Mobile core (signalling)", "SGSN/GGSN/SGW/PGW", "GPRS Tunnelling Protocol control exposed — mobile-core signalling must never face the internet"),
    2152: ("udp", "GTP-U", "Mobile core (user plane)", "SGW/PGW", "GTP user-plane exposed — subscriber data tunnels reachable"),
    3386: ("udp", "GTP'", "Mobile core (charging)", "CG/CDF", "GTP' charging interface exposed"),
    8805: ("udp", "PFCP", "5G/CUPS (signalling)", "SMF/UPF", "Packet Forwarding Control Protocol exposed (4G CUPS / 5G)"),
    3868: ("tcp", "Diameter", "LTE/IMS signalling", "HSS/PCRF/MME", "Diameter exposed — subscriber auth / policy signalling reachable"),
    5868: ("tcp", "Diameter/TLS", "LTE/IMS signalling", "HSS/PCRF", "Diameter over TLS exposed"),
    5060: ("udp", "SIP", "Voice / VoLTE / IMS", "P-CSCF/SBC", "SIP exposed — VoLTE/IMS or VoIP signalling (toll-fraud / enumeration risk)"),
    5061: ("tcp", "SIP/TLS", "Voice / VoLTE / IMS", "SBC", "SIP over TLS exposed"),
    2905: ("tcp", "M3UA (SS7)", "SS7 / SIGTRAN", "STP/SG", "SS7 SIGTRAN (M3UA) exposed — core signalling, severe interception/fraud risk"),
    14001: ("tcp", "SUA (SS7)", "SS7 / SIGTRAN", "SG", "SS7 SIGTRAN (SUA) exposed"),
    3565: ("tcp", "M2PA (SS7)", "SS7 / SIGTRAN", "SG", "SS7 SIGTRAN (M2PA) exposed"),
    2944: ("tcp", "H.248", "Voice (media gw ctrl)", "MGC/MGW", "Megaco/H.248 media-gateway control exposed"),
    2427: ("udp", "MGCP", "Voice (media gw ctrl)", "MGC", "MGCP exposed"),
    2775: ("tcp", "SMPP", "Messaging (SMS)", "SMSC/SMS-GW", "SMPP exposed — SMS centre reachable (spam / fraud risk)"),
    1812: ("udp", "RADIUS-auth", "AAA", "AAA/PCRF", "RADIUS authentication exposed"),
    1813: ("udp", "RADIUS-acct", "AAA", "AAA", "RADIUS accounting exposed"),
    7547: ("tcp", "TR-069/CWMP", "OAM (CPE mgmt)", "ACS", "TR-069 ACS exposed — CPE auto-config (mass-compromise risk)"),
    830: ("tcp", "NETCONF", "OAM (network mgmt)", "NMS/NE", "NETCONF exposed — direct network-element configuration"),
    179: ("tcp", "BGP", "Routing", "PE/Border router", "BGP exposed — routing peering reachable from the internet"),
    636: ("tcp", "LDAPS", "Subscriber data", "HLR/HSS/Directory", "Subscriber directory (LDAPS) exposed"),
    389: ("tcp", "LDAP", "Subscriber data", "HLR/HSS/Directory", "Subscriber directory (LDAP, clear-text) exposed"),
    1521: ("tcp", "Oracle", "Subscriber data / billing", "HLR/Billing DB", "Oracle DB exposed — often HLR / billing / mediation"),
    162: ("udp", "SNMP-trap", "OAM (network mgmt)", "NMS", "SNMP trap sink exposed"),
}
TELCO_PLANE_SEV = {"SS7 / SIGTRAN": "critical", "Mobile core (signalling)": "critical", "Mobile core (user plane)": "critical",
                   "5G/CUPS (signalling)": "critical", "LTE/IMS signalling": "critical", "Subscriber data": "critical",
                   "Subscriber data / billing": "critical", "Routing": "high", "OAM (network mgmt)": "high",
                   "OAM (CPE mgmt)": "high", "Voice / VoLTE / IMS": "high", "Voice (media gw ctrl)": "high",
                   "Messaging (SMS)": "high", "AAA": "high", "Mobile core (charging)": "high"}
_TELCO_BY_SVC = {"sip": 5060, "diameter": 3868, "gtp": 2123, "radius": 1812, "smpp": 2775, "sigtran": 2905, "megaco": 2944, "mgcp": 2427, "bgp": 179, "netconf": 830}

# Major TCP ports always version-verified on a live host (so 21/22/25/… are never missed by a sparse discovery
# sweep), plus every TCP telecom port from the TELCO map above.
TCP_MAJOR_PORTS = sorted(set([21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 161, 389, 443, 445, 465, 514, 587,
                              636, 993, 995, 1433, 1521, 1723, 2049, 3306, 3389, 5432, 5900, 5985, 6379, 8080,
                              8443, 9200, 11211, 27017] + [p for p, v in TELCO.items() if v[0] == "tcp"]))
# Major UDP ports for the UDP pass: common infrastructure UDP + every UDP telecom port (GTP, SIP, PFCP, RADIUS,
# SNMP, …). These are the ports that actually answer UDP and that matter on a telecom surface.
UDP_MAJOR_PORTS = sorted(set([53, 67, 68, 69, 123, 137, 138, 161, 162, 500, 514, 520, 623, 1434, 1900, 4500,
                              5353, 11211] + [p for p, v in TELCO.items() if v[0] == "udp"]))


def telco_classify(port, proto="tcp", service=""):
    """Return telecom classification for a port/service, or None. Matches by port first, then by service name."""
    hit = TELCO.get(port)
    if not hit:
        p = _TELCO_BY_SVC.get((service or "").lower())
        hit = TELCO.get(p) if p else None
        port = p or port
    if not hit:
        return None
    _proto, short, plane, element, note = hit
    return {"port": port, "short": short, "plane": plane, "element": element, "note": note,
            "severity": TELCO_PLANE_SEV.get(plane, "high")}
PROFILES = {
    "fast": {"ports": "--top-ports 100", "scripts": "", "desc": "top 100 ports, no scripts"},
    "standard": {"ports": "--top-ports 1000", "scripts": "-sC", "desc": "top 1000 ports + safe default scripts + service versions"},
    "thorough": {"ports": "-p-", "scripts": "-sC --script ssl-cert,http-title,http-headers", "desc": "all 65535 ports + service/version + TLS/HTTP detail"},
}
SEV_RANK = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1, "unknown": 1}

# ---- concurrent scan jobs: each running scan has its own status dict in JOBS, keyed by job_id ----
JOBS = {}            # job_id -> status dict (running scans + the most recent finished ones)
_JOBS_LOCK = threading.Lock()
_JOB_SEQ = 0
# a legacy single-status mirror kept so older references (overview "scanning") keep working
STATUS = {"running": False, "scan_id": None, "target": None, "phase": "", "done": 0, "total": 0, "found_ports": 0,
          "found_vulns": 0, "message": "", "started_at": None}


def any_running():
    return any(j.get("running") for j in JOBS.values())


def _new_job(scope_label, mode):
    global _JOB_SEQ
    with _JOBS_LOCK:
        _JOB_SEQ += 1
        jid = _JOB_SEQ
        JOBS[jid] = {"job_id": jid, "running": True, "scan_id": None, "target": scope_label, "phase": "starting",
                     "done": 0, "total": 0, "found_ports": 0, "found_vulns": 0, "message": "", "started_at": db.iso(),
                     "mode": mode, "target_id": None, "cancel_event": threading.Event(), "cancel_requested": False}
        # drop old finished jobs so the registry does not grow without bound
        done = [k for k, v in JOBS.items() if not v.get("running")]
        for k in sorted(done)[:-12]:
            JOBS.pop(k, None)
        return JOBS[jid]


class ScanCancelled(Exception):
    pass


def cancel_scan(job_id):
    with _JOBS_LOCK:
        job = JOBS.get(int(job_id))
        if not job or not job.get("running"):
            return False
        job["cancel_requested"] = True
        job["cancel_event"].set()
        return True


def _checkpoint(job):
    if job.get("cancel_event") and job["cancel_event"].is_set():
        raise ScanCancelled("Cancelled by user at a safe checkpoint")


def _sandbox_cmd(cmd):
    """Optionally run a scan tool inside an ephemeral Docker container for isolation.

    Set EASM_SANDBOX_IMAGE to a scanner image (e.g. the one built from easm/Dockerfile) and each active-scan
    tool invocation is wrapped as `docker run --rm ...`. Leave it unset (the default, and the case when the app
    already runs inside the bundled container) to execute the tool directly."""
    img = os.environ.get("EASM_SANDBOX_IMAGE")
    if not img or not shutil.which("docker"):
        return cmd
    return ["docker", "run", "--rm", "--network=host", "--cap-add=NET_RAW", "--cap-add=NET_ADMIN", img, *cmd]


def _run_cancellable(cmd, timeout, cancel_event=None, **kw):
    """subprocess.run(capture_output, text) that is actually killable: if cancel_event fires mid-run the whole
    process group is terminated and ScanCancelled is raised, so Cancel stops a long nmap/masscan without waiting
    for it to finish. Falls back to a plain run when no cancel_event is supplied."""
    cmd = _sandbox_cmd(cmd)
    if cancel_event is None:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, **kw)
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, start_new_session=True, **kw)

    def _kill(sig):
        try:
            os.killpg(os.getpgid(proc.pid), sig)
        except (ProcessLookupError, PermissionError, OSError):
            try:
                proc.send_signal(sig)
            except (ProcessLookupError, OSError):
                pass
    deadline = time.time() + timeout
    while True:
        try:
            out, err = proc.communicate(timeout=0.5)
            return subprocess.CompletedProcess(cmd, proc.returncode, out, err)
        except subprocess.TimeoutExpired:
            if cancel_event.is_set():
                _kill(signal.SIGTERM)
                try:
                    proc.communicate(timeout=3)
                except subprocess.TimeoutExpired:
                    _kill(signal.SIGKILL)
                raise ScanCancelled("Cancelled by user during a scan step")
            if time.time() > deadline:
                _kill(signal.SIGKILL)
                raise subprocess.TimeoutExpired(cmd, timeout)


def have(tool):
    return shutil.which(tool) is not None


def port_risk(port, service=""):
    tc = telco_classify(port, service=service)
    if tc:  # exposed telecom signalling/core/OAM is the worst case on an internet surface
        return 100 if tc["severity"] == "critical" else 90
    if port in RISKY:
        return RISKY[port][1]
    s = (service or "").lower()
    if any(x in s for x in ("sql", "mongo", "redis", "elastic", "rdp", "vnc", "telnet")):
        return 75
    if "http" in s:
        return 25
    return 15


# ------------------------------------------------------------------ simulator (no real scanning; demo & no-nmap mode)
def _rng(*k):
    return random.Random(int(hashlib.md5("|".join(map(str, k)).encode()).hexdigest()[:12], 16))


SIM_VULN_POOL = [
    # (id, name, severity, cvss, affects, category, kev, epss, remediation)
    ("CVE-2021-44228", "Apache Log4j2 Remote Code Execution (Log4Shell)", "critical", 10.0, "http", "Outdated software", 1, 0.97, "Upgrade Log4j to 2.17.1+ or remove the JndiLookup class."),
    ("CVE-2014-0160", "OpenSSL Heartbleed information disclosure", "high", 7.5, "https", "Weak cryptography", 1, 0.94, "Upgrade OpenSSL to 1.0.1g+ and reissue certificates/keys."),
    ("CVE-2017-0144", "SMBv1 remote code execution (EternalBlue)", "critical", 9.3, "smb", "Outdated software", 1, 0.96, "Disable SMBv1; apply MS17-010."),
    ("CVE-2019-0708", "RDP remote code execution (BlueKeep)", "critical", 9.8, "rdp", "Outdated software", 1, 0.90, "Patch and enable Network Level Authentication; restrict RDP exposure."),
    ("CVE-2021-34527", "Windows Print Spooler RCE (PrintNightmare)", "high", 8.8, "smb", "Outdated software", 1, 0.85, "Apply the Print Spooler patch; disable the service where unused."),
    ("CVE-2023-23397", "Microsoft Outlook privilege escalation", "high", 9.1, "smtp", "Outdated software", 1, 0.62, "Apply the March 2023 Outlook update."),
    ("CVE-2024-3400", "PAN-OS GlobalProtect command injection", "critical", 10.0, "https", "Outdated software", 1, 0.88, "Upgrade PAN-OS to a fixed release."),
    ("ssl-weak-cipher", "Weak TLS cipher suites supported (RC4/3DES)", "medium", 5.3, "https", "Weak cryptography", 0, 0.0, "Disable RC4/3DES/CBC; allow TLS 1.2+ with strong ciphers only."),
    ("ssl-proto-tls10", "Deprecated TLS 1.0/1.1 enabled", "medium", 5.0, "https", "Weak cryptography", 0, 0.0, "Disable TLS 1.0/1.1; require TLS 1.2+."),
    ("tls-expired-cert", "TLS certificate expired or self-signed", "medium", 5.0, "https", "Misconfiguration", 0, 0.0, "Install a valid CA-issued certificate and automate renewal."),
    ("http-missing-hsts", "HTTP Strict Transport Security not set", "low", 3.1, "http", "Security headers", 0, 0.0, "Add Strict-Transport-Security with a long max-age."),
    ("http-missing-csp", "Content-Security-Policy not set", "low", 3.5, "http", "Security headers", 0, 0.0, "Add a restrictive Content-Security-Policy."),
    ("http-clickjacking", "Missing X-Frame-Options / frame-ancestors", "low", 4.0, "http", "Security headers", 0, 0.0, "Set X-Frame-Options: DENY or a CSP frame-ancestors directive."),
    ("exposed-git", "Exposed .git directory", "high", 7.5, "http", "Information disclosure", 0, 0.30, "Block access to .git; remove VCS metadata from web roots."),
    ("exposed-env", "Exposed .env / config file", "high", 8.2, "http", "Information disclosure", 0, 0.40, "Remove secrets from the web root; rotate any exposed credentials."),
    ("dir-listing", "Directory listing enabled", "medium", 5.0, "http", "Misconfiguration", 0, 0.0, "Disable auto-indexing on the web server."),
    ("default-login-panel", "Default / exposed admin login panel", "medium", 6.1, "http", "Exposed interface", 0, 0.10, "Restrict admin panels by IP/VPN; enforce MFA."),
    ("phpinfo-exposed", "phpinfo() page exposed", "medium", 5.3, "http", "Information disclosure", 0, 0.0, "Remove phpinfo pages from production."),
    ("ssh-weak-kex", "SSH weak key exchange / ciphers", "low", 3.7, "ssh", "Weak cryptography", 0, 0.0, "Disable weak KEX/MAC/cipher algorithms in sshd_config."),
    ("open-redis", "Redis reachable without authentication", "critical", 9.1, "redis", "Exposed service", 0, 0.55, "Bind Redis to localhost; require authentication; firewall the port."),
    ("open-elastic", "Elasticsearch open without authentication", "high", 8.1, "elasticsearch", "Exposed service", 0, 0.45, "Enable security; restrict access to the cluster."),
    ("open-mongodb", "MongoDB reachable without authentication", "critical", 9.0, "mongodb", "Exposed service", 0, 0.50, "Enable auth; bind to internal interfaces; firewall 27017."),
    ("snmp-public", "SNMP 'public' community string", "medium", 6.5, "snmp", "Misconfiguration", 0, 0.20, "Change community strings; prefer SNMPv3; restrict access."),
]
# web technology fingerprint pools (whatweb / httpx style)
SIM_SERVERS = ["nginx/1.18.0", "nginx/1.25.3", "Apache/2.4.52", "Apache/2.4.41", "Microsoft-IIS/10.0", "LiteSpeed", "openresty/1.21"]
SIM_FRAMEWORKS = [["PHP/7.4.3"], ["PHP/8.1.2", "Laravel"], ["ASP.NET"], ["Express"], ["Django"], ["Ruby on Rails"], []]
SIM_CMS = ["WordPress 5.8.1", "WordPress 6.4.2", "Drupal 9", "Joomla 3.9", "", "", ""]
SIM_LIBS = [["jQuery 1.11.0", "Bootstrap"], ["jQuery 3.6.0"], ["React"], ["Vue.js"], []]
SIM_WAF = ["", "", "", "Cloudflare", "AWS WAF", "Akamai"]
SEC_HEADERS = [("Strict-Transport-Security", "http-missing-hsts"), ("Content-Security-Policy", "http-missing-csp"), ("X-Frame-Options", "http-clickjacking")]


def _tls_grade(days_left, issuer, proto_weak, cipher_weak):
    if days_left is not None and days_left < 0:
        return "F"
    if issuer == "self-signed":
        return "F"
    if cipher_weak:
        return "C"
    if proto_weak:
        return "B"
    return "A"


def _sim_host(ip, target_id, profile, scan_id, seed_salt=""):
    """Deterministically synthesise a host's open ports, web fingerprint and findings. A small, slowly-changing set so
    re-scans produce occasional new/closed ports and new findings — which drives the baseline-diff and alerting."""
    r = _rng("host", ip, seed_salt)
    if r.random() > 0.35:  # ~35% of addresses are "up" with something exposed
        return None
    base = [22, 80, 443]
    extra_pool = [21, 25, 53, 3389, 445, 3306, 5432, 8080, 8443, 6379, 5900, 27017, 9200, 161]
    telco_pool = [2123, 2152, 5060, 3868, 2775, 1812, 2905, 7547, 179, 830, 8805]
    k = r.randint(0, 4 if profile != "fast" else 2)
    ports = sorted(set(base[: r.randint(1, 3)] + r.sample(extra_pool, min(k, len(extra_pool)))))
    if r.random() < 0.28:  # ~a quarter of live hosts expose a telecom signalling/core/OAM port (demo)
        ports = sorted(set(ports) | set(r.sample(telco_pool, r.randint(1, 2))))
    out_ports, out_vulns, out_web = [], [], []
    vpool = {v[0]: v for v in SIM_VULN_POOL}

    def add_vuln(port, vid, affects):
        _, name, sev, cvss, _, cat, kev, epss, rem = vpool[vid]
        out_vulns.append({"port": port, "vuln_id": vid, "name": name, "severity": sev, "cvss": cvss, "source": "simulated",
                          "category": cat, "kev": kev, "epss": epss, "remediation": rem, "info": {"affects": affects}})

    for p in ports:
        svc = RISKY.get(p, (None,))[0] or (TELCO[p][1].lower() if p in TELCO else None) or ("http" if p in (8080,) else "https" if p in (8443,) else "unknown")
        product = {22: "OpenSSH", 80: "nginx", 443: "nginx", 3389: "Microsoft Terminal Services", 445: "Windows SMB",
                   3306: "MySQL", 5432: "PostgreSQL", 6379: "Redis", 27017: "MongoDB", 9200: "Elasticsearch", 161: "net-snmp"}.get(p, "")
        version = r.choice(["", "1.18.0", "8.2p1", "5.7.38", "14.2", "6.2.6"]) if product else ""
        is_https = p in (443, 8443)
        is_web = p in (80, 443, 8080, 8443)
        tls = None
        proto_weak = cipher_weak = False
        if is_https:
            days = r.choice([-5, 12, 25, 60, 180, 365])
            cipher_weak = r.random() < 0.3
            proto_weak = r.random() < 0.4
            tls = {"subject": f"CN={ip}", "issuer": r.choice(["Let's Encrypt", "DigiCert", "self-signed"]),
                   "expires": db.iso(db.now() + timedelta(days=days)), "days_left": days,
                   "grade": _tls_grade(days, "self-signed" if r.random() < 0.15 else "ca", proto_weak, cipher_weak),
                   "protocols": ["TLS 1.2", "TLS 1.3"] + (["TLS 1.0"] if proto_weak else [])}
        out_ports.append({"port": p, "proto": "tcp", "service": svc, "product": product, "version": version, "tls": tls, "http": None})
        # web fingerprint
        if is_web:
            rw = _rng("web", ip, p, seed_salt)
            server = rw.choice(SIM_SERVERS)
            tech = [server.split("/")[0]] + rw.choice(SIM_FRAMEWORKS) + rw.choice(SIM_LIBS)
            cms = rw.choice(SIM_CMS)
            if cms:
                tech.append(cms)
            waf = rw.choice(SIM_WAF)
            present = {h for h, _ in SEC_HEADERS if rw.random() < 0.5}
            missing = [h for h, _ in SEC_HEADERS if h not in present]
            out_web.append({"port": p, "scheme": "https" if is_https else "http", "status": rw.choice([200, 200, 301, 302, 403, 401]),
                            "title": rw.choice(["Login", "Welcome", "Dashboard", "API", "403 Forbidden", "IT Portal", cms or "Home"]),
                            "server": server, "tech": tech, "headers": {"Server": server}, "missing_headers": missing,
                            "tls_grade": tls["grade"] if tls else None, "cdn": waf if waf in ("Cloudflare", "Akamai") else "", "waf": waf})
            for h, vid in SEC_HEADERS:
                if h in missing and rw.random() < 0.6:
                    add_vuln(p, vid, "http")
            for vid in ("exposed-git", "exposed-env", "dir-listing", "default-login-panel", "phpinfo-exposed"):
                if _rng("vuln", ip, p, vid, seed_salt).random() < 0.10:
                    add_vuln(p, vid, "http")
            if cms and _rng("cms", ip, p, seed_salt).random() < 0.25:
                add_vuln(p, "CVE-2021-44228", "http")
            if is_https and tls and tls.get("grade") in ("B", "C"):
                add_vuln(p, "ssl-proto-tls10" if proto_weak else "ssl-weak-cipher", "https")
        # service-specific findings
        for vid in ("open-redis", "open-elastic", "open-mongodb", "snmp-public", "ssh-weak-kex", "CVE-2017-0144", "CVE-2019-0708"):
            affects = vpool[vid][4]
            if affects == svc and _rng("vuln", ip, p, vid, seed_salt).random() < 0.5:
                add_vuln(p, vid, affects)
    return {"hostname": r.choice(["", f"host-{ip.split('.')[-1]}.example.net", "mail.example.net"]),
            "os_guess": r.choice(["Linux", "Windows", "", "FreeBSD"]), "ports": out_ports, "vulns": out_vulns,
            "web": out_web, "source": "simulated"}


# ------------------------------------------------------------------ nmap (real scan)
# Per-host ceilings (seconds) by profile: bounds the worst slow/laggard host so one stubborn address
# cannot dominate the whole range's wall-clock. The stored host_timeout setting still overrides these.
_HOST_TIMEOUT = {"fast": 45, "standard": 120, "thorough": 300}


def _nmap_cmd(ip_or_net, profile):
    prof = PROFILES.get(profile, PROFILES["standard"])
    s = db.get_settings()
    # Speed levers that keep coverage but cut wall-clock:
    #   --max-retries 1      → nmap's default 10 retransmit rounds are the #1 slow-scan cost.
    #   --version-light      → 1/3 the version probe set for fast/standard (thorough keeps full fidelity).
    #   --min-parallelism 10 → keep the packet queue busy across a whole CIDR.
    #   --max-rtt-timeout 3s → cap retransmit-time accounting so dead space is dropped sooner.
    host_to = int(s.get("host_timeout") or _HOST_TIMEOUT.get(profile, 120))
    cmd = ["nmap", "-sV", "-Pn", "-T4", "--open", "-oX", "-", "--host-timeout", f"{host_to}s",
           "--min-rate", str(int(s.get("rate_limit") or 1000)),
           "--max-retries", "1", "--min-parallelism", "10", "--max-rtt-timeout", "3s"]
    if profile != "thorough":
        cmd += ["--version-light"]
    cmd += prof["ports"].split()
    if prof["scripts"]:
        cmd += prof["scripts"].split()
    if profile != "thorough":
        cmd += ["--script", "ssl-cert"]
    cmd.append(ip_or_net)
    return cmd


def _parse_nmap(xml_text):
    out = {}
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return out
    for host in root.findall("host"):
        st = host.find("status")
        if st is None or st.get("state") != "up":
            continue
        addr = next((a.get("addr") for a in host.findall("address") if a.get("addrtype") in ("ipv4", "ipv6")), None)
        if not addr:
            continue
        hn = host.find("hostnames/hostname")
        os_el = host.find("os/osmatch")
        rec = out.setdefault(addr, {"hostname": hn.get("name") if hn is not None else "", "os_guess": os_el.get("name") if os_el is not None else "", "ports": [], "vulns": []})
        for p in host.findall("ports/port"):
            state = p.find("state")
            if state is None or state.get("state") != "open":
                continue
            svc = p.find("service")
            portno = int(p.get("portid"))
            tls = None
            for scr in p.findall("script"):
                if scr.get("id") == "ssl-cert":
                    out_tls = {e.get("key"): e.text for e in scr.findall("elem")}
                    tls = {"subject": out_tls.get("commonName", ""), "issuer": out_tls.get("issuer", ""), "raw": scr.get("output", "")[:400]}
            rec["ports"].append({"port": portno, "proto": p.get("protocol"), "service": svc.get("name") if svc is not None else "",
                                 "product": svc.get("product", "") if svc is not None else "", "version": svc.get("version", "") if svc is not None else "",
                                 "tls": tls, "http": None})
    return out


def _run_nmap(value, profile, phase, cancel_event=None):
    """Scan a whole target value in one nmap invocation when it is a CIDR/range (fast); returns {ip: record}."""
    kind, _, _ = db.parse_scope(value)
    target = value if kind in ("cidr", "range", "ip", "host") else value
    try:
        phase("running nmap")
        proc = _run_cancellable(_nmap_cmd(target, profile), 900, cancel_event)
        return _parse_nmap(proc.stdout)
    except (subprocess.TimeoutExpired, FileNotFoundError, OSError) as e:
        phase(f"nmap error: {e}")
        return {}


def _run_nuclei(ip, ports, phase, cancel_event=None, extra_urls=None):
    """Non-intrusive nuclei templates against discovered web services (+ any katana-crawled URLs). Returns vuln dicts."""
    if not have("nuclei"):
        return []
    if not sources.nuclei_templates():
        # nuclei without its template content runs nothing and exits rc=1; say so in the live phase log instead of
        # letting "0 vulnerabilities" read as a clean host.
        phase(f"nuclei skipped · no templates on this scanner (run: nuclei -update-templates)")
        return []
    urls = []
    for p in ports:
        if (p.get("service") in ("http", "http-alt")) or p["port"] in (80, 8080, 8000, 8888):
            urls.append(f"http://{ip}:{p['port']}")
        elif (p.get("service") in ("https", "https-alt", "ssl")) or p["port"] in (443, 8443):
            urls.append(f"https://{ip}:{p['port']}")
        elif p.get("proto", "tcp") == "tcp":
            # Bare ip:port for the non-web services, so nuclei's network templates run against them. Measured on one
            # host: the URL-only form returned 1 finding while ip:port targets returned 5 more (weak SSH key
            # exchange / CBC ciphers / logjam DH), which a web-template-only pass never sees.
            urls.append(f"{ip}:{p['port']}")
    if extra_urls:
        urls += [u for u in extra_urls if str(u).lower().startswith("http")]
    urls = list(dict.fromkeys(urls))[:1500]
    if not urls:
        return []
    try:
        phase(f"nuclei {ip}")
        # URLs go in a -list file, not as argv after `-target`: nuclei reads only the first token and then fails the
        # whole run on the rest (measured: rc=1, zero findings, with the crawled URLs appended to a host that worked).
        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as fh:
            fh.write("\n".join(urls) + "\n")
            urlfile = fh.name
        try:
            proc = _run_cancellable(["nuclei", "-silent", "-jsonl", "-severity", "low,medium,high,critical",
                                      "-duc", "-ni", "-exclude-tags", "dos,fuzz,intrusive",
                                      "-rate-limit", "100", "-timeout", "5", "-list", urlfile],
                                    300, cancel_event)
        finally:
            try:
                os.remove(urlfile)
            except OSError:
                pass
        out = []
        for line in proc.stdout.splitlines():
            try:
                j = json.loads(line)
            except ValueError:
                continue
            info = j.get("info", {})
            out.append({"port": _port_of(j.get("matched-at", "")), "vuln_id": j.get("template-id", "nuclei"), "name": info.get("name", ""),
                        "severity": (info.get("severity") or "info").lower(), "cvss": (info.get("classification") or {}).get("cvss-score") or 0,
                        "source": "nuclei", "info": {"matched": j.get("matched-at", "")}})
        return out
    except (subprocess.TimeoutExpired, OSError):
        return []


def _port_of(url):
    m = url.rsplit(":", 1)[-1].split("/")[0] if ":" in url else ""
    return int(m) if m.isdigit() else 0


# ------------------------------------------------------------------ fast port discovery (phase 2 of the pipeline)
def _discovery_ports_spec(profile):
    """How wide the fast discovery phase scans for each profile."""
    return {"fast": 100, "standard": 1000, "thorough": 65535}.get(profile, 1000)


def _tmp_list(value):
    """Target list file for tools that read a list (naabu) — one target per line (value may be space-separated)."""
    import tempfile
    f = tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False)
    f.write("\n".join(value.split()) + "\n")
    f.close()
    return f.name


def _shard_scope(value, shard_ips, s, phase=lambda m: None):
    """Slice a single large CIDR seed into shards so discovery runs several sweeps at once instead of one long
    process. mapcidr does the arithmetic natively; Python's ipaddress is the fallback so a /8 still shards on a
    host without the binary. Range seeds and anything already small are returned untouched."""
    toks = value.split()
    if len(toks) != 1:
        return [value]
    kind, data, size = db.parse_scope(toks[0])
    if kind != "cidr" or size <= shard_ips * 2:
        return [value]
    if s.get("mapcidr_enabled", "1") == "1":
        exe = sources.tool_exe("mapcidr")
        if exe:
            try:
                # -sbh slices the input into blocks of at most N hosts. -sort is deliberately NOT passed: it
                # expands the CIDR to every address first (measured: /16 -sbc 4 -sort printed 65,536 lines).
                # -duc skips the ProjectDiscovery update check (measured on a /16: 616 ms without it, 54 ms with).
                p = subprocess.run([exe, "-cidr", toks[0], "-sbh", str(shard_ips), "-silent", "-duc"],
                                   capture_output=True, text=True, timeout=180)
                shards = [ln.strip() for ln in (p.stdout or "").splitlines() if ln.strip()]
                if shards:
                    phase(f"mapcidr · {len(shards)} shards of {shard_ips} addrs")
                    return shards
            except (subprocess.TimeoutExpired, OSError):
                pass
    if kind != "cidr" or data.version != 4:
        return [value]
    import math
    prefix = 32 - max(1, int(math.log2(shard_ips)))
    if prefix <= data.prefixlen:
        return [value]
    try:
        return [str(n) for n in data.subnets(new_prefix=prefix)]
    except ValueError:
        return [value]


def _fast_discover(value, profile, s, phase, cancel_event=None):
    """Run every installed fast discovery engine concurrently and merge per-port provenance.

    A large single range is sliced into shards (`discovery_shard_ips`, via mapcidr when installed) and the shards
    sweep in parallel, so a /8 is `lanes` concurrent masscans rather than one serial one. The configured packet
    rate is divided across the lanes, so sharding raises throughput without raising the offered rate on the wire."""
    spec = _discovery_ports_spec(profile)
    rate = max(100, int(s.get("fast_rate") or 5000))
    # TCP discovery engine is configurable: masscan, naabu or both (Settings → Scan pipeline). nmap is only the
    # fallback when the chosen engine(s) are not installed — on a healthy install it is reserved for verification.
    choice = (s.get("tcp_discovery_engine") or "both").lower()
    wanted = {"masscan": ["masscan"], "naabu": ["naabu"], "both": ["naabu", "masscan"]}.get(choice, ["naabu", "masscan"])
    engines = [e for e in wanted if have(e)]
    if not engines:   # neither chosen engine present → fall back to nmap's quick pass so discovery still runs
        engines = [e for e in ("naabu", "masscan", "nmap") if have(e) and (e != "nmap" or s.get("nmap_enabled") == "1")]
    if not engines:
        return {}, "unknown"
    shard_ips = max(0, int(s.get("discovery_shard_ips") or 0))
    shards = _shard_scope(value, shard_ips, s, phase) if shard_ips else [value]
    lanes = len(engines) * len(shards)
    workers = max(1, min(lanes, int(s.get("scan_target_workers") or 4) * len(engines)))
    per_engine_rate = str(max(100, rate // max(1, workers)))

    def run_one(engine, shard):
        found = {}
        phase(f"fast ports · {engine}" + (f" · {shard}" if len(shards) > 1 else ""))
        try:
            if engine == "naabu":
                cmd = ["naabu", "-silent", "-c", "100", "-rate", per_engine_rate, "-warm-up-time", "1"]
                cmd += ["-p", "-"] if spec >= 65535 else ["-top-ports", str(spec)]
                if shard.count(".") == 3 and "-" not in shard and "/" not in shard and " " not in shard:
                    cmd += ["-host", shard]
                else:
                    cmd += ["-list", _tmp_list(shard)]
                proc = _run_cancellable(cmd, 3600, cancel_event)
                for line in proc.stdout.splitlines():
                    if ":" in line:
                        ip, _, p = line.rpartition(":")
                        if p.isdigit() and ip:
                            found.setdefault(ip.strip(), set()).add(int(p))
            elif engine == "masscan":
                # masscan speaks addresses only — given a host name it exits rc=1 in ~10 ms (measured). naabu, which
                # does resolve names, is already running as a parallel lane, so skipping the name costs no coverage.
                addrs = [t for t in shard.split() if db.parse_scope(t)[0] in ("ip", "cidr", "range")]
                if not addrs:
                    return {}
                pspec = "1-65535" if spec >= 65535 else f"1-{int(s.get('discovery_max_port') or spec)}"
                proc = _run_cancellable(["masscan", *addrs, "-p", pspec, "--rate", per_engine_rate, "--wait", "0", "-oL", "-"], 3600, cancel_event)
                for line in proc.stdout.splitlines():
                    parts = line.split()
                    if len(parts) >= 4 and parts[0] == "open":
                        found.setdefault(parts[3], set()).add(int(parts[2]))
            else:  # nmap's quick top-port pass is one of the parallel fast engines
                cmd = ["nmap", "-Pn", "-T4", "--open", "-oX", "-", "--min-rate", per_engine_rate, "--max-retries", "1", "--min-parallelism", "10"]
                cmd += ["-p-" ] if spec >= 65535 else ["--top-ports", str(spec)]
                cmd += shard.split()
                proc = _run_cancellable(cmd, 3600, cancel_event)
                for ip, rec in _parse_nmap(proc.stdout).items():
                    found.setdefault(ip, set()).update(p["port"] for p in rec["ports"])
        except (subprocess.TimeoutExpired, FileNotFoundError, OSError, ValueError):
            return {}
        return found

    merged = {}
    jobs = [(engine, shard) for engine in engines for shard in shards]
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {pool.submit(run_one, engine, shard): engine for engine, shard in jobs}
        for future in as_completed(futures):
            engine = futures[future]
            try:
                found = future.result()
            except Exception:  # each engine fails independently; keep the other results
                continue
            for ip, ports in found.items():
                for port in ports:
                    merged.setdefault(ip, {}).setdefault(port, set()).add(engine)
    source_list = ",".join(engines)
    return merged, source_list


# ------------------------------------------------------------------ active detail (phase 3): versions on known ports
def _nmap_detail(value, ports, profile, s, phase, cancel_event=None):
    """Service/version + safe scripts on already-discovered ports — one nmap run for the whole target value.
    Returns {ip: record} exactly like _parse_nmap."""
    prof = PROFILES.get(profile, PROFILES["standard"])
    rate = str(int(s.get("rate_limit") or 1000))
    # Detail pass runs -sV over the already-known open ports, so full version fidelity is kept here;
    # --max-retries 1 + a bounded per-profile host-timeout stop a single filtered host stalling the whole pass.
    host_to = int(s.get("host_timeout") or _HOST_TIMEOUT.get(profile, 120))
    cmd = ["nmap", "-sV", "-Pn", "-T4", "--open", "-oX", "-", "--host-timeout", f"{host_to}s", "--min-rate", rate, "--max-retries", "1", "--max-rtt-timeout", "3s"]
    # OS fingerprint (device/OS detection): only on the already-small live-host set, so it adds little time.
    # Needs raw sockets (root / NET_RAW) — the container runs as root, so this is available in the sandbox.
    if s.get("os_detect_enabled", "1") == "1":
        cmd += ["-O", "--osscan-guess", "--osscan-limit"]
    want = {p for p in ports if 0 < p <= 65535}
    # Always version-verify the major TCP ports on a live host, so a sparse discovery sweep never leaves 22/21/25/…
    # unchecked. This only adds a fixed handful of ports to the already-small live-host run.
    if s.get("verify_major_ports", "1") == "1":
        want |= set(TCP_MAJOR_PORTS)
    plist = ",".join(str(p) for p in sorted(want))
    if plist:
        cmd += ["-p", plist]
    else:
        # discovery found nothing and major-port verification is off — version-scan common ports only,
        # never a full -p- sweep (that is what hangs on a filtered/CGNAT host for 15+ minutes).
        cmd += ["--top-ports", "1000"]
    if prof["scripts"]:
        cmd += prof["scripts"].split()
    else:
        cmd += ["--script", "ssl-cert,http-title,http-headers"]
    cmd += value.split()
    phase(f"active scan · {value}")
    try:
        proc = _run_cancellable(cmd, 900, cancel_event)
        recs = _parse_nmap(proc.stdout)
    except (subprocess.TimeoutExpired, FileNotFoundError, OSError) as e:
        phase(f"nmap error: {e}")
        return {}
    for rec in recs.values():
        for p in rec["ports"]:
            p["source"] = "nmap"
    return recs


def _nmap_udp(value, s, phase, cancel_event=None):
    """UDP service discovery + version on the major + telecom UDP port set, via nmap -sU -sV. naabu is TCP-only, so
    nmap is the right tool for UDP. Returns {ip: record} like _parse_nmap, with every port marked proto 'udp'."""
    extra = {int(x) for x in re.findall(r"\d+", s.get("udp_ports") or "")}
    ports = sorted((set(UDP_MAJOR_PORTS) | extra) & set(range(1, 65536)))
    plist = ",".join(str(p) for p in ports)
    host_to = int(s.get("host_timeout") or 420)
    rate = str(int(s.get("rate_limit") or 1000))
    # UDP is inherently slow (ICMP-rate-limited silence on closed ports). --max-retries 1, a floor min-rate and
    # version-intensity 0 keep it bounded; it still version-probes the handful of ports that actually answer.
    cmd = ["nmap", "-sU", "-sV", "--version-intensity", "0", "-Pn", "-T4", "--open", "-oX", "-",
           "--host-timeout", f"{host_to}s", "--max-retries", "1", "--min-rate", rate, "--defeat-icmp-ratelimit",
           "-p", plist] + value.split()
    phase(f"udp scan · {len(ports)} ports · {value}")
    try:
        proc = _run_cancellable(cmd, 1800, cancel_event)
        recs = _parse_nmap(proc.stdout)
    except (subprocess.TimeoutExpired, FileNotFoundError, OSError) as e:
        phase(f"nmap udp error: {e}")
        return {}
    for rec in recs.values():
        for p in rec["ports"]:
            p["proto"], p["source"] = "udp", "nmap-udp"
    return recs


def _merge_rec(dst, rec):
    """Merge one source's record (passive / discovery / active / Nessus / OpenVAS) into the accumulated per-IP record.
    Ports union by (port, proto) with service-detail enrichment; vulns union by id, keeping the better severity."""
    if not rec:
        return dst
    by_key = {(p.get("port"), p.get("proto", "tcp")): p for p in dst["ports"]}
    for p in rec.get("ports") or []:
        if not p.get("port"):
            continue
        k = (p["port"], p.get("proto", "tcp"))
        cur = by_key.get(k)
        if cur is None:
            dst["ports"].append(p)
            by_key[k] = p
            continue
        # fill empty service/product/version (a passive port confirmed by nmap), combine the source tags
        if (p.get("service") or p.get("product") or p.get("version")) and not (cur.get("service") or cur.get("product") or cur.get("version")):
            for f in ("service", "product", "version", "tls", "http"):
                if p.get(f):
                    cur[f] = p[f]
        if p.get("tls"):  # later probes (tlsx / sslscan: grade, expiry, protocols) enrich nmap's bare certificate record
            cur["tls"] = {**(cur.get("tls") or {}), **p["tls"]} if isinstance(cur.get("tls"), dict) and isinstance(p["tls"], dict) else (cur.get("tls") or p["tls"])
        srcs = {x for x in (cur.get("source", ""), p.get("source", "")) if x}
        if srcs:
            cur["source"] = "+".join(sorted(srcs))
    by_vuln = {(v.get("vuln_id"), v.get("port") or 0): v for v in dst["vulns"]}
    for v in rec.get("vulns") or []:
        if not v.get("vuln_id"):
            continue
        key = (v["vuln_id"], v.get("port") or 0)
        cur = by_vuln.get(key)
        if cur is None and key[1]:  # a passive CVE recorded without a port: confirm it on this port instead of duplicating it
            cur0 = by_vuln.get((v["vuln_id"], 0))
            if cur0 is not None:
                cur0["port"] = v["port"]
                by_vuln.pop((v["vuln_id"], 0), None)
                by_vuln[key] = cur0
                cur = cur0
        if cur is None:
            dst["vulns"].append(v)
            by_vuln[key] = v
            continue
        if SEV_RANK.get((v.get("severity") or "unknown").lower(), 1) > SEV_RANK.get((cur.get("severity") or "unknown").lower(), 1):
            i = dst["vulns"].index(cur)
            dst["vulns"][i] = v
            by_vuln[key] = v
    seen_web = {w.get("port") for w in dst.get("web") or []}
    for w in rec.get("web") or []:
        if w.get("port") not in seen_web:
            dst.setdefault("web", []).append(w)
            seen_web.add(w.get("port"))
    if rec.get("hostname") and not dst.get("hostname"):
        dst["hostname"] = rec["hostname"]
    if rec.get("os_guess") and not dst.get("os_guess"):
        dst["os_guess"] = rec["os_guess"]
    return dst


# ------------------------------------------------------------------ orchestration: run a scan, diff, alert
def _min_sev_ok(sev, floor):
    return SEV_RANK.get((sev or "unknown").lower(), 1) >= SEV_RANK.get(floor, 3)


def _raise_alert(kind, severity, ip, port, title, detail, change_id):
    at = db.iso()
    cur = db.get_conn().execute(
        "INSERT INTO alerts(at, kind, severity, ip, port, title, detail, status, change_id) VALUES (?,?,?,?,?,?,?, 'open', ?)",
        (at, kind, severity, ip, port, title, detail, change_id))
    alert_id = cur.lastrowid
    try:
        delivered = notify.dispatch(kind, severity, ip, port, title, detail, at)
    except Exception:  # noqa: BLE001 - notification must never break a scan
        delivered = {}
    settings = db.get_settings()
    for channel, configured in (("teams", bool(settings.get("teams_webhook_url"))),
                                ("splunk", bool(settings.get("splunk_hec_url") and settings.get("splunk_hec_token")))):
        ok, message = delivered.get(channel, (False, "Not configured" if not configured else "Delivery failed"))
        db.get_conn().execute("INSERT OR REPLACE INTO alert_delivery(alert_id, channel, status, detail, updated_at) VALUES (?,?,?,?,?)",
                              (alert_id, channel, "sent" if ok else ("failed" if configured else "not_configured"), message, db.iso()))
    db.get_conn().commit()


def _change(scan_id, ip, port, kind, severity, detail):
    cur = db.get_conn().execute("INSERT INTO changes(at, ip, port, kind, severity, detail, scan_id) VALUES (?,?,?,?,?,?,?)",
                                (db.iso(), ip, port, kind, severity, detail, scan_id))
    return cur.lastrowid


def _apply_host(scan_id, ip, rec, settings, first_baseline, partial=False, target_id=None,
                close_vulns=True, udp_probed=False):
    """Merge one host's findings into the current state, diff against the baseline, and raise changes/alerts.
    `partial=True` is used for the progressive applies between pipeline phases: results land immediately, but
    nothing is marked closed/fixed until the final apply of the scan (so a port seen by the passive phase is not
    'closed' just because a later phase has not re-confirmed it yet).
    Closing is only honest for what this scan actually measured: `close_vulns` is off for a scan that ran no
    vulnerability engine, and a UDP port is left open unless `udp_probed` says this scan sent UDP probes at it."""
    c = db.get_conn()
    t = db.iso()
    existing_open = {(r["port"], r["proto"]) for r in db.rows("SELECT port, proto FROM ports WHERE ip=? AND state='open'", (ip,))}
    seen = set()
    new_ports = new_vulns = 0
    risk = 0
    for p in rec["ports"]:
        key = (p["port"], p["proto"])
        seen.add(key)
        risk = max(risk, port_risk(p["port"], p.get("service") or ""))
        was = db.one("SELECT baselined, state, service, version, source FROM ports WHERE ip=? AND port=? AND proto=?", (ip, p["port"], p["proto"]))
        tls_val, http_val = p.get("tls"), p.get("http")
        src = evidence.merge((was or {}).get("source"), p.get("source") or rec.get("source") or "scanner")
        c.execute("""INSERT INTO ports(ip, port, proto, service, product, version, tls, http, risk, baselined, first_seen, last_seen, last_scan_id, source)
                     VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                     ON CONFLICT(ip, port, proto) DO UPDATE SET
                     service=CASE WHEN COALESCE(excluded.service,'')<>'' THEN excluded.service ELSE ports.service END,
                     product=CASE WHEN COALESCE(excluded.product,'')<>'' THEN excluded.product ELSE ports.product END,
                     version=CASE WHEN COALESCE(excluded.version,'')<>'' THEN excluded.version ELSE ports.version END,
                     tls=CASE WHEN excluded.tls IS NOT NULL THEN excluded.tls ELSE ports.tls END,
                     http=CASE WHEN excluded.http IS NOT NULL THEN excluded.http ELSE ports.http END,
                     risk=MAX(excluded.risk, ports.risk),
                     state='open', last_seen=excluded.last_seen, last_scan_id=excluded.last_scan_id,
                     source=CASE WHEN COALESCE(excluded.source,'')='' THEN ports.source ELSE excluded.source END""",
                  (ip, p["port"], p["proto"], p.get("service") or "", p.get("product") or "", p.get("version") or "",
                   json.dumps(tls_val) if tls_val else None, json.dumps(http_val) if http_val else None,
                   port_risk(p["port"], p.get("service") or ""), 1 if first_baseline else (was["baselined"] if was else 0),
                   t, t, scan_id, src))
        if first_baseline:
            continue
        if not was or was["state"] != "open":  # a port that is newly open (or re-opened)
            new_ports += 1
            label = RISKY.get(p["port"], ("", 0, f"{p['service'] or 'service'} on {p['port']}/{p['proto']}"))[2]
            sev = "high" if port_risk(p["port"], p.get("service") or "") >= 80 else "medium" if port_risk(p["port"], p.get("service") or "") >= 40 else "low"
            svc = p["service"] or label or "service"
            cid = _change(scan_id, ip, p["port"], "new_port", sev, f"New service exposed — {svc} on port {p['port']}/{p['proto']} ({ip})")
            if settings.get("alert_new_port") == "1":
                _raise_alert("new_port", sev, ip, p["port"], f"New service exposed — {svc} on port {p['port']}/{p['proto']} ({ip})", label or f"{svc} reachable from the internet", cid)
        elif was["version"] and p["version"] and was["version"] != p["version"]:
            _change(scan_id, ip, p["port"], "service_change", "low", f"{p['service']} version {was['version']} -> {p['version']}")
        # certificate expiry
        if p.get("tls") and isinstance(p["tls"], dict) and p["tls"].get("days_left") is not None:
            dl = p["tls"]["days_left"]
            if dl < int(settings.get("alert_cert_days") or 30) and not first_baseline:
                sev = "high" if dl < 0 else "medium"
                cid = _change(scan_id, ip, p["port"], "cert_expiring", sev, f"TLS cert {'expired' if dl < 0 else f'expires in {dl}d'}")
                _raise_alert("cert_expiring", sev, ip, p["port"], f"Certificate {'expired' if dl < 0 else 'expiring'} on {ip}:{p['port']}",
                             f"{abs(dl)} days {'ago' if dl < 0 else 'left'}", cid)
    # ports that disappeared -> closed (only on the final apply of a scan, never on a partial phase apply)
    if not partial:
        for (port, proto) in existing_open - seen:
            if proto == "udp" and not udp_probed:
                # UDP is only probed when the active phase runs with udp_enabled on; silence from a scan that sent no
                # UDP packet is not a measurement, so a UDP port keeps the state its last UDP scan reported.
                continue
            c.execute("UPDATE ports SET state='closed', last_seen=? WHERE ip=? AND port=? AND proto=?", (t, ip, port, proto))
            if not first_baseline:
                _change(scan_id, ip, port, "closed_port", "info", f"Port {port}/{proto} no longer open")
    # telecom exposure: every open signalling / core / OAM port becomes a finding (these must never face the internet)
    for p in rec["ports"]:
        tc = telco_classify(p["port"], p.get("proto", "tcp"), p.get("service") or "")
        if tc:
            rec["vulns"].append({"port": p["port"], "vuln_id": f"telco-exposure-{tc['short'].lower().replace('/', '-').replace(' ', '')}",
                                 "name": f"{tc['short']} exposed — {tc['plane']}", "severity": tc["severity"], "cvss": 0, "source": "telecom",
                                 "category": "Telecom exposure", "kev": 0, "epss": 0,
                                 "remediation": f"Move {tc['short']} ({tc['element']}) off the internet surface; restrict to private signalling/OAM, GRX/IPX or behind a SEG/firewall.",
                                 "info": {"plane": tc["plane"], "element": tc["element"], "note": tc["note"]}})
    # vulnerabilities
    for v in rec["vulns"]:
        was = db.one("SELECT id, baselined, status, source FROM vulns WHERE ip=? AND port=? AND vuln_id=?", (ip, v["port"], v["vuln_id"]))
        src = evidence.merge((was or {}).get("source"), v["source"])
        c.execute("""INSERT INTO vulns(ip, port, vuln_id, name, severity, cvss, source, info, status, baselined, first_seen, last_seen,
                     last_scan_id, category, kev, epss, remediation)
                     VALUES (?,?,?,?,?,?,?,?, 'open', ?, ?, ?, ?, ?, ?, ?, ?)
                     ON CONFLICT(ip, port, vuln_id) DO UPDATE SET
                     severity=CASE WHEN excluded.severity IN ('unknown','') AND vulns.severity NOT IN ('unknown','') THEN vulns.severity ELSE excluded.severity END,
                     name=CASE WHEN excluded.name GLOB 'CVE-*' AND vulns.name NOT GLOB 'CVE-*' THEN vulns.name ELSE excluded.name END,
                     cvss=MAX(excluded.cvss, vulns.cvss),
                     source=CASE WHEN COALESCE(excluded.source,'')='' THEN vulns.source ELSE excluded.source END,
                     status='open', last_seen=excluded.last_seen, last_scan_id=excluded.last_scan_id, category=excluded.category,
                     kev=excluded.kev, epss=excluded.epss, remediation=excluded.remediation""",
                  (ip, v["port"], v["vuln_id"], v["name"], v["severity"], v["cvss"] or 0, src, json.dumps(v.get("info") or {}),
                   1 if first_baseline else (was["baselined"] if was else 0), t, t, scan_id,
                   v.get("category", ""), 1 if v.get("kev") else 0, v.get("epss") or 0, v.get("remediation", "")))
        if not was and not first_baseline:
            new_vulns += 1
            tag = " [KEV]" if v.get("kev") else ""
            cid = _change(scan_id, ip, v["port"], "new_vuln", v["severity"], f"{v['vuln_id']}: {v['name']} ({v['severity']}){tag}")
            if settings.get("alert_new_vuln") == "1" and _min_sev_ok(v["severity"], settings.get("alert_min_vuln_severity", "medium")):
                _raise_alert("new_vuln", v["severity"], ip, v["port"], f"New {v['severity']} vulnerability on {ip}", f"{v['vuln_id']}: {v['name']}{tag}", cid)
    # web fingerprints
    for w in rec.get("web", []):
        wsrc = evidence.merge((db.one("SELECT source FROM web WHERE ip=? AND port=?", (ip, w["port"])) or {}).get("source"),
                              w.get("source") or "httpx")
        c.execute("""INSERT INTO web(ip, port, scheme, url, status, title, server, tech, headers, missing_headers, tls_grade, tls, cdn, waf, screenshot, source, first_seen, last_seen, last_scan_id)
                     VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                     ON CONFLICT(ip, port) DO UPDATE SET scheme=excluded.scheme, status=excluded.status, title=excluded.title, server=excluded.server,
                     tech=excluded.tech, headers=excluded.headers, missing_headers=excluded.missing_headers, tls_grade=excluded.tls_grade,
                     tls=CASE WHEN excluded.tls IS NOT NULL THEN excluded.tls ELSE web.tls END,
                     cdn=excluded.cdn, waf=excluded.waf,
                     source=CASE WHEN COALESCE(excluded.source,'')='' THEN web.source ELSE excluded.source END,
                     screenshot=CASE WHEN COALESCE(excluded.screenshot,'')<>'' THEN excluded.screenshot ELSE web.screenshot END,
                     last_seen=excluded.last_seen, last_scan_id=excluded.last_scan_id""",
                  (ip, w["port"], w["scheme"], f"{w['scheme']}://{ip}:{w['port']}", w.get("status"), w.get("title", ""), w.get("server", ""),
                   json.dumps(w.get("tech") or []), json.dumps(w.get("headers") or {}), json.dumps(w.get("missing_headers") or []),
                   w.get("tls_grade"), json.dumps(w.get("tls")) if w.get("tls") else None, w.get("cdn", ""), w.get("waf", ""),
                   w.get("screenshot", ""), wsrc or "httpx", t, t, scan_id))
    # mark vulns not seen this scan as fixed (final apply only — a partial phase apply must not close findings,
    # and only when this scan actually ran a vulnerability engine)
    if not partial and close_vulns:
        c.execute("UPDATE vulns SET status='fixed', last_seen=last_seen WHERE ip=? AND last_scan_id<>? AND status='open'", (ip, scan_id))
    num = ipaddress_num(ip)
    was_host = db.one("SELECT up, first_seen FROM hosts WHERE ip=?", (ip,))
    c.execute("""INSERT INTO hosts(ip, ip_num, target_id, hostname, os_guess, up, first_seen, last_seen, last_scan_id, open_ports, risk)
                 VALUES (?,?,?,?,?,1,?,?,?,?,?)
                 ON CONFLICT(ip) DO UPDATE SET hostname=excluded.hostname, os_guess=excluded.os_guess, up=1, last_seen=excluded.last_seen,
                 last_scan_id=excluded.last_scan_id, open_ports=excluded.open_ports, risk=excluded.risk""",
              (ip, num, target_id, rec.get("hostname", ""), rec.get("os_guess", ""), t, t, scan_id, len(seen), risk))
    if not first_baseline and not partial:
        if not was_host:
            cid = _change(scan_id, ip, None, "new_host", "info", f"New host {ip} discovered" + (f" ({rec.get('hostname')})" if rec.get("hostname") else ""))
            if settings.get("alert_new_host") == "1":
                _raise_alert("new_host", "info", ip, None, f"New host discovered: {ip}", "First seen in this scan", cid)
        elif not was_host["up"]:
            # previously seen but unreachable in the last scans — reachable again is a deviation worth flagging
            cid = _change(scan_id, ip, None, "host_back_up", "low", f"Host {ip} was unreachable in previous scans and is reachable again")
            if settings.get("alert_new_host") == "1":
                _raise_alert("host_back_up", "low", ip, None, f"Host back online: {ip}", "Unreachable before, reachable now", cid)
    return len(seen), new_ports, new_vulns


def ipaddress_num(ip):
    return db.ip_to_num(ip)


def run_scan(target_id=None, profile=None, trigger="manual", mode="full", asset_ips=None):
    """Start a scan in its own background thread. Several scans can run at once (up to `max_concurrent_scans`).
    mode: full (passive → fast ports → active), fast (passive → fast ports), passive (internet databases only).
    Returns the job_id, or None when the concurrency cap is reached (the caller shows 'queue is full')."""
    cap = int(db.get_settings().get("max_concurrent_scans") or 3)
    with _JOBS_LOCK:
        if sum(1 for j in JOBS.values() if j.get("running")) >= cap:
            return None
    # don't start two scans for the exact same single target at once
    if target_id and any(j.get("running") and j.get("target_id") == target_id for j in JOBS.values()):
        return None
    scope = db.one("SELECT label FROM targets WHERE id=?", (target_id,)) if target_id else None
    job = _new_job((scope or {}).get("label") if scope else "all enabled seeds", mode)
    job["target_id"] = target_id
    STATUS.update(running=True, phase="starting", started_at=job["started_at"], mode=mode)  # legacy mirror
    job["asset_ips"] = list(asset_ips or [])
    th = threading.Thread(target=_worker, args=(job, target_id, profile, trigger, mode, list(asset_ips or [])), daemon=True, name=f"easm-scan-{job['job_id']}")
    th.start()
    return job["job_id"]


def retry_passive_source(failure_id):
    """Retry one failed passive provider for the one asset that originally failed."""
    row = db.one("""SELECT f.*, t.label, t.value, t.enabled
                    FROM scan_engine_failures f JOIN targets t ON t.id=f.target_id
                    WHERE f.id=? AND f.status='failed'""", (failure_id,))
    if not row or not row["enabled"]:
        return False
    c = db.get_conn()
    changed = c.execute("UPDATE scan_engine_failures SET status='retrying', attempts=attempts+1, updated_at=? WHERE id=? AND status='failed'", (db.iso(), failure_id)).rowcount
    if not changed:
        return False
    c.execute("INSERT INTO scans(target_id,scope,kind,profile,status,started_at,tool,trigger,asset_ips) VALUES (?,?, 'engine-retry','standard','running',? ,?,?,?)",
              (row["target_id"], row["label"], db.iso(), row["engine"], f"retry:{row['engine']}:{row['ip']}", json.dumps([row["ip"]])))
    scan_id = c.execute("SELECT last_insert_rowid()").fetchone()[0]
    c.commit()
    def worker():
        conn = db.get_conn()
        settings = db.get_settings()
        try:
            rec = sources.passive_lookup(row["ip"], settings, sources=[row["engine"]])
            err = (rec.get("errors") or {}).get(row["engine"])
            if err:
                conn.execute("UPDATE scan_engine_failures SET status='failed',error=?,updated_at=? WHERE id=?", (str(err)[:300], db.iso(), failure_id))
                conn.execute("UPDATE scans SET status='error',finished_at=?,message=? WHERE id=?", (db.iso(), str(err)[:300], scan_id))
            else:
                baseline = db.one("SELECT COUNT(*) n FROM ports")["n"] == 0
                _apply_host(scan_id, row["ip"], rec, settings, baseline, partial=True, target_id=row["target_id"])
                conn.execute("UPDATE scan_engine_failures SET status='resolved',error='',updated_at=? WHERE id=?", (db.iso(), failure_id))
                conn.execute("UPDATE scans SET status='ok',finished_at=?,ips_total=1,ips_up=1,ports_found=?,vulns_found=?,message=? WHERE id=?",
                             (db.iso(), len(rec.get("ports") or []), len(rec.get("vulns") or []), f"Retried {row['engine']} for {row['ip']}", scan_id))
            conn.commit()
        except Exception as e:  # noqa: BLE001
            conn.execute("UPDATE scan_engine_failures SET status='failed',error=?,updated_at=? WHERE id=?", (str(e)[:300], db.iso(), failure_id))
            conn.execute("UPDATE scans SET status='error',finished_at=?,message=? WHERE id=?", (db.iso(), str(e)[:300], scan_id))
            conn.commit()
    threading.Thread(target=worker, daemon=True, name=f"easm-source-retry-{failure_id}").start()
    return True


def _worker(job, target_id, profile, trigger, mode="full", asset_ips=None):
    """Pipeline worker: passive internet databases → fast port discovery → active scan (nmap -sV, nuclei,
    optional Nessus / OpenVAS deep scan). Results merge into one record per IP and land progressively; the final
    apply does the baseline diff (closed ports / fixed vulns) and raises changes + alerts.
    `job` is this scan's own status dict in JOBS; it is aliased to STATUS so the body updates only this job."""
    STATUS = job  # noqa: F841 - every STATUS.update below now writes to this job's own status
    asset_ips = sorted({str(ip).strip() for ip in (asset_ips or []) if str(ip).strip()})
    c = db.get_conn()
    c.execute("PRAGMA busy_timeout=20000")  # several scans may write at once; wait rather than fail on a locked DB
    s = db.get_settings()
    profile = profile or s.get("scan_profile", "standard")
    if target_id:
        targets = db.rows("SELECT * FROM targets WHERE id=? AND enabled=1", (target_id,))
        scope_label = targets[0]["label"] if targets else f"target {target_id}"
        # a scoped (per-asset) scan touches only the chosen IPs — show those, not the seed's whole CIDR, so the
        # console does not read "Scanning · 10.0.0.0/27" when it is really scanning a single host in that range.
        if asset_ips:
            scope_label = ", ".join(asset_ips[:3]) + (f" +{len(asset_ips) - 3} more" if len(asset_ips) > 3 else "")
    else:
        targets = db.rows("SELECT * FROM targets WHERE enabled=1")
        scope_label = "all enabled targets"
    first_scan_targets = {t["id"] for t in targets if not t["last_scan_at"]}  # for first-scan deep-scan cadence
    use_nmap = have("nmap") and s.get("nmap_enabled") == "1" and not os.environ.get("EASM_DEMO")
    simulate = bool(os.environ.get("EASM_DEMO"))
    sid = c.execute("INSERT INTO scans(target_id, scope, kind, profile, status, started_at, tool, trigger, asset_ips) VALUES (?,?,?,?, 'running', ?, ?, ?, ?)",
                    (target_id, scope_label, mode, profile, db.iso(), "nmap" if use_nmap else "simulator" if simulate else "passive-only", trigger, json.dumps(asset_ips or []))).lastrowid
    c.commit()
    STATUS.update(scan_id=sid, target=scope_label, mode=mode)
    # phase selection: an explicit mode always runs its phases; "full" obeys the Settings toggles
    if mode == "passive":
        phases = ["passive"]
    elif mode == "fast":
        phases = ["passive", "fast"]
    elif mode in ("nessus", "openvas"):  # on-demand deep vuln scan; use already discovered hosts only
        phases = []
    else:
        phases = [p for p in ("passive", "fast", "active")
                  if s.get(f"{p}_enabled", "1") == "1"] or ["active"]
    notes = []
    if not use_nmap and not simulate and any(p in phases for p in ("fast", "active")):
        notes.append("Nmap is unavailable or disabled; active service checks were skipped (no simulated findings created)")
    nessus_failed = False
    total_ips = total_up = total_ports = total_vulns = total_changes = 0
    try:
        if not targets:
            raise RuntimeError("No enabled target to scan. Add a target first.")
        # ---- scope sizing: expand per-IP only for SMALL targets; keep LARGE ranges unexpanded so lakhs of
        #      addresses never materialise in memory. Discovery tools (naabu/masscan/nmap) take the CIDR directly;
        #      discovered IPs are mapped back to their target by integer range, and passive is skipped above a cap.
        passive_cap = int(s.get("passive_max_ips") or 8192)
        bounds = []          # (tid, lo, hi) integer ranges for mapping a discovered IP back to its target
        small_ips, seen = [], set()
        by_target = {}       # tid -> (target, [ips] | None)   None = large/unexpanded
        scope_total = 0
        large_targets = 0
        for t in targets:
            _checkpoint(job)
            kind, _data, size = db.parse_scope(t["value"])
            scope_total += size or 0
            lo = hi = None
            if kind == "cidr":
                lo, hi = int(_data.network_address), int(_data.broadcast_address)
            elif kind == "range":
                lo, hi = int(_data[0]), int(_data[1])
            elif kind == "ip":
                n = db.ip_to_num(t["value"]); lo = hi = n
            if lo is not None:
                bounds.append((t["id"], lo, hi))
            cap = min(int(t["max_ips"] or 1024), passive_cap)
            if asset_ips:
                # scoped scan: take the requested IPs that are either known hosts or fall within this target's range
                allowed = set(asset_ips)
                ips = [ip for ip in sorted(allowed)
                       if db.one("SELECT 1 FROM hosts WHERE ip=?", (ip,)) is not None
                       or (lo is not None and db.ip_to_num(ip) is not None and lo <= db.ip_to_num(ip) <= hi)]
                by_target[t["id"]] = (t, ips)
                small_ips.extend((t, ip) for ip in ips)
            elif (size or 0) <= cap:  # small enough to expand (passive + per-IP mapping)
                ips = []
                for ip in db.iter_scope(t["value"], cap=cap):
                    real = ip
                    if db.ip_to_num(ip) is None:
                        try:
                            real = socket.gethostbyname(ip)
                        except OSError:
                            pass
                    if (t["id"], real) not in seen:
                        seen.add((t["id"], real))
                        ips.append(real)
                        small_ips.append((t, real))
                by_target[t["id"]] = (t, ips)
            else:                 # large: don't expand — discovery runs on the value, IPs mapped by range
                by_target[t["id"]] = (t, None)
                large_targets += 1
        if large_targets:
            notes.append(f"{large_targets} large range(s): passive skipped, discovery via masscan/naabu")
        small_map = {ip: t["id"] for t, ip in small_ips}

        def tgt_of(ip):
            tid = small_map.get(ip)
            if tid is not None:
                return tid
            num = db.ip_to_num(ip)
            if num is not None:
                for btid, lo, hi in bounds:
                    if lo is not None and lo <= num <= hi:
                        return btid
            return None

        STATUS["total"] = scope_total
        baseline_count = db.one("SELECT COUNT(*) n FROM ports")["n"]
        first_baseline = baseline_count == 0
        merged = {}  # ip -> record accumulated across every phase
        udp_probe_ips = set()  # hosts this scan sent a UDP probe at — the only ones a UDP port may be closed on
        _apply_lock = threading.Lock()  # targets scan in parallel (scan_target_workers); guards the shared `merged`

        def rec_for(ip):
            with _apply_lock:
                return merged.setdefault(ip, {"ports": [], "vulns": [], "web": [], "hostname": "", "os_guess": ""})

        def merge_into(ip, rec):
            """Thread-safe accumulate: several targets may be scanning at once."""
            with _apply_lock:
                _merge_rec(merged.setdefault(ip, {"ports": [], "vulns": [], "web": [], "hostname": "", "os_guess": ""}), rec)

        def apply_ip(ip, partial):
            """Write one IP's accumulated record down. partial=True defers close/fix diffing to the final apply.
            Uses the calling thread's own SQLite connection (db.get_conn is thread-local), so it is safe to call
            from the per-target worker pool."""
            with _apply_lock:
                r = merged.get(ip)
            if not r or not (r["ports"] or r["vulns"] or r.get("web")):
                return
            tid = tgt_of(ip)
            STATUS["target_id"] = tid
            _apply_host(sid, ip, r, s, first_baseline, partial=partial, target_id=tid)
            with _apply_lock:
                STATUS.update(found_ports=sum(len(x["ports"]) for x in merged.values()),
                              found_vulns=sum(len(x["vulns"]) for x in merged.values()))
            db.get_conn().commit()

        # ---------------- phase 1: passive — internet databases (no packets to the target) ----------------
        if "passive" in phases:
            STATUS.update(total=len(small_ips), done=0, phase="passive · internet databases")
            errs, n_done = {}, 0
            for ip, prec in sources.passive_many([ip for _, ip in small_ips], s):
                _checkpoint(job)
                tid = tgt_of(ip)
                for srcname, _e in (prec.get("errors") or {}).items():
                    errs[srcname] = errs.get(srcname, 0) + 1
                    c.execute("""INSERT INTO scan_engine_failures(scan_id,target_id,ip,engine,error,status,created_at,updated_at)
                                 VALUES (?,?,?,?,?,'failed',?,?) ON CONFLICT(scan_id,ip,engine) DO UPDATE SET error=excluded.error,status='failed',updated_at=excluded.updated_at""",
                              (sid, tid, ip, srcname, str(_e)[:300], db.iso(), db.iso()))
                if not (prec.get("errors") or {}):
                    # A later successful attempt clears an older outstanding failure for this provider/asset.
                    for srcname in (s.get("passive_sources") or "").split(","):
                        c.execute("UPDATE scan_engine_failures SET status='resolved',error='',updated_at=? WHERE target_id=? AND ip=? AND engine=? AND status='failed'",
                                  (db.iso(), tid, ip, srcname.strip()))
                if prec.get("ports") or prec.get("vulns") or prec.get("hostnames"):
                    rec = rec_for(ip)
                    _merge_rec(rec, prec)
                    if prec.get("hostnames") and not rec.get("hostname"):
                        rec["hostname"] = prec["hostnames"][0]
                    apply_ip(ip, partial=True)
                n_done += 1
                STATUS["done"] = n_done
            if errs:
                notes.append("passive: " + ", ".join(f"{k}×{v}" for k, v in errs.items()))

        # ---------------- recon: sub-domains of domain targets (intelligence only — never scanned automatically) ----------------
        passive_sources = {x.strip().lower() for x in (s.get("passive_sources") or "").split(",")}
        recon_on = (s.get("subfinder_enabled", "1") == "1" and sources.tool_exe("subfinder")) or \
                   (s.get("amass_enabled", "1") == "1" and sources.tool_exe("amass")) or "crtsh" in passive_sources
        if "passive" in phases and not os.environ.get("EASM_DEMO") and recon_on:
            for tid, (t, _ips) in by_target.items():
                _checkpoint(job)
                if t.get("kind") == "host":
                    th_emails = []
                    found = enrich.subdomains(t["value"], s, lambda m: STATUS.update(phase=m), th_emails)
                    _store_subdomains(tid, found, sid)
                    n_id = _store_identities(tid, sid, th_emails)
                    if found:
                        notes.append(f"{len(found)} sub-domains of {t['value']}")
                    if n_id:
                        notes.append(f"{n_id} e-mail identities from OSINT")
                    if s.get("dnsx_enabled", "1") == "1" and sources.tool_exe("dnsx"):
                        names = [t["value"]] + [f["host"] for f in found[:200]]
                        recs = enrich.dns_records(names, s, lambda m: STATUS.update(phase=m))
                        _store_dns(tid, recs)
                        if recs:
                            notes.append(f"{len(recs)} DNS records")
                        # subdomain-takeover check on the CNAMEs we just resolved (dangling → claimable service)
                        if s.get("takeover_enabled", "1") == "1":
                            STATUS.update(phase="subdomain-takeover check")
                            tk = takeover.detect(recs, do_http=(s.get("takeover_http", "1") == "1"),
                                                 phase=lambda m: STATUS.update(phase=m))
                            n_new = _store_takeovers(tid, sid, tk)
                            if tk:
                                notes.append(f"{len(tk)} takeover candidate(s)" + (f", {n_new} new" if n_new else ""))

        # ---------------- simulator path (no nmap / demo): fabricate discovery + findings ----------------
        if simulate and any(p in phases for p in ("fast", "active")):
            STATUS.update(total=len(small_ips), done=0, phase="simulated scan")
            salt = str((db.one("SELECT COUNT(*) n FROM scans")["n"]) // 3)
            n_done = 0
            for tid, (t, ips) in by_target.items():
                _checkpoint(job)
                for ip in (ips or []):
                    n_done += 1
                    STATUS["done"] = n_done
                    rec = _sim_host(ip, tid, profile, sid, seed_salt=salt)
                    if rec:
                        _merge_rec(rec_for(ip), rec)
                        apply_ip(ip, partial=True)
                c.execute("UPDATE targets SET last_scan_at=?, last_scan_id=? WHERE id=?", (db.iso(), sid, tid))
            c.commit()
        discovered = {}  # ip -> set of ports found by the fast phase
        scoped = bool(asset_ips)  # a per-asset scan (from Assets / IP Addresses) scans ONLY the chosen IPs

        def _scan_val(t, ips):
            """Scan value for discovery/active: the selected IPs for a scoped scan, else the whole target range."""
            return " ".join(ips) if (scoped and ips) else t["value"]
        # ---------------- phase 2: fast port discovery (naabu / masscan / nmap -Pn, no -sV) ----------------
        # how many targets to scan at once (multi-seed scans used to run strictly one target at a time)
        tgt_workers = max(1, min(16, int(s.get("scan_target_workers") or 4)))
        if use_nmap and "fast" in phases:
            STATUS.update(total=max(1, len(by_target)), done=0, phase="fast port discovery")
            n_done = 0

            def _disc_one(tid, t, ips):
                found, _eng = _fast_discover(_scan_val(t, ips), profile, s, lambda m: STATUS.update(phase=m), cancel_event=STATUS.get("cancel_event"))
                for ip, port_sources in found.items():
                    if tgt_of(ip) is None:
                        continue
                    with _apply_lock:
                        discovered.setdefault(ip, set()).update(port_sources)
                    merge_into(ip, {"ports": [{"port": p, "proto": "tcp", "service": "", "product": "", "version": "",
                                               "source": "+".join(sorted(srcs))} for p, srcs in port_sources.items()], "vulns": []})
                    apply_ip(ip, partial=True)
                db.get_conn().execute("UPDATE targets SET last_scan_at=?, last_scan_id=? WHERE id=?", (db.iso(), sid, tid))
                db.get_conn().commit()
            with ThreadPoolExecutor(max_workers=min(tgt_workers, max(1, len(by_target)))) as ex:
                futs = [ex.submit(_disc_one, tid, t, ips) for tid, (t, ips) in by_target.items()]
                for f in as_completed(futs):
                    _checkpoint(job)
                    f.result()   # re-raise ScanCancelled / surface a genuine error
                    n_done += 1
                    STATUS["done"] = n_done

        # ---------------- phase 3: active — service versions on the known ports, then nuclei ----------------
        if use_nmap and "active" in phases:
            STATUS.update(total=max(1, len(by_target)), done=0, phase="active scan")
            n_done = 0
            shots_left = int(s.get("screenshot_cap") or 60)
            # Per-target workers share a deep/enrich budget, so split it across the concurrent targets to keep the
            # total thread count bounded (tgt_workers × inner-workers stays near the configured deep_workers).
            inner_div = max(1, min(tgt_workers, max(1, len(by_target))))

            def _active_one(tid, t, ips):
                nonlocal n_done, shots_left
                STATUS["target_id"] = tid
                # for a large (unexpanded) range, the IPs to version-scan are the ones discovery actually found
                tips = ips if ips is not None else [ip for ip in discovered if tgt_of(ip) == tid]
                if "fast" in phases:
                    # Version-scan ONLY the hosts the fast phase proved have open ports — never the whole CIDR.
                    # Because the -sV pass uses -Pn, handing nmap a /24 makes it service-probe all 256 addresses
                    # (dead ones included), which is the classic sparse-subnet stall that takes hours. Restricting
                    # to the live IPs turns a /24 from ~2 h into seconds-to-minutes (masscan sweep → nmap -sV on
                    # just the open hosts/ports).
                    live_ips, union = [], set()
                    for ip in tips:
                        _checkpoint(job)
                        pset = set(discovered.get(ip, set())) | {p["port"] for p in merged.get(ip, {}).get("ports", [])}
                        if pset:
                            live_ips.append(ip)
                            union |= pset
                    if live_ips:
                        recs = _nmap_detail(" ".join(live_ips), union, profile, s, lambda m: STATUS.update(phase=m), cancel_event=STATUS.get("cancel_event"))
                        tips = live_ips  # downstream nuclei / katana / web+TLS enrich touch only proven-live hosts
                    elif ips is not None and 0 < len(ips) <= 64:
                        # a small / explicitly-chosen target with nothing found in discovery: still fingerprint the
                        # requested hosts directly (top ports) — cheap, it is a handful of IPs, not a whole range.
                        recs = _nmap_detail(" ".join(ips), set(), profile, s, lambda m: STATUS.update(phase=m), cancel_event=STATUS.get("cancel_event"))
                    else:
                        recs = {}  # large range, no live hosts discovered → nothing to version-scan
                        tips = []
                else:
                    # no discovery phase requested: one profile scan discovers and fingerprints together
                    recs = _run_nmap(_scan_val(t, tips), profile, lambda m: STATUS.update(phase=m), cancel_event=STATUS.get("cancel_event"))
                for ip, rec in recs.items():
                    if tgt_of(ip) is not None:
                        merge_into(ip, rec)
                        if ip not in tips:
                            tips.append(ip)
                # UDP service discovery runs CONCURRENTLY with the deep TCP steps below (katana / nuclei / web+TLS).
                # UDP is the slowest, wholly-independent step, so overlapping it instead of running it afterwards
                # takes it off the critical path — the host's wall-clock becomes max(deep, udp), not deep + udp.
                udp_ex = udp_future = None
                if s.get("udp_enabled", "1") == "1" and tips:
                    udp_ex = ThreadPoolExecutor(max_workers=1)
                    udp_future = udp_ex.submit(_nmap_udp, " ".join(tips), s, lambda m: None, STATUS.get("cancel_event"))
                    # recorded before the probe returns: a host with no UDP answer produces no record, and "we asked
                    # and nothing replied" is exactly the case where closing a previously-open UDP port is justified.
                    with _apply_lock:
                        udp_probe_ips.update(tips)
                with _apply_lock:
                    n_done += 1
                    STATUS["done"] = n_done
                db.get_conn().commit()
                deep_workers = max(1, min(32, int(s.get("deep_workers") or 10) // inner_div))
                # katana: crawl live web hosts for extra endpoints (concurrent), then feed them to nuclei
                crawl_urls = {}
                if s.get("katana_enabled", "1") == "1" and sources.tool_exe("katana"):
                    web_hosts = [ip for ip in tips if merged.get(ip) and enrich.web_targets(merged[ip]["ports"])]
                    if web_hosts:
                        STATUS.update(total=max(1, len(web_hosts)), done=0, phase=f"crawl · katana · {len(web_hosts)} hosts · {deep_workers} workers")
                        def _crawl(ip):
                            bases = [f"{sch}://{ip}:{p}" for p, sch in enrich.web_targets(merged[ip]["ports"])]
                            return ip, enrich.katana_crawl(bases, s)
                        nc = 0
                        with ThreadPoolExecutor(max_workers=deep_workers) as ex:
                            for f in as_completed([ex.submit(_crawl, ip) for ip in web_hosts]):
                                _checkpoint(job)
                                ip, urls = f.result()
                                if urls:
                                    crawl_urls[ip] = urls
                                nc += 1
                                STATUS["done"] = nc
                if s.get("nuclei_enabled") == "1":  # non-intrusive templates against every web host, run CONCURRENTLY
                    nuc_hosts = [ip for ip in tips if merged.get(ip)]
                    STATUS.update(total=max(1, len(nuc_hosts)), done=0, phase=f"nuclei · {len(nuc_hosts)} hosts · {deep_workers} workers")
                    n_nuc = 0
                    with ThreadPoolExecutor(max_workers=deep_workers) as ex:
                        futs = {ex.submit(_run_nuclei, ip, merged[ip]["ports"], lambda m: None, STATUS.get("cancel_event"), crawl_urls.get(ip)): ip for ip in nuc_hosts}
                        for f in as_completed(futs):
                            _checkpoint(job)
                            ip = futs[f]
                            try:
                                vulns = f.result()
                            except ScanCancelled:
                                raise
                            except Exception:  # noqa: BLE001 - one host failing never aborts the batch
                                vulns = []
                            if vulns:
                                merge_into(ip, {"ports": [], "vulns": vulns})
                            apply_ip(ip, partial=True)   # DB write stays in the main thread
                            n_nuc += 1
                            STATUS["done"] = n_nuc
                if s.get("enrich_enabled", "1") == "1":  # httpx / tlsx / sslscan (+ nikto when thorough) on the hosts that expose web or TLS
                    todo = [ip for ip in tips if merged.get(ip) and enrich.web_targets(merged[ip]["ports"]) or merged.get(ip) and enrich.tls_ports(merged[ip]["ports"], [])]
                    if todo:
                        workers = max(1, min(16, int(s.get("enrich_workers") or 6) // inner_div))
                        STATUS.update(total=len(todo), done=0, phase=f"web & TLS · {len(todo)} hosts")
                        n_enr = 0
                        with _apply_lock:   # screenshot cap is shared across the parallel targets
                            shot_allow = set(todo[:max(0, shots_left)])
                            shots_left -= len(shot_allow)
                        with ThreadPoolExecutor(max_workers=workers) as ex:
                            futs = {ex.submit(enrich.enrich_host, ip, merged[ip], s, profile, allow_shot=(ip in shot_allow)): ip for ip in todo}
                            for f in as_completed(futs):
                                _checkpoint(job)
                                ip = futs[f]
                                try:
                                    er = f.result()
                                except Exception as e:  # noqa: BLE001
                                    notes.append(f"web/TLS {ip}: {str(e)[:60]}")
                                    continue
                                if er["ports"] or er["vulns"] or er["web"]:
                                    merge_into(ip, er)
                                    apply_ip(ip, partial=True)
                                n_enr += 1
                                STATUS["done"] = n_enr
                # page screenshots: capture the pages katana crawled on each in-scope web host (capped per host so a
                # large site stays bounded). Only URLs on the host's own IP are captured — never off-site links.
                per_host = int(s.get("page_shots_per_host") or 0)
                if per_host > 0 and s.get("screenshot_enabled", "1") == "1" and crawl_urls:
                    def _same_host(ip, u):
                        m = re.match(r"https?://\[?([^/\]:]+)", u)
                        return bool(m) and m.group(1) == ip
                    pg_jobs = {ip: [u for u in urls if _same_host(ip, u)][:per_host] for ip, urls in crawl_urls.items()}
                    pg_jobs = {ip: urls for ip, urls in pg_jobs.items() if urls}
                    if pg_jobs:
                        STATUS.update(total=len(pg_jobs), done=0, phase=f"page screenshots · {sum(map(len, pg_jobs.values()))} pages")
                        n_pg = 0
                        with ThreadPoolExecutor(max_workers=max(1, min(4, len(pg_jobs)))) as ex:
                            futs = {ex.submit(enrich.page_screenshots, ip, urls): ip for ip, urls in pg_jobs.items()}
                            for f in as_completed(futs):
                                _checkpoint(job)
                                ip = futs[f]
                                try:
                                    shots = f.result()
                                except Exception as e:  # noqa: BLE001
                                    notes.append(f"page screenshots {ip}: {str(e)[:60]}")
                                    shots = []
                                t_now = db.iso()
                                for sh in shots:   # thread-local connection (safe in the per-target worker)
                                    db.get_conn().execute("""INSERT INTO page_shots(url, ip, port, file, title, status, first_seen, last_seen, last_scan_id)
                                                 VALUES (?,?,?,?,?,?,?,?,?) ON CONFLICT(url) DO UPDATE SET file=excluded.file,
                                                 title=excluded.title, status=excluded.status, last_seen=excluded.last_seen,
                                                 last_scan_id=excluded.last_scan_id""",
                                              (sh["url"], ip, sh["port"], sh["file"], sh["title"], sh["status"], t_now, t_now, sid))
                                n_pg += 1
                                STATUS["done"] = n_pg
                        db.get_conn().commit()
                # join the overlapped UDP scan and merge its open ports/services
                if udp_future is not None:
                    STATUS.update(phase=f"udp scan · {len(tips)} host(s)")
                    try:
                        for ip, urec in (udp_future.result() or {}).items():
                            if tgt_of(ip) is not None:
                                merge_into(ip, urec)
                                apply_ip(ip, partial=True)
                    except ScanCancelled:
                        raise
                    except Exception as e:  # noqa: BLE001
                        notes.append(f"udp scan: {str(e)[:60]}")
                    finally:
                        udp_ex.shutdown(wait=False)
                db.get_conn().execute("UPDATE targets SET last_scan_at=?, last_scan_id=? WHERE id=?", (db.iso(), sid, tid))
                db.get_conn().commit()
            # run the targets through a bounded pool so multi-seed scans assess several seeds at once
            with ThreadPoolExecutor(max_workers=min(tgt_workers, max(1, len(by_target)))) as ex:
                futs = [ex.submit(_active_one, tid, t, ips) for tid, (t, ips) in by_target.items()]
                for f in as_completed(futs):
                    f.result()   # surface ScanCancelled / a genuine error
        # ---------------- optional deep vulnerability scan (Nessus / OpenVAS) ----------------
        if ("active" in phases or mode in ("nessus", "openvas")) and not os.environ.get("EASM_DEMO"):
            # deep vulnerability scan (Nessus or OpenVAS): explicit engine mode, a target's FIRST scan, or BIWEEKLY due
            deep_engines = {e.strip() for e in (s.get("deep_scan_engine") or "openvas").split(",") if e.strip()}

            def _deep_due():
                if mode in ("nessus", "openvas"):
                    return True
                if not deep_engines or deep_engines == {"off"} or "active" not in phases:
                    return False
                for tid, (t, _ips) in by_target.items():
                    if s.get("first_scan_deep", "1") == "1" and tid in first_scan_targets:
                        return True
                    if s.get("deep_scan_biweekly", "1") == "1":
                        ld = t.get("last_deep_scan_at")
                        if not ld:
                            return True
                        try:
                            if (db.now() - datetime.strptime(ld, db.ISO).replace(tzinfo=timezone.utc)).days >= 14:
                                return True
                        except (ValueError, TypeError):
                            return True
                return False

            if _deep_due():
                # an explicit "deep scan · <engine>" request runs that engine, whatever the default engine setting says
                engines = {mode} if mode in ("nessus", "openvas") else deep_engines
                engines_to_run = []
                if "openvas" in engines and s.get("openvas_enabled") == "1":
                    engines_to_run.append(("openvas", "OpenVAS"))
                if "nessus" in engines and s.get("nessus_enabled") == "1" and s.get("nessus_url"):
                    engines_to_run.append(("nessus", "Nessus"))
                if not engines_to_run:
                    missing = []
                    if "openvas" in engines:
                        missing.append("OpenVAS (disabled or not configured)")
                    if "nessus" in engines:
                        missing.append("Nessus (disabled, no URL, or not installed)")
                    notes.append("Deep scan: " + "; ".join(missing) + " — skipped")
                else:
                    for engine_key, engine_label in engines_to_run:
                        STATUS.update(total=1, done=0, phase=f"{engine_label.lower()} deep vulnerability scan")
                        scoped_hosts = sorted({ip for tid, (t, ips) in by_target.items() for ip in (ips if ips is not None else
                                         [r["ip"] for r in db.rows("SELECT ip FROM hosts WHERE up=1 AND target_id=?", (tid,))])})
                        if engine_key == "openvas":
                            res, err = sources.openvas_run(s, scoped_hosts, phase=lambda m: STATUS.update(phase=m))
                        else:
                            res, err = sources.nessus_run(s, scoped_hosts, phase=lambda m: STATUS.update(phase=m))
                        if err:
                            notes.append(f"{engine_label}: {err}")
                            if engine_key == "nessus":
                                nessus_failed = True
                        elif res:
                            n = 0
                            for ip, nrec in res.items():
                                if tgt_of(ip) is None:
                                    continue
                                _merge_rec(rec_for(ip), {"ports": [{"port": p, "proto": pr, "service": "", "product": "",
                                                                     "version": "", "source": engine_key} for p, pr in sorted(nrec["ports"])],
                                                          "vulns": nrec["vulns"], "source": engine_key})
                                apply_ip(ip, partial=True)
                                n += 1
                            for tid in by_target:
                                c.execute("UPDATE targets SET last_deep_scan_at=? WHERE id=?", (db.iso(), tid))
                            STATUS["done"] = 1
                            notes.append(f"{engine_label} imported findings for {n} hosts")

        # ---------------- final apply: baseline diff (close ports, fix vulns, raise changes + alerts) ----------------
        # a passive-only scan is not authoritative: a miss in the internet DB does not mean the port closed
        final_partial = mode in ("passive", "nessus", "openvas")
        # a fast scan runs no vulnerability engine, so it cannot declare an active-scan finding fixed
        close_vulns = "active" in phases
        STATUS.update(total=max(1, len(merged)), done=0, phase="diffing against baseline")
        for i, ip in enumerate(list(merged)):
            _checkpoint(job)
            STATUS["done"] = i + 1
            r = merged[ip]
            if not (r["ports"] or r["vulns"] or r.get("web")):
                continue
            tid = tgt_of(ip)
            STATUS["target_id"] = tid
            with _apply_lock:
                probed_udp = ip in udp_probe_ips
            _apply_host(sid, ip, r, s, first_baseline, partial=final_partial, target_id=tid,
                        close_vulns=close_vulns, udp_probed=probed_udp)
            if i % 10 == 0:
                c.commit()
        # ---------------- identity: ASN + owner (whois/RDAP/routing) for every host that lacks it, so no table shows blanks ----------------
        if not os.environ.get("EASM_DEMO"):
            stale = "COALESCE(identity_at,'')='' OR COALESCE(asn,'')=''"
            if by_target:
                tids = list(by_target)
                ph = ",".join("?" * len(tids))
                rows = c.execute(f"SELECT ip FROM hosts WHERE ({stale}) AND (target_id IN ({ph}) OR last_scan_id=?)", tids + [sid]).fetchall()
            else:
                rows = c.execute(f"SELECT ip FROM hosts WHERE ({stale})").fetchall()
            need = [r["ip"] for r in rows if db.ip_to_num(r["ip"]) is not None][:600]
            if need:
                STATUS.update(total=len(need), done=0, phase=f"identity · ASN / whois · {len(need)} hosts")
                idents = {}
                for ip in need:
                    idents.update(cached_call("identity", ip, 86400, lambda ip=ip: {ip: intel.identities([ip], workers=1).get(ip)}))
                for n_id, (ip, idn) in enumerate(idents.items(), 1):
                    if idn:
                        c.execute("""UPDATE hosts SET asn=?, asn_holder=?, netname=?, country=?, org=?, identity_at=?, whois=? WHERE ip=?""",
                                  (idn.get("asn", ""), idn.get("asn_holder", ""), idn.get("netname", ""),
                                   idn.get("country", ""), idn.get("org", ""), db.iso(),
                                   json.dumps(idn.get("whois") or {}), ip))
                    STATUS["done"] = n_id
                c.commit()
        # ---------------- hosts in scope this authoritative scan could not reach: mark offline + flag the deviation ----------------
        # Skip entirely if the scan was cancelled: a half-finished scan never reached most of its scope, so every
        # un-scanned host would be falsely marked offline and spam "Host offline" events for hosts that are fine.
        # Same reason for an asset-level scan: it measured a handful of IPs, so the seed's other hosts are simply
        # un-probed here, not unreachable.
        if mode == "full" and not asset_ips and not first_baseline and by_target and not job.get("cancel_requested"):
            tids = list(by_target)
            ph = ",".join("?" * len(tids))
            gone = [r[0] for r in c.execute(f"SELECT ip FROM hosts WHERE up=1 AND last_scan_id<>? AND target_id IN ({ph})", [sid] + tids)]
            for ip in gone:
                cid = _change(sid, ip, None, "host_down", "low", f"Host {ip} was reachable in previous scans but did not answer in this scan")
                if s.get("alert_new_host") == "1":
                    _raise_alert("host_down", "low", ip, None, f"Host offline: {ip}", "Reachable before, unreachable now", cid)
            if gone:
                c.execute(f"UPDATE hosts SET up=0 WHERE up=1 AND last_scan_id<>? AND target_id IN ({ph})", [sid] + tids)
                c.commit()
        for tid in by_target:
            c.execute("UPDATE targets SET last_scan_at=?, last_scan_id=? WHERE id=?", (db.iso(), sid, tid))
        total_ips = scope_total
        total_up = db.one("SELECT COUNT(*) n FROM hosts WHERE last_scan_id=?", (sid,))["n"]
        total_ports = db.one("SELECT COUNT(*) n FROM ports WHERE last_scan_id=? AND state='open'", (sid,))["n"]
        total_vulns = db.one("SELECT COUNT(*) n FROM vulns WHERE last_scan_id=?", (sid,))["n"]
        total_changes = db.one("SELECT COUNT(*) n FROM changes WHERE scan_id=?", (sid,))["n"]
        msg = "Baseline captured" if first_baseline else f"{total_changes} change(s)"
        if notes:
            msg += " · " + " · ".join(notes[:3])
        c.execute("""UPDATE scans SET status=?, finished_at=?, ips_total=?, ips_up=?, ports_found=?, vulns_found=?, changes=?, message=? WHERE id=?""",
                  ("error" if nessus_failed else "ok", db.iso(), total_ips, total_up, total_ports, total_vulns, total_changes, msg, sid))
        c.commit()
        STATUS.update(message=msg)
    except Exception as e:  # noqa: BLE001
        cancelled = isinstance(e, ScanCancelled)
        c.execute("UPDATE scans SET status=?, finished_at=?, message=? WHERE id=?", ("cancelled" if cancelled else "error", db.iso(), str(e)[:300], sid))
        c.commit()
        STATUS.update(message=str(e)[:300])
    finally:
        STATUS.update(running=False, phase="done")


def _store_subdomains(target_id, found, scan_id=None):
    """Upsert sub-domains; when the target already had some, raise a change/alert for each NEW one (change-driven feed)."""
    c = db.get_conn()
    t = db.iso()
    had = db.one("SELECT COUNT(*) n FROM subdomains WHERE target_id=?", (target_id,))["n"]
    n_new = 0
    for f in found:
        existed = db.one("SELECT 1 FROM subdomains WHERE target_id=? AND host=?", (target_id, f["host"]))
        c.execute("""INSERT INTO subdomains(target_id, host, ips, source, first_seen, last_seen) VALUES (?,?,?,?,?,?)
                     ON CONFLICT(target_id, host) DO UPDATE SET ips=excluded.ips, last_seen=excluded.last_seen""",
                  (target_id, f["host"], ",".join(f.get("ips") or []), f.get("source", ""), t, t))
        if not existed and had and scan_id:   # a genuinely new sub-domain appearing on an already-mapped target
            n_new += 1
            cid = _change(scan_id, f["host"], 0, "new-subdomain", "info", f"New sub-domain discovered: {f['host']}")
            if s_alert_new_subdomain():
                _raise_alert("new-subdomain", "info", f["host"], 0, f"New sub-domain · {f['host']}",
                             f"{f['host']} appeared on the external surface" + (f" ({', '.join(f.get('ips') or [])})" if f.get("ips") else ""), cid)
    c.commit()
    return n_new


def s_alert_new_subdomain():
    return db.get_settings().get("alert_new_subdomain", "1") == "1"


def _store_takeovers(target_id, scan_id, findings):
    """Upsert subdomain-takeover candidates; raise an alert + change for each NEW confirmed one. Returns #new."""
    c = db.get_conn()
    t = db.iso()
    n_new = 0
    for f in findings or []:
        existed = db.one("SELECT id, state FROM takeovers WHERE host=? AND cname=?", (f["host"], f["cname"]))
        c.execute("""INSERT INTO takeovers(target_id, host, cname, service, severity, status, confidence, state, evidence, first_seen, last_seen, last_scan_id)
                     VALUES (?,?,?,?,?,?,?, 'open', ?,?,?,?)
                     ON CONFLICT(host, cname) DO UPDATE SET service=excluded.service, severity=excluded.severity,
                       status=excluded.status, confidence=excluded.confidence, evidence=excluded.evidence,
                       last_seen=excluded.last_seen, last_scan_id=excluded.last_scan_id""",
                  (target_id, f["host"], f["cname"], f["service"], f["severity"], f["status"], f["confidence"],
                   f["evidence"], t, t, scan_id))
        if not existed and f.get("confidence") == "confirmed":
            n_new += 1
            cid = _change(scan_id, f["host"], 443, "subdomain-takeover",
                          f["severity"], f"Dangling CNAME → {f['service']}: {f['evidence']}")
            _raise_alert("subdomain-takeover", f["severity"], f["host"], 443,
                         f"Possible subdomain takeover · {f['service']}",
                         f"{f['host']} → {f['cname']} ({f['service']}). {f['evidence']}", cid)
    c.commit()
    return n_new


def _store_dns(target_id, recs):
    c = db.get_conn()
    t = db.iso()
    for r in recs:
        c.execute("""INSERT INTO dns_records(target_id, host, type, value, first_seen, last_seen) VALUES (?,?,?,?,?,?)
                     ON CONFLICT(target_id, host, type, value) DO UPDATE SET last_seen=excluded.last_seen""",
                  (target_id, r["host"], r["type"], r["value"], t, t))
    c.commit()


def _store_identities(target_id, scan_id, emails):
    """Record e-mail addresses that public OSINT actually returned for this domain target. Nothing is invented here —
    an address we did not harvest is simply not stored. Returns #rows written."""
    c = db.get_conn()
    t = db.iso()
    n = 0
    for e in dict.fromkeys(str(x or "").strip().lower() for x in (emails or [])):
        if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[a-z]{2,}", e):
            continue
        c.execute("""INSERT INTO identities(target_id, value, type, source, context, scan_id, first_seen, last_seen)
                     VALUES (?,?,'Email address','theHarvester OSINT','',?, ?, ?)
                     ON CONFLICT(target_id, value, type, source) DO UPDATE SET last_seen=excluded.last_seen, scan_id=excluded.scan_id""",
                  (target_id, e, scan_id, t, t))
        n += 1
    c.commit()
    return n


def accept_baseline():
    """Mark the whole current state as the accepted baseline (clears 'new' status on everything)."""
    c = db.get_conn()
    c.execute("UPDATE ports SET baselined=1 WHERE state='open'")
    c.execute("UPDATE vulns SET baselined=1 WHERE status='open'")
    c.commit()


def start_scheduler():
    def loop():
        while True:
            time.sleep(60)
            try:
                s = db.get_settings()
                every = int(s.get("auto_scan_minutes") or 0)
                if every <= 0:
                    continue
                due = db.rows("""SELECT * FROM targets WHERE enabled=1 AND schedule_minutes>0
                                 AND (last_scan_at IS NULL OR last_scan_at < ?)""", (db.iso(db.now() - timedelta(minutes=1)),))
                for t in due:
                    if t["last_scan_at"] is None or t["last_scan_at"] < db.iso(db.now() - timedelta(minutes=t["schedule_minutes"])):
                        if run_scan(t["id"], trigger="scheduled") is None:  # concurrency cap reached — try again next tick
                            break
            except Exception:  # noqa: BLE001
                pass
    threading.Thread(target=loop, daemon=True, name="easm-scheduler").start()

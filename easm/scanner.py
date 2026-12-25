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
  httpx / tlsx / sslscan / testssl.sh / nikto / ZAP / whatweb / wafw00f / cdncheck / katana  web, TLS and tech detail.

Each scan diffs against the stored baseline and writes changes + alerts (new open port, new/again-seen vulnerability,
certificate nearing expiry). Runs in a background thread with live progress.
"""
import ipaddress as _ipa
import hashlib
import json
import logging
from urllib.parse import urlparse
import math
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

from collections import deque
from concurrent.futures import FIRST_COMPLETED, as_completed, wait
from .jobctx import JobPool as ThreadPoolExecutor   # pool tasks inherit the scan job (artifact attribution)

from . import confidence, db, egress, enrich, evidence, findings, intel, jobctx, notify, osmap, priority, procutil, ratebudget, sources, takeover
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
# nmap's service names (nmap-service-probes / the NSE that identified the port) -> the TELCO entry they mean. A telecom
# exposure is raised only when nmap (or a banner we read) NAMED the protocol: port 5060 open with nothing identified
# is an open port, not "SIP exposed" (user rule, Dec 24: never label a service from its port number).
_TELCO_BY_SVC = {"sip": 5060, "sip-proxy": 5060, "sip-tls": 5061, "sips": 5061, "diameter": 3868, "diameters": 5868,
                 "gtp": 2123, "gtp-control": 2123, "gtp-c": 2123, "gtp-user": 2152, "gtp-u": 2152, "pfcp": 8805,
                 "radius": 1812, "radius-acct": 1813, "radacct": 1813, "smpp": 2775,
                 "sigtran": 2905, "m3ua": 2905, "sua": 14001, "m2pa": 3565,
                 "megaco": 2944, "h248": 2944, "megaco-h248": 2944, "mgcp": 2427, "mgcp-gateway": 2427, "mgcp-callagent": 2427,
                 "bgp": 179, "netconf": 830, "netconf-ssh": 830, "netconf-tls": 830, "cwmp": 7547, "tr-069": 7547,
                 "ldap": 389, "ldaps": 636, "ldapssl": 636, "oracle-tns": 1521, "oracle": 1521, "snmptrap": 162}
# a product nmap read off the banner that names the protocol even where the service name is generic
_TELCO_BY_PRODUCT = ((r"\bSIP\b|Asterisk|FreeSWITCH|Kamailio|OpenSIPS|Session Border", 5060), (r"\bDiameter\b", 3868),
                     (r"\bSMPP\b", 2775), (r"\bNETCONF\b", 830), (r"\bTR-069\b|\bCWMP\b", 7547))
_UNIDENTIFIED = {"", "unknown", "tcpwrapped"}

# Major TCP ports always version-verified on a live host (so 21/22/25/… are never missed by a sparse discovery
# sweep), plus every TCP telecom port from the TELCO map above.
TCP_MAJOR_PORTS = sorted(set([21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 161, 389, 443, 445, 465, 514, 587, 5060, 5061,
                              636, 993, 995, 1433, 1521, 1723, 2049, 3306, 3389, 5432, 5900, 5985, 6379, 8080,
                              8443, 9200, 11211, 27017,
                              # admin / web consoles on non-standard ports
                              3000, 5000, 8000, 8008, 8081, 8888, 9000, 9090, 9443, 10000, 4443,
                              # container / orchestration control planes (an exposed one is a takeover)
                              2375, 2376, 2379, 6443, 10250,
                              # middleware, queues and data stores that ship without auth by default
                              7001, 8009, 9092, 5672, 15672, 5601, 5984, 9042, 9300, 2181, 7474, 8086,
                              # remote access, proxies, file sharing, network gear
                              902, 873, 1080, 3128, 4786, 5986, 1883, 8883, 548,
                              # industrial control systems
                              102, 502, 20000, 44818]
                             + [p for p, v in TELCO.items() if v[0] == "tcp"]))
# Major UDP ports for the UDP pass: common infrastructure UDP + every UDP telecom port (GTP, SIP, PFCP, RADIUS,
# SNMP, …). These are the ports that actually answer UDP and that matter on a telecom surface.
UDP_MAJOR_PORTS = sorted(set([53, 67, 68, 69, 88, 111, 123, 137, 138, 139, 161, 162, 500, 514, 520, 623, 1194, 1434, 1701,
                              1900, 2049, 3389, 3478, 4500, 5353, 5683, 11211, 47808]
                             + [p for p, v in TELCO.items() if v[0] == "udp"]))



def port_list(text, cap=4096):
    """Ports in a comma / space list with optional ranges ("22, 80-90"), deduplicated and sorted; junk is ignored."""
    out = set()
    for a, b in re.findall(r"(\d+)(?:\s*-\s*(\d+))?", str(text or "")):
        lo, hi = int(a), int(b) if b else int(a)
        if 1 <= lo <= hi <= 65535 and hi - lo <= 2048:
            out.update(range(lo, hi + 1))
    return sorted(out)[:cap]


def tcp_major_ports(s=None):
    """The TCP ports nmap always verifies: Settings → tcp_major_ports, or the built-in list when that is empty."""
    return port_list((s or db.get_settings()).get("tcp_major_ports")) or list(TCP_MAJOR_PORTS)


def udp_major_ports(s=None):
    """The UDP ports the UDP pass probes: Settings → udp_major_ports, or the built-in list when that is empty."""
    return port_list((s or db.get_settings()).get("udp_major_ports")) or list(UDP_MAJOR_PORTS)

def service_name(service):
    """nmap's service name without its TLS layer ("ssl/sip" -> "sip"), lower-case; "" when nothing was identified."""
    s = str(service or "").strip().lower()
    s = s.split("/", 1)[1] if s.startswith("ssl/") else s
    return "" if s in _UNIDENTIFIED else s


def telco_classify(port, proto="tcp", service="", product=""):
    """Telecom classification of a port whose protocol nmap (or a banner we read) IDENTIFIED, or None. The port number
    alone never classifies: an unidentified 5060 is an open port, not SIP. The returned "port" is the TELCO entry the
    protocol belongs to; the finding stays on the port it was measured on."""
    key = _TELCO_BY_SVC.get(service_name(service))
    if key is None and product:
        key = next((k for rx, k in _TELCO_BY_PRODUCT if re.search(rx, str(product), re.I)), None)
    hit = TELCO.get(key) if key else None
    if not hit:
        return None
    _proto, short, plane, element, note = hit
    return {"port": key, "short": short, "plane": plane, "element": element, "note": note,
            "severity": TELCO_PLANE_SEV.get(plane, "high")}


def port_hint(port, proto="tcp"):
    """What a port NUMBER usually carries ("sip?" for 5060) — a hint for an unidentified port, never its service."""
    try:
        port = int(port)
    except (TypeError, ValueError):
        return ""
    if port in TELCO and TELCO[port][0] == (proto or "tcp"):
        return TELCO[port][1].lower()
    if port in RISKY:
        return RISKY[port][0]
    return {110: "pop3", 143: "imap", 993: "imaps", 995: "pop3s", 587: "submission", 465: "smtps", 5060: "sip",
            1521: "oracle-tns", 11211: "memcached", 5601: "kibana", 15672: "rabbitmq-mgmt"}.get(port, "")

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


def jobs_snapshot():
    """A stable list of the job dicts. Readers (the status API, overview) must iterate this, never JOBS itself:
    a scan starting on another thread inserts/evicts keys, and iterating the live dict then raises
    'dictionary changed size during iteration' (an intermittent 500 on /scan/status)."""
    with _JOBS_LOCK:
        return list(JOBS.values())


def any_running():
    return any(j.get("running") for j in jobs_snapshot())


def _job_scope(j):
    """The seeds a registered job covers: a set of target ids, or None for an all-seeds job."""
    ids = j.get("scope_target_ids")
    if ids:
        return set(ids)
    jt = j.get("scope_target_id")
    return None if jt is None else {jt}


def _conflict(running, target_id, target_ids=None):
    """Why a new scan of `target_id` (None = every enabled seed) — or of the batch `target_ids` — may not start next
    to the `running` jobs, or None. A seed is never scanned by two jobs at once — that includes an all-seeds job,
    which covers every seed: two overlapping sweeps double the packet rate on the target and race each other's
    closure diff. A batch conflicts with any job that covers one of its seeds."""
    want = set(target_ids) if target_ids else (None if target_id is None else {target_id})
    for j in running:
        # scope_target_id is fixed at registration; target_id is overwritten by the worker with the seed it is on
        have_ = _job_scope(j)
        if want is None or have_ is None or want & have_:
            return "This target is already being scanned."
    return None


def busy_target_ids():
    """(seed ids some running job covers, True when an all-seeds job runs)."""
    out, everything = set(), False
    for j in jobs_snapshot():
        if not j.get("running"):
            continue
        sc = _job_scope(j)
        if sc is None:
            everything = True
        else:
            out |= sc
    return out, everything


def remote_only():
    """True on a console without scan tools (EASM_SCAN_MODE=remote, the slim production image): every scan is sent
    to a remote scanner instead of running here."""
    return os.environ.get("EASM_SCAN_MODE", "").strip().lower() == "remote"


_REMOTE_REFUSED = {}   # target_id -> why the last remote-only dispatch of it was refused


def _bound_node(target_id):
    """The scanner this seed is pinned to (targets.scanner_id), when that scanner still exists."""
    return db.one("SELECT n.* FROM targets t JOIN scanner_nodes n ON n.id=t.scanner_id WHERE t.id=?", (target_id,))


def _run_remote(target_id, trigger, mode, asset_ips, deep, policy, scan_profile=None, profile_source=None,
                seed_profiles=True):
    """run_scan on a remote-only console: queue the seed (or every enabled seed) on a scanner. Returns the negative
    remote job id the status view understands, or None (the reason is kept for refusal_reason)."""
    from . import remote   # lazy: remote imports this module
    tids = [target_id] if target_id else [r["id"] for r in db.rows("SELECT id FROM targets WHERE enabled=1 ORDER BY id")]
    first = None
    for tid in tids:
        node = _bound_node(tid) or remote.pick_node()
        if not node:
            _REMOTE_REFUSED[target_id] = "No remote scanner is registered — add one on the Scanners page; this console does not scan by itself."
            return None
        t = db.one("SELECT * FROM targets WHERE id=?", (tid,))
        try:
            prof, src = scan_profile, profile_source
            if not prof and mode == "full" and seed_profiles:   # the seed's own
                prof = _policy_mod().seed_profile(t)
                src = "seed" if prof else src
            if mode == "full":
                src = src or ("run" if prof else "cadence")
            else:
                prof, src = None, None
            rid, _sid = remote.dispatch(node["id"], t, mode=mode, deep=deep, asset_ips=asset_ips,
                                        policy=policy or "ondemand", trigger=trigger, profile=prof, profile_source=src)
        except ValueError as exc:
            _REMOTE_REFUSED[target_id] = str(exc)
            continue
        first = first or -rid
    return first


def _policy_mod():
    from . import policy as _p   # lazy: policy imports this module for command_preview
    return _p


def refusal_reason(target_id=None):
    """Human-readable reason run_scan() would refuse right now (for the API message)."""
    if remote_only():
        return _REMOTE_REFUSED.pop(target_id, None) or "Scan could not be queued on a remote scanner."
    cap = int(db.get_settings().get("max_concurrent_scans") or 3)
    running = [j for j in jobs_snapshot() if j.get("running")]
    if len(running) >= cap:
        return f"Scan queue is full — {cap} scans already running."
    return _conflict(running, target_id) or "Scan could not be started."


def _new_job(scope_label, mode, target_id=None):
    """Register a job. Caller must hold _JOBS_LOCK (so the capacity/conflict check and the insert are atomic)."""
    global _JOB_SEQ
    _JOB_SEQ += 1
    jid = _JOB_SEQ
    JOBS[jid] = _PhaseJob({"job_id": jid, "running": True, "scan_id": None, "target": scope_label, "phase": "starting",
                           "done": 0, "total": 0, "found_ports": 0, "found_vulns": 0, "message": "", "started_at": db.iso(),
                           "mode": mode, "target_id": target_id, "scope_target_id": target_id,
                           "cancel_event": threading.Event(),
                           "cancel_requested": False})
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
    # Tools read/write host paths (nuclei's URL list, nmap -oX, masscan -oJ, screenshots). A container without those
    # directories sees missing files and writes results nowhere. Mount each directory a command argument points into,
    # read-write, at the identical path so the tool sees the same argv.
    mounts = set()
    for arg in [str(x) for x in cmd[1:] if isinstance(x, str)]:
        if not arg.startswith("/"):
            continue
        base = arg if os.path.isdir(arg) else os.path.dirname(arg)
        if base and base != "/" and os.path.isdir(base):
            mounts.add(base)
    flags = ["--rm", "--network=host", "--cap-add=NET_RAW", "--cap-add=NET_ADMIN"]
    for base in sorted(mounts):
        flags += ["-v", f"{base}:{base}"]
    if os.environ.get("EASM_SANDBOX_USER"):
        flags += ["--user", os.environ["EASM_SANDBOX_USER"]]
    return ["docker", "run", *flags, img, *cmd]


_ENRICH_ENGINES = {"curl", "openssl", "httpx", "tlsx", "sslscan", "testssl", "nikto", "zap", "whatweb", "wafw00f", "screenshot"}
_HEAVY_TOOLS = {"nmap", "masscan", "naabu", "nuclei"}
_TOOL_SEM = {"sem": None}
_TOOL_SEM_LOCK = threading.Lock()


def _tool_semaphore():
    """Process-wide cap on concurrently running packet-heavy tools. Each scan already bounds its own pools, but three
    concurrent scans × 2 seed workers × 8 nmap verifiers could launch ~50 raw-socket scanners at once — that saturates
    the uplink, distorts timing-based results (missed ports) and is unkind to the targets. Sized once from
    `max_tool_procs`."""
    with _TOOL_SEM_LOCK:
        if _TOOL_SEM["sem"] is None:
            try:
                n = int(db.get_settings().get("max_tool_procs") or 12)
            except (TypeError, ValueError):
                n = 12
            _TOOL_SEM["sem"] = threading.BoundedSemaphore(max(1, min(64, n)))
        return _TOOL_SEM["sem"]


def _job_for_event(cancel_event):
    """The live job that owns this cancel_event, so a subprocess can be attributed to a scan. Called on every
    command (a few per host), never per packet; JOBS holds at most a handful of entries."""
    if cancel_event is None:
        return None
    with _JOBS_LOCK:
        for job in JOBS.values():
            if job.get("cancel_event") is cancel_event:
                return job
    return None


def _artifact_tool(cmd):
    """The actual executable, also when the command is wrapped in `docker run ... <image> <tool>`."""
    parts = [str(x) for x in cmd]
    if parts and os.path.basename(parts[0]) == "docker":
        for i, part in enumerate(parts[1:], 1):
            if part in ("--rm", "--network=host", "--cap-add=NET_RAW", "--cap-add=NET_ADMIN") or part.startswith("--"):
                continue
            # first non-flag after docker is the image; the next token is the tool
            return os.path.basename(parts[i + 1]) if i + 1 < len(parts) else "docker"
    # OWASP ZAP runs as `java -Xmx512m -jar /opt/zap/zap-<v>.jar ...` (or zap.sh): recorded as zap, not java
    if parts and os.path.basename(parts[0]) in ("java", "zap.sh") and (
            parts[0].endswith("zap.sh") or any(os.path.basename(x).startswith("zap-") and x.endswith(".jar") for x in parts)):
        return "zap"
    return os.path.basename(parts[0]) if parts else ""


def _artifact_ip(cmd):
    """Best-effort destination of a command: the last argument that is an IP or CIDR (not a tool's own listen
    address, e.g. ZAP's `-host 127.0.0.1`)."""
    toks = [str(x) for x in cmd]
    for i in range(len(toks) - 1, -1, -1):
        tok = toks[i]
        if tok.startswith("-") or (i > 0 and toks[i - 1] == "-host"):
            continue
        base = tok.split("/")[0].strip("[]")
        try:
            _ipa.ip_address(base)
            return tok
        except ValueError:
            continue
    return ""


def _artifact_ip_text(stdin):
    """The single destination named on stdin (host, host:port or URL), when there is exactly one."""
    hosts = set()
    for line in str(stdin or "").splitlines()[:500]:
        h = re.sub(r"^[a-z]+://", "", line.strip()).split("/")[0].rsplit(":", 1)[0].strip("[]")
        if h:
            hosts.add(h)
    return hosts.pop() if len(hosts) == 1 else ""


_PROGRESS_RE = re.compile(r"^\s*(rate:\s|\[INF\] Stats|\d+(\.\d+)?% done)")


def _squash_progress(text):
    """masscan / naabu redraw a progress line many times a second; stored, thousands of "rate: ..." lines buried the
    result. Keep every other line and only the last progress line, with a count of what was folded."""
    lines = str(text).replace("\r", "\n").split("\n")
    prog = [ln for ln in lines if _PROGRESS_RE.match(ln)]
    if len(prog) <= 3:
        return str(text)
    kept = [ln for ln in lines if ln.strip() and not _PROGRESS_RE.match(ln)]
    return "\n".join(kept + [f"{prog[-1].strip()}   ({len(prog) - 1} earlier progress lines folded)"])


def _clip_tail(text, cap):
    raw = str(text).encode("utf-8", "replace")
    if len(raw) <= cap:
        return str(text), 0
    head = b"[... " + str(len(raw) - cap).encode() + b" bytes truncated ...]\n"
    return (head + raw[-max(0, cap - len(head)):]).decode("utf-8", "ignore"), 1


def _artifact_text(out, err, cap):
    """Labelled stdout and stderr, each trimmed to its own share of the cap. The tail of each is kept (nmap prints its
    result table last, nuclei its findings on the way out, a failed tool its error last), but stderr is chatter for
    most tools, so it gets at most a quarter of the cap and can never push the result off stdout."""
    out, err = _squash_progress(out or ""), _squash_progress(err or "")
    nbytes = len(out.encode("utf-8", "replace")) + len(err.encode("utf-8", "replace"))
    err_cap = min(len(err.encode("utf-8", "replace")), cap // 4) if out else cap
    out_txt, t1 = _clip_tail(out, max(0, cap - err_cap)) if out else ("", 0)
    err_txt, t2 = _clip_tail(err, err_cap) if err else ("", 0)
    parts = []
    if out_txt:
        parts.append("stdout:\n" + out_txt)
    if err_txt:
        parts.append("stderr:\n" + err_txt)
    return "\n".join(parts), nbytes, 1 if (t1 or t2) else 0


def _record_artifact(cmd, started, exit_code=None, out="", err="", timed_out=False, cancelled=False, error=None, stdin=None):
    """Store one command's argv, status, duration and a bounded output tail. Writes the live job's list first (the
    status API shows it immediately) and then the durable row when the scan has an id. Never raises: artifact
    capture must not be able to fail a scan."""
    cancel = jobctx.current_cancel()   # the command's own cancel event names its job exactly; else the thread's job
    job = (_job_for_event(cancel) if cancel is not None else None) or jobctx.current()
    try:
        settings = db.get_settings()
        if settings.get("artifacts_enabled", "1") != "1":
            return   # Settings → Scan artifacts off: no command is recorded, neither in the live view nor the database
        cap = max(0, int(settings.get("artifact_max_kb") or 64) * 1024)
        text, nbytes, truncated = _artifact_text(out, err, cap)
        if stdin:   # targets handed over on stdin (httpx, dnsx, katana …) are part of "what was run"
            lines = str(stdin).splitlines()
            shown = "\n".join(lines[:200]) + (f"\n[... {len(lines) - 200} more lines]" if len(lines) > 200 else "")
            text = f"stdin ({len(lines)} line{'s' if len(lines) != 1 else ''}):\n{shown}\n" + text
        if error and not text:
            text, nbytes = str(error)[:cap], len(str(error))
        row = {"tool": _artifact_tool(cmd), "command": " ".join(str(x) for x in cmd)[:4000],
               "exit_code": exit_code, "duration_ms": int((time.time() - started) * 1000),
               "bytes_out": nbytes, "truncated": truncated, "timed_out": int(bool(timed_out)),
               "cancelled": int(bool(cancelled)), "output": text, "created_at": db.iso(),
               "phase": (job or {}).get("phase") or "", "ip": _artifact_ip(cmd) or _artifact_ip_text(stdin)}
        if job is not None:
            live = job.setdefault("artifacts", [])
            live.append({**row, "at": row["created_at"]})
            if len(live) > 200:
                del live[:len(live) - 200]
            job["artifact_count"] = int(job.get("artifact_count") or 0) + 1
        # live capture above is always on; durable rows obey the per-scan row/byte ceilings so a /8 cannot grow a
        # multi-gigabyte database from command output alone.
        if cap == 0:
            return
        sid = (job or {}).get("scan_id")
        rows_now = int((job or {}).get("_artifact_rows") or 0)
        bytes_now = int((job or {}).get("_artifact_bytes") or 0)
        max_rows = int(settings.get("artifact_max_rows") or 2000)
        max_bytes = int(settings.get("artifact_max_mb") or 16) * 1024 * 1024
        if rows_now >= max_rows or bytes_now >= max_bytes:
            if job is not None and not job.get("_artifact_capped"):
                job["_artifact_capped"] = True
                job["message"] = (job.get("message") or "") + " · command artifacts capped for this scan"
            return
        conn = db.get_conn()
        cur = conn.execute("""INSERT INTO scan_artifacts(scan_id,job_id,target_id,ip,phase,tool,command,exit_code,
                              duration_ms,bytes_out,truncated,timed_out,cancelled,output,created_at)
                              VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                           (sid, job.get("job_id") if job else None,
                            job.get("scope_target_id") if job else None, row["ip"], row["phase"], row["tool"],
                            row["command"], exit_code, row["duration_ms"], nbytes, truncated,
                            int(bool(timed_out)), int(bool(cancelled)), text, row["created_at"]))
        if job is not None:
            job["_artifact_rows"] = rows_now + 1
            job["_artifact_bytes"] = bytes_now + len(text.encode("utf-8", "replace"))
            if sid is None:
                job["_artifact_pending_ids"] = job.get("_artifact_pending_ids") or []
                job["_artifact_pending_ids"].append(cur.lastrowid)
        # keep the table bounded even when nobody opens the UI
        if int((job or {}).get("artifact_count") or 0) % 200 == 1:
            days = max(1, int(settings.get("artifact_retention_days") or 30))
            conn.execute("DELETE FROM scan_artifacts WHERE created_at < ?", (db.iso(db.now() - timedelta(days=days)),))
    except Exception:  # noqa: BLE001
        return




def _run_cancellable(cmd, timeout, cancel_event=None, **kw):
    """subprocess.run(capture_output, text) that is actually killable: if cancel_event fires mid-run the whole
    process group is terminated and ScanCancelled is raised, so Cancel stops a long nmap/masscan without waiting
    for it to finish. Falls back to a plain run when no cancel_event is supplied. Heavy scan tools first take a slot
    from the process-wide tool semaphore (waiting for one stays cancellable). Every invocation is also captured as
    a scan artifact."""
    started = time.time()
    prev = jobctx.current_cancel()
    jobctx.set_cancel(cancel_event)
    try:
        if os.path.basename(str(cmd[0])) not in _HEAVY_TOOLS:
            try:
                proc = _run_cancellable_inner(cmd, timeout, cancel_event, **kw)
            except subprocess.TimeoutExpired as e:
                _record_artifact(cmd, started, getattr(e, "returncode", None), getattr(e, "output", "") or "", timed_out=True)
                raise
            except ScanCancelled:
                _record_artifact(cmd, started, None, cancelled=True)
                raise
            except (OSError, ValueError) as e:
                _record_artifact(cmd, started, None, error=e)
                raise
            _record_artifact(cmd, started, proc.returncode, proc.stdout or "", proc.stderr or "")
            return proc
        sem = _tool_semaphore()
        while not sem.acquire(timeout=0.5):
            if cancel_event is not None and cancel_event.is_set():
                raise ScanCancelled("Cancelled by user while waiting for a scanner slot")
        granted = 0
        try:
            # the packet-rate ceiling (Settings -> scan_rate_pps) is shared by every scanner running at once: take this
            # run's share and write it into the command (ratebudget.py)
            if ratebudget.role(cmd):
                s_now = db.get_settings()
                want, least = ratebudget.wanted(cmd, s_now)
                own = ratebudget.asked(cmd) or want
                try:
                    granted = ratebudget.BUDGET.acquire(want, least, lambda: ratebudget.total(db.get_settings()),
                                                        cancel_event)
                except ratebudget.Cancelled:
                    raise ScanCancelled("Cancelled by user while waiting for packet-rate budget") from None
                cmd = ratebudget.apply(cmd, granted)
                if granted < own and timeout and ratebudget.role(cmd) == "discovery":
                    # the caller sized the limit for the rate it asked for; a sweep sent slower needs longer
                    timeout = int(timeout * own / max(1, granted)) + 1
                st = ratebudget.stretch(cmd, granted)
                if st:
                    # a verify / UDP / identification nmap at a low rate: its per-host limit grows to what its probes
                    # need at that rate, and the process limit stays above it (ratebudget.stretch)
                    cmd, old_to, new_to = st
                    if timeout:
                        timeout = max(int(timeout), new_to + _STRETCH_MARGIN)
                    _note_stretch(old_to, new_to, granted, cancel_event)
            try:
                proc = _run_cancellable_inner(cmd, timeout, cancel_event, **kw)
            except subprocess.TimeoutExpired as e:
                _record_artifact(cmd, started, getattr(e, "returncode", None), getattr(e, "output", "") or "", timed_out=True)
                raise
            except ScanCancelled:
                _record_artifact(cmd, started, None, cancelled=True)
                raise
            except (OSError, ValueError) as e:
                _record_artifact(cmd, started, None, error=e)
                raise
            _record_artifact(cmd, started, proc.returncode, proc.stdout or "", proc.stderr or "")
            return proc
        finally:
            if granted:
                ratebudget.BUDGET.release(granted)
            sem.release()
    finally:
        jobctx.set_cancel(prev)


_STRETCH_MARGIN = 120   # seconds the process limit stays above a stretched nmap --host-timeout
_STRETCH_LOCK = threading.Lock()


def _note_stretch(old_to, new_to, granted, cancel_event=None):
    """Remember on the running job that an nmap's per-host time limit was stretched for its low packet rate; the scan
    notes then say so once (rate_stretch_note)."""
    job = (_job_for_event(cancel_event) if cancel_event is not None else None) or jobctx.current()
    if job is None:
        return
    with _STRETCH_LOCK:
        st = job.setdefault("rate_stretch", {"runs": 0, "max_from": 0, "max_to": 0, "min_rate": 0})
        st["runs"] += 1
        st["max_from"] = max(st["max_from"], int(old_to))
        st["max_to"] = max(st["max_to"], int(new_to))
        st["min_rate"] = min(st["min_rate"] or int(granted), int(granted))


def rate_stretch_note(job):
    """One scan note for the nmap runs whose time limit a low packet rate stretched, or None."""
    st = (job or {}).get("rate_stretch")
    if not st or not st.get("runs"):
        return None
    return (f"low packet rate (down to {st['min_rate']}/s): {st['runs']} nmap run(s) got a longer per-host time limit "
            f"(up to {st['max_to']} s instead of {st['max_from']} s)")


def _run_cancellable_inner(cmd, timeout, cancel_event=None, **kw):
    """Run one tool in its own process group (procutil.run_bounded): a timeout or a cancel ends the tool AND every
    helper it started. A plain subprocess.run killed only the tool itself and left its helpers running as orphans."""
    cmd = _sandbox_cmd(cmd)
    try:
        return procutil.run_bounded(cmd, timeout, cancel_event=cancel_event, **kw)
    except procutil.Cancelled:
        raise ScanCancelled("Cancelled by user during a scan step") from None


_WHICH = {}   # tool → (found?, when looked up). A scan asks `have("nmap")` / `have("nuclei")` per host and per phase.


def have(tool):
    """Is `tool` on PATH? Cached for 10 minutes: the tool set only changes when the image is rebuilt."""
    if egress.banned(tool):   # can call OAST / webhook / paste services: never used, even when installed (egress.py)
        return False
    hit = _WHICH.get(tool)
    if hit is None or time.time() - hit[1] > 600:
        hit = _WHICH[tool] = (shutil.which(tool) is not None, time.time())
    return hit[0]


# exposure weight by the service nmap identified (the RISKY table above, keyed by nmap's service names)
_RISK_BY_SVC = {"ms-wbt-server": 90, "rdp": 90, "microsoft-ds": 95, "smb": 95, "netbios-ssn": 80, "telnet": 85, "ftp": 60,
                "mysql": 80, "postgresql": 80, "ms-sql-s": 80, "ms-sql": 80, "mongodb": 85, "mongod": 85, "redis": 85,
                "elasticsearch": 80, "vnc": 85, "docker": 95, "smtp": 40, "snmp": 60, "http-proxy": 35, "ssh": 30,
                "http": 20, "https": 15, "domain": 30}


def port_risk(port, service="", product=""):
    """0-100 exposure weight of an open port, from the service nmap (or a banner we read) identified on it. An
    unidentified port gets the base weight: its number alone says nothing about what answers there."""
    tc = telco_classify(port, service=service, product=product)
    if tc:  # exposed telecom signalling/core/OAM is the worst case on an internet surface
        return 100 if tc["severity"] == "critical" else 90
    s = service_name(service)
    if s in _RISK_BY_SVC:
        return _RISK_BY_SVC[s]
    if any(x in s for x in ("sql", "mongo", "redis", "elastic", "rdp", "vnc", "telnet")):
        return 75
    if "http" in s:
        return 25
    return 15


# ------------------------------------------------------------------ nmap (real scan)
# Per-host ceilings (seconds) by profile: bounds the worst slow/laggard host so one stubborn address
# cannot dominate the whole range's wall-clock. The stored host_timeout setting still overrides these.
_HOST_TIMEOUT = {"fast": 45, "standard": 120, "thorough": 300}


def _probe_rate_flags(s):
    """--min-rate / --max-rate of one verify / UDP / identification nmap. Its --max-rate is its share of the scan's
    packet-rate ceiling (Settings -> scan_rate_pps, split over the verify pool), and --min-rate (rate_limit) never
    exceeds it: 16-32 verifies at --min-rate 1,000 each sent well over 10,000 packets/s and took a home router down."""
    cap = ratebudget.probe_rate(s)
    try:
        floor = int(s.get("rate_limit") or 1000)
    except (TypeError, ValueError):
        floor = 1000
    return ["--min-rate", str(max(1, min(floor, cap))), "--max-rate", str(cap)]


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
           *_probe_rate_flags(s),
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


# More vulnerability NSE scripts for the verify pass (user ask, Dec 23). Each one is in nmap's "safe" + "vuln"
# categories and in none of intrusive / dos / brute / exploit / external, its code talks only to the scanned port (read
# in nmap 7.94's scripts), and nmap runs it only where its port rule matches, so a host without SMB or TLS pays nothing.
# Left out on purpose: http-slowloris-check (holds connections open for minutes), the auth-bypass checks
# (http-vuln-cve2010-0738, realvnc-auth-bypass, netbus-auth-bypass, http-frontpage-login: they try to log in),
# irc-botnet-channels (joins IRC channels), ipmi-cipher-zero and wdb-version (UDP only, not in this TCP pass).
NSE_VULN_SCRIPTS = (
    # TLS
    "ssl-poodle", "ssl-ccs-injection", "ssl-dh-params", "tls-ticketbleed", "rsa-vuln-roca", "ssl-known-key",
    "ssl-cert-intaddr",
    # SMB
    "smb-vuln-ms17-010", "smb-double-pulsar-backdoor", "smb2-vuln-uptime",
    # HTTP
    "http-vuln-cve2015-1635", "http-vuln-cve2011-3192", "http-vuln-cve2017-1001000", "http-vuln-cve2014-2126",
    "http-vuln-cve2014-2127", "http-vuln-cve2014-2128", "http-vuln-cve2014-2129", "http-vmware-path-vuln",
    "http-git", "http-trace", "http-cookie-flags", "http-internal-ip-disclosure",
)
# fallback (severity, cvss, kev, remediation) for a VULNERABLE result whose script gives no score
_NSE_META = {
    "ssl-poodle": ("medium", 4.3, 0, "Disable SSLv3 (and CBC suites in SSLv3) on this service."),
    "ssl-ccs-injection": ("high", 7.4, 0, "Upgrade OpenSSL to 0.9.8za / 1.0.0m / 1.0.1h or later."),
    "ssl-dh-params": ("medium", 5.3, 0, "Use ECDHE, or DHE with a unique group of 2048 bits or more; drop export suites."),
    "tls-ticketbleed": ("high", 7.5, 0, "Update the F5 BIG-IP software, or turn off session tickets on the SSL profile."),
    "rsa-vuln-roca": ("high", 7.5, 0, "Replace the key: it was made by an Infineon library vulnerable to ROCA."),
    "smb-vuln-ms17-010": ("critical", 9.8, 1, "Install MS17-010, disable SMBv1, and do not expose SMB to the internet."),
    "smb-double-pulsar-backdoor": ("critical", 10.0, 1, "The host answers like a DOUBLEPULSAR implant: isolate it and investigate."),
    "smb2-vuln-uptime": ("high", 7.5, 0, "The uptime suggests missing critical patches: patch the host."),
    "http-vuln-cve2015-1635": ("critical", 9.8, 1, "Install MS15-034 (HTTP.sys)."),
    "http-vuln-cve2011-3192": ("high", 7.8, 0, "Upgrade Apache httpd (byte-range handling, CVE-2011-3192)."),
    "http-vuln-cve2017-1001000": ("high", 7.5, 0, "Upgrade WordPress to 4.7.2 or later."),
    "http-vmware-path-vuln": ("high", 7.5, 0, "Apply the VMware path-traversal fix (VMSA-2009-0015)."),
}
_NSE_SIMPLE = {   # scripts that print a plain line, not a vulns table: (regex on output, id, name, severity, cvss, remediation)
    "http-git": (r"Git repository found", "http-git-exposed", "Git repository exposed over HTTP", "high", 7.5,
                 "Remove the .git directory from the web root or deny access to it."),
    "http-trace": (r"TRACE is enabled", "http-trace-enabled", "HTTP TRACE method enabled", "low", 3.7,
                   "Disable the TRACE method on the web server."),
    "http-cookie-flags": (r"httponly flag not set|secure flag not set", "http-cookie-flags", "Cookies without HttpOnly / Secure",
                          "low", 3.1, "Set the HttpOnly and Secure flags on session cookies."),
    "http-internal-ip-disclosure": (r"Internal IP Leaked", "http-internal-ip-disclosure", "Internal IP address disclosed",
                                    "low", 2.6, "Stop the server from revealing internal addresses in headers."),
    "ssl-known-key": (r"Found in ", "ssl-known-key", "TLS key is publicly known (compromised)", "high", 7.5,
                      "Generate a new private key and re-issue the certificate."),
    "ssl-cert-intaddr": (r"\b(10|172|192)\.\d", "ssl-cert-intaddr", "Certificate reveals an internal IP address", "low", 2.6,
                         "Issue the certificate without internal addresses."),
}


def _nse_vulns_lib(scr, port, sid):
    """Findings from a script that reports through nmap's vulns library: one table per weakness with a state, a title,
    ids (CVE:...) and sometimes a CVSS score. Only VULNERABLE / LIKELY VULNERABLE count."""
    out = []
    for t in scr.findall("table"):
        el = {x.get("key"): (x.text or "") for x in t.findall("elem")}
        state = (el.get("state") or "").upper()
        if "VULNERABLE" not in state or "NOT VULNERABLE" in state:
            continue
        ids = [x.text or "" for sub in t.findall("table") if sub.get("key") == "ids" for x in sub.findall("elem")]
        cves = [i.split(":", 1)[1] for i in ids if i.upper().startswith("CVE:")]
        cvss = 0.0
        for sub in t.findall("table"):
            if sub.get("key") == "scores":
                for x in sub.findall("elem"):
                    try:
                        cvss = max(cvss, float(x.text or 0))
                    except ValueError:
                        pass
        sev, base, kev, fix = _NSE_META.get(sid, ("medium", 5.0, 0, "Apply the vendor fix for this weakness."))
        if cvss:
            sev = "critical" if cvss >= 9 else "high" if cvss >= 7 else "medium" if cvss >= 4 else "low"
        if "LIKELY" in state and sev == "critical":
            sev = "high"
        vid = cves[0].upper() if cves and re.fullmatch(r"CVE-\d{4}-\d{4,7}", cves[0].upper()) else f"nse-{sid}"
        title = (el.get("title") or t.get("key") or sid).strip()
        out.append({"port": port, "vuln_id": vid, "name": f"{title} ({vid})" if vid.startswith("CVE-") else title,
                    "severity": sev, "cvss": cvss or base, "source": "nmap-nse",
                    "category": "Vulnerability (nmap safe check)", "kev": kev, "epss": 0, "remediation": fix,
                    "info": {"script": sid, "state": state, "ids": ids[:8], "output": (scr.get("output") or "")[:600]}})
    return out


def _nse_findings(scr, port, svc):
    """Findings from the vulnerability NSE scripts of one port (see _nmap_detail_cmd). Only scripts that test the
    service count: nmap's vulners script (CVEs listed for a product version) is no longer run, and its output in an
    older or imported nmap XML is ignored, because a version alone does not prove a vulnerability (easm/vulnview.py)."""
    sid, out = scr.get("id"), []
    if sid == "vulners":
        return out
    text = scr.get("output") or ""
    if sid == "ssl-heartbleed" and "VULNERABLE" in text:
        out.append({"port": port, "vuln_id": "CVE-2014-0160", "name": "OpenSSL Heartbleed (CVE-2014-0160)", "severity": "high",
                    "cvss": 7.5, "source": "nmap-nse", "category": "TLS vulnerability (confirmed by probe)", "kev": 1, "epss": 0,
                    "remediation": "Upgrade OpenSSL to 1.0.1g or later and re-issue the certificate and keys.",
                    "info": {"script": sid, "output": text[:600]}})
    if sid in _NSE_META:
        out += _nse_vulns_lib(scr, port, sid)
    if sid in _NSE_SIMPLE:
        rx, vid, name, sev, cvss, fix = _NSE_SIMPLE[sid]
        if re.search(rx, text, re.I):
            out.append({"port": port, "vuln_id": vid, "name": name, "severity": sev, "cvss": cvss, "source": "nmap-nse",
                        "category": "Vulnerability (nmap safe check)", "kev": 0, "epss": 0, "remediation": fix,
                        "info": {"script": sid, "output": text[:600]}})
    exp = findings.nse_exposure(sid, text, port)
    if exp:
        out.append(exp)
    if sid == "smb-protocols" and re.search(r"SMBv1|NT LM 0\.12", text):
        out.append({"port": port, "vuln_id": "smbv1-enabled", "name": "SMBv1 offered to the internet", "severity": "high",
                    "cvss": 8.1, "source": "nmap-nse", "category": "Legacy protocol", "kev": 0, "epss": 0,
                    "remediation": "Disable SMBv1 and do not expose SMB (445/139) to the internet.",
                    "info": {"script": sid, "output": text[:600]}})
    return out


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
        # nmap lists several candidate matches; the first is not the best when --osscan-guess is on, so take the
        # highest-reported accuracy and keep it out of os_guess itself (the UI says what kind of proof this is).
        # key=: two matches of the same accuracy (common: "Linux 4.15 - 5.8" and "Linux 5.0", both 95) used to make
        # max() compare the XML elements themselves, raise TypeError and lose the whole host's verification
        matches = [(int(m.get("accuracy")) if str(m.get("accuracy") or "").isdigit() else 0, m)
                   for m in host.findall("os/osmatch")]
        os_el = max(matches, key=lambda m: m[0])[1] if matches else None
        rec = out.setdefault(addr, {"hostname": hn.get("name") if hn is not None else "", "os_guess": os_el.get("name") if os_el is not None else "", "ports": [], "vulns": []})
        if hn is not None and hn.get("type"):
            rec["hostname_type"] = hn.get("type")   # "user" = the name the scan was given; "PTR" = reverse DNS
        if host.get("timedout") == "true":
            # --host-timeout fired: whatever is listed is a partial result, and a port NOT listed was simply never
            # probed. The caller must not read this host's silence as "closed".
            rec["timedout"] = True
        for p in host.findall("ports/port"):
            state = p.find("state")
            if state is None or state.get("state") != "open":
                continue
            svc = p.find("service")
            hint = ""
            if svc is not None and (svc.get("method") or "").lower() == "table":
                # method="table": no probe answered, so nmap printed the name its nmap-services file lists for this
                # PORT NUMBER ("sip" for 5060, "ms-wbt-server" for 3389). That is a guess, not an identification: the
                # service stays unknown and the guess is kept apart as a hint. A TLS layer nmap did see stays.
                hint = svc.get("name") or ""
                svc.set("name", "unknown")
            if svc is not None and svc.get("tunnel") == "ssl" and not (svc.get("name") or "").startswith(("ssl", "https")):
                # nmap reports HTTPS as name="http" tunnel="ssl"; dropping the tunnel made every TLS web service read as
                # plain http, so httpx / nikto / nuclei were pointed at http://ip:443
                svc.set("name", "ssl/" + (svc.get("name") or "unknown"))
            portno = int(p.get("portid"))
            tls = None
            banner = ""
            for scr in p.findall("script"):
                if scr.get("id") == "banner":
                    banner = re.sub(r"\s+", " ", scr.get("output") or "").strip()[:160]
                elif scr.get("id") == "ssl-cert":
                    out_tls = {e.get("key"): e.text for e in scr.findall("elem")}
                    tls = {"subject": out_tls.get("commonName", ""), "issuer": out_tls.get("issuer", ""), "raw": scr.get("output", "")[:400]}
                else:
                    rec["vulns"] += _nse_findings(scr, int(p.get("portid")), svc)
            extrainfo = svc.get("extrainfo", "") if svc is not None else ""
            if banner and not extrainfo and not service_name(svc.get("name") if svc is not None else ""):
                extrainfo = f"banner: {banner}"   # what the port itself sent; the service stays unidentified
            rec["ports"].append({"port": portno, "proto": p.get("protocol"), "service": svc.get("name") if svc is not None else "",
                                 "product": svc.get("product", "") if svc is not None else "", "version": svc.get("version", "") if svc is not None else "",
                                 "extrainfo": extrainfo,
                                 "cpe": [c_.text for c_ in svc.findall("cpe") if c_.text] if svc is not None else [],
                                 "tls": tls, "http": None,
                                 **({"service_hint": hint} if hint else {})})
    return out


def _run_nmap(value, profile, phase, cancel_event=None, errors=None):
    """Scan a whole target value in one nmap invocation (discovery + fingerprint together); returns {ip: record}.
    A failed / truncated run appends to `errors` so its empty result is not read as "everything closed"."""
    try:
        phase("running nmap")
        proc = _run_cancellable(_nmap_cmd(value, profile), 900, cancel_event)
    except (subprocess.TimeoutExpired, FileNotFoundError, OSError) as e:
        phase(f"nmap error: {e}")
        if errors is not None:
            errors.append(str(e)[:80])
        return {}
    if not _nmap_xml_complete(proc.stdout) and errors is not None:
        errors.append(f"nmap rc={proc.returncode}")
    out = _parse_nmap(proc.stdout or "")
    for ip, rec in out.items():
        if rec.get("timedout") and errors is not None:
            errors.append(ip)
        for p in rec["ports"]:
            p.setdefault("source", "nmap")
    return out


# nuclei template tags that are never run: denial of service, fuzzing, intrusive checks, and anything that tries
# credentials (default-login / brute) — the platform promise is that a scan never attempts a log-in.
# oast / interactsh: templates that make the target call an out-of-band callback server (interact.sh or any other OAST
# service). -ni already turns nuclei's interactsh client off; excluding the tags keeps those templates from loading at
# all, so no payload that names a callback host is ever sent.
# token-spray / creds-stuffing: self-contained templates that send requests to third-party APIs, not the target (they are
# also deleted from the image, egress.py).
NUCLEI_EXCLUDE_TAGS = "dos,fuzz,intrusive,default-login,brute,bruteforce,oast,interactsh,token-spray,creds-stuffing"


def _url_host(u):
    """Host part of a URL or a bare host:port, lower-cased, brackets stripped ('' when unparsable)."""
    u = str(u or "").strip()
    if "://" not in u:
        u = "tcp://" + u
    try:
        return (urlparse(u).hostname or "").lower()
    except ValueError:
        return ""


def _same_host_urls(ip, urls, names=()):
    """Only URLs whose host is this IP (or one of `names`, host names verified to resolve to it). Crawlers and
    redirects surface off-site links; nothing outside the scanned host may be handed to an active engine."""
    allowed = {str(ip).lower()} | {str(n).lower() for n in names if n}
    return [u for u in urls if _url_host(u) in allowed]


def _parse_nuclei_jsonl(text):
    out = []
    for line in (text or "").splitlines():
        try:
            j = json.loads(line)
        except ValueError:
            continue
        if not isinstance(j, dict):
            continue
        info = j.get("info", {}) or {}
        cls = info.get("classification") or {}
        vid = _norm_vuln_id(j.get("template-id", "nuclei"))
        # a CVE template reports under its CVE id so it de-duplicates with the same CVE from Nessus / OpenVAS
        cves = [c for c in (cls.get("cve-id") or []) if isinstance(c, str)] if isinstance(cls.get("cve-id"), list) else []
        if not vid.startswith("CVE-") and len(cves) == 1:
            vid = _norm_vuln_id(cves[0])
        out.append({"port": _port_of(j.get("matched-at", "")), "vuln_id": vid, "name": info.get("name", ""),
                    "severity": (info.get("severity") or "info").lower(), "cvss": cls.get("cvss-score") or 0,
                    "source": "nuclei", "info": {"matched": j.get("matched-at", ""), "template": j.get("template-id", "")}})
    return out


RESOLVERS_FILE = os.path.join(tempfile.gettempdir(), "easm-system-resolvers.txt")


def system_resolvers_file(resolv_conf="/etc/resolv.conf", path=None):
    """A nuclei -r file listing this machine's own DNS servers, or None. nuclei otherwise asks public resolvers
    (1.1.1.1, 8.8.8.8 ...) directly; a corporate network that only lets its own DNS servers out turns every one of those
    lookups into a timeout. Behind Zscaler / a VPN the machine's own resolvers are the ones that answer."""
    path = path or RESOLVERS_FILE
    try:
        with open(resolv_conf, encoding="utf-8", errors="ignore") as fh:
            servers = []
            for line in fh:
                parts = line.split()
                if len(parts) >= 2 and parts[0] == "nameserver":
                    try:
                        _ipa.ip_address(parts[1].split("%")[0])
                    except ValueError:
                        continue
                    servers.append(parts[1].split("%")[0])
    except OSError:
        return None
    servers = list(dict.fromkeys(servers))
    if not servers:
        return None
    try:
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("\n".join(f"[{x}]:53" if ":" in x else f"{x}:53" for x in servers) + "\n")
    except OSError:
        return None
    return path


# what each pass asks nuclei to load. The web pass gets a URL list, so only HTTP and TLS templates can match it; it used to
# load every protocol (DNS, TCP, JavaScript, whois ...), parse ~10,000 templates and send each one that could never
# apply. The network pass gets ip:port of the non-web services.
NUCLEI_PROTOCOLS = {"web": "http,ssl", "network": "tcp,ssl,javascript"}


def nuclei_cmd(urlfile, outfile, kind="web", s=None):
    """The nuclei invocation. Root cause of the scan path storing no nuclei findings: nuclei's host-error budget
    (-max-host-error, default 30). Under real scan load (the concurrent UDP nmap pass, a crawl just before), a few
    i/o timeouts made nuclei mark ip:80 / ip:22 "unresponsive permanently", skip them and still exit 0 — measured
    on scanme: 0 findings in 63 s inside the scan vs 5-12 standalone. Disabling the budget (-nmhe) is no answer:
    a filtered port then soaks up every template's timeout (>600 s on scanme). Measured: -mhe 150, -c 25,
    -timeout 5, -retries 1 → 195 s, 7 findings. No -silent, so any remaining skip notice reaches stderr where it
    is detected and the run reported as partial (findings go to the -o JSONL file and stream on stdout).
    Each pass loads only the protocols its targets can match (NUCLEI_PROTOCOLS), and DNS goes to this machine's own
    resolvers when it has any (`nuclei_system_resolvers`, on by default)."""
    s = s if s is not None else {}
    cmd = ["nuclei", "-jsonl", "-nc", "-severity", "low,medium,high,critical",
           "-duc", "-ni", "-exclude-tags", NUCLEI_EXCLUDE_TAGS, "-mhe", "150",
           "-rate-limit", "150", "-c", "25", "-bs", "25", "-retries", "1",
           "-timeout", "5", "-list", urlfile, "-o", outfile]
    cmd += ["-pt", NUCLEI_PROTOCOLS.get(kind, NUCLEI_PROTOCOLS["web"])]
    # the template tree is named explicitly: it is the one checked for callback templates (egress.ensure_clean_templates),
    # whatever nuclei's own config file points at
    tdir = sources.nuclei_templates()
    if tdir:
        cmd += ["-t", tdir]
    if str(s.get("nuclei_system_resolvers", "1")) == "1":
        res = system_resolvers_file()
        if res:
            cmd += ["-r", res]
    return cmd


NUCLEI_TIMEOUT = 300       # default wall-clock cap of one host's web pass (s); a timed-out run keeps what it printed
NUCLEI_NET_TIMEOUT = 120   # the network pass: a handful of protocol templates per service


def nuclei_timeout(kind, s=None):
    s = s or {}
    key, dflt = ("nuclei_net_timeout", NUCLEI_NET_TIMEOUT) if kind == "network" else ("nuclei_web_timeout", NUCLEI_TIMEOUT)
    try:
        return max(15, int(s.get(key) or dflt))
    except (TypeError, ValueError):
        return dflt


_NUCLEI_SEM = {"sem": None, "n": 0}
_NUCLEI_SEM_LOCK = threading.Lock()


def _nuclei_semaphore(s=None):
    """How many nuclei runs this scanner allows at once (`nuclei_parallel`, default 4). Ten deep workers each starting
    nuclei at -rate-limit 150 sent ~1,500 requests/s from one laptop; through a VPN or Zscaler that saturated the link,
    every template timed out and each pass ran to its wall-clock cap."""
    try:
        n = max(1, min(16, int((s or {}).get("nuclei_parallel") or 4)))
    except (TypeError, ValueError):
        n = 4
    with _NUCLEI_SEM_LOCK:
        if _NUCLEI_SEM["sem"] is None or _NUCLEI_SEM["n"] != n:
            _NUCLEI_SEM.update(sem=threading.BoundedSemaphore(n), n=n)
        return _NUCLEI_SEM["sem"]


_STATIC_EXT_RE = re.compile(r"\.(css|js|mjs|map|png|jpe?g|gif|svg|ico|webp|bmp|woff2?|ttf|eot|otf|mp4|webm|mp3|pdf|zip)$", re.I)
NUCLEI_CRAWL_CAP = 25


def nuclei_crawl_targets(urls, cap=NUCLEI_CRAWL_CAP):
    """Crawled URLs worth a nuclei pass: no static assets (judged on the path, query ignored), one per path, capped."""
    out, seen = [], set()
    for u in urls:
        try:
            pu = urlparse(str(u))
        except ValueError:
            continue
        path = pu.path or "/"
        if path in ("", "/") or _STATIC_EXT_RE.search(path):
            continue   # the bare base URL is already a target; assets only multiply the load
        key = (pu.netloc.lower(), path)
        if key in seen:
            continue
        seen.add(key)
        out.append(str(u))
        if len(out) >= cap:
            break
    return out


_NUCLEI_SKIP_RE = re.compile(r"Skipped\s+(\S+)\s+from target list as found unresponsive")


def nuclei_skipped_targets(stderr):
    """Targets nuclei dropped as unresponsive (from its stderr log), de-duplicated in order."""
    text = re.sub(r"\x1b\[[0-9;]*m", "", str(stderr or ""))
    return list(dict.fromkeys(_NUCLEI_SKIP_RE.findall(text)))


def skipped_port_set(targets):
    """The port numbers inside nuclei's skipped targets. A target is either a bare ip:port (IPv6 included) or a URL,
    so the port is whatever follows the LAST colon of the host part — never a colon inside an address."""
    out = set()
    for t in targets:
        t = str(t).strip()
        if not t:
            continue
        netloc = urlparse(t if "//" in t else "http://" + t).netloc
        port = netloc.rsplit(":", 1)[-1] if ":" in netloc else ""
        if port.isdigit() and 0 < int(port) <= 65535:
            out.add(int(port))
    return out


def _run_nuclei(ip, ports, phase, cancel_event=None, extra_urls=None, status=None, s=None):
    """Non-intrusive nuclei templates, in two passes per host. Returns vuln dicts.

      web pass      the host's web services (same rule as the web / TLS stage, so HTTPS is https://) + crawled pages
      network pass  every other TCP service as ip:port, limited to the protocols that can apply to it
                    (-pt tcp,ssl,javascript: SSH / FTP / SMTP / TLS checks). Handing an SSH port the ~8,000 HTTP
                    templates sent thousands of requests that could never match and got the port marked
                    "unresponsive" — after which the checks that DO apply to it were skipped too.

    `status` (a dict) receives how the run ended: "ok", "partial" (nuclei skipped targets), "skipped" (not installed /
    no templates / nothing to test), "timeout" or "error" — the worse of the two passes."""
    st = status if status is not None else {}
    st["status"] = "skipped"
    if not have("nuclei"):
        return []
    if not sources.nuclei_templates():
        # nuclei without its template content runs nothing and exits rc=1; say so in the live phase log instead of
        # letting "0 vulnerabilities" read as a clean host.
        phase("nuclei skipped · no templates on this scanner (the image ships them; rebuild or pull it)")
        return []
    # no template that names interactsh, an OAST host or another blocked domain may exist when nuclei loads the tree
    # (egress.py): checked once per change of the tree, deleted when found (a template refresh brings them back)
    gone = egress.ensure_clean_templates(sources.nuclei_templates(), s)
    if gone:
        phase(f"nuclei · deleted {gone} templates that call out (interactsh / OAST) before the run")
    mine = [p for p in ports if not (p.get("source") and _port_state(p.get("source")) == "claimed")]   # claims: not ours to probe
    web = enrich.web_targets(mine)
    web_ports = {n for n, _ in web}
    urls = [f"{sch}://{ip}:{n}" for n, sch in web]
    if extra_urls and urls and str((s or {}).get("nuclei_crawled_urls", "0")) == "1":
        # scope guard: crawled URLs that point at another host are dropped, never scanned. Each crawled URL is a
        # whole extra nuclei target (every template again), so static assets are dropped and the rest capped.
        # Off by default (`nuclei_crawled_urls`): with 25 crawled pages one host's web pass ran every template 26
        # times and reached its time limit — the "nuclei runs 8 minutes, then times out" case. Nearly every template
        # requests its own path from the site root, so a crawled page adds the same requests again, not new checks.
        urls += nuclei_crawl_targets(_same_host_urls(ip, [u for u in extra_urls if str(u).lower().startswith("http")]))
    urls = list(dict.fromkeys(urls))[:1500]
    net = [f"{ip}:{p['port']}" for p in mine if p.get("proto", "tcp") == "tcp" and p.get("port") and p["port"] not in web_ports]
    net = list(dict.fromkeys(net))
    if not urls and not net:
        return []
    phase(f"nuclei {ip}")
    rank = {"skipped": 0, "ok": 1, "partial": 2, "error": 3, "timeout": 4}
    out, skipped = [], []
    for targets, kind in ((urls, "web"), (net, "network")):
        if not targets:
            continue
        sub = {}
        out += _nuclei_pass(targets, kind, cancel_event, sub, s)
        skipped += sub.get("skipped") or []
        if rank.get(sub.get("status"), 0) > rank.get(st["status"], 0):
            st["status"] = sub["status"]
    if skipped:
        st["skipped"] = skipped
    return out


def _nuclei_pass(targets, kind, cancel_event, st, s=None):
    """One nuclei run over `targets` (kind: web | network). Results stream to an output file, so findings already
    written survive the timeout instead of being thrown away with the killed process. Waits for a nuclei slot
    (`nuclei_parallel`); the wait stays cancellable and does not count against the run's time limit."""
    st["status"] = "error"
    sem = _nuclei_semaphore(s)
    while not sem.acquire(timeout=0.5):
        if cancel_event is not None and cancel_event.is_set():
            raise ScanCancelled("Cancelled by user while waiting for a nuclei slot")
    try:
        return _nuclei_pass_inner(targets, kind, cancel_event, st, s)
    finally:
        sem.release()


def _nuclei_pass_inner(targets, kind, cancel_event, st, s):
    # targets go in a -list file, not as argv after `-target`: nuclei reads only the first token and then fails the
    # whole run on the rest (measured: rc=1, zero findings, with the crawled URLs appended to a host that worked).
    with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as fh:
        fh.write("\n".join(targets) + "\n")
        urlfile = fh.name
    outfile = urlfile[:-4] + ".out.jsonl"
    proc = None
    try:
        try:
            proc = _run_cancellable(nuclei_cmd(urlfile, outfile, kind, s), nuclei_timeout(kind, s), cancel_event)
            # A non-zero exit is a partial run even when findings were written: those findings are kept, but its
            # silence about everything else must never close older nuclei findings (the clamp used to read rc=1
            # with an output file as success).
            st["status"] = "ok" if proc.returncode == 0 else "error"
            skipped = nuclei_skipped_targets(proc.stderr)
            if skipped:
                # nuclei dropped targets it judged unresponsive and still exited 0: an incomplete run, never "clean"
                st["skipped"] = skipped
                if st["status"] == "ok":
                    st["status"] = "partial"
        except subprocess.TimeoutExpired as e:
            st["status"] = "timeout"
            # the killed process never flushes its -o file; what it already printed on stdout is kept
            partial_out = e.output if isinstance(e.output, str) else (e.output or b"").decode("utf-8", "ignore")
            proc = subprocess.CompletedProcess([], -9, partial_out, "")
        except OSError:
            st["status"] = "error"
        text = ""
        try:
            with open(outfile, encoding="utf-8", errors="ignore") as fh:
                text = fh.read()
        except OSError:
            pass
        if not text and proc is not None:
            text = proc.stdout or ""
        return _parse_nuclei_jsonl(text)
    finally:
        for f in (urlfile, outfile):
            try:
                os.remove(f)
            except OSError:
                pass


_CVE_RE = re.compile(r"(?i)^cve-(\d{4})-(\d{4,})$")


# The same weakness reported by two engines under their own names (Nessus plugin id vs nuclei template): one row.
# Only pairs that describe exactly the same check; the canonical id is the readable one (a CVE when there is one).
VULN_ALIASES = {
    "nessus-71049": "ssh-weak-mac-algo",            # SSH Weak MAC Algorithms Enabled
    "nessus-153953": "ssh-weakkey-exchange-algo",   # SSH Weak Key Exchange Algorithms Enabled
    "nessus-90317": "ssh-weak-algo-supported",      # SSH Weak Algorithms Supported
    "ssh-cbc-mode-ciphers": "CVE-2008-5161",        # SSH Server CBC Mode Ciphers Enabled (Nessus 70658 reports the CVE)
    "nessus-85582": "http-clickjacking",            # Web Application Potentially Vulnerable to Clickjacking
    "nessus-10114": "CVE-1999-0524",                # ICMP Timestamp Request Remote Date Disclosure
    # testssl.sh check ids (enrich.testssl_items: "testssl-" + its id) -> the sslscan / openssl / nmap finding of the same
    # weakness, so a TLS port that three engines audit shows each weakness once
    "testssl-sslv2": "ssl-proto-ssl", "testssl-sslv3": "ssl-proto-ssl",
    "testssl-tls1": "ssl-proto-tls10", "testssl-tls1-1": "ssl-proto-tls10",
    "testssl-rc4": "ssl-weak-cipher", "testssl-cipherlist-null": "ssl-weak-cipher", "testssl-cipherlist-anull": "ssl-weak-cipher",
    "testssl-cipherlist-export": "ssl-weak-cipher", "testssl-cipherlist-low": "ssl-weak-cipher",
    "testssl-cipherlist-3des-idea": "ssl-weak-cipher",
    "testssl-cert-signaturealgorithm": "tls-weak-signature", "testssl-cert-keysize": "tls-weak-key",
    "testssl-fs": "tls-no-forward-secrecy", "testssl-hsts": "http-missing-hsts",
    "testssl-heartbleed": "CVE-2014-0160", "testssl-ccs": "CVE-2014-0224", "testssl-ticketbleed": "CVE-2016-9244",
    "testssl-poodle-ssl": "CVE-2014-3566", "testssl-sweet32": "CVE-2016-2183", "testssl-logjam": "CVE-2015-4000",
    "testssl-drown": "CVE-2016-0800", "testssl-freak": "CVE-2015-0204", "testssl-beast": "CVE-2011-3389",
    "testssl-lucky13": "CVE-2013-0169", "testssl-crime-tls": "CVE-2012-4929", "testssl-breach": "CVE-2013-3587",
    # OWASP ZAP passive plugins that the curl web probe also reports (enrich.web_findings)
    "zap-10010": "http-cookie-flags", "zap-10011": "http-cookie-flags",     # cookie without HttpOnly / Secure
    "zap-10036": "http-server-version", "zap-10037": "http-server-version",  # Server / X-Powered-By version leak
    "zap-10098": "http-cors-misconfig",                                     # cross-domain misconfiguration
    "zap-10033": "http-directory-listing",                                  # directory browsing
    "zap-10035": "http-missing-hsts", "zap-10038": "http-missing-csp", "zap-10020": "http-clickjacking",
    "zap-10106": "http-no-https-redirect",                                  # HTTP Only Site
    # testssl.sh rows whose fact another engine reports under its own id (an expired certificate is mapped in
    # enrich._testssl_house_id; the expiration row of a certificate that is only close to expiry is this one)
    "testssl-cert-expirationstatus": "tls-cert-expiring",
    "testssl-logjam-common-primes": "nse-ssl-dh-params", "testssl-dh-groups": "nse-ssl-dh-params",
    # Nessus plugins without a CVE that test exactly what our engines report (a plugin with a CVE is stored under
    # its CVE and meets the other engines there)
    "nessus-45411": "tls-hostname-mismatch",       # SSL Certificate with Wrong Hostname
    "nessus-57582": "tls-self-signed",             # SSL Self-Signed Certificate
    "nessus-15901": "tls-expired-cert",            # SSL Certificate Expiry
    "nessus-42981": "tls-cert-expiring",           # SSL Certificate Expiry - Future Expiry
    "nessus-69551": "tls-weak-key",                # SSL Certificate Chain Contains RSA Keys Less Than 2048 bits
    "nessus-104743": "ssl-proto-tls10",            # TLS Version 1.0 Protocol Detection
    "nessus-157288": "ssl-proto-tls10",            # TLS Version 1.1 Deprecated Protocol
    "nessus-26928": "ssl-weak-cipher",             # SSL Weak Cipher Suites Supported
    "nessus-84502": "http-missing-hsts", "nessus-142960": "http-missing-hsts",   # HSTS Missing From HTTPS Server
    "nessus-57608": "smb-signing-not-required",    # SMB Signing not required
    "nessus-96982": "smbv1-enabled",               # Server Message Block (SMB) Protocol Version 1 Enabled
    "nessus-42263": "exposed-telnet",              # Unencrypted Telnet Server
    "nessus-10940": "exposed-rdp",                 # Remote Desktop Protocol Service Detection
}


def _norm_vuln_id(vid):
    """One id per weakness: nuclei says 'cve-2021-41773', Nessus/InternetDB 'CVE-2021-41773', and some checks have an
    engine-specific name (VULN_ALIASES) — the same finding must not become two rows."""
    v = str(vid or "").strip()
    m = _CVE_RE.match(v)
    if m:
        return f"CVE-{m.group(1)}-{m.group(2)}"
    return VULN_ALIASES.get(v.lower(), v)


def merge_duplicate_findings():
    """Once per start: rows stored under an alias (or an old CVE spelling) fold into the canonical row of the same
    host + port. Sources are merged, the worse severity / higher CVSS / KEV / EPSS kept, and a remark, ticket or
    triage status on the alias row survives. -> rows merged."""
    from . import workflow   # lazy: the finding workflow table (assignee, due date, false-positive resolution)
    workflow.ensure()
    c = db.get_conn()
    n = 0
    for r in db.rows("SELECT * FROM vulns"):
        canon = _norm_vuln_id(r["vuln_id"])
        keep = None
        if canon == r["vuln_id"]:
            if r["port"]:
                continue
            # a port-less passive claim whose finding is already placed on a port (created by the bug fixed above)
            keep = db.one("SELECT * FROM vulns WHERE ip=? AND vuln_id=? AND port<>0 ORDER BY port LIMIT 1", (r["ip"], canon))
            if not keep or not db.one("SELECT 1 FROM vulns WHERE id=?", (r["id"],)):
                continue
        keep = keep or db.one("SELECT * FROM vulns WHERE ip=? AND port=? AND vuln_id=?", (r["ip"], r["port"], canon))
        if not keep:
            c.execute("UPDATE vulns SET vuln_id=? WHERE id=?", (canon, r["id"]))
            n += 1
            continue
        _fold_into(c, keep, r)
        n += 1
    c.commit()
    return n + merge_cert_duplicates() + merge_subsumed_duplicates()


def merge_subsumed_duplicates():
    """Start-up companion of findings.subsumed: an exposure row stored beside the stronger finding a probe proved on
    the same port (exposed-database-nosql beside redis-unauthenticated) folds into it. -> rows merged."""
    c = db.get_conn()
    n = 0
    for weak_id, strongs in findings.SUBSUMED_BY.items():
        for w in db.rows("SELECT * FROM vulns WHERE vuln_id=? AND status IN ('open','in-progress','accepted')", (weak_id,)):
            strong = db.one(f"SELECT * FROM vulns WHERE ip=? AND port=? AND vuln_id IN ({','.join('?' * len(strongs))}) "
                            "ORDER BY first_seen LIMIT 1", (w["ip"], w["port"], *strongs))
            if strong:
                _fold_into(c, strong, w)
                n += 1
    c.commit()
    return n


def _fold_into(c, keep, r):
    """Fold vulns row `r` into row `keep` (same weakness): sources merged, the worse severity / higher CVSS / KEV /
    EPSS kept, the earliest first_seen and latest last_seen, triage and the finding workflow carried over; `r` is
    deleted."""
    from . import workflow   # lazy: the finding workflow table the triage moves to
    workflow.ensure()
    worse = SEV_RANK.get((r["severity"] or "unknown").lower(), 1) > SEV_RANK.get((keep["severity"] or "unknown").lower(), 1)
    sets = ["source=?", "severity=?", "cvss=MAX(COALESCE(cvss,0),?)", "kev=MAX(COALESCE(kev,0),?)", "epss=MAX(COALESCE(epss,0),?)",
            "first_seen=MIN(first_seen,?)", "last_seen=MAX(last_seen,?)",
            # triage wins over detection state: an accepted / in-progress alias row makes an open or (stale)
            # fixed canonical row accepted / in-progress, and an alias row still open re-opens a fixed one
            # (otherwise the next scan reports the finding as "back after being fixed")
            "status=CASE WHEN status IN ('open','fixed') AND ? IN ('accepted','in-progress') THEN ? "
            "WHEN status='in-progress' AND ?='accepted' THEN 'accepted' "
            "WHEN status='fixed' AND ?='open' THEN 'open' ELSE status END"]
    vals = [evidence.merge(keep["source"], r["source"]), r["severity"] if worse else keep["severity"], r["cvss"] or 0,
            r["kev"] or 0, r["epss"] or 0, r["first_seen"] or keep["first_seen"], r["last_seen"] or keep["last_seen"],
            r["status"], r["status"], r["status"], r["status"]]
    # triage the analyst did on the alias row survives (ticket columns exist once the ticketing module ran)
    for col in ("remark", "ticket_key", "ticket_url", "ticket_status"):
        if col in r:
            sets.append(f"{col}=COALESCE(NULLIF({col},''),?)")
            vals.append(r[col])
    c.execute(f"UPDATE vulns SET {', '.join(sets)} WHERE id=?", (*vals, keep["id"]))
    _move_workflow(c, r["id"], keep["id"])
    c.execute("DELETE FROM vulns WHERE id=?", (r["id"],))


# Weaknesses of the CERTIFICATE, not of the service: the same certificate served on 443 and 8443 is one expired (or
# self-signed, weak-key ...) certificate with two locations, so it is one finding. Protocol and cipher findings stay per
# port — two listeners on one host can be configured differently.
CERT_LEVEL = frozenset({"tls-expired-cert", "tls-cert-expiring", "tls-self-signed", "tls-weak-signature", "tls-weak-key",
                        "tls-hostname-mismatch", "ssl-known-key", "ssl-cert-intaddr", "nse-rsa-vuln-roca"})


def cert_key(tls):
    """Identity of the certificate in a port's tls record (subject, names, expiry), or None when too thin to tell."""
    t = _jload(tls) if not isinstance(tls, dict) else tls
    if not isinstance(t, dict) or t.get("intercepted"):
        return None
    names = tuple(sorted(_cert_names(t)))
    exp = str(t.get("expires") or "")[:10]
    if not names or not exp:
        return None
    return names, exp, str(t.get("issuer") or "").strip().lower()


def fold_cert_findings(ip, vulns, tls_by_port):
    """One finding per (certificate weakness, certificate) on a host: the copies on the other ports that serve the
    same certificate fold into one record whose info.locations lists every port. The kept port is the one an earlier
    scan stored the finding on, when it is still a location (so the row is stable), else the lowest. Pure apart from
    reading that earlier row."""
    groups, out = {}, []
    for v in vulns:
        vid = _norm_vuln_id(v.get("vuln_id"))
        key = cert_key(tls_by_port.get(v.get("port"))) if vid in CERT_LEVEL and v.get("port") else None
        if key is None:
            out.append(v)
            continue
        groups.setdefault((vid, key), []).append(v)
    for (vid, _key), vs in groups.items():
        ports = sorted({int(v["port"]) for v in vs})
        prior = db.one(f"SELECT port FROM vulns WHERE ip=? AND vuln_id=? AND port IN ({','.join('?' * len(ports))}) "
                       "ORDER BY CASE WHEN status IN ('open','in-progress','accepted') THEN 0 ELSE 1 END, first_seen LIMIT 1",
                       (ip, vid, *ports)) if len(ports) > 1 else None
        keep_port = prior["port"] if prior else ports[0]
        best = dict(next(v for v in vs if int(v["port"]) == keep_port))
        for v in vs:
            if v is best or int(v["port"]) == keep_port and v.get("source") == best.get("source"):
                continue
            best["source"] = evidence.merge(best.get("source"), v.get("source"))
            if SEV_RANK.get((v.get("severity") or "unknown").lower(), 1) > SEV_RANK.get((best.get("severity") or "unknown").lower(), 1):
                best["severity"] = v["severity"]
            best["cvss"] = max(float(best.get("cvss") or 0), float(v.get("cvss") or 0))
        if len(ports) > 1:
            best["info"] = {**(best.get("info") or {}), "locations": ports}
            best["name"] = str(best.get("name") or vid) + f" (ports {', '.join(map(str, ports))})" \
                if "(ports " not in str(best.get("name") or "") else best["name"]
        out.append(best)
    return out


def merge_cert_duplicates():
    """Start-up companion of fold_cert_findings for rows stored before it: open copies of one certificate weakness
    on several ports of a host that serve the same certificate fold into the oldest row. -> rows merged."""
    c = db.get_conn()
    n = 0
    ids = ",".join("?" * len(CERT_LEVEL))
    rows = db.rows(f"""SELECT v.*, p.tls ptls FROM vulns v LEFT JOIN ports p ON p.ip=v.ip AND p.port=v.port AND p.proto='tcp'
                       WHERE v.vuln_id IN ({ids}) AND v.port<>0 AND v.status IN ('open','in-progress','accepted')
                       ORDER BY v.ip, v.vuln_id, v.first_seen, v.id""", sorted(CERT_LEVEL))
    groups = {}
    for r in rows:
        key = cert_key(r.pop("ptls"))
        if key:
            groups.setdefault((r["ip"], r["vuln_id"], key), []).append(r)
    for (_ip, _vid, _key), rs in groups.items():
        if len(rs) < 2:
            continue
        keep = rs[0]
        ports = sorted({x["port"] for x in rs})
        for r in rs[1:]:
            _fold_into(c, keep, r)
            n += 1
        info = _jload(keep.get("info"), {}) if keep.get("info") else {}
        info = info if isinstance(info, dict) else {}
        info["locations"] = ports
        c.execute("UPDATE vulns SET info=? WHERE id=?", (json.dumps(info), keep["id"]))
    c.commit()
    return n


def _move_workflow(c, from_vid, to_vid):
    """The finding workflow of a row folded into another (merge_duplicate_findings): its assignee, note, due date
    and false-positive / risk-acceptance resolution go to the kept row, where that row has none of its own, and its
    history goes with it. Left on the deleted id, a false positive came back as a plain accepted risk (and into the
    digest) and the assignee was lost."""
    src = db.one("SELECT * FROM finding_workflow WHERE vid=?", (from_vid,))
    if src:
        dst = db.one("SELECT * FROM finding_workflow WHERE vid=?", (to_vid,))
        if not dst:
            c.execute("UPDATE finding_workflow SET vid=? WHERE vid=?", (to_vid, from_vid))
        else:
            sets, vals = [], []
            for col in ("resolution", "assignee", "due_at", "note", "accept_until"):
                if not dst.get(col) and src.get(col):
                    sets.append(f"{col}=?")
                    vals.append(src[col])
            if sets:
                c.execute(f"UPDATE finding_workflow SET {', '.join(sets)} WHERE vid=?", (*vals, to_vid))
            c.execute("DELETE FROM finding_workflow WHERE vid=?", (from_vid,))
    c.execute("UPDATE finding_workflow_log SET vid=? WHERE vid=?", (to_vid, from_vid))


def recompute_host_risks():
    """Re-score every host from its stored open ports and open findings (findings.host_risk): on start-up, so a
    console upgraded from the old max-port-weight score, or whose findings were just given KEV / EPSS, shows the
    current numbers before its next scan. -> hosts whose score changed."""
    c = db.get_conn()
    port_r, vulns = {}, {}
    for r in db.rows("SELECT ip, risk FROM ports WHERE state='open'"):
        port_r.setdefault(r["ip"], []).append(r["risk"] or 0)
    for r in db.rows("SELECT ip, severity, cvss, kev, epss, source, confidence FROM vulns WHERE status IN ('open','in-progress')"):
        vulns.setdefault(r["ip"], []).append(r)
    n = 0
    for h in db.rows("SELECT ip, risk FROM hosts"):
        new = findings.host_risk(port_r.get(h["ip"], []), vulns.get(h["ip"], []))
        if new != (h["risk"] or 0):
            c.execute("UPDATE hosts SET risk=? WHERE ip=?", (new, h["ip"]))
            n += 1
    c.commit()
    return n


def _port_of(url):
    m = url.rsplit(":", 1)[-1].split("/")[0] if ":" in url else ""
    return int(m) if m.isdigit() else 0


# ------------------------------------------------------------------ fast port discovery (phase 2 of the pipeline)
def _discovery_ports_spec(profile):
    """How wide the fast discovery phase scans. The full scan always sweeps every TCP port (1-65535); verification
    with nmap then runs on what discovery found plus the major and telecom ports."""
    return 65535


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
    prefix = 32 - max(1, int(math.log2(shard_ips)))
    if prefix <= data.prefixlen:
        return [value]
    try:
        return [str(n) for n in data.subnets(new_prefix=prefix)]
    except ValueError:
        return [value]


_TOP_TCP_CACHE = {}


def top_tcp_ports(n):
    """The n most frequently open TCP ports, from nmap's own port database (nmap-services ranks by observed
    frequency). Falls back to the major-port list when the database is not installed."""
    if n in _TOP_TCP_CACHE:
        return list(_TOP_TCP_CACHE[n])
    ranked = []
    for path in ("/usr/share/nmap/nmap-services", "/usr/local/share/nmap/nmap-services"):
        try:
            with open(path, encoding="utf-8", errors="ignore") as fh:
                for line in fh:
                    parts = line.split()
                    if len(parts) < 3 or line.startswith("#"):
                        continue
                    pp, freq = parts[1], parts[2]
                    if not pp.endswith("/tcp"):
                        continue
                    try:
                        ranked.append((float(freq), int(pp.split("/")[0])))
                    except ValueError:
                        continue
            break
        except OSError:
            continue
    if ranked:
        ranked.sort(reverse=True)
        ports = []
        for _f, p in ranked:
            if p not in ports:
                ports.append(p)
            if len(ports) >= n:
                break
    else:
        ports = list(TCP_MAJOR_PORTS)
    _TOP_TCP_CACHE[n] = tuple(ports)
    return ports


def _single_host(shard):
    return shard.count(".") == 3 and "-" not in shard and "/" not in shard and " " not in shard


def _disc_cmd(engine, shard, full, plist, rate, exclude=None, listfile=None, wait=None):
    """The discovery command one lane runs — shared by the scan and the Scan Policies preview. `listfile` is naabu's
    target file for a multi-address shard; masscan returns None when the shard holds no address (a name only).
    `rate` is this lane's packets/s (its share of scan_rate_pps); `wait` is masscan's --wait (Settings ->
    masscan_wait, default 5 s)."""
    rate = str(max(1, int(float(rate))))
    if engine == "naabu":
        cmd = ["naabu", "-silent", "-c", "100", "-rate", rate, "-warm-up-time", "1", "-retries", "1"]
        cmd += ["-p", "-"] if full else ["-p", plist]
        cmd += ["-host", shard] if _single_host(shard) else ["-list", listfile or "<targets.txt>"]
        if exclude and exclude.tool_list(ranges=False):
            cmd += ["-eh", exclude.tool_list(ranges=False)]
        return cmd
    if engine == "masscan":
        # masscan speaks addresses only — given a host name it exits rc=1 in ~10 ms (measured). naabu, which
        # does resolve names, covers names when it runs as a lane.
        addrs = [t for t in shard.split() if db.parse_scope(t)[0] in ("ip", "cidr", "range")]
        if not addrs:
            return None
        # --retries 0 (masscan's default, stated): one SYN per port; nmap re-checks what it finds
        cmd = ["masscan", *addrs, "-p", "1-65535" if full else plist, "--rate", rate, "--retries", "0",
               "--wait", str(int(wait if wait is not None else 5)), "-oL", "-"]
        if exclude and exclude.tool_list():
            cmd += ["--exclude", exclude.tool_list()]
        return cmd
    # -n: no reverse DNS for every address; -sS when root: half-open SYN, the fastest nmap sweep
    cmd = ["nmap", *(["-sS"] if os.geteuid() == 0 else []), "-n", "-Pn", "-T4", "--open", "-oX", "-", "--min-rate", rate,
           "--max-rate", rate, "--max-retries", "1", "--min-parallelism", "10", "--max-rtt-timeout", "1s"]
    cmd += ["-p-"] if full else ["-p", plist]
    if exclude and exclude.tool_list(ranges=False):
        cmd += ["--exclude", exclude.tool_list(ranges=False)]
    return cmd + shard.split()


def _ping_cmd(value, exclude=None):
    """The nmap host-discovery command of a two-stage full sweep — shared by the scan and the preview."""
    cmd = ["nmap", "-sn", "-n", "-T4", "--max-retries", "1", "-PE", "-PP", "-PS21,22,25,80,443,445,3389,8080,8443",
           "-PA80,443", "-oX", "-"]
    if exclude and exclude.tool_list(ranges=False):
        cmd += ["--exclude", exclude.tool_list(ranges=False)]
    return cmd + str(value).split()


def full_sweep_secs_per_addr(s):
    """Seconds one address's 65,535-port sweep takes at the discovery rate (both engines each sweep every port)."""
    n_eng = 2 if (s.get("tcp_discovery_engine") or "masscan").lower() == "both" else 1
    return 65535.0 * n_eng / max(1, ratebudget.discovery_rate(s))


def full_sweep_one_stage_ok(n_addr, s):
    """(one pass of all 65,535 ports on every address fits the time rule?, its estimated seconds). The address-count
    rule (full_sweep_one_stage_max) is checked by the caller; this is the time rule full_sweep_one_stage_secs."""
    try:
        limit = int(s.get("full_sweep_one_stage_secs") or 0)
    except (TypeError, ValueError):
        limit = 0
    secs = n_addr * full_sweep_secs_per_addr(s)
    return (limit <= 0 or secs <= limit), secs


def full_sweep_fit(hosts, s, swept_before=None):
    """(hosts to give the 65,535-port sweep now, hosts deferred to the next scan) under full_sweep_max_minutes. Hosts
    never full-swept come first (swept_before(ip) -> bool), so a deferred host is first in line next time."""
    hosts = list(hosts)
    try:
        minutes = int(s.get("full_sweep_max_minutes") or 0)
    except (TypeError, ValueError):
        minutes = 0
    if minutes <= 0 or not hosts:
        return hosts, []
    fit = max(1, int(minutes * 60 // max(1.0, full_sweep_secs_per_addr(s))))
    if len(hosts) <= fit:
        return hosts, []
    if swept_before is not None:
        hosts = sorted(hosts, key=lambda ip: 1 if swept_before(ip) else 0)
    return hosts[:fit], hosts[fit:]


def _count_addrs(value):
    """How many addresses a space-separated scope string covers (host names count as one each)."""
    n = 0
    for tok in str(value or "").split():
        _kind, _data, size = db.parse_scope(tok)
        n += max(1, int(size or 1))
    return n


def _ping_sweep(value, s, phase, cancel_event=None, exclude=None):
    """Live addresses in a range, found with nmap host discovery (ICMP echo / timestamp + TCP SYN/ACK to the common
    service ports). It is the second half of the liveness test for a full sweep: an address that answers no ping AND
    no top port is not given a 65,535-port sweep. Costs seconds on a /24. Returns a set of IPs (empty on any error)."""
    if not have("nmap") or s.get("nmap_enabled") != "1":
        return set()
    phase("fast ports · host discovery (ping sweep)")
    cmd = _ping_cmd(value, exclude)
    try:
        proc = _run_cancellable(cmd, 600, cancel_event)
    except ScanCancelled:
        raise
    except Exception:  # noqa: BLE001 - liveness is an optimisation; on any failure the caller sweeps everything
        return set()
    up = set()
    try:
        root = ET.fromstring(proc.stdout or "<x/>")
        for h in root.findall("host"):
            st = h.find("status")
            addr = h.find("address[@addrtype='ipv4']")
            if st is not None and st.get("state") == "up" and addr is not None:
                up.add(addr.get("addr"))
    except ET.ParseError:
        return set()
    return up


_DISC_SEM = {"sem": None, "n": 0}
_DISC_SEM_LOCK = threading.Lock()


def _discovery_slots(s):
    """(process-wide semaphore, slots): how many discovery sweeps may run at once across every scan of this process
    (discovery_parallel). Each sweep sends fast_rate / slots, so the rate on the wire is fast_rate however many scans
    and seeds sweep at the same time — before, every scan and every seed worker sent the whole fast_rate."""
    try:
        n = max(1, min(16, int(s.get("discovery_parallel") or 1)))
    except (TypeError, ValueError):
        n = 1
    with _DISC_SEM_LOCK:
        if _DISC_SEM["sem"] is None or _DISC_SEM["n"] != n:
            _DISC_SEM["sem"], _DISC_SEM["n"] = threading.BoundedSemaphore(n), n
        return _DISC_SEM["sem"], n


def _fast_discover(value, profile, s, phase, cancel_event=None, ports=None, errors=None, exclude=None, status=None,
                   notes=None):
    """One discovery sweep, run when a process-wide discovery slot is free (`_discovery_slots`)."""
    sem, slots = _discovery_slots(s)
    while not sem.acquire(timeout=0.5):
        if cancel_event is not None and cancel_event.is_set():
            raise ScanCancelled("Cancelled by user while waiting for a discovery slot")
    try:
        if slots > 1:
            s = dict(s, fast_rate=str(max(1, ratebudget.discovery_rate(s) // slots)))
        if notes is None:   # the scan's own list (the job's), so the worker's notes say why a lane fell back
            job = _job_for_event(cancel_event)
            notes = job.setdefault("disc_notes", []) if job is not None else None
        return _fast_discover_run(value, profile, s, phase, cancel_event, ports, errors, exclude, status, notes)
    finally:
        sem.release()


def _fast_discover_run(value, profile, s, phase, cancel_event=None, ports=None, errors=None, exclude=None, status=None,
                       notes=None):
    """Run every installed fast discovery engine concurrently and merge per-port provenance.

    A large single range is sliced into shards (`discovery_shard_ips`, via mapcidr when installed) and the shards
    sweep in parallel, so a /8 is `lanes` concurrent masscans rather than one serial one. The configured packet
    rate is divided across the lanes, so sharding raises throughput without raising the offered rate on the wire.
    A lane that fails is retried once after a short back-off; one that still fails is appended to `errors` (when
    given) so the caller knows this sweep is not a complete measurement and must not close anything on its silence."""
    full = ports is None
    plist = None if full else ",".join(str(p) for p in sorted(set(int(p) for p in ports)))
    # every lane of this sweep shares fast_rate, itself capped by the scan_rate_pps ceiling (ratebudget.py)
    rate = ratebudget.discovery_rate(s)
    mwait = ratebudget.masscan_wait(s)
    # TCP discovery engine is configurable: masscan, naabu or both (Settings → Scan pipeline). nmap is only the
    # fallback when the chosen engine(s) are not installed — on a healthy install it is reserved for verification.
    choice = (s.get("tcp_discovery_engine") or "both").lower()
    wanted = {"masscan": ["masscan"], "naabu": ["naabu"], "nmap": ["nmap"],
              "both": ["naabu", "masscan"]}.get(choice, ["naabu", "masscan"])
    engines = [e for e in wanted if have(e)]
    if not engines:   # neither chosen engine present → fall back to nmap's quick pass so discovery still runs
        engines = [e for e in ("naabu", "masscan", "nmap") if have(e) and (e != "nmap" or s.get("nmap_enabled") == "1")]
    if engines and all(e == "masscan" for e in engines):
        # masscan speaks literals only (`_disc_cmd` drops every host name), so a masscan-only pipeline would sweep
        # nothing at all for a domain seed: the scan reported 0 ports and 0 hosts and left the domain panel empty.
        # Keep masscan for the literal part of the scope and add a resolver lane for the names.
        names = [t for t in value.split() if db.parse_scope(t)[0] not in ("ip", "cidr", "range")]
        if names:
            alt = [e for e in ("naabu", "nmap") if have(e) and (e != "nmap" or s.get("nmap_enabled") == "1")]
            if alt:
                engines = engines + alt[:1]
    if not engines:
        return {}, "unknown"
    shard_ips = max(0, int(s.get("discovery_shard_ips") or 0))
    shards = _shard_scope(value, shard_ips, s, phase) if shard_ips else [value]
    lanes = len(engines) * len(shards)
    workers = max(1, min(lanes, int(s.get("scan_target_workers") or 4) * len(engines)))
    per_engine_rate = str(max(1, rate // max(1, workers)))
    if status is not None:
        # a real duration for the progress bar: probes = addresses x ports, sent at the lane rate (the fixed phase
        # weights used to claim ~16 min for a /24 full sweep that actually needed hours at 1,000 pps)
        nports = 65535 if full else max(1, len(plist.split(",")))
        par = max(1, min(len(shards), workers // max(1, len(engines))))
        secs = _count_addrs(value) * nports / (int(per_engine_rate) * par) + mwait + 2
        status["disc_eta_end"] = max(status.get("disc_eta_end") or 0, time.time() + secs)

    def run_one(engine, shard):
        last = None
        for attempt in range(2):
            try:
                return _run_one(engine, shard)
            except ScanCancelled:
                raise
            except (subprocess.TimeoutExpired, FileNotFoundError, OSError, ValueError, RuntimeError) as e:
                last = e
                if isinstance(e, subprocess.TimeoutExpired) or attempt:
                    break   # an hour-long sweep that timed out is not retried — that would double a scan's wall-clock
                if cancel_event is not None and cancel_event.wait(2 * (attempt + 1)):
                    raise ScanCancelled("Cancelled by user during discovery")
                if cancel_event is None:
                    time.sleep(2 * (attempt + 1))
        if errors is not None:
            errors.append(f"{engine}: {str(last)[:80]}")
        return {}

    def _run_one(engine, shard):
        found = {}
        phase(f"fast ports · {engine}" + (f" · {shard}" if len(shards) > 1 else ""))
        listfile = None

        # the lane's time limit follows its probe count and rate: a fixed hour cut a sweep at a low scan_rate_pps
        # short (16 hosts x 65,535 ports at 50 packets/s need ~6 h), and gave a 2-second top-port sweep an hour
        lane_limit = int(max(600.0, 1.5 * ratebudget.eta_secs(_count_addrs(shard), 65535 if full else len(plist.split(",")),
                                                               int(per_engine_rate), mwait) + 120))

        def lane(cmd, timeout=None, failed=None):
            """Run one discovery command. On timeout / non-zero exit the output it did print is kept: those are real
            sightings (the scan already records the lane as failed, so its silence still cannot close anything).
            `failed` (a list): a non-zero exit is reported there instead of in the scan's errors (the caller falls
            back to another engine)."""
            timeout = timeout or lane_limit
            try:
                proc = _run_cancellable(cmd, timeout, cancel_event)
            except subprocess.TimeoutExpired as e:
                out = e.output or ""
                if isinstance(out, bytes):
                    out = out.decode("utf-8", "ignore")
                if errors is not None:
                    errors.append(f"{engine}: timed out after {timeout}s (partial output kept)")
                return out, False
            try:
                _check_rc(engine, proc)
            except RuntimeError as e:
                if failed is not None:
                    failed.append(proc.stderr or str(e))
                elif errors is not None:
                    errors.append(f"{engine}: {str(e)[-140:]}")
                return proc.stdout or "", False
            return proc.stdout or "", True

        try:
            if engine == "naabu":
                # naabu re-sends every probe 3 times by default, so a full 65,535-port sweep took ~3x as long as the
                # masscan lane beside it (~200s vs ~75s on one IP). masscan already gives every port a second,
                # independent chance and nmap re-verifies whatever either finds, so one retry is enough here.
                if not _single_host(shard):
                    listfile = _tmp_list(shard)
                cmd = _disc_cmd("naabu", shard, full, plist, per_engine_rate, exclude, listfile)
                out, _complete = lane(cmd)
                for line in out.splitlines():
                    if ":" in line:
                        ip, _, p = line.rpartition(":")
                        if p.isdigit() and ip:
                            found.setdefault(ip.strip(), set()).add(int(p))
            elif engine == "masscan":
                # masscan speaks addresses only — given a host name it exits rc=1 in ~10 ms (measured). naabu, which
                # does resolve names, is already running as a parallel lane, so skipping the name costs no coverage.
                mcmd = _disc_cmd("masscan", shard, full, plist, per_engine_rate, exclude, wait=mwait)
                if mcmd is None:
                    return {}
                nmap_ok = have("nmap") and s.get("nmap_enabled") == "1"
                mfail = []
                out, _complete = lane(mcmd, failed=mfail if nmap_ok else None)
                for line in out.splitlines():
                    parts = line.split()
                    if len(parts) >= 4 and parts[0] == "open":
                        found.setdefault(parts[3], set()).add(int(parts[2]))
                if mfail:
                    # masscan could not run (no raw socket, no usable interface / router MAC): sweep this shard with
                    # nmap instead, and say once in the scan notes why
                    if notes is not None:
                        notes.append(masscan_rc_reason(mfail[0]))
                    ncmd = _disc_cmd("nmap", shard, full, plist, per_engine_rate, exclude)
                    nout, ncomplete = lane(ncmd)
                    if _nmap_xml_complete(nout):
                        for ip, rec in _parse_nmap(nout).items():
                            found.setdefault(ip, set()).update(p["port"] for p in rec["ports"])
                    elif ncomplete and errors is not None:
                        errors.append("nmap: returned incomplete XML")
            else:  # nmap's quick top-port pass is one of the parallel fast engines
                cmd = _disc_cmd("nmap", shard, full, plist, per_engine_rate, exclude)
                out, complete = lane(cmd)
                if not _nmap_xml_complete(out):
                    if complete:
                        raise RuntimeError("nmap returned incomplete XML")
                    return found   # partial XML is not parseable; the lane failure is recorded
                for ip, rec in _parse_nmap(out).items():
                    found.setdefault(ip, set()).update(p["port"] for p in rec["ports"])
        finally:
            if listfile:
                try:
                    os.remove(listfile)
                except OSError:
                    pass
        return found

    merged = {}
    jobs = [(engine, shard) for engine in engines for shard in shards]
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {pool.submit(run_one, engine, shard): engine for engine, shard in jobs}
        for future in as_completed(futures):
            engine = futures[future]
            try:
                found = future.result()
            except ScanCancelled:
                raise   # a cancel must stop the scan, not read as "this engine found nothing"
            except Exception as e:  # noqa: BLE001 - each engine fails independently; keep the other results
                if errors is not None:
                    errors.append(f"{engine}: {str(e)[:80]}")
                continue
            for ip, ports in found.items():
                if exclude and exclude.excluded(ip):
                    continue   # belt and braces: an excluded address never enters the results
                for port in ports:
                    merged.setdefault(ip, {}).setdefault(port, set()).add(engine)
    source_list = ",".join(engines)
    return merged, source_list


def _check_rc(engine, proc):
    """Raise unless the sweep finished. masscan/naabu exit non-zero when they could not run at all (bad interface,
    no raw socket, unresolvable list), and a lane that dies must not read as "these ports are closed".

    Partial output is the dangerous case, not the safe one: a sweep cut off half way reports the ports it reached and
    is silent about the rest, and that silence closes last scan's open ports. Measured in the scan image, both engines
    exit 0 on a sweep that ran to completion whether or not anything was open (naabu against a host with one open port
    and against one with none, masscan likewise), so any other code means the lane did not finish."""
    if proc.returncode not in (0, None):
        raise RuntimeError(f"{engine} rc={proc.returncode}: {(proc.stderr or '').strip()[:120]}")


# ------------------------------------------------------------------ active detail (phase 3): versions on known ports
def _why(err):
    """A plain reason for a failed passive lookup, for the scan notes."""
    r = sources.net_reason(err)
    if r != str(err or "")[:160]:
        return r
    e = str(err or "").lower()
    if "403" in e or "forbidden" in e or "proxy" in e or "refused" in e:
        return "blocked by the network"
    if "timed out" in e or "timeout" in e:
        return "timed out"
    if "429" in e or "rate limit" in e:
        return "rate limited"
    if "name or service" in e or "resolve" in e or "getaddrinfo" in e:
        return "could not resolve"
    return (str(err) or "failed")[:60]


SCRIPT_TIMEOUT = {"fast": 30, "standard": 45, "medium": 45, "thorough": 90}   # nmap --script-timeout by nmap mode (s)


def detail_port_set(ports, s):
    """The TCP ports the nmap verify pass probes on a host: what discovery (masscan) found, what passive sources claim,
    what was open before — `ports` — plus the major TCP ports, so a sparse sweep never leaves 22/21/25/… unchecked."""
    want = {int(p) for p in ports or () if 0 < int(p) <= 65535}
    if s.get("verify_major_ports", "1") == "1":
        want |= set(tcp_major_ports(s))
    return want


def _nmap_detail_cmd(value, ports, profile, s, retries=1):
    """The nmap service/version command for these ports — shared by the scan and the Scan Policies preview."""
    prof = PROFILES.get(profile, PROFILES["standard"])
    # Detail pass runs -sV over the already-known open ports, so full version fidelity is kept here;
    # --max-retries 1 + a bounded per-profile host-timeout stop a single filtered host stalling the whole pass.
    host_to = int(s.get("host_timeout") or _HOST_TIMEOUT.get(profile, 120))
    cmd = ["nmap", "-sV", "-Pn", "-T4", "--open", "-oX", "-", "--host-timeout", f"{host_to}s", *_probe_rate_flags(s),
           "--max-retries", str(retries), "--max-rtt-timeout", "3s"]
    if os.geteuid() == 0:   # raw sockets: an explicit SYN scan gives nmap -O the probes it needs
        cmd.insert(1, "-sS")
    # OS fingerprint (device/OS detection): only on the already-small live-host set, so it adds little time.
    # Needs raw sockets (root / NET_RAW) — the container runs as root, so this is available in the sandbox.
    # nmap mode (Scan Policies): fast = light versions, vulnerability scripts only, no OS guess · standard = light
    # versions, safe default scripts + vulnerability scripts, one OS guess · thorough = full version probes, longer
    # script time. Measured on 4 slow ports: full version probing 115 s, light 11 s.
    mode = (s.get("nmap_mode") or ("thorough" if profile == "thorough" else "standard")).lower()
    if s.get("os_detect_enabled", "1") == "1" and mode != "fast":
        # No --osscan-limit: that flag makes nmap skip OS detection unless it sees an open *and* a closed port, and a
        # host behind a default-deny firewall has no closed ports to offer — so the flag silently disabled
        # fingerprinting on exactly the hosts we care about. The live-host set is small, so the probe cost is bounded.
        cmd += ["-O", "--osscan-guess", "--max-os-tries", "1"]
    # Version probing: nmap's default intensity sends every probe to a port that answers none of them (tcpwrapped /
    # custom services), measured 115 s for 4 such ports against 11 s with --version-light. "light" (the default for
    # the fast and standard profiles) still names ssh / http / smtp / tls and the other common services;
    # "full" keeps nmap's default, which the thorough profile uses.
    vi = (s.get("nmap_version_intensity") or ("full" if mode == "thorough" else "light")).lower()
    if vi == "light":
        cmd += ["--version-light"]
    elif vi.isdigit():
        cmd += ["--version-intensity", vi]
    want = detail_port_set(ports, s)
    plist = ",".join(str(p) for p in sorted(want))
    if plist:
        cmd += ["-p", plist]
    else:
        # discovery found nothing and major-port verification is off — version-scan common ports only,
        # never a full -p- sweep (that is what hangs on a filtered/CGNAT host for 15+ minutes).
        cmd += ["--top-ports", "1000"]
    # One explicit --script list, so the command shows every script that runs. "default" is what -sC ran; the rest are
    # NSE scripts in the "safe" category, none of which logs in:
    #   (no vulners: a CVE listed for a product version is not a finding — easm/vulnview.py)
    #   ssl-heartbleed CVE-2014-0160 on TLS ports      smb-protocols  flags SMBv1 still offered
    # "default" without its "external" scripts: http-open-proxy and socks-open-proxy make the target fetch an outside
    # site through itself, and nothing in a scan may make a target contact an outside host (egress.py)
    scripts = ["(default and not external)"] if "-sC" in prof["scripts"] and mode != "fast" else []
    # fast mode: no "banner" (it waits out a timeout on every silent port: 33 s against 13 s on two ports, measured)
    scripts += ["ssl-cert", "http-title", "http-headers"] if mode != "fast" else ["ssl-cert", "http-title"]
    if s.get("nmap_vuln_scripts", "1") == "1":
        scripts += ["ssl-heartbleed", "smb-protocols", *NSE_VULN_SCRIPTS]
    if s.get("nmap_exposure_scripts", "1") == "1":
        # services that answer without authentication (redis / mongodb / memcached / vnc / ftp-anon / x11 ...): safe
        # scripts whose portrule limits them to their own service, so a host without one pays nothing (findings.py)
        scripts += list(findings.NSE_EXPOSURE_SCRIPTS)
    cmd += ["--script", ",".join(dict.fromkeys(scripts))]
    # cap each script's time per port:
    # 20-30 s killed the slower vulnerability checks on internet hosts (ssl-dh-params, ssl-poodle, the http-vuln-* set
    # on a slow server) before they printed anything, so a verify pass could list ports but no NSE finding
    cmd += ["--script-timeout", f"{int(s.get('nmap_script_timeout') or SCRIPT_TIMEOUT.get(mode, 45))}s"]
    cmd += value.split()
    return cmd


def _nmap_detail(value, ports, profile, s, phase, cancel_event=None, retries=1, errors=None):
    """Service/version + safe scripts on already-discovered ports — one nmap run for the whole target value.
    Returns {ip: record} exactly like _parse_nmap. When `errors` (a list) is given, every address this run could
    NOT measure reliably (nmap crashed / timed out / produced unparsable XML / hit --host-timeout) is appended to it,
    so the caller never mistakes a failed run's empty result for "every port closed"."""
    cmd = _nmap_detail_cmd(value, ports, profile, s, retries)
    phase(f"active scan · {value}")
    try:
        proc = _run_cancellable(cmd, 900, cancel_event)
    except (subprocess.TimeoutExpired, FileNotFoundError, OSError) as e:
        phase(f"nmap error: {e}")
        if errors is not None:
            errors.extend(value.split())
        return {}
    if not _nmap_xml_complete(proc.stdout):
        # nmap exited without a closing </nmaprun> (crash, OOM, bad argument): no measurement happened
        if errors is not None:
            errors.extend(value.split())
        phase(f"nmap error: rc={proc.returncode} {(proc.stderr or '')[:120]}")
        return _parse_nmap(proc.stdout or "")
    recs = _parse_nmap(proc.stdout)
    for ip, rec in recs.items():
        if rec.get("timedout") and errors is not None:
            errors.append(ip)
        for p in rec["ports"]:
            p["source"] = "nmap"
    return recs


def unidentified_ports(rec):
    """TCP ports of one nmap record whose service nmap could not name ("unknown", or only its port-number guess).
    tcpwrapped is left out: the port closed the connection at once, so no probe can learn more."""
    return sorted(p["port"] for p in (rec or {}).get("ports") or []
                  if (p.get("proto") or "tcp") == "tcp" and not service_name(p.get("service"))
                  and str(p.get("service") or "").split("/")[-1] != "tcpwrapped" and not p.get("product"))


def _nmap_ident_cmd(ip, ports, s):
    """Second look at the ports the verify pass could not identify: version probes up to rarity 5 (SIP OPTIONS on a
    non-standard port, RTSP, X11, Java RMI and the other probes the light pass skips; intensity 9 measured 154 s on
    three silent lab ports against 74 s at 5, which already named the SIP server), the banner script to keep whatever
    the port sends. Only these few ports."""
    host_to = int(s.get("ident_host_timeout") or 120)
    vi = str(s.get("ident_version_intensity") or "5")
    cmd = ["nmap", *(["-sS"] if os.geteuid() == 0 else []), "-sV", "--version-intensity", vi, "-Pn", "-T4", "--open",
           "-oX", "-", "--host-timeout", f"{host_to}s", "--max-retries", "1", "--max-rate", str(ratebudget.probe_rate(s)),
           "-p", ",".join(str(p) for p in sorted(set(ports))),
           "--script", "banner,ssl-cert", "--script-timeout", "20s", ip]
    return cmd


def _nmap_identify(ip, rec, s, cancel_event=None):
    """Re-probe the unidentified ports of one verified host with every version probe; merge what it names into
    `rec` in place. -> the ports it identified."""
    todo = unidentified_ports(rec)[:int(s.get("ident_max_ports") or 8)]
    if not todo:
        return []
    try:
        proc = _run_cancellable(_nmap_ident_cmd(ip, todo, s), int(s.get("ident_host_timeout") or 120) + 60, cancel_event)
    except (subprocess.TimeoutExpired, FileNotFoundError, OSError):
        return []
    got = (_parse_nmap(proc.stdout or "") or {}).get(ip) or {}
    by_port = {p["port"]: p for p in rec.get("ports") or [] if (p.get("proto") or "tcp") == "tcp"}
    named = []
    for p in got.get("ports") or []:
        cur = by_port.get(p["port"])
        if cur is None:
            continue
        if service_name(p.get("service")) or p.get("product"):
            for f in ("service", "product", "version", "extrainfo", "cpe"):
                cur[f] = p.get(f) or ("" if f != "cpe" else [])
            cur.pop("service_hint", None)
            named.append(p["port"])
        elif p.get("extrainfo") and not cur.get("extrainfo"):
            cur["extrainfo"] = p["extrainfo"]   # the banner it sent, still unidentified
    have_ids = {(v.get("port"), v.get("vuln_id")) for v in rec.get("vulns") or []}
    for v in got.get("vulns") or []:
        if (v.get("port"), v.get("vuln_id")) not in have_ids:
            rec.setdefault("vulns", []).append(v)
    return named


def _has_net_raw():
    """True when this process may open raw sockets (root, or CAP_NET_RAW in its effective capabilities)."""
    if os.geteuid() == 0:
        return True
    try:
        with open("/proc/self/status") as fh:
            eff = next((ln.split()[1] for ln in fh if ln.startswith("CapEff:")), "0")
        return bool(int(eff, 16) & (1 << 13))   # CAP_NET_RAW
    except (OSError, ValueError):
        return False


def masscan_problem(s=None):
    """None when masscan can run port discovery here; else one plain line saying why not (for the scan notes)."""
    s = s or {}
    if (s.get("tcp_discovery_engine") or "masscan").lower() == "nmap":
        return None   # the policy chose nmap for discovery: nothing to report
    if not have("masscan"):
        return "masscan is not installed in this image: port discovery used nmap (slower on large ranges)"
    if not _has_net_raw():
        return ("masscan cannot send packets without root or the NET_RAW capability "
                "(cap_add: [NET_RAW, NET_ADMIN] in the compose file): port discovery used nmap")
    return None


def masscan_rc_reason(err):
    """One plain line for a masscan run that failed, from its stderr."""
    e = str(err or "").lower()
    if "permission" in e or "operation not permitted" in e or "pcap" in e and "open" in e:
        return "masscan cannot open raw sockets (run the container as root with NET_RAW / NET_ADMIN): discovery used nmap"
    if "router" in e and "mac" in e:
        return "masscan could not find the router's MAC address on this network (set --router-mac): discovery used nmap"
    if "interface" in e or "adapter" in e:
        return "masscan could not use the network interface: discovery used nmap"
    line = next((ln.strip() for ln in str(err or "").splitlines() if ln.strip()), "")
    return f"masscan failed ({line[:80]}): discovery used nmap" if line else "masscan failed: discovery used nmap"


def tool_notes_summary(by_engine):
    """One short scan note per web / TLS engine from what its runs left (enrich._note): the first host's words and how
    many more hosts said the same kind of thing. The scan summary keeps only the first few notes."""
    out = []
    for eng in sorted(by_engine):
        texts = [t for t in dict.fromkeys(by_engine[eng]) if t]
        if texts:
            out.append(texts[0] + (f" (+{len(texts) - 1} more)" if len(texts) > 1 else ""))
    return out


def screenshot_note(errs):
    """One short scan note for the web pages Chromium gave no picture of: {url: reason}."""
    reasons = {}
    for why in errs.values():
        reasons[why] = reasons.get(why, 0) + 1
    if set(reasons) == {"chromium is not installed"}:
        return f"no screenshots: Chromium is not installed in this image ({len(errs)} web page(s))"
    top = sorted(reasons.items(), key=lambda kv: -kv[1])[0][0]
    return f"no screenshot of {len(errs)} web page(s) ({top})"


def _nmap_xml_complete(xml_text):
    """True when nmap's XML is a whole document (it ends with </nmaprun>). A killed or crashed nmap leaves a
    truncated document that parses to nothing — indistinguishable from 'no open ports' unless we check."""
    return bool(xml_text) and "</nmaprun>" in xml_text[-4096:]


def _nmap_udp_cmd(value, s):
    """(nmap UDP command, port list) — shared by the scan and the Scan Policies preview."""
    extra = {int(x) for x in re.findall(r"\d+", s.get("udp_ports") or "")}
    ports = sorted((set(udp_major_ports(s)) | extra) & set(range(1, 65536)))
    plist = ",".join(str(p) for p in ports)
    # its own, shorter limit: on a filtered host every UDP port answers nothing and -sV then probes each one
    host_to = int(s.get("udp_host_timeout") or s.get("host_timeout") or 180)
    # UDP is inherently slow (ICMP-rate-limited silence on closed ports). --max-retries 1, a floor min-rate and
    # --version-light keep it bounded; nmap sends each port's own protocol payload (DNS, SNMP, NTP, IKE, SIP OPTIONS,
    # GTP echo ...) and version-probes the handful of ports that answer, so a UDP service is named by what answered.
    cmd = ["nmap", "-sU", "-sV", "--version-light", "-Pn", "-T4", "--open", "-oX", "-",
           "--host-timeout", f"{host_to}s", "--max-retries", "1", *_probe_rate_flags(s), "--defeat-icmp-ratelimit",
           "-p", plist] + value.split()
    return cmd, ports


def _nmap_udp(value, s, phase, cancel_event=None, errors=None):
    """UDP service discovery + version on the major + telecom UDP port set, via nmap -sU -sV. naabu is TCP-only, so
    nmap is the right tool for UDP. Returns {ip: record} like _parse_nmap, with every port marked proto 'udp'."""
    cmd, ports = _nmap_udp_cmd(value, s)
    phase(f"udp scan · {len(ports)} ports · {value}")
    try:
        proc = _run_cancellable(cmd, 1800, cancel_event)
    except (subprocess.TimeoutExpired, FileNotFoundError, OSError) as e:
        phase(f"nmap udp error: {e}")
        if errors is not None:
            errors.extend(value.split())   # no UDP measurement happened: no UDP port may be closed on these
        return {}
    if not _nmap_xml_complete(proc.stdout) and errors is not None:
        errors.extend(value.split())
    recs = _parse_nmap(proc.stdout or "")
    for ip, rec in recs.items():
        if rec.get("timedout") and errors is not None:
            errors.append(ip)
    for rec in recs.values():
        for p in rec["ports"]:
            p["proto"], p["source"] = "udp", "nmap-udp"
    return recs


_CONFIRMERS = {"nmap", "nessus", "openvas", "greenbone", "osp", "httpx", "tlsx", "sslscan", "testssl", "nuclei",
               "curl", "openssl", "hakrawler",
               "whatweb", "wafw00f", "katana", "nikto", "zap", "cdncheck", "telecom"}
_DISCOVERY_ONLY = {"masscan", "naabu", "bbot_portscan"}


def _port_state(source):
    """open = measured by one of our engines (a service-level engine, or discovery corroborated by a passive source).
    claimed = only a third-party database reports it (InternetDB, OSINT): shown as a claim, never counted as open.
    unverified = only masscan/naabu saw it and nmap did not confirm it open — kept for transparency, not counted open."""
    toks = {t.split("-", 1)[0] for t in evidence.tokens(source)}
    if toks and toks <= _DISCOVERY_ONLY:
        return "unverified"
    if evidence.classify(source) == "passive":
        return "claimed"
    return "open"


def _measured_src(source):
    """True when one of our own service-level engines (nmap, curl, openssl …) is among `source`'s engines — not a bare
    SYN-ACK (masscan) and not a third-party database."""
    return any(t.split("-", 1)[0] in _CONFIRMERS for t in evidence.tokens(source))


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
        # fill empty service/product/version (a passive port confirmed by nmap), combine the source tags. What our own
        # engine read off the port replaces a third-party database's label (LeakIX "protocol", a passive banner):
        # the service shown is the one nmap / a banner we read identified, never someone else's or a port-number guess
        new_id = bool(p.get("service") or p.get("product") or p.get("version"))
        cur_id = bool(service_name(cur.get("service")) or cur.get("product") or cur.get("version"))
        if not cur_id and new_id and not service_name(p.get("service")) and not p.get("product") and cur.get("service"):
            new_id = False   # "unknown" does not replace "unknown" / "ssl/unknown" (keeps the TLS layer nmap saw)
        if new_id and (not cur_id or (_measured_src(p.get("source")) and not _measured_src(cur.get("source")))):
            for f in ("service", "product", "version", "extrainfo", "cpe", "tls", "http"):
                if p.get(f):
                    cur[f] = p[f]
            if service_name(cur.get("service")) or cur.get("product"):
                cur.pop("service_hint", None)   # identified: the port-number guess is no longer needed
        elif p.get("extrainfo") and not cur.get("extrainfo"):
            cur["extrainfo"] = p["extrainfo"]   # a banner the port sent, the service still unidentified
        if p.get("service_hint") and not cur.get("service_hint") and not service_name(cur.get("service")):
            cur["service_hint"] = p["service_hint"]
        if p.get("tls"):  # later probes (tlsx / sslscan: grade, expiry, protocols) enrich nmap's bare certificate record
            cur["tls"] = {**(cur.get("tls") or {}), **p["tls"]} if isinstance(cur.get("tls"), dict) and isinstance(p["tls"], dict) else (cur.get("tls") or p["tls"])
        srcs = {x for x in (cur.get("source", ""), p.get("source", "")) if x}
        if srcs:
            cur["source"] = "+".join(sorted(srcs))
    by_vuln = {(v.get("vuln_id"), v.get("port") or 0): v for v in dst["vulns"]}
    for v in rec.get("vulns") or []:
        if not v.get("vuln_id"):
            continue
        # one id per weakness before matching: testssl / ZAP / nuclei names of a check another engine reports too
        v["vuln_id"] = _norm_vuln_id(v["vuln_id"])
        key = (v["vuln_id"], v.get("port") or 0)
        cur = by_vuln.get(key)
        if cur is None and key[1]:  # a passive CVE recorded without a port: confirm it on this port instead of duplicating it
            cur0 = by_vuln.get((v["vuln_id"], 0))
            if cur0 is not None:
                cur0["port"] = v["port"]
                by_vuln.pop((v["vuln_id"], 0), None)
                by_vuln[key] = cur0
                cur = cur0
        if cur is None and not key[1]:   # a port-less passive claim of a finding already placed on a port: the same one
            cur = next((x for (vid, _p), x in by_vuln.items() if vid == v["vuln_id"]), None)
        if cur is None:
            dst["vulns"].append(v)
            by_vuln[key] = v
            continue
        # The same finding from a second engine: one record, and BOTH engines on it. Keeping only one source (unless the
        # newcomer was more severe) dropped the active engine that confirmed a passive CVE, so a measured finding kept
        # reading as a third-party claim and its "confirmed" delta never fired.
        merged_src = evidence.merge(cur.get("source"), v.get("source"))
        best = dict(v) if SEV_RANK.get((v.get("severity") or "unknown").lower(), 1) > SEV_RANK.get((cur.get("severity") or "unknown").lower(), 1) else cur
        best["source"] = merged_src
        best["cvss"] = max(float(cur.get("cvss") or 0), float(v.get("cvss") or 0))
        best["kev"] = 1 if (cur.get("kev") or v.get("kev")) else 0
        best["epss"] = max(float(cur.get("epss") or 0), float(v.get("epss") or 0))
        if best is not cur:
            dst["vulns"][dst["vulns"].index(cur)] = best
            by_vuln[key] = best
    seen_web = {w.get("port") for w in dst.get("web") or []}
    for w in rec.get("web") or []:
        if w.get("port") not in seen_web:
            dst.setdefault("web", []).append(w)
            seen_web.add(w.get("port"))
    if rec.get("hostname") and not dst.get("hostname"):
        dst["hostname"] = rec["hostname"]
        if rec.get("hostname_type"):
            dst["hostname_type"] = rec["hostname_type"]
    if rec.get("os_guess") and not dst.get("os_guess"):
        dst["os_guess"] = rec["os_guess"]
        if rec.get("os_source"):
            dst["os_source"] = rec["os_source"]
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
    for channel, _, _ in notify.CHANNELS:
        state = notify.channel_state(settings, channel)
        ok, message = delivered.get(channel, (False, ""))
        status = "sent" if ok else ("failed" if state == "ready" else state)
        detail = message or {"ready": "Delivery failed", "off": "Switched off on the Connectors page",
                             "not_configured": "Not configured"}[state]
        db.get_conn().execute("INSERT OR REPLACE INTO alert_delivery(alert_id, channel, status, detail, updated_at) VALUES (?,?,?,?,?)",
                              (alert_id, channel, status, detail, db.iso()))
    db.get_conn().commit()


def _raise_scan_alerts(scan_id, ip, settings, failed=()):
    """Deliver alerts for the changes this scan just committed on one host.

    Called from the FINAL apply only. A progressive partial apply writes the change row (so the Events page shows it
    immediately) but never notifies anyone: a scan that dies halfway, or a host whose verification failed, must not
    page a human about a provisional observation. Only the three deviations that matter become alerts — a new open
    port, a new vulnerability that an active engine actually measured, and a fixed finding that came back. Host
    offline is raised by the scan tail after it knows discovery was reliable."""
    if {"nmap", "active", "discovery", "naabu", "masscan"} & set(failed or ()):
        return
    rows = db.rows("""SELECT c.id, c.kind, c.severity, c.port, c.detail FROM changes c
                      WHERE c.scan_id=? AND c.ip=? AND c.kind IN ('new_port','new_vuln','vuln_reopened')
                        AND NOT EXISTS (SELECT 1 FROM alerts a WHERE a.change_id=c.id)
                      ORDER BY c.id""", (scan_id, ip))
    for c in rows:
        kind, sev, port, detail = c["kind"], c["severity"], c["port"], c["detail"] or ""
        if kind == "new_port":
            if settings.get("alert_new_port") != "1":
                continue
            title = f"Port {port} opened on {ip}"
        else:
            if settings.get("alert_new_vuln") != "1":
                continue
            if not _min_sev_ok(sev, settings.get("alert_min_vuln_severity", "medium")):
                continue
            # the change detail starts with the finding id: "<id>: name" (new) or "<id> is back after being fixed: ..."
            # (reopened). Splitting at the colon alone read "<id> is back after being fixed" as the id, found no
            # finding, and so never delivered a "came back" alert
            vid = re.split(r"[:\s]", detail.strip(), maxsplit=1)[0]
            row = db.one("SELECT source FROM vulns WHERE ip=? AND port=? AND vuln_id=? ORDER BY last_seen DESC LIMIT 1",
                         (ip, port, vid)) or {}
            if evidence.classify(row.get("source")) != "active":
                continue   # third-party claim / discovery-only: a lead, not an alert
            cve = next((t for t in detail.replace(":", " ").split() if t.upper().startswith("CVE-")), "")
            if not cve:
                m = re.search(r"CVE-\d{4}-\d{4,}", detail, re.I)
                cve = m.group(0).upper() if m else ""
            title = (f"{cve} came back on {ip}" if kind == "vuln_reopened" else f"{cve} found on {ip}") if cve else \
                    ("Vulnerability came back" if kind == "vuln_reopened" else "New vulnerability found")
        _raise_alert(kind, sev, ip, port, title, detail, c["id"])


# What a port's certificate and a site's technology list were before the current scan touched them, per (scan, ip):
# a scan applies one host several times (progressive phases, a remote worker's partial uploads) and each apply
# overwrites the stored record, so the comparison must be against the state the scan started from.
_PRE = {}
_PRE_LOCK = threading.Lock()


def _pre_scan(scan_id, ip):
    with _PRE_LOCK:
        if len(_PRE) > 50000:   # scans that never reached a final apply (cancelled, crashed) leave entries behind
            _PRE.clear()
        return _PRE.setdefault((scan_id, ip), {"tls": {}, "tech": {}})


def _pre_scan_done(scan_id, ip):
    with _PRE_LOCK:
        _PRE.pop((scan_id, ip), None)


def _change_once(scan_id, ip, port, kind, severity, detail):
    """_change, unless this scan already recorded the same kind of change on the same ip / port: the progressive
    applies of one scan see the same record several times."""
    if scan_id is not None and db.one("SELECT 1 FROM changes WHERE scan_id=? AND ip=? AND COALESCE(port,-1)=COALESCE(?,-1) AND kind=?",
                                      (scan_id, ip, port, kind)):
        return None
    return _change(scan_id, ip, port, kind, severity, detail)


def _jload(v, default=None):
    if isinstance(v, (dict, list)):
        return v
    try:
        out = json.loads(v) if v else default
    except (TypeError, ValueError):
        return default if default is not None else {}
    return out if out is not None else ({} if default is None else default)


def _svc_text(service, product, version):
    return " ".join(x for x in (product or service or "", version or "") if x).strip() or (service or "unknown")


def _svc_changed(was, p):
    """True when a field both observations name differs: a blank field (one engine printed no version) is not a change."""
    for f in ("service", "product", "version"):
        a, b = str(was.get(f) or "").strip().lower(), str(p.get(f) or "").strip().lower()
        if f == "service":   # nmap's "unknown" / "tcpwrapped" names nothing: identified -> unknown is not a change
            a, b = ("" if x.split("/")[-1] in _UNIDENTIFIED else x for x in (a, b))
        if a and b and a != b and not (f == "service" and {a, b} <= {"http", "https", "ssl/http", "http-alt", "http-proxy"}):
            return True
    return False


def _tech_name(t):
    """'nginx:1.18.0' / 'PHP/7.4' / 'WordPress 6.1' -> 'nginx' / 'php' / 'wordpress' (the version is not a new tech)."""
    t = str(t.get("name") if isinstance(t, dict) else t or "").strip().lower()
    t = re.split(r"[:/]", t, maxsplit=1)[0]
    return re.sub(r"\s+v?\d[\w.\-]*$", "", t).strip()


def _cert_names(t):
    names = {str(x).strip().lower().lstrip("*.") for x in (t.get("sans") or []) if x}
    if t.get("subject"):
        names.add(str(t["subject"]).strip().lower().lstrip("*."))
    return names


def cert_change(old, new):
    """(kind, detail) when the certificate on a port is another one: cert_changed (other names or issuer) or
    cert_renewed (same names, later expiry); None when it is the same or either record is too thin to tell."""
    if not isinstance(old, dict) or not isinstance(new, dict) or old.get("intercepted") or new.get("intercepted"):
        return None
    on, nn = _cert_names(old), _cert_names(new)
    oi, ni = str(old.get("issuer") or "").strip(), str(new.get("issuer") or "").strip()
    if on and nn and on != nn:
        gone, came = sorted(on - nn), sorted(nn - on)
        what = "; ".join(x for x in ((f"names added {', '.join(came[:5])}" if came else ""),
                                     (f"names dropped {', '.join(gone[:5])}" if gone else "")) if x)
        return "cert_changed", f"Certificate replaced: {what}" + (f" (issuer {ni})" if ni else "")
    if oi and ni and oi != ni:
        return "cert_changed", f"Certificate replaced: issuer {oi} -> {ni}"
    oe, ne = str(old.get("expires") or ""), str(new.get("expires") or "")
    if oe and ne and ne[:10] > oe[:10]:
        return "cert_renewed", f"Certificate renewed: expires {ne[:10]} (was {oe[:10]})"
    return None


def _change(scan_id, ip, port, kind, severity, detail):
    cur = db.get_conn().execute("INSERT INTO changes(at, ip, port, kind, severity, detail, scan_id) VALUES (?,?,?,?,?,?,?)",
                                (db.iso(), ip, port, kind, severity, detail, scan_id))
    return cur.lastrowid


def _miss_threshold(settings):
    try:
        return max(1, min(10, int((settings or {}).get("port_close_misses") or 2)))
    except (TypeError, ValueError):
        return 2


def _miss_ports(scan_id, ip, keys, settings, first_baseline, t=None):
    """Count one authoritative miss against each (port, proto) in `keys`; close those that reached the
    `port_close_misses` threshold. One lost SYN-ACK / one rate-limited probe must not flap a port closed → open →
    'new port' alert on the next scan, so a port is closed only after N consecutive scans that looked and did not
    see it. Returns the number of ports closed."""
    c = db.get_conn()
    t = t or db.iso()
    need = _miss_threshold(settings)
    closed = 0
    for port, proto in keys:
        row = db.one("SELECT state, COALESCE(miss_count,0) mc FROM ports WHERE ip=? AND port=? AND proto=?", (ip, port, proto))
        if not row or row["state"] not in ("open", "unverified"):
            continue
        mc = row["mc"] + 1
        if mc >= need:
            c.execute("UPDATE ports SET state='closed', miss_count=?, last_scan_id=? WHERE ip=? AND port=? AND proto=?",
                      (mc, scan_id, ip, port, proto))
            closed += 1
            if proto == "tcp":
                # The web table is upsert-only, so a fingerprint outlived its service: the port closed, nothing answered
                # HTTP any more, yet the row kept the asset counted as exposed web surface with last week's title.
                c.execute("DELETE FROM web WHERE ip=? AND port=?", (ip, port))
            # an unverified (discovery-only) port was never counted open, so retiring it is not a closure event
            if not first_baseline and row["state"] == "open":
                _change(scan_id, ip, port, "closed_port", "info",
                        f"Port {port}/{proto} no longer open (missing from {mc} consecutive scans)")
        else:
            c.execute("UPDATE ports SET miss_count=? WHERE ip=? AND port=? AND proto=?", (mc, ip, port, proto))
    return closed


def _vuln_engines_ran(source, ran_engines, failed=()):
    """True when every engine that reported a finding ran again (and did not fail) in this scan."""
    ts = evidence.tokens(source)
    if not ts:
        return False
    for tok in ts:
        base = tok.split("-", 1)[0]
        if tok in failed or base in failed:
            return False
        if not (tok in ran_engines or base in ran_engines):
            return False
    return True


def _apply_host(scan_id, ip, rec, settings, first_baseline, partial=False, target_id=None,
                close_vulns=True, udp_probed=False, ran_engines=None, close_ports=True, failed_engines=None,
                nuclei_skipped=(), refuted=()):
    """Merge one host's findings into the current state, diff against the baseline, and raise changes/alerts.
    `partial=True` is used for the progressive applies between pipeline phases: results land immediately, but
    nothing is marked closed/fixed until the final apply of the scan (so a port seen by the passive phase is not
    'closed' just because a later phase has not re-confirmed it yet).
    Closing is only honest for what this scan actually measured: `close_vulns` is off for a scan that ran no
    vulnerability engine, `close_ports` is off when this host's verification failed (nmap crashed / timed out), a
    UDP port is left open unless `udp_probed` says this scan sent UDP probes at it, and `ran_engines` limits
    finding-closing to the engines that ran — a Nessus finding is never called fixed by a scan that never reached
    Nessus; `failed_engines` are engines that ran but failed for THIS host (their silence proves nothing either).
    Ports and findings close only after `port_close_misses` consecutive authoritative misses. `nuclei_skipped` is
    the set of ports an otherwise finished nuclei run gave up on: findings from those ports are left open.
    `refuted` = {(port, proto)} that this scan's nmap verification of the host probed and did NOT find open (the run
    completed): a passive claim or a bare masscan sighting of such a port is not listed as open — passive-only becomes
    'closed', a masscan sighting 'unverified', with check_note saying what nmap found."""
    c = db.get_conn()
    t = db.iso()
    failed = set(failed_engines or ())
    existing_live = {(r["port"], r["proto"]) for r in db.rows(
        "SELECT port, proto FROM ports WHERE ip=? AND state IN ('open','unverified')", (ip,))}
    seen = set()
    new_ports = new_vulns = 0
    risk = 0
    for p in rec["ports"]:
        key = (p["port"], p.get("proto") or "tcp")
        p["proto"] = key[1]
        seen.add(key)
        was = db.one("SELECT baselined, state, service, product, version, source, tls FROM ports WHERE ip=? AND port=? AND proto=?", (ip, p["port"], p["proto"]))
        tls_val, http_val = p.get("tls"), p.get("http")
        # A closed port's old source must not vote on the new observation: merging `nmap` from the row that was just
        # closed made a later passive claim classify as active, store the port `open` and raise a false "new port".
        prior_src = was["source"] if (was and was["state"] in ("open", "unverified")) else None
        src = evidence.merge(prior_src, p.get("source") or rec.get("source") or "scanner")
        state = _port_state(src)
        check_note = None
        if key in refuted and not _measured_src(p.get("source")):
            # nmap probed this port on this host in this scan and did not find it open: a third-party claim or a bare
            # SYN-ACK is not listed as open. A port an earlier scan measured open is left to the miss counter below
            # (it closes after port_close_misses authoritative misses), which a passive claim must not keep resetting.
            seen.discard(key)
            if was and was["state"] == "open" and _measured_src(was["source"]):
                continue
            disc = any(x.split("-", 1)[0] in _DISCOVERY_ONLY for x in evidence.tokens(p.get("source")))
            state = "unverified" if disc else "closed"
            check_note = (f"{'masscan saw a SYN-ACK' if disc else 'a passive source (' + '+'.join(evidence.tokens(p.get('source'))) + ') listed it open'}"
                          f"; nmap found it closed or filtered on {t[:10]} (scan {scan_id})")
            if was and was["state"] == "closed" and not disc:
                c.execute("UPDATE ports SET check_note=?, last_scan_id=? WHERE ip=? AND port=? AND proto=?",
                          (check_note, scan_id, ip, p["port"], p["proto"]))
                continue
        elif was and was["state"] == "closed" and state == "claimed":
            # Third-party claim for a port we measured closed: not a sighting, and it must not resurrect the row.
            continue
        if state == "open":
            risk = max(risk, port_risk(p["port"], p.get("service") or "", p.get("product") or ""))
        banner = [p.get("service") or "", p.get("product") or "", p.get("version") or ""]
        if was and was["state"] == "open" and evidence.classify(p.get("source") or "") == "passive":
            # a third-party database's banner never overwrites what our own engine read off the port (it is often
            # weeks old), so the service / version shown — and the next measured change — stay ours
            banner = ["" if was[f] else banner[i] for i, f in enumerate(("service", "product", "version"))]
        c.execute("""INSERT INTO ports(ip, port, proto, service, product, version, extrainfo, tls, http, risk, baselined, first_seen, last_seen, last_scan_id, source, state, service_hint, check_note, miss_count)
                     VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,0)
                     ON CONFLICT(ip, port, proto) DO UPDATE SET
                     service=CASE WHEN COALESCE(excluded.service,'')<>'' THEN excluded.service ELSE ports.service END,
                     product=CASE WHEN COALESCE(excluded.product,'')<>'' THEN excluded.product ELSE ports.product END,
                     version=CASE WHEN COALESCE(excluded.version,'')<>'' THEN excluded.version ELSE ports.version END,
                     extrainfo=CASE WHEN COALESCE(excluded.extrainfo,'')<>'' THEN excluded.extrainfo ELSE ports.extrainfo END,
                     tls=CASE WHEN excluded.tls IS NOT NULL THEN excluded.tls ELSE ports.tls END,
                     http=CASE WHEN excluded.http IS NOT NULL THEN excluded.http ELSE ports.http END,
                     risk=MAX(excluded.risk, ports.risk),
                     service_hint=CASE WHEN COALESCE(excluded.service_hint,'')<>'' THEN excluded.service_hint
                                       WHEN COALESCE(excluded.service,'') NOT IN ('','unknown','tcpwrapped','ssl/unknown','ssl/tcpwrapped') THEN ''
                                       ELSE ports.service_hint END,
                     check_note=excluded.check_note,
                     state=excluded.state, last_seen=excluded.last_seen, last_scan_id=excluded.last_scan_id, miss_count=0,
                     source=CASE WHEN COALESCE(excluded.source,'')='' THEN ports.source ELSE excluded.source END""",
                  (ip, p["port"], p["proto"], *banner,
                   p.get("extrainfo") or "",
                   json.dumps(tls_val) if tls_val else None, json.dumps(http_val) if http_val else None,
                   port_risk(p["port"], p.get("service") or "", p.get("product") or ""), 1 if first_baseline else (was["baselined"] if was else 0),
                   t, t, scan_id, src, state, p.get("service_hint") or ("" if service_name(p.get("service")) else port_hint(p["port"], p["proto"])),
                   check_note))
        if first_baseline:
            continue
        # A port is NEW only when it becomes confirmed-open and was not open before. A discovery-only (unverified)
        # sighting raises nothing — and its later confirmation by nmap raises the change exactly once (it used to
        # raise once for the masscan sighting and again when nmap confirmed it).
        # The state the port had before THIS scan: a progressive apply may already have stored a corroborated
        # (masscan + passive) sighting as open before nmap looked at it. That sighting raises nothing yet — nmap may
        # refute it — and the change is raised once nmap confirms the port, or at the final apply if it stays open.
        pre_states = _pre_scan(scan_id, ip).setdefault("state", {})
        if key not in pre_states:
            pre_states[key] = was["state"] if was else None
        if (state == "open" and pre_states[key] != "open" and (not partial or _measured_src(src))
                and not (was and was["state"] == "open" and db.one(
                    "SELECT 1 FROM changes WHERE scan_id=? AND ip=? AND port=? AND kind='new_port'", (scan_id, ip, p["port"])))):
            new_ports += 1
            pr = port_risk(p["port"], p.get("service") or "", p.get("product") or "")
            sev = "high" if pr >= 80 else "medium" if pr >= 40 else "low"
            # the service nmap identified, never a name guessed from the port number
            svc = (_svc_text(p.get("service") if service_name(p.get("service")) else "", p.get("product"), p.get("version"))
                   if (service_name(p.get("service")) or p.get("product")) else "service not identified")
            _change(scan_id, ip, p["port"], "new_port", sev, f"Port {p['port']}/{p['proto']} opened — {svc}")
        elif (was and was["state"] == "open" and state == "open" and pre_states.get(key) == "open"
              and evidence.classify(p.get("source") or "") == "active"):
            # the service, product or version on a port that stays open changed — measured by our own engine, never on
            # a third-party claim (InternetDB's banner of last month is not a change). Once per port per scan.
            old_s = _svc_text(was.get("service"), was.get("product"), was.get("version"))
            new_s = _svc_text(p.get("service"), p.get("product"), p.get("version"))
            if _svc_changed(was, p):
                _change_once(scan_id, ip, p["port"], "service_change", "low", f"{p['port']}/{p['proto']}: {old_s} -> {new_s}")
        # certificate replaced (other names / issuer) or renewed (same names, later expiry) on a port we measured.
        # Compared at the final apply against the certificate stored BEFORE this scan: a progressive apply stores
        # nmap's bare ssl-cert record first and the TLS probe's full one later, and neither is a change.
        tls_before = _pre_scan(scan_id, ip)["tls"]
        tkey = f"{p['port']}/{p['proto']}"
        if tkey not in tls_before:
            tls_before[tkey] = was["tls"] if was else None
        if not partial and isinstance(p.get("tls"), dict) and tls_before.get(tkey) \
                and evidence.classify(p.get("source") or "") == "active":
            kind_detail = cert_change(_jload(tls_before[tkey]), p["tls"])
            if kind_detail:
                kind, detail = kind_detail
                _change_once(scan_id, ip, p["port"], kind, "low" if kind == "cert_changed" else "info", detail)
                if kind == "cert_renewed":   # the expiry warning about the old certificate is answered
                    c.execute("UPDATE changes SET acknowledged=1, remark=COALESCE(NULLIF(remark,''),'certificate renewed') "
                              "WHERE ip=? AND port=? AND kind='cert_expiring' AND acknowledged=0", (ip, p["port"]))
        # certificate expiry is recorded as a change, not an alert: the deviation feed only alerts on a new
        # port, a new/reopened vulnerability and a host that goes offline.
        if not partial and p.get("tls") and isinstance(p["tls"], dict) and p["tls"].get("days_left") is not None:
            dl = p["tls"]["days_left"]
            if dl < int(settings.get("alert_cert_days") or 30) and not db.one(
                    "SELECT 1 FROM changes WHERE ip=? AND port=? AND kind='cert_expiring' AND acknowledged=0 LIMIT 1",
                    (ip, p["port"])):
                sev = "high" if dl < 0 else "medium"
                _change(scan_id, ip, p["port"], "cert_expiring", sev, f"TLS cert {'expired' if dl < 0 else f'expires in {dl}d'}")
    # ports that disappeared -> one more miss, closed at the threshold (final apply only, never on a partial apply,
    # and never for a host whose verification failed this scan)
    if not partial and close_ports:
        gone = []
        for (port, proto) in existing_live - seen:
            if proto == "udp" and not udp_probed:
                # UDP is only probed when the active phase runs with udp_enabled on; silence from a scan that sent no
                # UDP packet is not a measurement, so a UDP port keeps the state its last UDP scan reported.
                continue
            gone.append((port, proto))
        _miss_ports(scan_id, ip, gone, settings, first_baseline, t)
    # telecom exposure: every open signalling / core / OAM port becomes a finding (these must never face the internet).
    # Added once per port — this function runs on every progressive apply with the same accumulated record.
    have_ids = {(v.get("vuln_id"), v.get("port")) for v in rec["vulns"]}
    # Only on ports one of our own engines measured, and only where nmap (or a banner we read) NAMED the protocol: an
    # open 5060 that answered nothing nmap recognised is not "SIP exposed" (user rule, Dec 24)
    confirmed = [p for p in rec["ports"]
                 if any(t.split("-", 1)[0] in _CONFIRMERS for t in evidence.tokens(p.get("source") or rec.get("source") or ""))
                 and (p["port"], p.get("proto") or "tcp") not in refuted]
    for p in confirmed:
        tc = telco_classify(p["port"], p.get("proto", "tcp"), p.get("service") or "", p.get("product") or "")
        if tc:
            vid = f"telco-exposure-{tc['short'].lower().replace('/', '-').replace(' ', '')}"
            if (vid, p["port"]) in have_ids:
                continue
            have_ids.add((vid, p["port"]))
            rec["vulns"].append({"port": p["port"], "vuln_id": vid,
                                 "name": f"{tc['short']} exposed — {tc['plane']}", "severity": tc["severity"], "cvss": 0, "source": "telecom",
                                 "category": "Telecom exposure", "kev": 0, "epss": 0,
                                 "remediation": f"Move {tc['short']} ({tc['element']}) off the internet surface; restrict to private signalling/OAM, GRX/IPX or behind a SEG/firewall.",
                                 "info": {"plane": tc["plane"], "element": tc["element"], "note": tc["note"],
                                          "identified_as": " ".join(x for x in (p.get("service") or "", p.get("product") or "",
                                                                                 p.get("version") or "") if x),
                                          "identified_by": "+".join(evidence.tokens(p.get("source")))}})
    # service exposure (RDP / SMB / Telnet / databases / Docker API / ICS ...): only ports one of our own engines
    # confirmed (above) — a third-party claim or a bare SYN-ACK is not proof the service faces the internet
    for v in findings.exposure_findings(confirmed, have_ids):
        have_ids.add((v["vuln_id"], v["port"]))
        rec["vulns"].append(v)
    # an exposure finding a probe on the same port surpassed (exposed-database-nosql + redis-unauthenticated) is one
    # issue: drop it from the record and fold a row an earlier apply stored into the stronger finding's row
    # a CVE claimed only from a product version (nmap vulners / the old CVE matcher — an older remote scanner may still
    # send them) is not a finding (easm/vulnview.py): such records are dropped here, and the token is dropped from a
    # record another engine also reported
    rec["vulns"] = [dict(v, source=evidence.merge(v.get("source"))) for v in rec["vulns"]
                    if not (evidence.tokens(v.get("source")) and all(t in evidence.VERSION_ONLY for t in evidence.tokens(v.get("source"))))]
    rec["vulns"], subsumed_by = findings.subsumed(rec["vulns"])
    # one certificate weakness per certificate: the copies on other ports serving the same certificate fold into one
    rec["vulns"] = fold_cert_findings(ip, rec["vulns"], {p["port"]: p.get("tls") for p in rec["ports"]
                                                         if (p.get("proto") or "tcp") == "tcp"})
    # vulnerabilities
    for v in rec["vulns"]:
        v["vuln_id"] = _norm_vuln_id(v["vuln_id"])
        v["port"] = v.get("port") or 0
        was = db.one("SELECT id, baselined, status, source FROM vulns WHERE ip=? AND port=? AND vuln_id=?", (ip, v["port"], v["vuln_id"]))
        if not was and not v["port"]:
            # InternetDB names CVEs without a port. Once a scan placed the finding on its port, the next port-less claim
            # is the same finding: refresh that row instead of inserting a duplicate (and a false "new finding")
            placed = db.one("SELECT id, port, baselined, status, source FROM vulns WHERE ip=? AND vuln_id=? AND port<>0 ORDER BY port LIMIT 1",
                            (ip, v["vuln_id"]))
            if placed:
                v["port"] = placed["port"]
                was = placed
        if not was and v["port"]:
            # the same finding stored earlier without a port (a passive CVE claim) — confirm it on this port instead
            # of keeping two rows for one weakness
            portless = db.one("SELECT id, baselined, status, source FROM vulns WHERE ip=? AND port=0 AND vuln_id=?", (ip, v["vuln_id"]))
            if portless:
                c.execute("UPDATE vulns SET port=? WHERE id=?", (v["port"], portless["id"]))
                was = portless
        # A fixed finding keeps its history, but its old source must not make a new passive claim look active (and a
        # passive claim alone must not reopen it or raise a "vulnerability is back" alert).
        prior_src = was["source"] if (was and was["status"] != "fixed") else None
        src = evidence.merge(prior_src, v.get("source"))
        if was and was["status"] == "fixed" and evidence.classify(src) == "passive":
            continue
        c.execute("""INSERT INTO vulns(ip, port, vuln_id, name, severity, cvss, source, info, status, baselined, first_seen, last_seen,
                     last_scan_id, category, kev, epss, remediation, miss_count)
                     VALUES (?,?,?,?,?,?,?,?, 'open', ?, ?, ?, ?, ?, ?, ?, ?, 0)
                     ON CONFLICT(ip, port, vuln_id) DO UPDATE SET
                     severity=CASE WHEN excluded.severity IN ('unknown','') AND vulns.severity NOT IN ('unknown','') THEN vulns.severity ELSE excluded.severity END,
                     name=CASE WHEN excluded.name GLOB 'CVE-*' AND vulns.name NOT GLOB 'CVE-*' THEN vulns.name ELSE excluded.name END,
                     cvss=MAX(excluded.cvss, vulns.cvss),
                     source=CASE WHEN COALESCE(excluded.source,'')='' THEN vulns.source ELSE excluded.source END,
                     status=CASE WHEN vulns.status IN ('accepted','in-progress') THEN vulns.status ELSE 'open' END,
                     miss_count=0,
                     last_seen=excluded.last_seen, last_scan_id=excluded.last_scan_id,
                     category=CASE WHEN COALESCE(excluded.category,'')<>'' THEN excluded.category ELSE vulns.category END,
                     kev=MAX(excluded.kev, vulns.kev), epss=MAX(excluded.epss, vulns.epss),
                     remediation=CASE WHEN COALESCE(excluded.remediation,'')<>'' THEN excluded.remediation ELSE vulns.remediation END""",
                  (ip, v["port"], v["vuln_id"], v.get("name") or v["vuln_id"], v.get("severity") or "unknown", v.get("cvss") or 0, src,
                   json.dumps(v.get("info") or {}),
                   1 if first_baseline else (was["baselined"] if was else 0), t, t, scan_id,
                   v.get("category", ""), 1 if v.get("kev") else 0, v.get("epss") or 0, v.get("remediation", "")))
        if first_baseline:
            continue
        sev = v.get("severity") or "unknown"
        tag = " [KEV]" if v.get("kev") else ""
        if not was:
            new_vulns += 1
            _change(scan_id, ip, v["port"], "new_vuln", sev, f"{v['vuln_id']}: {v.get('name')} ({sev}){tag}")
        elif evidence.classify(was.get("source")) == "passive" and evidence.classify(src) == "active":
            # a third-party claim (InternetDB / Shodan CVE) that one of our engines has now reproduced: the delta that
            # turns a lead into a work item. Raised once — the next scan sees an active source on the row.
            eng = "+".join(t for t in evidence.tokens(v.get("source")) if t) or "an active engine"
            _change(scan_id, ip, v["port"], "vuln_confirmed", sev, f"{v['vuln_id']} confirmed by {eng} (was a passive claim): {v.get('name')} ({sev}){tag}")
            if was["status"] == "fixed":
                _change(scan_id, ip, v["port"], "vuln_reopened", sev, f"{v['vuln_id']} is back after being fixed: {v.get('name')} ({sev}){tag}")
        elif was["status"] == "fixed":
            # a finding that was fixed (by a scan or by hand) is back: that regression is a change, not a silent reopen
            _change(scan_id, ip, v["port"], "vuln_reopened", sev, f"{v['vuln_id']} is back after being fixed: {v.get('name')} ({sev}){tag}")
    # every proven finding absorbs the exposure row an earlier scan stored for its port (findings.SUBSUMED_BY), whether
    # or not this scan's record still carried the exposure
    subsumes = {}
    for weak_id, strongs in findings.SUBSUMED_BY.items():
        for x in strongs:
            subsumes.setdefault(x, []).append(weak_id)
    pairs = set(subsumed_by) | {(w, v["port"], v["vuln_id"]) for v in rec["vulns"] for w in subsumes.get(v["vuln_id"], ())}
    for weak_id, wport, strong_id in sorted(pairs, key=str):
        weak = db.one("SELECT * FROM vulns WHERE ip=? AND port=? AND vuln_id=?", (ip, wport, weak_id))
        strong = db.one("SELECT * FROM vulns WHERE ip=? AND port=? AND vuln_id=?", (ip, wport, strong_id))
        if weak and strong:
            _fold_into(c, strong, weak)
    # rows an earlier apply stored for the other locations of a folded certificate weakness join the kept row (a
    # progressive apply that had no full certificate record yet stored one per port)
    for v in rec["vulns"]:
        locs = (v.get("info") or {}).get("locations") if isinstance(v.get("info"), dict) else None
        if not locs or v["vuln_id"] not in CERT_LEVEL:
            continue
        keep = db.one("SELECT * FROM vulns WHERE ip=? AND port=? AND vuln_id=?", (ip, v["port"], v["vuln_id"]))
        for other in locs:
            if keep and other != v["port"]:
                dup = db.one("SELECT * FROM vulns WHERE ip=? AND port=? AND vuln_id=?", (ip, other, v["vuln_id"]))
                if dup:
                    _fold_into(c, keep, dup)
                    keep = db.one("SELECT * FROM vulns WHERE id=?", (keep["id"],))
    # web fingerprints
    for w in rec.get("web", []):
        was_web = db.one("SELECT source, tech FROM web WHERE ip=? AND port=?", (ip, w["port"]))
        # a technology the fingerprint did not list before (a new framework, CMS or server on the same site), against
        # the list stored before this scan (the fingerprint grows over the scan's phases) and at the final apply only
        tech_before = _pre_scan(scan_id, ip)["tech"]
        if w["port"] not in tech_before:
            tech_before[w["port"]] = _jload(was_web.get("tech"), []) if was_web else []
        if not partial and not first_baseline and w.get("tech") and tech_before[w["port"]]:
            added = sorted(set(map(_tech_name, w["tech"])) - set(map(_tech_name, tech_before[w["port"]])) - {""})
            if added:
                _change_once(scan_id, ip, w["port"], "new_tech", "info", f"New technology on port {w['port']}: {', '.join(added[:8])}")
        if not isinstance(w.get("status"), int) or w["status"] <= 0:
            # No response code: nothing measured an HTTP answer on that port. BBOT's non-active modules report a URL
            # they only heard of with status None, and storing one made a site that never reply into "web surface",
            # a title-less row in the Web view and a line in every aggregate. A fingerprint already on the books is
            # still refreshed (the engine did look), but a claim alone does not create one.
            if not was_web:
                continue
        wsrc = evidence.merge((was_web or {}).get("source"),
                              w.get("source") or "httpx")
        c.execute("""INSERT INTO web(ip, port, scheme, url, status, title, server, tech, headers, missing_headers, tls_grade, tls, cdn, waf, screenshot, source, first_seen, last_seen, last_scan_id)
                     VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                     ON CONFLICT(ip, port) DO UPDATE SET
                     scheme=CASE WHEN COALESCE(excluded.scheme,'')<>'' THEN excluded.scheme ELSE web.scheme END,
                     status=COALESCE(excluded.status, web.status),
                     title=CASE WHEN COALESCE(excluded.title,'')<>'' THEN excluded.title ELSE web.title END,
                     server=CASE WHEN COALESCE(excluded.server,'')<>'' THEN excluded.server ELSE web.server END,
                     tech=CASE WHEN COALESCE(excluded.tech,'[]') NOT IN ('','[]') THEN excluded.tech ELSE web.tech END,
                     headers=CASE WHEN COALESCE(excluded.headers,'{}') NOT IN ('','{}') THEN excluded.headers ELSE web.headers END,
                     missing_headers=CASE WHEN COALESCE(excluded.missing_headers,'[]') NOT IN ('','[]') THEN excluded.missing_headers ELSE web.missing_headers END,
                     tls_grade=COALESCE(excluded.tls_grade, web.tls_grade),
                     tls=CASE WHEN excluded.tls IS NOT NULL THEN excluded.tls ELSE web.tls END,
                     cdn=CASE WHEN COALESCE(excluded.cdn,'')<>'' THEN excluded.cdn ELSE web.cdn END,
                     waf=CASE WHEN COALESCE(excluded.waf,'')<>'' THEN excluded.waf ELSE web.waf END,
                     source=CASE WHEN COALESCE(excluded.source,'')='' THEN web.source ELSE excluded.source END,
                     screenshot=CASE WHEN COALESCE(excluded.screenshot,'')<>'' THEN excluded.screenshot ELSE web.screenshot END,
                     last_seen=excluded.last_seen, last_scan_id=excluded.last_scan_id, miss_count=0""",
                  (ip, w["port"], w["scheme"], f"{w['scheme']}://{ip}:{w['port']}", w.get("status"), w.get("title", ""), w.get("server", ""),
                   json.dumps(w.get("tech") or []), json.dumps(w.get("headers") or {}), json.dumps(w.get("missing_headers") or []),
                   w.get("tls_grade"), json.dumps(w.get("tls")) if w.get("tls") else None, w.get("cdn", ""), w.get("waf", ""),
                   w.get("screenshot", ""), wsrc or "httpx", t, t, scan_id))
    # findings not seen this scan: one more miss, 'fixed' at the threshold (final apply only — a partial phase apply
    # must not close findings — and only when this scan actually ran the engines that reported them).
    # User triage is respected: an 'accepted' (risk-accepted) finding is never auto-closed.
    if not partial and close_vulns:
        need = _miss_threshold(settings)
        stale = c.execute("SELECT id, port, vuln_id, name, severity, source, COALESCE(miss_count,0) mc FROM vulns WHERE ip=? AND status IN ('open','in-progress') "
                          "AND COALESCE(last_scan_id,-1)<>?", (ip, scan_id)).fetchall()
        for row in stale:
            if _norm_vuln_id(row["vuln_id"]) != row["vuln_id"]:
                # stored under an alias (merge_duplicate_findings folds it into its canonical row at start-up):
                # this scan reported the weakness under its canonical id, so its silence here is a rename, not a fix
                continue
            if ran_engines is not None and not _vuln_engines_ran(row["source"], ran_engines, failed):
                # Silence from an engine that never ran (this scan did not reach Nessus) or failed proves nothing.
                continue
            if row["port"] in nuclei_skipped and "nuclei" in evidence.tokens(row["source"] or ""):
                # nuclei ran on this host but gave up on this exact target — its silence is not a fix
                continue
            mc = row["mc"] + 1
            if mc >= need:
                c.execute("UPDATE vulns SET status='fixed', miss_count=? WHERE id=?", (mc, row["id"]))
                if not first_baseline:   # the delta in the other direction: the engine that found it no longer does
                    _change(scan_id, ip, row["port"], "vuln_fixed", "info",
                            f"{row['vuln_id']} no longer detected ({mc} consecutive scans): {row['name'] or row['vuln_id']}")
            else:
                c.execute("UPDATE vulns SET miss_count=? WHERE id=?", (mc, row["id"]))
    # A web fingerprint ages like a finding: the table is upsert-only, so a site that stopped answering HTTP kept its
    # row — and with it the exposed-web count, the Web view and every "runs nginx" aggregate — indefinitely. Only a
    # scan whose httpx pass answered for this host may prove the page is gone (a skipped deep pass records httpx as
    # having failed), and only for a port this scan actually measured open; a port that vanished is closed by the
    # port rule above, which drops the fingerprint with it.
    if not partial and close_ports and ran_engines is not None and _vuln_engines_ran("httpx", ran_engines, failed):
        age = _miss_threshold(settings)
        for row in c.execute("SELECT port, COALESCE(miss_count,0) mc FROM web WHERE ip=? AND COALESCE(last_scan_id,-1)<>?",
                             (ip, scan_id)).fetchall():
            if (row["port"], "tcp") not in seen:
                continue
            mc = row["mc"] + 1
            if mc >= age:
                c.execute("DELETE FROM web WHERE ip=? AND port=?", (ip, row["port"]))
            else:
                c.execute("UPDATE web SET miss_count=? WHERE ip=? AND port=?", (mc, ip, row["port"]))
    # confidence (confirmed / likely / possible) of every finding on the host, from its engines and the banner of the
    # port it sits on — a version-only CVE on a distro build reads as possible (confidence.assess)
    confidence.refresh([ip], commit=False)
    # host risk: the most exposed open service and the open findings (severity, KEV, EPSS, how many), findings.host_risk
    risk = findings.host_risk(
        [r["risk"] for r in db.rows("SELECT risk FROM ports WHERE ip=? AND state='open'", (ip,))] + [risk],
        db.rows("SELECT severity, cvss, kev, epss, source, confidence FROM vulns WHERE ip=? AND status IN ('open','in-progress')", (ip,)))
    num = ipaddress_num(ip)
    was_host = db.one("SELECT up, first_seen FROM hosts WHERE ip=?", (ip,))
    # An OS is only ever learned, never un-learned: a scan that got no fingerprint keeps the previous one instead of
    # blanking it. `os_source` says how we know — nmap's own fingerprint, or a name that appeared in a service banner.
    osv, os_src = rec.get("os_guess") or "", (rec.get("os_source") or "nmap" if rec.get("os_guess") else "")
    if not osv:
        osv = osmap.from_banners(rec)
        os_src = "banner" if osv else ""
    prev_h = db.one("SELECT os_guess, os_source FROM hosts WHERE ip=?", (ip,)) or {}
    osv, os_src = db.better_os(prev_h.get("os_guess"), prev_h.get("os_source"), osv, os_src)
    # A host is alive only on active evidence. A third-party database still listing an address (InternetDB keeps
    # records for weeks) must not revive a host our own scans found offline, nor reset its miss counter.
    alive = (any(evidence.classify(w.get("source")) != "passive" for w in (rec.get("web") or []))
             or any(evidence.classify(p.get("source")) != "passive" for p in rec["ports"]))
    # open_ports counts confirmed-open ports from the store (len(seen) also counted unverified sightings)
    n_open = db.one("SELECT COUNT(*) n FROM ports WHERE ip=? AND state='open'", (ip,))["n"]
    # A host first heard of from a third-party database alone (InternetDB listing ports on an address none of our
    # engines got an answer from) is stored as known but not live: up=1 counted it among the live hosts and, after
    # port_close_misses silent scans, raised "Host … was reachable before but did not answer" for an address that never
    # answered at all.
    c.execute("""INSERT INTO hosts(ip, ip_num, target_id, hostname, os_guess, os_source, up, first_seen, last_seen, last_scan_id, open_ports, risk)
                 VALUES (?,?,?,?,?,?,?,?,?,?,?,?)
                 ON CONFLICT(ip) DO UPDATE SET
                 hostname=CASE WHEN COALESCE(excluded.hostname,'')<>'' THEN excluded.hostname ELSE hosts.hostname END,
                 target_id=COALESCE(hosts.target_id, excluded.target_id),
                 os_guess=CASE WHEN COALESCE(excluded.os_guess,'')<>'' THEN excluded.os_guess ELSE hosts.os_guess END,
                 os_source=CASE WHEN COALESCE(excluded.os_source,'')<>'' THEN excluded.os_source ELSE hosts.os_source END,
                 up=CASE WHEN ?=1 THEN 1 ELSE hosts.up END,
                 miss_count=CASE WHEN ?=1 THEN 0 ELSE hosts.miss_count END, last_seen=excluded.last_seen,
                 last_scan_id=excluded.last_scan_id, open_ports=excluded.open_ports, risk=excluded.risk""",
              (ip, num, target_id, rec.get("hostname", ""), osv, os_src, 1 if alive else 0, t, t, scan_id, n_open, risk,
               1 if alive else 0, 1 if alive else 0))
    # per-finding priority needs the host row (its seed's criticality and surface), so it is computed after the upsert
    priority.refresh([ip], commit=False, s=settings)
    if not partial:
        _pre_scan_done(scan_id, ip)
    if not first_baseline and not partial:
        if alive and (not was_host or (not was_host["up"] and not db.one(
                "SELECT 1 FROM changes WHERE ip=? AND kind IN ('new_host','host_down') LIMIT 1", (ip,)))):
            # new to us, or known so far only from a third-party listing (stored not live) and answering for the first time
            _change(scan_id, ip, None, "new_host", "info", f"New host {ip} discovered" + (f" ({rec.get('hostname')})" if rec.get("hostname") else ""))
        elif was_host and not was_host["up"] and alive:
            # previously seen but unreachable in the last scans — reachable again is a change, not an alert
            _change(scan_id, ip, None, "host_back_up", "low", f"Host {ip} was unreachable in previous scans and is reachable again")
        # Alerts are raised only now, from the final apply, so a scan that fails or is cancelled midway cannot
        # deliver a "new port / new finding" alert for a provisional partial result.
        _raise_scan_alerts(scan_id, ip, settings, failed)
    return len(seen), new_ports, new_vulns


def ipaddress_num(ip):
    return db.ip_to_num(ip)


def _fresh(ts, s):
    """True while a sweep timestamp is within the full-sweep interval (full_sweep_days, default 30)."""
    if not ts:
        return False
    try:
        when = datetime.strptime(ts, db.ISO).replace(tzinfo=timezone.utc)
    except (ValueError, TypeError):
        return False
    return (db.now() - when).days < int(s.get("full_sweep_days") or 30)


def _host_full_swept(ip, s):
    """True when this host was covered by a full 1-65535 sweep within the full-sweep interval."""
    row = db.one("SELECT full_sweep_at FROM hosts WHERE ip=?", (ip,)) or {}
    return _fresh(row.get("full_sweep_at"), s)


# The slow, per-service engines. They are what a repeat scan skips when nothing about the host changed
# (deep_recheck_hours), and their silence must never close a finding — so a skipped host gets this whole set
# recorded as "did not answer this scan".
_DEEP_ENGINES = _ENRICH_ENGINES | {"nuclei", "katana", "hakrawler", "bbot_active"}


def deep_fingerprint(ports):
    """Hash of the TCP services the slow engines would probe — port, proto and the banner fields. A service or
    version string that changes produces a different fingerprint, so the host is deep-scanned again."""
    parts = sorted(f"{p.get('port')}/{p.get('proto') or 'tcp'}/{p.get('service') or ''}/"
                   f"{p.get('product') or ''}/{p.get('version') or ''}"
                   for p in ports or [] if (p.get("proto") or "tcp") == "tcp")
    return hashlib.sha1("|".join(parts).encode()).hexdigest()[:16] if parts else ""


def _slow_pass_due(ip, fp, s):
    """(run the slow engines?, why-not). A host is skipped only when its service fingerprint is identical to the
    one the last deep pass was run against AND that pass is younger than deep_recheck_hours.

    Named apart from the `_deep_due()` closure inside `_worker`, which answers a different question (was a
    Nessus/OpenVAS deep scan requested for this job) — sharing the name made the module function unreachable."""
    hours = int(s.get("deep_recheck_hours") or 0)
    if hours <= 0 or not fp:
        return True, ""
    row = db.one("SELECT deep_fp, deep_at FROM hosts WHERE ip=?", (ip,)) or {}
    if (row.get("deep_fp") or "") != fp:
        return True, ""
    try:
        when = datetime.strptime(row["deep_at"], db.ISO).replace(tzinfo=timezone.utc)
    except (KeyError, ValueError, TypeError):
        return True, ""
    if db.now() - when < timedelta(hours=hours):
        return False, f"{int((db.now() - when).total_seconds() // 3600)}h old, services unchanged"
    return True, ""


DEEP_RECHECK_DAYS = 14   # what the `deep_scan_biweekly` toggle means, in days


def deep_engine_set(s):
    """The deep engines Settings selects — `nessus`, `openvas`, both, or none when it says off. The raw setting used
    to be split literally, so "off" arrived as an engine nobody recognised and the skip note read
    `Deep scan:  — skipped`."""
    val = str(s.get("deep_scan_engine") or "openvas").strip().lower()
    return {e.strip() for e in val.replace(" ", ",").split(",") if e.strip() and e.strip() not in ("off", "none", "")}


DEEP_ENGINES = {"openvas": "OpenVAS", "nessus": "Nessus"}


def deep_engine_blockers(engines, s):
    """{engine key: why it cannot run} for the engines Settings asks for. A runnable engine is absent, and so is an
    engine that was not asked for. This is the only place that knows what an engine needs, so the scan's skip note and
    the API's "you cannot ask for Nessus yet" refusal cannot drift apart from the run check.

    An engine that cannot reach or authenticate to its server is not a runnable engine: the shipped defaults leave
    `openvas_enabled=1` pointing at a host with no Greenbone credentials, and Nessus needs a URL plus either a
    user/password session or an access/secret key pair."""
    out = {}
    for e in engines:
        if e not in DEEP_ENGINES:
            out[e] = "is not a known deep engine"
        elif e == "openvas":
            if s.get("openvas_enabled") != "1":
                out[e] = "is turned off"
            elif not (s.get("openvas_host") or "").strip():
                out[e] = "has no GVM host (Connectors → OpenVAS)"
            elif not (s.get("openvas_user") and s.get("openvas_pass")):
                out[e] = "has no Greenbone credentials (Connectors → OpenVAS)"
        else:
            if s.get("nessus_enabled") != "1":
                out[e] = "is turned off"
            elif not s.get("nessus_url"):
                out[e] = "has no URL"
            elif not ((s.get("nessus_user") and s.get("nessus_pass"))
                      or (s.get("nessus_access_key") and s.get("nessus_secret_key"))):
                out[e] = "has no credentials (user/password or access/secret key)"
    return out


def deep_engines_to_run(engines, s):
    """Which of the requested deep engines the settings actually allow running: [(key, label)]. The deep phase runs
    this list and the automatic-deep rule below checks it, so the two can never disagree about whether a deep scan is
    even possible. Without this the automatic pass would spend a doomed attempt (and a `… skipped` note) on every scan
    of every seed."""
    blocked = deep_engine_blockers(engines, s)
    return [(k, DEEP_ENGINES[k]) for k in ("openvas", "nessus") if k in engines and k not in blocked]


def _auto_deep_reason(tids, s, scan_id=None, now=None):
    """Why the deep pass should run without the operator asking: `first_scan_deep` (a seed's first scan) or
    `deep_scan_biweekly` (no deep pass recorded for this seed in DEEP_RECHECK_DAYS). Returns a phrase for the scan
    message, or None to leave the scan as it is.

    None whenever no deep engine can actually run — an automatic pass against an unconfigured Nessus would add a
    "Deep scan: … skipped" note to every scan and change nothing else."""
    if not deep_engines_to_run(deep_engine_set(s), s):
        return None
    first_on, biweekly_on = s.get("first_scan_deep") == "1", s.get("deep_scan_biweekly") == "1"
    if not (first_on or biweekly_on):
        return None
    for tid in tids:
        # a batch scan (target_id NULL, the seed in target_ids) or an all-seeds scan (targets.last_scan_id) counts:
        # a seed the scheduler only ever scanned in batches read as "first scan" every time, so each batch ran the
        # slow Nessus / OpenVAS pass again
        if first_on and not db.one(f"""SELECT 1 FROM scans s WHERE {db.SCAN_COVERS_SEED} AND s.status IN ('ok','error')
                                       AND (? IS NULL OR s.id<>?) LIMIT 1""", (tid, tid, scan_id, scan_id)) \
                and not db.one("""SELECT 1 FROM targets t JOIN scans s ON s.id=t.last_scan_id WHERE t.id=?
                                  AND s.status IN ('ok','error') AND (? IS NULL OR s.id<>?)""", (tid, scan_id, scan_id)):
            return "first scan of this seed"
        if biweekly_on:
            last = (db.one("SELECT last_deep_scan_at t FROM targets WHERE id=?", (tid,)) or {}).get("t")
            if not last or str(last) < db.iso((now or db.now()) - timedelta(days=DEEP_RECHECK_DAYS)):
                return f"no deep scan of this seed in {DEEP_RECHECK_DAYS} days"
    return None


# ------------------------------------------------------------------ scale helpers (batch / stream large work)
def _scope_bounds(scope_str):
    """(set of literal addresses, [(lo, hi)] integer ranges) a space-separated scope string covers. Names are
    skipped: they are never chunked or batched."""
    singles, ranges = set(), []
    for tok in str(scope_str or "").split():
        kind, data, _n = db.parse_scope(tok)
        if kind == "ip":
            singles.add(tok)
        elif kind == "cidr" and data.version == 4:
            ranges.append((int(data.network_address), int(data.broadcast_address)))
        elif kind == "range":
            ranges.append((int(data[0]), int(data[1])))
    return singles, ranges


def _within_fn(scope_str):
    """ip -> is it inside this scope string (literal addresses, IPv4 CIDRs and a-b ranges)."""
    singles, ranges = _scope_bounds(scope_str)

    def within(ip):
        if ip in singles:
            return True
        if not ranges:
            return False
        n = db.ip_to_num(ip)
        return n is not None and any(lo <= n <= hi for lo, hi in ranges)
    return within


def _expand_addrs(scope_str, cap):
    """The addresses of a space-separated scope string as a list, or None when it holds a name or more than `cap`
    addresses (too many to sweep in streamed groups)."""
    out = []
    for tok in str(scope_str or "").split():
        kind, data, size = db.parse_scope(tok)
        if kind not in ("ip", "cidr", "range") or len(out) + int(size or 0) > cap:
            return None
        if kind == "ip":
            out.append(tok)
        elif kind == "cidr":
            if data.version != 4:
                return None
            out.extend(str(a) for a in data)
        else:
            out.extend(str(_ipa.ip_address(i)) for i in range(int(data[0]), int(data[1]) + 1))
    return list(dict.fromkeys(out))


def _chunk_scope(value, n):
    """Split one large IPv4 CIDR / a-b range seed into consecutive blocks of about `n` addresses (a power of two for
    a CIDR), so the sweep can hand each block's live hosts to nmap while the next block is swept. Anything else, or
    a seed no larger than 2 x n, comes back whole."""
    toks = str(value or "").split()
    if n <= 0 or len(toks) != 1:
        return [value]
    kind, data, size = db.parse_scope(toks[0])
    if kind not in ("cidr", "range") or size <= 2 * n:
        return [value]
    if kind == "cidr":
        if data.version != 4:
            return [value]
        prefix = 32 - max(1, int(math.log2(n)))
        if prefix <= data.prefixlen:
            return [value]
        return [str(x) for x in data.subnets(new_prefix=prefix)]
    lo, hi = int(data[0]), int(data[1])
    out = []
    while lo <= hi:
        top = min(hi, lo + n - 1)
        out.append(f"{_ipa.ip_address(lo)}-{_ipa.ip_address(top)}")
        lo = top + 1
    return out


def _batch_members(members, cap):
    """Group small seeds [(tid, t, ips)] into batches of at most `cap` addresses, in seed order. A seed larger than
    the cap is a batch of its own."""
    out, cur, n = [], [], 0
    for m in members:
        k = len(m[2])
        if cur and n + k > cap:
            out.append(cur)
            cur, n = [], 0
        cur.append(m)
        n += k
    if cur:
        out.append(cur)
    return out


# CROSS JOIN fixes the join order: hosts by seed (ix_hosts_tgt), then each host's ports. With a plain JOIN the planner
# (no ANALYZE statistics) walks every open port of the database through ix_ports_risk first.
_KNOWN_TCP_SQL = """SELECT h.target_id, p.ip, p.port FROM hosts h CROSS JOIN ports p ON p.ip=h.ip
                    WHERE h.target_id IN ({ph}) AND p.proto='tcp' AND p.state IN ('open','unverified')"""


def _known_tcp_many(targets, excl=None, skip=()):
    """{target id: {ip: {tcp ports already open / unverified}}} for these seed rows, in a few indexed queries.

    One query per seed used to join every open port of the whole database (the planner walked the ports-by-state
    index: ~30 ms per seed on 20,000 ports, ~1 s on 500,000) and matched host names with a LIKE on every host — two
    calls per seed per scan, 4,000 for 2,000 seeds. Addresses are now looked up by the seed's own hosts
    (hosts.target_id); only a domain seed also matches hosts by name, as before."""
    out = {t["id"]: {} for t in targets}
    tids = list(out)
    conn = db.get_conn()
    for i in range(0, len(tids), 500):
        ch = tids[i:i + 500]
        for tid, ip, port in conn.execute(_KNOWN_TCP_SQL.format(ph=",".join("?" * len(ch))), ch):
            out[tid].setdefault(ip, set()).add(port)
    for t in targets:
        if db.parse_scope(t["value"])[0] != "host":
            continue
        # a host belongs to one seed (the IP seed usually wins), so a domain seed that resolves to the same address
        # matches it by name as well
        for r in db.rows("""SELECT p.ip, p.port FROM hosts h JOIN ports p ON p.ip=h.ip
                            WHERE (LOWER(h.hostname)=LOWER(?) OR LOWER(h.hostname) LIKE '%.'||LOWER(?))
                              AND p.proto='tcp' AND p.state IN ('open','unverified')""", (t["value"], t["value"])):
            out[t["id"]].setdefault(r["ip"], set()).add(r["port"])
    if (excl is not None and excl) or skip:
        for tid in out:
            out[tid] = {ip: ps for ip, ps in out[tid].items()
                        if not (excl is not None and excl.excluded(ip)) and ip not in skip}
    return out


def _known_hosts_many(targets):
    """Addresses each seed already knows to be up, or that a passive source claims a port on (the full sweep's
    stage 2 sweeps them even when they answered no top port). {target id: set(ip)}."""
    out = {t["id"]: set() for t in targets}
    tids = list(out)
    for i in range(0, len(tids), 500):
        ch = tids[i:i + 500]
        for r in db.rows(f"""SELECT DISTINCT h.target_id tid, h.ip FROM hosts h LEFT JOIN ports p ON p.ip=h.ip
                             WHERE h.target_id IN ({','.join('?' * len(ch))}) AND (h.up=1 OR p.state='claimed')""", ch):
            out[r["tid"]].add(r["ip"])
    for t in targets:
        if db.parse_scope(t["value"])[0] != "host":
            continue
        for r in db.rows("""SELECT DISTINCT h.ip FROM hosts h LEFT JOIN ports p ON p.ip=h.ip
                            WHERE LOWER(COALESCE(h.hostname,''))=LOWER(?) AND (h.up=1 OR p.state='claimed')""",
                         (t["value"],)):
            out[t["id"]].add(r["ip"])
    return out


def _resume_since(tids, s, now=None):
    """The latest INTERRUPTED scan of these seeds (its id) when it is the seeds' latest attempt and started within
    resume_window_hours, else None: the scan that follows may skip the slow engines on hosts that one finished."""
    try:
        hours = float(s.get("resume_window_hours") or 0)
    except (TypeError, ValueError):
        hours = 0
    if hours <= 0 or not tids:
        return None
    now = now or db.now()
    ph = ",".join("?" * len(tids))
    row = db.one(f"""SELECT MAX(sc.id) sid FROM targets t JOIN scans sc ON sc.id=t.last_attempt_scan_id
                     WHERE t.id IN ({ph}) AND sc.interrupted_at IS NOT NULL AND sc.started_at>=?""",
                 list(tids) + [db.iso(now - timedelta(hours=hours))])
    return (row or {}).get("sid") or None


def _resume_done(ip, fp, interrupted_sid):
    """True when this host's slow engines completed in the interrupted scan `interrupted_sid` on the same service
    fingerprint (hosts.pass_scan_id / pass_fp, stamped as each host's deep pass ends): the resuming scan need not run
    them again."""
    if not interrupted_sid or not fp:
        return False
    row = db.one("SELECT pass_scan_id, pass_fp FROM hosts WHERE ip=?", (ip,)) or {}
    return row.get("pass_scan_id") == interrupted_sid and (row.get("pass_fp") or "") == fp


class _PhaseJob(dict):
    """A scan's status dict that also keeps a timeline of its phases (start/end per phase), so the UI and the
    status API show where the time went. Every STATUS.update(phase=...) goes through here."""
    def update(self, *a, **kw):
        ph = kw.get("phase")
        if ph and ph != self.get("phase"):
            now = time.time()
            log = self.setdefault("phase_log", [])
            if log and log[-1].get("end") is None:
                log[-1]["end"] = now
            log.append({"phase": ph, "start": now, "end": None})
            if len(log) > 400:
                del log[:100]
        super().update(*a, **kw)


# ------------------------------------------------------------------ scope guard: what active engines may touch


class Exclusions:
    """Addresses no active engine may send packets to, whatever the seed says:
      * the `scan_exclusions` setting (IPs, CIDRs, a-b ranges — e.g. a partner's block inside your announced range),
      * hosts an analyst attributed as `out-of-scope` or `third-party` in discovery-attribution review.
    Passive lookups (internet databases) are unaffected — they never touch the host."""

    def __init__(self, settings=None, attributed=None):
        self.nets, self.ranges, self.raw = [], [], []
        for tok in re.split(r"[\s,;]+", str((settings or {}).get("scan_exclusions") or "")):
            tok = tok.strip()
            if not tok:
                continue
            kind, data, _n = db.parse_scope(tok)
            if kind == "cidr":
                self.nets.append(data)
                self.raw.append(str(data))
            elif kind == "range":
                self.ranges.append((int(data[0]), int(data[1])))
                self.raw.append(tok)
            elif kind == "ip":
                self.nets.append(_ipa.ip_network(tok))
                self.raw.append(tok)
        if attributed is None:
            try:
                attributed = [r["ip"] for r in db.rows(
                    "SELECT ip FROM hosts WHERE attribution IN ('out-of-scope','third-party')")]
            except Exception:  # noqa: BLE001 - an old DB without the column simply has no attributions
                attributed = []
        self.hosts = {str(x) for x in attributed if x}

    def __bool__(self):
        return bool(self.nets or self.ranges or self.hosts)

    def excluded(self, ip):
        ip = str(ip or "").strip()
        if ip in self.hosts:
            return True
        try:
            a = _ipa.ip_address(ip)
        except ValueError:
            return False
        if any(a.version == n.version and a in n for n in self.nets):
            return True
        n = int(a)
        return a.version == 4 and any(lo <= n <= hi for lo, hi in self.ranges)

    def filter(self, ips):
        return [ip for ip in ips if not self.excluded(ip)]

    def tool_list(self, ranges=True):
        """Comma list for masscan --exclude (ranges=True: a-b ranges allowed) / naabu -eh / nmap --exclude.
        A tool that cannot take `a-b` gets the equivalent CIDRs instead — dropping the token let packets reach an
        excluded range whenever the exclusion was written as a range."""
        toks = []
        for t in self.raw:
            if ranges or "-" not in t:
                toks.append(t)
                continue
            kind, data, _n = db.parse_scope(t)
            if kind == "range":
                toks.extend(str(n) for n in _ipa.summarize_address_range(*data))
        toks += sorted(self.hosts)
        return ",".join(dict.fromkeys(toks))


_RESOLVE_CACHE = {}


def _name_resolves_to(name, ip):
    """True when DNS name `name` resolves to `ip`. A host name from rDNS or a passive database is only used to reach
    a service (SNI / virtual host) when it actually points at the scanned address — otherwise fetching by name could
    land on a different, out-of-scope machine (a CDN edge, a re-assigned record)."""
    name = str(name or "").strip().rstrip(".").lower()
    if not name or name == ip or db.parse_scope(name)[0] != "host":
        return False
    key = (name, ip)
    hit = _RESOLVE_CACHE.get(key)
    if hit is not None and time.time() - hit[1] < 600:
        return hit[0]
    try:
        addrs = {ai[4][0] for ai in socket.getaddrinfo(name, None)}
    except (OSError, UnicodeError):
        addrs = set()
    ok = ip in addrs
    if len(_RESOLVE_CACHE) > 5000:
        _RESOLVE_CACHE.clear()
    _RESOLVE_CACHE[key] = (ok, time.time())
    return ok


def cdn_classify(ips, s, timeout=60):
    """{ip: provider} for the IPs on a CDN / WAF / shared cloud edge. Those addresses front many tenants: a
    65,535-port sweep of them measures the provider, not you, and is exactly the traffic a provider's abuse desk
    complains about — so they get the top-port sweep only and are recorded as CDN-fronted.

    The check is local (easm/cdnranges.py): each provider's own published IP range list (Cloudflare, Fastly,
    CloudFront, Google, Akamai), shipped with the code and refreshed at most weekly in the background. It replaced
    ProjectDiscovery cdncheck (egress.py), so no packet and no tool run is involved. `timeout` is kept for callers."""
    ips = [ip for ip in dict.fromkeys(ips) if db.ip_to_num(ip) is not None]
    if not ips or s.get("cdncheck_enabled", "1") != "1" or s.get("cdn_skip_full_sweep", "1") != "1":
        return {}
    from . import cdnranges
    try:
        cdnranges.maybe_refresh(s)   # background, at most once a week, never when EASM_OFFLINE=1
    except Exception:  # noqa: BLE001 - the list in hand still classifies
        pass
    try:
        return cdnranges.classify(ips)
    except Exception:  # noqa: BLE001 - a broken list must not stop the sweep: nothing is CDN then
        return {}


_ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")


def parse_cdncheck(text):
    out = {}
    text = _ANSI_RE.sub("", text or "")   # cdncheck colours its output even with -silent (measured)
    for line in text.splitlines():
        m = re.match(r"^\s*(\S+)\s+\[(cdn|waf|cloud)\]\s*\[([^\]]+)\]", line)
        if m and m.group(2) in ("cdn", "waf"):
            out[m.group(1)] = m.group(3).strip()
    return out


def run_scan(target_id=None, profile=None, trigger="manual", mode="full", asset_ips=None, deep=False, policy=None,
             target_ids=None, scan_profile=None, profile_source=None, seed_profiles=True):
    """Start a scan in its own background thread. Several scans can run at once (up to `max_concurrent_scans`).
    mode: full (passive → fast ports → active), fast (passive → fast ports), passive (internet databases only).
    `policy` (an easm/policy.py name: "ondemand" for a scan started by hand or a new seed, "weekly" for the
    recurring one) narrows a full scan to that policy's steps; None leaves every step Settings switches on.
    Returns the job_id, or None when the concurrency cap is reached (the caller shows 'queue is full').
    On a remote-only console the scan is queued on a scanner instead and the negative remote job id is returned.
    `target_ids` (with target_id None) is a batch: one scan of exactly these seeds — the scheduler packs small due
    seeds this way, so 2,000 one-address seeds are a handful of scans, not 2,000.
    `scan_profile` (a policy.PROFILES key: fast / basic / medium / standard / complete) runs that profile's steps
    instead of the stored policy's, for this run only (Scan now / Run now / re-run with a chosen profile); it is
    recorded on the scan row (scans.scan_profile). It applies to a full scan, like `policy`.
    Without a chosen `scan_profile`, a full scan of a seed that names its own profile (targets.scan_profile) runs
    that profile; seeds of a batch or of "all seeds" that name different profiles are scanned as one job per
    profile. `seed_profiles=False` ignores the seeds' own profiles (Scan now with profile "policy": the cadence
    policy as saved). `profile_source` (run | seed | cadence) is recorded on the scan row (scans.profile_source);
    left out it is "run" for a chosen `scan_profile`, else "seed" when a seed's own profile applies, else "cadence"."""
    target_ids = sorted({int(x) for x in (target_ids or [])}) if not target_id else []
    if len(target_ids) == 1:
        target_id, target_ids = target_ids[0], []
    if scan_profile and not profile_source:
        profile_source = "run"
    pass_on = {"profile_source": profile_source, "seed_profiles": seed_profiles}
    if mode == "full" and not scan_profile and seed_profiles and trigger != "remote" and (target_id or target_ids):
        groups = _policy_mod().profiles_of_seeds(target_ids or [int(target_id)])
        if len(groups) > 1:   # a batch whose seeds name different profiles: one job per profile
            started = [run_scan(None, profile, trigger, mode, None, deep, policy, target_ids=ids, scan_profile=key or None,
                                profile_source="seed" if key else profile_source, seed_profiles=False)
                       for key, ids in groups.items()]
            return next((j for j in started if j is not None), None)
        scan_profile = next(iter(groups), "") or None
        if scan_profile:
            profile_source = pass_on["profile_source"] = "seed"
    if target_ids and trigger != "remote" and (remote_only() or any(_bound_node(t) for t in target_ids)):
        # a batch is a local optimisation; a remote-only console (or a pinned seed) scans seed by seed remotely
        started = [run_scan(t, profile, trigger, mode, None, deep, policy, scan_profile=scan_profile, **pass_on)
                   for t in target_ids]
        return next((j for j in started if j is not None), None)
    if trigger != "remote" and not target_ids:
        tid_ = int(target_id) if target_id else None
        if remote_only() or (tid_ and _bound_node(tid_)):
            return _run_remote(tid_, trigger, mode, asset_ips, deep, policy, scan_profile, **pass_on)
        if tid_ is None and db.one("SELECT 1 FROM targets WHERE enabled=1 AND scanner_id IS NOT NULL"):
            # "scan all seeds" with some seeds pinned to scanners: one scan per seed, each where it belongs
            started = [run_scan(t["id"], profile, trigger, mode, None, deep, policy, scan_profile=scan_profile, **pass_on)
                       for t in db.rows("SELECT id FROM targets WHERE enabled=1 ORDER BY id")]
            return next((j for j in started if j is not None), None)
        if tid_ is None and mode == "full" and not scan_profile and seed_profiles and \
                db.one("SELECT 1 FROM targets WHERE enabled=1 AND COALESCE(scan_profile,'')<>''"):
            # "scan all seeds" with some seeds on their own profile: one job per profile
            groups = _policy_mod().profiles_of_seeds([t["id"] for t in db.rows("SELECT id FROM targets WHERE enabled=1 ORDER BY id")])
            if len(groups) > 1 or "" not in groups:
                started = [run_scan(None, profile, trigger, mode, None, deep, policy, target_ids=ids,
                                    scan_profile=key or None, profile_source="seed" if key else profile_source,
                                    seed_profiles=False) for key, ids in groups.items()]
                return next((j for j in started if j is not None), None)
    cap = int(db.get_settings().get("max_concurrent_scans") or 3)
    target_id = int(target_id) if target_id else None
    scope = db.one("SELECT label FROM targets WHERE id=?", (target_id,)) if target_id else None
    # The capacity check, the per-seed conflict check and the registration happen under ONE lock acquisition.
    # They used to be three separate steps, so two requests (or the scheduler racing a click) could both pass the
    # checks and launch the same seed twice or exceed max_concurrent_scans.
    with _JOBS_LOCK:
        running = [j for j in JOBS.values() if j.get("running")]
        if len(running) >= cap or _conflict(running, target_id, target_ids):
            return None
        label = (scope or {}).get("label") if scope else (f"batch of {len(target_ids)} seeds" if target_ids
                                                          else "all enabled seeds")
        job = _new_job(label, mode, target_id)
        if target_ids:
            job["scope_target_ids"] = list(target_ids)
        job["asset_ips"] = list(asset_ips or [])
        job["policy"] = policy if (policy and mode == "full") else None
        job["scan_profile"] = scan_profile if (scan_profile and mode == "full") else None
        # why these steps: run / seed / cadence (None for a passive / fast run, or a full run without a policy)
        job["profile_source"] = ((profile_source if profile_source in ("run", "seed", "cadence") else None)
                                 or ("run" if job["scan_profile"] else ("cadence" if job["policy"] else None))
                                 if mode == "full" else None)
    th = threading.Thread(target=_worker_guarded, args=(job, target_id, profile, trigger, mode, list(asset_ips or []), bool(deep), job["policy"]), daemon=True, name=f"easm-scan-{job['job_id']}")
    try:
        th.start()
    except RuntimeError:
        job.update(running=False, phase="done", message="Could not start the scan thread")
        return None
    return job["job_id"]


def _worker_guarded(job, *args):
    """_worker's own try/finally starts only after the scan row is created; anything that fails before that
    (a locked DB on the INSERT, a bad settings value) used to leave the job 'running' forever — blocking that seed
    and a concurrency slot until restart."""
    try:
        _worker(job, *args)
    except Exception as e:  # noqa: BLE001
        msg = f"Scan failed to start: {str(e)[:200]}"
        job.update(message=msg)
        # The scan row is inserted before _worker's own try starts. Without this update a setup failure left the row
        # 'running' forever, blocking the seed and a concurrency slot until restart.
        sid = job.get("scan_id")
        if sid:
            try:
                db.get_conn().execute("UPDATE scans SET status='error', finished_at=?, message=? WHERE id=? AND status='running'",
                                      (db.iso(), msg, sid))
                db.get_conn().commit()
            except Exception:  # noqa: BLE001 - never mask the original failure
                pass
    finally:
        if job.get("running"):
            job.update(running=False, phase="done")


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
                if rec.get("intel"):
                    db.save_intel(conn, row["ip"], rec["intel"])
                baseline = not db.one("SELECT 1 FROM ports p JOIN hosts h ON h.ip=p.ip WHERE h.target_id=? LIMIT 1",
                                      (row["target_id"],))   # first-scan baseline is per seed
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


def _worker(job, *args, **kwargs):
    """Run one scan with the thread's job context set to it — every command run below (in any pool) is filed under
    this job — and restore whatever context the thread had before, so nothing leaks into later work on the thread."""
    prev = (jobctx.current(), jobctx.current_cancel())
    jobctx.set_job(job)
    jobctx.set_cancel(job.get("cancel_event"))
    try:
        return _worker_body(job, *args, **kwargs)
    finally:
        jobctx.set_job(prev[0])
        jobctx.set_cancel(prev[1])
        if job.get("scan_id") and WARM_PROFILES_IN_BACKGROUND:
            threading.Thread(target=_warm_profiles, args=(job["scan_id"],), daemon=True, name="profile-warm").start()


# A remote scanner (easm/agent.py) turns this off and warms the profiles itself before it collects the result, so the
# RDAP / routing profile travels to the console with the scan instead of being fetched after the upload left.
WARM_PROFILES_IN_BACKGROUND = True


def _warm_profiles(scan_id, cap=200):
    """After a scan: save the passive intelligence profile (RDAP, routing, InternetDB) of the hosts it measured, so the
    asset page shows it at once instead of fetching it live. Hosts with a profile younger than a day are skipped."""
    try:
        s = db.get_settings()
        have = db.intel_for(r["ip"] for r in db.rows("SELECT ip FROM hosts WHERE last_scan_id=? AND up=1", (scan_id,)))
        c = db.get_conn()
        for r in db.rows("SELECT ip FROM hosts WHERE last_scan_id=? AND up=1 LIMIT ?", (scan_id, cap)):
            old = (have.get(r["ip"]) or {}).get("profile")
            if old and old.get("fetched_at", "") > db.iso(db.now() - timedelta(days=1)):
                continue
            prof = intel.passive_profile(r["ip"], s)
            if isinstance(prof, dict) and prof:
                db.save_intel(c, r["ip"], {"profile": prof})
                c.commit()
    except Exception:  # noqa: BLE001 - a warm-up must never surface as a scan problem
        pass


def _worker_body(job, target_id, profile, trigger, mode="full", asset_ips=None, deep=False, policy=None):
    """Pipeline worker: passive internet databases → fast port discovery → active scan (nmap -sV, nuclei,
    optional Nessus / OpenVAS deep scan). Results merge into one record per IP and land progressively; the final
    apply does the baseline diff (closed ports / fixed vulns) and raises changes + alerts.
    `job` is this scan's own status dict in JOBS; it is aliased to STATUS so the body updates only this job."""
    STATUS = job  # noqa: F841 - every STATUS.update below now writes to this job's own status
    asset_ips = sorted({str(ip).strip() for ip in (asset_ips or []) if str(ip).strip()})
    c = db.get_conn()
    c.execute("PRAGMA busy_timeout=20000")  # several scans may write at once; wait rather than fail on a locked DB
    s = db.get_settings()
    scan_profile = job.get("scan_profile") or None
    if policy or scan_profile:
        # the run's policy names the steps it may take: the toggles are narrowed here, so every rule below (which
        # engines ran and may close their findings, sweep stamps, deep fingerprints) follows the policy. A profile
        # chosen for this run (Scan now / re-run) replaces the stored policy's steps for this run only.
        from . import policy as _policy
        s = _policy.run_settings(s, policy or "ondemand", scan_profile)
    profile = "standard"   # one full scan every time — there is no profile choice
    # a batch scan (the scheduler packs small due seeds into one run, see scheduler_tick) carries its seeds here
    target_ids = sorted({int(x) for x in (job.get("scope_target_ids") or [])}) if not target_id else []
    if target_ids:
        targets = []
        for i in range(0, len(target_ids), 500):
            ch = target_ids[i:i + 500]
            targets += db.rows(f"SELECT * FROM targets WHERE id IN ({','.join('?' * len(ch))}) AND enabled=1 ORDER BY id", ch)
        scope_label = (f"{len(targets)} seeds · " + ", ".join(t["label"] or t["value"] for t in targets[:3])
                       + (f" +{len(targets) - 3} more" if len(targets) > 3 else "")) if targets else "batch"
    elif target_id:
        targets = db.rows("SELECT * FROM targets WHERE id=? AND enabled=1", (target_id,))
        scope_label = targets[0]["label"] if targets else f"target {target_id}"
        # a scoped (per-asset) scan touches only the chosen IPs — show those, not the seed's whole CIDR, so the
        # console does not read "Scanning · 10.0.0.0/27" when it is really scanning a single host in that range.
        if asset_ips:
            scope_label = ", ".join(asset_ips[:3]) + (f" +{len(asset_ips) - 3} more" if len(asset_ips) > 3 else "")
    else:
        targets = db.rows("SELECT * FROM targets WHERE enabled=1")
        scope_label = "all enabled targets"
    use_nmap = have("nmap") and s.get("nmap_enabled") == "1"
    sid = c.execute("INSERT INTO scans(target_id, scope, kind, profile, status, started_at, tool, trigger, asset_ips) VALUES (?,?,?,?, 'running', ?, ?, ?, ?)",
                    (target_id, scope_label, mode, profile, db.iso(), "nmap" if use_nmap else "passive-only", trigger, json.dumps(asset_ips or []))).lastrowid
    if policy or scan_profile:
        c.execute("UPDATE scans SET policy=?, scan_profile=?, profile_source=? WHERE id=?",
                  (policy or "ondemand", scan_profile, job.get("profile_source"), sid))
    tids_all = [t["id"] for t in targets]
    # read before this scan stamps itself as the seeds' latest attempt: did an interrupted scan just stop on them?
    resume_since = None if (asset_ips or mode != "full") else _resume_since(tids_all, s)
    if target_ids:
        c.execute("UPDATE scans SET target_ids=? WHERE id=?", (json.dumps(sorted(tids_all)), sid))
    for i in range(0, len(tids_all), 500):
        ch = tids_all[i:i + 500]
        c.execute(f"UPDATE targets SET last_attempt_at=?, last_attempt_scan_id=? WHERE id IN ({','.join('?' * len(ch))})",
                  [db.iso(), sid] + ch)
    c.commit()
    STATUS.update(scan_id=sid, target=scope_label, mode=mode)
    pending = STATUS.pop("_artifact_pending_ids", None) or []
    if pending:
        for aid in pending[:2000]:
            c.execute("UPDATE scan_artifacts SET scan_id=? WHERE id=? AND scan_id IS NULL", (sid, aid))
        c.commit()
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
    silent_web = {}    # ip -> {port: reason}: ports that accepted a connection but sent nothing (a proxy holding it)
    shot_errs = {}     # url -> why Chromium left no screenshot of it
    tool_notes = {}    # engine -> [what a web / TLS engine left as a scan note: "testssl stopped ... after 90 s", ...]
    if not use_nmap and any(p in phases for p in ("fast", "active")):
        notes.append("Nmap is unavailable or disabled; active service checks were skipped (no simulated findings created)")
    masscan_why = masscan_problem(s) if "fast" in phases and use_nmap else None
    if masscan_why:
        # masscan missing from the image (its package could not be downloaded at build time), or present but unable
        # to send packets: discovery then runs on nmap's own quick pass, which works but is slower on large ranges
        notes.append(masscan_why)
    nessus_failed = False
    degraded = []     # honest-status notes: engines that failed, so this scan is not a complete measurement
    excl = Exclusions(s)
    disc_errors = []  # fast-discovery lanes that failed even after a retry
    disc_notes = job.setdefault("disc_notes", [])   # why a discovery lane fell back to nmap (masscan without raw sockets ...)
    unreliable_ips = set()   # hosts whose nmap verification failed / timed out: their silence closes nothing
    failed_by_ip = {}        # ip -> engines that ran but failed for that host (passive source error, nuclei timeout, …)
    cdn_ips = {}             # ip -> CDN / shared-edge provider (cdncheck)
    unreliable_tids = set()  # seeds whose whole active pass failed
    nuclei_failed = []       # "ip timeout|error" for hosts whose nuclei run did not complete
    nuclei_skipped_by_ip = {}  # ip -> ports nuclei gave up on inside an otherwise finished run (per-port suppression)
    nuclei_partial = []      # "ip n" for hosts whose nuclei run finished but dropped n targets
    intercepted = {}         # proxy name -> {(ip, port)} whose TLS certificate was issued by the scanner's own proxy
    active_seen = set()      # hosts an ACTIVE engine got an answer from in this scan (drives host-down)
    net_ran = False
    deep_ran = set()  # deep engines that completed a pass this scan — only they may close their own findings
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
                # scope guard: a requested IP must lie inside THIS seed's range or be a known host attributed to
                # THIS seed. "Any known host" used to pass, so a scoped scan could reach an IP of another (or a
                # disabled / deleted) seed.
                ips = [ip for ip in sorted(allowed)
                       if (lo is not None and db.ip_to_num(ip) is not None and lo <= db.ip_to_num(ip) <= hi)
                       or db.one("SELECT 1 FROM hosts WHERE ip=? AND target_id=?", (ip, t["id"])) is not None]
                by_target[t["id"]] = (t, ips)
                small_ips.extend((t, ip) for ip in ips)
            elif (size or 0) <= cap:  # small enough to expand (passive + per-IP mapping)
                ips = []
                for ip in db.iter_scope(t["value"], cap=cap):
                    # a name can have several A records; gethostbyname returned only the first and the rest were
                    # dropped by the scope guard, so part of the seed was never scanned.
                    reals = [ip]
                    if db.ip_to_num(ip) is None:
                        try:
                            reals = sorted({ai[4][0] for ai in socket.getaddrinfo(ip, None, socket.AF_INET)})
                        except (OSError, UnicodeError):
                            reals = [ip]
                    for real in reals:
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
        # First-scan baseline is per seed: a seed with no stored ports yet captures its baseline silently. (It was
        # DB-wide, so adding a new seed to a populated install raised a "new port" alert for every one of its ports.)
        # One indexed query per 500 seeds (hosts by seed, then a port of the host): the per-seed join let the planner
        # walk every port of the database first, ~20 ms a seed on 20,000 ports — 40 s for a 2,000-seed batch.
        with_ports, tid_list = set(), list(by_target)
        for i in range(0, len(tid_list), 500):
            ch = tid_list[i:i + 500]
            with_ports.update(r[0] for r in c.execute(
                f"""SELECT DISTINCT h.target_id FROM hosts h WHERE h.target_id IN ({','.join('?' * len(ch))})
                    AND EXISTS (SELECT 1 FROM ports p WHERE p.ip=h.ip)""", ch))
        # hosts.target_id is the seed that found a host FIRST: a subnet seed added over addresses an earlier seed (a
        # single IP, a smaller range) had already measured owned none of them, so every scan of it was a silent
        # "first baseline" — no new port, no fixed finding, no host-down — however often it ran
        for tid in [x for x in tid_list if x not in with_ports]:
            if seed_range_has_ports(c, by_target[tid][0].get("value")):
                with_ports.add(tid)
        baseline_tids = {tid for tid in by_target if tid not in with_ports}
        first_baseline = bool(by_target) and baseline_tids == set(by_target)

        def fb(ip):
            return tgt_of(ip) in baseline_tids
        # Active phases run on every enabled seed and never on an excluded / out-of-scope address. (Seeds used to carry
        # an `authorized` flag as well; the operator never sets it anywhere in the console, so honouring it silently
        # reduced whole scans to passive data with no way to fix it from the UI.)
        active_by_target = {tid: (t, excl.filter(ips) if ips is not None else None) for tid, (t, ips) in by_target.items()}
        if excl and any(len(excl.filter(ips)) != len(ips) for _t, ips in by_target.values() if ips is not None):
            notes.append("excluded / out-of-scope addresses skipped by active engines")
        merged = {}  # ip -> record accumulated across every phase
        udp_probe_ips = set()  # hosts this scan sent a UDP probe at — the only ones a UDP port may be closed on
        _apply_lock = threading.Lock()  # targets scan in parallel (scan_target_workers); guards the shared `merged`

        def rec_for(ip):
            with _apply_lock:
                return merged.setdefault(ip, {"ports": [], "vulns": [], "web": [], "hostname": "", "os_guess": ""})

        refuted_by_ip = {}   # ip -> {(port, proto)} nmap's completed verification probed and did not find open

        def refuted_of(ip):
            with _apply_lock:
                return set(refuted_by_ip.get(ip, ()))

        def merge_into(ip, rec):
            """Thread-safe accumulate: several targets may be scanning at once."""
            with _apply_lock:
                _merge_rec(merged.setdefault(ip, {"ports": [], "vulns": [], "web": [], "hostname": "", "os_guess": ""}), rec)

        # ---- identity (ASN + owner: RDAP / routing) runs in the background from the moment a host is verified, so
        # the lookups overlap the port / web phases instead of queueing at the end of the scan. The end of the scan
        # waits for them at most identity_wait seconds; a lookup still running then writes its host when it answers.
        ident = {"pool": None, "futs": {}, "lock": threading.Lock()}
        ident_errs = []
        ident_on = s.get("policy_identity", "1") == "1"

        def _ident_job(ip):
            def _load(ip=ip):
                got = intel.identities([ip], workers=1).get(ip) or {}
                if got.get("errors"):
                    with _apply_lock:
                        ident_errs.append("; ".join(sorted(set(got["errors"].values())))[:200])
                    return None   # not cached: the next scan asks again
                return {ip: got}
            got = (cached_call("identity-2", ip, 86400, _load) or {}).get(ip)
            if got:
                ic = db.get_conn()
                ic.execute("""UPDATE hosts SET asn=?, asn_holder=?, netname=?, country=?, org=?, identity_at=?, whois=? WHERE ip=?""",
                           (got.get("asn", ""), got.get("asn_holder", ""), got.get("netname", ""), got.get("country", ""),
                            got.get("org", ""), db.iso(), json.dumps(got.get("whois") or {}), ip))
                ic.commit()
            return got

        def _ident_start(ips):
            """Queue the owner lookup of these hosts (public addresses only: a private / loopback / reserved
            address has no registry record to find)."""
            if not ident_on:
                return
            with ident["lock"]:
                for ip in ips:
                    if ip in ident["futs"] or not intel.is_public(ip):
                        continue
                    if ident["pool"] is None:
                        ident["pool"] = ThreadPoolExecutor(max_workers=max(1, int(s.get("identity_workers") or 8)),
                                                           thread_name_prefix=f"easm-ident-{sid}")
                    ident["futs"][ip] = ident["pool"].submit(_ident_job, ip)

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
            # The connection is autocommit, so each of the host's ~20 statements used to be its own write
            # transaction: that many trips through SQLite's single write lock per host, contended by the parallel
            # targets, the passive side thread and the web console. A partial apply raises no alerts (no network
            # I/O), so it runs as ONE short transaction — half the time, one lock hold. The final apply (which
            # dispatches alerts) stays statement-by-statement so no lock is ever held across a webhook call.
            conn = db.get_conn()
            own_tx = partial and not conn.in_transaction
            if own_tx:
                conn.execute("BEGIN IMMEDIATE")
            try:
                _apply_host(sid, ip, r, s, fb(ip), partial=partial, target_id=tid, refuted=refuted_of(ip))
            except BaseException:
                if own_tx and conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise
            if own_tx and conn.in_transaction:
                conn.execute("COMMIT")
            with _apply_lock:
                STATUS.update(found_ports=sum(len(x["ports"]) for x in merged.values()),
                              found_vulns=sum(len(x["vulns"]) for x in merged.values()))
            db.get_conn().commit()

        # ---------------- phase 1: passive — internet databases (no packets to the target) ----------------
        def _passive_pass(progress=True):
            """Internet-database lookups for the expanded addresses. Runs on the worker thread, or alongside the
            port sweep on a thread of its own (its own SQLite connection, merges under the lock)."""
            pc = db.get_conn()
            if progress:
                STATUS.update(total=len(small_ips), done=0, phase="passive · internet databases")
            errs, errs_why, n_done = {}, {}, 0
            for ip, prec in sources.passive_many([ip for _, ip in small_ips], s):
                _checkpoint(job)
                tid = tgt_of(ip)
                for srcname, _e in (prec.get("errors") or {}).items():
                    errs[srcname] = errs.get(srcname, 0) + 1
                    errs_why.setdefault(srcname, str(_e))
                    with _apply_lock:
                        failed_by_ip.setdefault(ip, set()).add(str(srcname).lower())
                    pc.execute("""INSERT INTO scan_engine_failures(scan_id,target_id,ip,engine,error,status,created_at,updated_at)
                                 VALUES (?,?,?,?,?,'failed',?,?) ON CONFLICT(scan_id,ip,engine) DO UPDATE SET error=excluded.error,status='failed',updated_at=excluded.updated_at""",
                               (sid, tid, ip, srcname, str(_e)[:300], db.iso(), db.iso()))
                if not (prec.get("errors") or {}):
                    # A later successful attempt clears an older outstanding failure for this provider/asset.
                    for srcname in (s.get("passive_sources") or "").split(","):
                        pc.execute("UPDATE scan_engine_failures SET status='resolved',error='',updated_at=? WHERE target_id=? AND ip=? AND engine=? AND status='failed'",
                                   (db.iso(), tid, ip, srcname.strip()))
                if prec.get("intel"):
                    db.save_intel(pc, ip, prec["intel"])
                if prec.get("ports") or prec.get("vulns") or prec.get("hostnames"):
                    merge_into(ip, prec)
                    with _apply_lock:
                        rec = merged[ip]
                        if prec.get("hostnames") and not rec.get("hostname"):
                            rec["hostname"] = prec["hostnames"][0]
                    apply_ip(ip, partial=True)
                n_done += 1
                if progress:
                    STATUS["done"] = n_done
            pc.commit()
            if errs:
                notes.append("passive sources that failed: " + "; ".join(
                    f"{k} ({_why(errs_why.get(k, ''))}, {v} address(es))" for k, v in errs.items()))

        # The internet-database lookups send nothing to the target and the port sweep needs nothing from them (it
        # reads the ports already stored; passive claims are never 'open'), so they run side by side and the
        # sweep no longer waits for them. Both are joined before the active phase, which verifies passive claims.
        # A domain seed's sub-domain / DNS recon joins them unless BBOT runs (BBOT feeds ports to the active phase).
        bbot_wanted = "passive" in phases and s.get("bbot_enabled", "0") == "1" and not asset_ips
        side = {"ex": None, "futs": []}
        overlap = "passive" in phases and use_nmap and "fast" in phases and bool(active_by_target)
        if overlap:
            STATUS.update(phase="passive · internet databases (alongside the port sweep)")
            side["ex"] = ThreadPoolExecutor(max_workers=2, thread_name_prefix=f"easm-side-{sid}")
            side["futs"].append(side["ex"].submit(_passive_pass, False))
        elif "passive" in phases:
            _passive_pass()

        def _join_side():
            """Wait for the side passes. Their errors (a cancel included) surface here exactly as they did when the
            passes ran inline — a passive pass that died must not be credited as having run."""
            if not side["futs"]:
                return
            if any(not f.done() for f in side["futs"]):
                STATUS.update(phase="passive · waiting for internet databases / recon")
            try:
                for f in side["futs"]:
                    f.result()
            finally:
                side["futs"] = []
                side["ex"].shutdown(wait=False, cancel_futures=True)

        # ---------------- recon: sub-domains of domain targets (intelligence only — never scanned automatically) ----------------
        passive_sources = {x.strip().lower() for x in (s.get("passive_sources") or "").split(",")}
        # subfinder (assetfinder beside it, or alone when subfinder is missing); amass is not used (egress.py)
        recon_on = (s.get("subfinder_enabled", "1") == "1"
                    and (sources.tool_exe("subfinder") or sources.tool_exe("assetfinder"))) or "crtsh" in passive_sources

        def _recon_pass(report):
            """Name/DNS/takeover recon of the domain seeds. `report(msg)` names the current phase for the timeline."""
            for tid, (t, _ips) in by_target.items():
                _checkpoint(job)
                if t.get("kind") != "host":
                    continue
                th_emails, recs = [], []
                found = enrich.subdomains(t["value"], s, report, th_emails, recs)
                _store_subdomains(tid, found, sid)
                n_id = _store_identities(tid, sid, th_emails)
                if found:
                    notes.append(f"{len(found)} sub-domains of {t['value']}")
                if n_id:
                    notes.append(f"{n_id} e-mail identities from OSINT")
                if s.get("dnsx_enabled", "1") == "1" and (sources.tool_exe("dnsx") or sources.tool_exe("dig")):
                    _store_dns(tid, recs)   # every name's records, from the one dnsx (or dig) pass in enrich.subdomains
                    if recs:
                        notes.append(f"{len(recs)} DNS records")
                    # subdomain-takeover check on the CNAMEs we just resolved (dangling → claimable service)
                    if s.get("takeover_enabled", "1") == "1":
                        report("subdomain-takeover check")
                        tk = takeover.detect(recs, do_http=(s.get("takeover_http", "1") == "1"), phase=report)
                        n_new = _store_takeovers(tid, sid, tk)
                        if tk:
                            notes.append(f"{len(tk)} takeover candidate(s)" + (f", {n_new} new" if n_new else ""))

        # ---------------- recon: BBOT (optional engine, off by default; passive unless bbot_active) ------
        bbot_ran = set()   # bbot_wanted is decided above, with the passive phase

        def _bbot_pass(report):
            nonlocal bbot_ran
            if not bbot_wanted:
                return
            from . import bbot_engine
            b_notes, bbot_ran, b_errors = bbot_engine.pipeline_step(
                by_target, s, excl, sid, tgt_of, merge_into, apply_ip, _store_subdomains, store_dns=_store_dns,
                phase=report, runner=_run_cancellable,
                cancel_event=STATUS.get("cancel_event"), checkpoint=lambda: _checkpoint(job))
            notes[:0] = b_notes   # lead the notes: the scan message keeps only the first few
            degraded.extend(b_errors)

        def _quiet(_m):
            return None

        if overlap and recon_on and not bbot_wanted:
            # sub-domain / DNS / takeover recon writes only its own tables: it runs beside the port sweep too
            side["futs"].append(side["ex"].submit(_recon_pass, _quiet))
        elif "passive" in phases and (recon_on or bbot_wanted):
            if recon_on and bbot_wanted:
                # The two name-harvesting passes are independent and both are dominated by external-API latency: run
                # one after the other and a passive scan of a domain pays subfinder + crt.sh (84 s measured) plus
                # BBOT's own minutes in series. Together the phase costs the slower of the two.
                STATUS.update(phase="passive recon · sub-domains + BBOT (in parallel)")
                ex = ThreadPoolExecutor(max_workers=2)
                futs = [ex.submit(_recon_pass, _quiet), ex.submit(_bbot_pass, _quiet)]
                try:
                    for f in futs:
                        try:
                            f.result()
                        except ScanCancelled:
                            raise
                        except Exception as e:  # noqa: BLE001 - one pass failing must not lose the other's results
                            degraded.append(f"passive recon: {str(e)[:120]}")
                finally:
                    # never wait for the other pass on a cancel — it may be mid-subprocess
                    ex.shutdown(wait=False, cancel_futures=True)
            else:
                rep = lambda m: STATUS.update(phase=m)
                if recon_on:
                    _recon_pass(rep)
                if bbot_wanted:
                    _bbot_pass(rep)

        discovered = {}  # ip -> set of ports found by the fast phase
        scoped = bool(asset_ips)  # a per-asset scan (from Assets / IP Addresses) scans ONLY the chosen IPs

        def _scan_val(t, ips):
            """Scan value for discovery/active. A small seed is scanned through its resolved addresses: a domain
            seed's name reaches masscan, which drops it (`_disc_cmd`), so the sweep found nothing and the scan ended
            with 0 ports and an empty domain panel. Large ranges keep their literal CIDR (ips is None)."""
            return " ".join(ips) if ips else t["value"]
        # ---------------- phase 2: fast port discovery (naabu / masscan / nmap -Pn, no -sV) ----------------
        # how many targets to scan at once (multi-seed scans used to run strictly one target at a time)
        tgt_workers = max(1, min(16, int(s.get("scan_target_workers") or 4)))
        # Discovery does not need nmap: a masscan/naabu-only install still has a port sweep. Gating this on `use_nmap`
        # made such an install report 0 hosts/0 ports with status ok.
        can_discover = use_nmap or have("masscan") or have("naabu")
        net_ran = can_discover and any(p in phases for p in ("fast", "active")) and bool(active_by_target)
        if net_ran and s.get("cdncheck_enabled", "1") == "1":
            # CDN / shared-edge addresses are classified BEFORE the sweep, so they never get a 65,535-port sweep
            pre = [ip for _t, ips in active_by_target.values() if ips for ip in ips]
            if pre:
                STATUS.update(phase=f"CDN ranges · {len(pre)} address(es)")
                cdn_ips.update(cdn_classify(pre, s))
                if cdn_ips:
                    notes.append(f"{len(cdn_ips)} CDN-fronted address(es): top-port sweep only")

        def _known_tcp(tid, value):
            """TCP ports already open/unverified on this seed's hosts (re-measured every scan, see below).

            A host belongs to exactly one target_id (the IP seed usually wins), so a domain seed that resolves to the
            same address had an empty known-port set: its warm sweep omitted the high ports and its active pass could
            then count them as misses. `_known_tcp_many` matches a domain seed's hosts by name as well."""
            t = by_target[tid][0]
            return _known_tcp_many([t], excl, cdn_ips).get(tid, {})

        def _int(key, default):
            try:
                return int(s.get(key) or default)
            except (TypeError, ValueError):
                return default

        def _disc_group(members, value=None, stage_size=None, within=None, stamp_target=True):
            """Sweep one discovery unit and land what it found. A unit is one seed (members = [(tid, t, ips)], the
            pre-batching behaviour), several small seeds swept together (one masscan run instead of one per seed),
            or one block of a large range (`value` = the block, `within` = is an address inside it). `stage_size` is
            the address count the full sweep's one-stage / two-stage rule is judged on: the seed's for a block, the
            batch's for a batch. `stamp_target` is False on all but a range's last block, so the seed's full-sweep
            stamp needs every block. Returns the addresses found."""
            single = len(members) == 1 and value is None
            batched = len(members) > 1 and value is None
            phase_fn = lambda m: STATUS.update(phase=m)
            cancel = STATUS.get("cancel_event")
            sd = s   # the wire rate is shared by every sweep of the process (_discovery_slots)
            tids = [m[0] for m in members]
            tid_set = set(tids)
            members = [m for m in members if m[2] is None or m[2]]
            if not members:
                return set()   # every address of these seeds is excluded / out of scope
            full_by_tid = {}
            for tid, _t, _ips in members:
                tgt_row = db.one("SELECT last_full_sweep_at FROM targets WHERE id=?", (tid,)) or {}
                full_due = not _fresh(tgt_row.get("last_full_sweep_at"), s)
                if s.get("policy_sweep") in ("top", "full"):   # a scheduled scan's policy names its sweep
                    full_due = s["policy_sweep"] == "full"
                # "auto" leaves full_due exactly as the seed's last_full_sweep_at / full_sweep_days decided: top ports
                # this week, the full 65,535 only when due. This is the mode a million-address seed has to use.
                full_by_tid[tid] = full_due
            # the warm sweep always includes the ports already known open on these seeds: a top-1000 sweep that
            # skipped a known high port would otherwise read as "that port closed" in a fast-mode scan
            known = _known_tcp_many([m[1] for m in members], excl, cdn_ips)
            top = sorted(set(top_tcp_ports(int(s.get("warm_top_ports") or 1000))) | set(tcp_major_ports(s))
                         | {p for kn in known.values() for ps in kn.values() for p in ps})
            found = {}
            swept = within   # is an address inside what this unit swept (None: the seed's own value)
            if not single and swept is None:
                swept_set = {ip for m in members for ip in (m[2] or [])}
                swept = swept_set.__contains__

            def _merge_found(f2):
                for ip, ps in f2.items():
                    if swept is not None and not swept(ip):
                        continue   # a tool's answer outside the unit it was given is never taken
                    tgt_ports = found.setdefault(ip, {})
                    for p, srcs in ps.items():
                        tgt_ports.setdefault(p, set()).update(srcs)

            landed = set()

            def _land(ips, stream=True):
                """Land what discovery found on these addresses (scope guard, merge, partial apply) and, when the
                active phase runs, hand them to it at once: their sweep is over, so nmap can start on them while the
                rest of this unit is still being swept."""
                out = []
                for ip in ips:
                    port_sources = found.get(ip)
                    if ip in landed or not port_sources:
                        continue
                    if tgt_of(ip) is None or excl.excluded(ip):
                        continue   # scope guard: discovery output outside the seed (or excluded) is dropped
                    if not single and value is None and tgt_of(ip) not in tid_set:
                        continue   # a batch keeps only its own seeds' addresses
                    landed.add(ip)
                    with _apply_lock:
                        discovered.setdefault(ip, set()).update(port_sources)
                        active_seen.add(ip)
                    merge_into(ip, {"ports": [{"port": p, "proto": "tcp", "service": "", "product": "", "version": "",
                                               "source": "+".join(sorted(srcs))} for p, srcs in port_sources.items()], "vulns": []})
                    apply_ip(ip, partial=True)
                    out.append(ip)
                if stream and out and active_on:
                    ready.append(("hosts", out))
                return out

            def _release_silent(sub, still):
                """Small seeds of `sub` that answered nothing in this unit's top-port sweep and are not swept again
                (`still`) go to their major-port nmap check and UDP pass now, beside the rest of the sweep, instead
                of after it. The scan thread re-checks them (passive claims, known ports) before it takes them."""
                if not active_on or "fast" not in phases:
                    return
                out = []
                for tid, _t, ips in sub:
                    if ips is None or not (0 < len(ips) <= 64) or known.get(tid):
                        continue
                    if any(ip in found or ip in still or ip in cdn_ips for ip in ips):
                        continue
                    out.append(tid)
                if out:
                    ready.append(("silent", out))

            deferred = set()   # live hosts whose all-port sweep did not fit full_sweep_max_minutes this scan

            def _fit_full(hosts):
                """The hosts that get the all-port sweep now; the rest are deferred (not stamped, noted)."""
                keep, later = full_sweep_fit(hosts, s, swept_before=lambda ip: _host_full_swept(ip, s))
                if later:
                    deferred.update(later)
                    with _apply_lock:
                        notes.append(f"all-port sweep limited to {len(keep)} of {len(keep) + len(later)} live host(s) "
                                     f"by full_sweep_max_minutes ({s.get('full_sweep_max_minutes')} min at "
                                     f"{ratebudget.discovery_rate(s):,} packets/s); the other {len(later)} get theirs "
                                     "on the next scan (their top and known ports were swept)")
                return keep

            def _full_ports(scope_str, status=True):
                """A 65,535-port sweep of these addresses. Up to 4,096 addresses are swept in groups of
                discovery_stream_hosts (at most 64 groups), one after another at the unit's full rate, and each
                group's hosts are landed and handed to nmap as soon as the group is done: the full sweep is the
                longest step of a scan (~22 s per address at 3,000 packets/s), and nmap / nuclei no longer wait
                for all of it. Each group pays masscan's 10 s wait once (16 hosts: +3 %)."""
                group = max(0, _int("discovery_stream_hosts", 16))
                addrs = _expand_addrs(scope_str, 4096) if group and active_on else None
                if not addrs or len(addrs) <= group:
                    _merge_found(_fast_discover(scope_str, profile, sd, phase_fn, cancel_event=cancel, ports=None,
                                                errors=disc_errors, exclude=excl, status=STATUS if status else None)[0])
                    return
                gsize = max(group, -(-len(addrs) // 64))
                for i in range(0, len(addrs), gsize):
                    _checkpoint(job)
                    grp = addrs[i:i + gsize]
                    _merge_found(_fast_discover(" ".join(grp), profile, sd, phase_fn, cancel_event=cancel, ports=None,
                                                errors=disc_errors, exclude=excl, status=STATUS if status else None)[0])
                    _land(grp)

            def _full_sweep(scope_str, sub, force=None):
                """All 65,535 ports. A scope of up to `full_sweep_one_stage_max` addresses (default 256, a /24) gets one
                masscan pass over every address and port, so no host can be skipped — at 3,000 packets/s that is
                ~22 s per address. A larger range (or a block of one, or a batch of small seeds swept together) is
                two-stage: a top-port sweep finds what answers, and only those hosts plus the ones the seeds already
                know get the full sweep (a /16 in one stage would take weeks). `full_sweep_live_only` = "0" sweeps
                every address in one stage whatever the size."""
                n_addr = _count_addrs(scope_str) if batched else (stage_size or _count_addrs(scope_str))
                one_stage_max = max(1, _int("full_sweep_one_stage_max", 256))
                if force == "two":
                    n_addr = max(n_addr, one_stage_max + 1)   # one-address seeds of a batch: judged as one range
                elif force == "one":
                    n_addr = 1   # small seeds of a batch that each keep their one-stage rule, swept in one go
                time_ok, est = full_sweep_one_stage_ok(n_addr, s)
                if s.get("full_sweep_live_only", "1") != "1" or (n_addr <= one_stage_max and (time_ok or force == "one")):
                    _full_ports(scope_str)
                    return
                if n_addr <= one_stage_max:
                    # one pass would fit the address count but not the time rule at this rate (a /26 at 1,000 pps is
                    # ~70 min): top ports first, every port only on what answers
                    with _apply_lock:
                        note = (f"all-port sweep in two stages: {n_addr} address(es) x 65,535 ports at "
                                f"{ratebudget.discovery_rate(s):,} packets/s would take ~{max(1, round(est / 60))} min "
                                f"(full_sweep_one_stage_secs {s.get('full_sweep_one_stage_secs')})")
                        if note not in notes:
                            notes.append(note)
                top_found = _fast_discover(scope_str, profile, sd, phase_fn, cancel_event=cancel, ports=top,
                                           errors=disc_errors, exclude=excl, status=STATUS)[0]
                _merge_found(top_found)
                # live = the hosts the top-port pass found answering. No separate nmap ping sweep: it only added
                # hosts that answer ICMP yet have no common port open, many networks drop ICMP anyway, and it was
                # one more nmap run per range for little gain.
                live = {ip for ip in top_found if swept is None or swept(ip)}
                # A host listening only on a port outside the top list (say 30000) answers nothing in stage 1. Hosts
                # these seeds already know — seen up by an earlier scan, or with a port claimed by Shodan / InternetDB
                # — get the full sweep anyway, so such a host is caught once any source has ever seen it.
                known_hosts = set().union(*_known_hosts_many([m[1] for m in sub]).values())
                sub_tids = {m[0] for m in sub}
                added = {ip for ip in known_hosts - live if tgt_of(ip) in sub_tids and (swept is None or swept(ip))}
                live |= added
                if live and s.get("cdncheck_enabled", "1") == "1":
                    # a large range is not expanded up-front, so the pre-sweep cdn_ips set is empty: classify the
                    # stage-1 survivors now or every CDN edge gets a 65,535-port sweep.
                    late = cdn_classify(sorted(live), s)
                    if late:
                        cdn_ips.update(late)
                        with _apply_lock:
                            notes.append(f"{len(late)} CDN-fronted address(es) found at stage 2: top-port sweep only")
                live = sorted(ip for ip in live if ip not in cdn_ips and tgt_of(ip) is not None and not excl.excluded(ip))
                live = _fit_full(live)
                _release_silent(sub, set(live))
                with _apply_lock:
                    sweep_notes.append((len(live), _count_addrs(scope_str), len(added)))
                if live:
                    phase_fn(f"fast ports · full 65,535 sweep of {len(live)} live host(s)")
                    _full_ports(" ".join(live))

            # With no masscan / naabu, the only discovery engine is nmap, and an nmap -p- sweep of one internet host
            # takes many minutes (it held the scan at "no results" for 10+ min). The top ports + major ports are
            # swept instead and land at once; the full sweep runs only when a fast engine is installed or the
            # setting nmap_full_sweep_without_masscan is "1".
            fast_engine = (s.get("tcp_discovery_engine") or "masscan") != "nmap" and (have("masscan") or have("naabu"))
            if not fast_engine and s.get("nmap_full_sweep_without_masscan", "0") != "1" \
                    and s.get("policy_sweep") != "full":
                if any(full_by_tid.values()):
                    why = ("nmap is the chosen discovery engine" if s.get("tcp_discovery_engine") == "nmap"
                           else "masscan is not installed")
                    with _apply_lock:
                        note = f"full port sweep skipped ({why}): nmap swept the top {len(top)} ports"
                        if note not in notes:
                            notes.append(note)
                full_by_tid = {tid: False for tid in full_by_tid}
            full_sub = [m for m in members if full_by_tid[m[0]]]
            top_sub = [m for m in members if not full_by_tid[m[0]]]
            newcomers, full_found = [], set()

            def _unit_value(sub):
                if value is not None:
                    return value
                if single:
                    tid, t, ips = sub[0]
                    orig_ips = by_target[tid][1]
                    return _scan_val(t, ips) if (ips is None or ips == orig_ips) else " ".join(ips)
                return " ".join(ip for _tid, _t, ips in sub for ip in ips)

            if full_sub:
                ips_all = None if (value is not None or any(m[2] is None for m in full_sub)) else \
                    [ip for m in full_sub for ip in m[2]]
                cdn_here = [ip for ip in (ips_all or []) if ip in cdn_ips]
                if batched:
                    # Seeds swept together. The one-address seeds are judged as one range — top ports first, all
                    # 65,535 only on the hosts that answer or are known — instead of a one-stage sweep each (~22 s
                    # per address at 3,000 pps: 2,000 seeds were 12 h of masscan). A seed of several addresses keeps
                    # its own rule (a /24 still gets every port on every address). full_sweep_batch_one_stage = 1
                    # keeps every seed's own rule.
                    one_max = max(1, _int("full_sweep_one_stage_max", 256))
                    if s.get("full_sweep_batch_one_stage", "0") == "1":
                        small_ = [m for m in full_sub if len(m[2]) <= one_max]
                        groups_ = [([m], None) for m in full_sub if len(m[2]) > one_max] + ([(small_, "one")] if small_ else [])
                    else:
                        groups_ = [([m], None) for m in full_sub if len(m[2]) > 1]
                        ones = [m for m in full_sub if len(m[2]) == 1]
                        if ones:
                            groups_.append((ones, "two"))
                    for sub_, force in groups_:
                        rest = [ip for m in sub_ for ip in m[2] if ip not in cdn_ips]
                        if rest:
                            _full_sweep(" ".join(rest), sub_, force=force)
                    if cdn_here:
                        _merge_found(_fast_discover(" ".join(cdn_here), profile, sd, phase_fn, cancel_event=cancel, ports=top,
                                                    errors=disc_errors, exclude=excl, status=STATUS)[0])
                elif cdn_here:
                    rest = [ip for ip in ips_all if ip not in cdn_ips]
                    if rest:
                        _full_sweep(" ".join(rest), full_sub)
                    _merge_found(_fast_discover(" ".join(cdn_here), profile, sd, phase_fn, cancel_event=cancel, ports=top,
                                                errors=disc_errors, exclude=excl, status=STATUS)[0])
                else:
                    _full_sweep(_unit_value(full_sub), full_sub)
                full_found = set(found) - deferred   # the full sweep runs first in a unit, so everything so far is its
            if top_sub:
                _merge_found(_fast_discover(_unit_value(top_sub), profile, sd, phase_fn, cancel_event=cancel, ports=top,
                                            errors=disc_errors, exclude=excl, status=STATUS)[0])
                # a host that answers but has never had a full sweep gets one now, on just those addresses —
                # unless it is a CDN / shared edge (classified now if it came from an unexpanded range)
                newcomers = [ip for ip in found if ip not in full_found and not _host_full_swept(ip, s)
                             and ip not in cdn_ips] if fast_engine \
                    or s.get("nmap_full_sweep_without_masscan", "0") == "1" else []
                if newcomers and s.get("cdncheck_enabled", "1") == "1":
                    late = cdn_classify(newcomers, s)
                    cdn_ips.update(late)
                    newcomers = [ip for ip in newcomers if ip not in late]
                if newcomers:
                    newcomers = _fit_full(newcomers)
                # the hosts with nothing left to sweep go on to nmap now
                _land([ip for ip in found if ip not in set(newcomers)])
                _release_silent(top_sub, set(newcomers))
                if newcomers:
                    phase_fn(f"fast ports · full sweep of {len(newcomers)} new host(s)")
                    _full_ports(" ".join(newcomers), status=False)
            _land(list(found), stream=False)   # the rest: the unit's completion hands its seeds on (_prep)
            kept = set(landed)
            # stamp the sweeps that ran: a full sweep stamps the seed and every non-CDN host it reached; a top
            # sweep stamps only the new hosts that were just given their full sweep above. A sweep with failed
            # lanes is not a full sweep and stamps nothing.
            conn = db.get_conn()
            if not disc_errors:
                with _apply_lock:
                    if full_sub and full_found:
                        for ip in full_found:
                            if ip not in cdn_ips:
                                conn.execute("UPDATE hosts SET full_sweep_at=? WHERE ip=?", (db.iso(), ip))
                        full_hit.update(m[0] for m in full_sub)
                    if full_sub and stamp_target and not scoped and not deferred:
                        # a range swept block by block is stamped on its last block, when any block reached a host
                        for tid, _t, _ips in full_sub:
                            if tid in full_hit:
                                conn.execute("UPDATE targets SET last_full_sweep_at=? WHERE id=?", (db.iso(), tid))
                    for ip in newcomers:
                        conn.execute("UPDATE hosts SET full_sweep_at=? WHERE ip=?", (db.iso(), ip))
            for tid in tids:
                conn.execute("UPDATE targets SET last_scan_at=?, last_scan_id=? WHERE id=?", (db.iso(), sid, tid))
            conn.commit()
            return kept

        # ---------------- phase 2 + 3 as one pipeline ----------------
        # Discovery units run on a pool; as each unit finishes, its seeds' hosts are prepared for the active phase and
        # flow host by host through nmap -sV -> crawl / nuclei / web & TLS on ONE scan-wide pool. Before, discovery
        # had to finish for every seed before any nmap started, and the active phase ran seed by seed with the
        # verify / deep pools split per seed: a scan of 2,000 one-address seeds verified two hosts at a time and ran
        # 2,000 masscans, 2,000 nmap -sV and 2,000 nmap -sU (measured with easm/scripts/bench_scale.py).
        ready = deque()       # host lists a unit finished sweeping before the unit itself ended (streamed to nmap)
        sweep_notes = []      # (live hosts, addresses, of which known) per full sweep
        full_hit = set()      # seeds a full sweep of this scan reached (a range's blocks add up)
        disc_on = can_discover and "fast" in phases and bool(active_by_target)
        active_on = use_nmap and "active" in phases and bool(active_by_target)
        units = []            # (members, value, stage_size, within, stamp_target, label)
        chained = {}          # tid -> remaining blocks of a large range, swept one after another
        if disc_on:
            batch_cap = max(0, _int("discovery_batch_ips", 1024))
            stream_n = max(0, _int("discovery_stream_ips", 4096))
            small = [(tid, t, ips) for tid, (t, ips) in active_by_target.items() if ips is not None]
            large = [(tid, t, ips) for tid, (t, ips) in active_by_target.items() if ips is None]
            if batch_cap and len(small) > 1:
                for grp in _batch_members(small, batch_cap):
                    if len(grp) == 1:
                        units.append((grp, None, None, None, True, grp[0][1]["value"]))
                    else:
                        n_grp = sum(len(m[2]) for m in grp)
                        units.append((grp, None, n_grp, None, True, f"{len(grp)} seeds · {n_grp} addresses"))
            else:
                units += [([m], None, None, None, True, m[1]["value"]) for m in small]
            for m in large:
                blocks = _chunk_scope(m[1]["value"], stream_n) if stream_n else [m[1]["value"]]
                if len(blocks) <= 1:
                    units.append(([m], None, None, None, True, m[1]["value"]))
                    continue
                size = db.parse_scope(m[1]["value"])[2]
                chained[m[0]] = [([m], b, size, _within_fn(b), i == len(blocks) - 1, f"{m[1]['value']} · block {i + 1}/{len(blocks)}")
                                 for i, b in enumerate(blocks)]
                units.append(chained[m[0]].pop(0))
            n_units_total = len(units) + sum(len(v) for v in chained.values())
            if len(small) > 1 and batch_cap:
                notes.append(f"{len(small)} seeds swept together in {sum(1 for u in units if u[1] is None and len(u[0]) > 1)} batch(es)"
                             if any(len(u[0]) > 1 for u in units) else f"{len(small)} seeds")
        else:
            n_units_total = 0

        # ---- the active pipeline's state (scan-wide) ----
        shots_left = int(s.get("screenshot_cap") or 60)
        slow_on = any(s.get(k, "1") == "1" for k in ("nuclei_enabled", "katana_enabled", "enrich_enabled"))
        # a light policy (daily: httpx / tlsx only) is not a deep pass: it must not stamp the fingerprint
        # that lets the next scan skip nuclei and the crawl
        slow_full = s.get("policy_sweep") is None or all(
            s.get(k, "1") == "1" for k in ("nuclei_enabled", "katana_enabled", "enrich_enabled"))
        # Incremental deep pass: nuclei (108-224 s/host measured), web & TLS (54-168 s) and the crawl are the
        # scan's whole cost, and on a repeat scan of an unchanged host they re-measure the same services.
        # Skip only on an identical TCP service fingerprint within deep_recheck_hours — and record the skipped
        # engines as "did not answer" so their old findings stay open instead of being closed on silence.
        recheck_on = not deep and slow_on and int(s.get("deep_recheck_hours") or 0) > 0
        crawl_on = enrich.crawl_ready(s) if active_on else False   # hakrawler, plus gospider / xnLinkFinder when on
        nuc_on = s.get("nuclei_enabled", "1") == "1"
        enr_on = s.get("enrich_enabled", "1") == "1"
        deep_workers = max(1, min(32, _int("deep_workers", 10)))
        skip_deep = set()
        resumed = set()       # hosts an interrupted scan of these seeds already finished (resume_window_hours)
        deep_hard = set()     # hosts whose slow engines did not answer at all — not a baseline to skip on
        deep_fp = {}          # ip -> service fingerprint taken BEFORE the slow engines ran (like-for-like)
        fp_stamped = set()
        crawl_urls = {}
        nuc_status = {}
        enrich_dead = {}
        planned = set()
        deep_q = deque()      # hosts verified and waiting for a deep worker
        deep_plans = []       # every host handed to the deep stage (progress counter)
        all_tips = {}         # ip -> seed: every host the active phase touched (ordered)
        prepped = set()       # seeds whose hosts were handed to the active phase
        vq = deque()          # ("v", ip, pset, known) one host | ("b", ips, kind, tid, value) one batch nmap run
        udp_pending = []      # hosts waiting for a UDP batch
        udp_errs = []
        silent_pending = []   # small seeds' addresses the sweep found nothing on (nmap-checked in batches)
        udp_on = active_on and s.get("udp_enabled", "1") == "1"
        udp_batch = max(1, _int("udp_batch_hosts", 32))
        udp_workers = max(1, _int("udp_workers", 2))
        silent_batch = max(1, _int("silent_verify_batch", 64))

        def _fp_stamp(ip):
            """Remember what the slow engines just measured on this host, as soon as its own deep pass is over (an
            interrupted scan keeps the progress: the resumed one skips this host). The fingerprint is the one taken
            BEFORE enrich ran, so the comparison is like-for-like. A pass with the slow engines switched off is not
            one, a host whose nuclei or web/TLS pass never answered is not a baseline either, and neither is a host
            whose nmap verification failed (its ports were never measured) — but one that skipped a target under
            load still is, or the speed-up would never apply to a busy host."""
            fp = deep_fp.get(ip) or ""
            if (ip in fp_stamped or not fp or not slow_on or not slow_full or ip in skip_deep or ip in deep_hard
                    or ip in unreliable_ips or ip in resumed):
                return
            fp_stamped.add(ip)
            db.get_conn().execute("UPDATE hosts SET deep_fp=?, deep_at=? WHERE ip=?", (fp, db.iso(), ip))

        idpass = {"pool": None, "futs": []}   # the second identification pass, beside the deep pass

        def _ident_bg(ip, rec):
            """Background: the ports the verify pass left unidentified get version probes up to rarity 5 and the
            banner script (_nmap_identify). What it names lands in the host's record like any nmap result."""
            work = {"ports": [dict(p) for p in rec.get("ports") or []], "vulns": []}
            try:
                named = _nmap_identify(ip, work, s, STATUS.get("cancel_event"))
            except ScanCancelled:
                return
            except Exception:  # noqa: BLE001 - the first pass's result stands
                return
            got = {"ports": [p for p in work["ports"] if p["port"] in named or
                             (p.get("extrainfo") and not service_name(p.get("service")))],
                   "vulns": work["vulns"]}
            if not (got["ports"] or got["vulns"]):
                return
            for p in got["ports"]:
                p["source"] = "nmap"
            merge_into(ip, got)
            apply_ip(ip, partial=True)

        def _verify_host(ip, pset, known_p):
            """nmap one host on its own ports — one run: the ports masscan found, the ports passive sources claim,
            the ports open before and the major ports. No second "re-check" run for known ports it missed: a port
            is closed only after it is missed in port_close_misses (2) consecutive scans, which already absorbs a
            lost packet. Ports it could not identify get a second look in the background (_ident_bg)."""
            errs = []
            r1 = _nmap_detail(ip, pset, profile, s, lambda m: None, STATUS.get("cancel_event"), errors=errs)
            nmode = (s.get("nmap_mode") or ("thorough" if profile == "thorough" else "standard")).lower()
            if r1 and nmode != "fast" and s.get("nmap_identify_unknown", "1") == "1" and have("nmap"):
                # the service shown must be one nmap identified: an unknown 5060 is sent SIP OPTIONS (and the rest of
                # the rarer probes) before it is left "unknown" — never labelled from its number. In the background,
                # so the slow probes of silent ports overlap the web / TLS pass instead of delaying it.
                for rip, rec in r1.items():
                    if unidentified_ports(rec):
                        with _apply_lock:
                            if idpass["pool"] is None:
                                idpass["pool"] = ThreadPoolExecutor(max_workers=max(1, _int("ident_workers", 4)),
                                                                    thread_name_prefix=f"easm-idpass-{sid}")
                            idpass["futs"].append(idpass["pool"].submit(_ident_bg, rip, rec))
            if errs:
                with _apply_lock:
                    unreliable_ips.add(ip)
            else:
                # the run completed for this host: every TCP port it probed and did not report open is closed or
                # filtered — so a passive claim (InternetDB / Shodan / LeakIX) or a masscan SYN-ACK of it is not open
                probed = detail_port_set(pset, s)
                got = {p["port"] for p in ((r1 or {}).get(ip) or {}).get("ports") or [] if (p.get("proto") or "tcp") == "tcp"}
                with _apply_lock:
                    refuted_by_ip.setdefault(ip, set()).update((p, "tcp") for p in probed - got)
            return r1

        def _verify_batch(ips, kind, tid, value):
            """One nmap run over several addresses: the major-port check of small seeds the sweep found nothing on
            ("silent"), or the profile scan of a seed when the scan has no discovery phase ("profile")."""
            errs = []
            if kind == "silent":
                recs = _nmap_detail(" ".join(ips), set(), profile, s, lambda m: None,
                                    cancel_event=STATUS.get("cancel_event"), errors=errs)
                with _apply_lock:
                    unreliable_ips.update(errs)
                return recs
            recs = _run_nmap(value, profile, lambda m: None, cancel_event=STATUS.get("cancel_event"), errors=errs)
            if errs:
                with _apply_lock:   # the whole profile scan failed: nothing on this seed may close
                    unreliable_ips.update(ips)
                    unreliable_ips.update(_known_tcp(tid, by_target[tid][0]["value"]))
                    unreliable_tids.add(tid)
            return recs

        def _merge_verified(recs):
            """Scan thread: merge nmap records, land them at once (partial apply — the versions show in the
            console while other hosts are still in nmap) and return the addresses they covered."""
            got = []
            for ip, rec in (recs or {}).items():
                if tgt_of(ip) is not None and not excl.excluded(ip):
                    if rec.get("ports"):
                        with _apply_lock:
                            active_seen.add(ip)
                    merge_into(ip, rec)
                    all_tips.setdefault(ip, tgt_of(ip))
                    apply_ip(ip, partial=True)
                    got.append(ip)
            stale_ips = {r_["ip"] for r_ in db.rows(
                f"SELECT ip FROM hosts WHERE ip IN ({','.join('?' * len(got))}) AND (COALESCE(identity_at,'')='' OR COALESCE(asn,'')='')",
                got)} if got else set()
            _ident_start([ip for ip in got if ip in stale_ips])
            return got

        def _plan_deep(ip):
            """Scan thread, once the host's verification is merged: fingerprint it, decide which slow engines
            run on it and freeze the record they work from. Queues the host for a deep worker."""
            if ip in planned:
                return
            planned.add(ip)
            if not _plan_deep_queue(ip):
                _post_ready(ip)   # nothing slow to run on it: its snapshot / mirror can start now

        def _plan_deep_queue(ip):
            """-> True when the host was queued for a deep worker."""
            nonlocal shots_left
            with _apply_lock:
                r = merged.get(ip)
                # ports nmap just probed and found closed / filtered (a stale passive claim) get no web / TLS probe
                gone = refuted_by_ip.get(ip, set())
                ports = [p for p in r["ports"] if (p.get("port"), p.get("proto") or "tcp") not in gone] if r else []
                rec_copy = dict(r, ports=ports) if r else None
                unverified = ip in unreliable_ips
            fp = deep_fp[ip] = deep_fingerprint(ports)
            # a host whose nmap verification failed has no measured fingerprint to call "unchanged" on
            if not unverified and not deep and slow_on and _resume_done(ip, fp, resume_since):
                resumed.add(ip)   # the interrupted scan this one resumes already ran the slow engines here
                with _apply_lock:
                    failed_by_ip.setdefault(ip, set()).update(_DEEP_ENGINES)
                return False
            if recheck_on and not unverified:
                due, _why = _slow_pass_due(ip, fp, s)
                if not due:
                    skip_deep.add(ip)
                    with _apply_lock:
                        failed_by_ip.setdefault(ip, set()).update(_DEEP_ENGINES)
                    return False
            if not r:
                return False
            web = enrich.web_targets(ports)
            plan = {"ip": ip, "ports": ports, "rec": rec_copy, "web": web, "crawl": crawl_on and bool(web),
                    "nuc": nuc_on, "enr": enr_on and bool(web or enrich.tls_ports(ports, [])), "shot": False}
            if not (plan["crawl"] or plan["nuc"] or plan["enr"]):
                return False
            if plan["enr"]:
                with _apply_lock:   # screenshot cap is shared across the scan
                    if shots_left > 0:
                        shots_left -= 1
                        plan["shot"] = True
            if plan["nuc"]:
                nuc_status[ip] = {}
            deep_q.append(plan)
            deep_plans.append(ip)
            return True

        def _deep_run(plan):
            """Deep worker: crawl, then nuclei (fed the crawled pages), then web & TLS, one after the other on
            this host — both at once against the same host made nuclei judge it "unresponsive" and skip it.
            -> (ip, crawled urls | None, nuclei vulns | None, web/TLS record | None, web/TLS exception | None)"""
            ip = plan["ip"]
            urls = vulns = er = err = None
            if plan["crawl"]:
                try:
                    bases = [f"{sch}://{ip}:{p}" for p, sch in plan["web"]]
                    # scope guard: only this host's own pages go on to nuclei / mirror / screenshots
                    urls = _same_host_urls(ip, enrich.katana_crawl(bases, s)) or None
                except ScanCancelled:
                    raise
                except Exception:  # noqa: BLE001 - one crawl failing never aborts the scan
                    urls = None
            if plan["nuc"]:
                try:
                    vulns = _run_nuclei(ip, plan["ports"], lambda m: None, STATUS.get("cancel_event"),
                                        urls, nuc_status[ip], s)
                except ScanCancelled:
                    raise
                except Exception:  # noqa: BLE001 - one host failing never aborts the batch
                    vulns = []
                    nuc_status[ip]["status"] = "error"
            if plan["enr"]:
                try:
                    er = enrich.enrich_host(ip, plan["rec"], s, profile, allow_shot=plan["shot"])
                except ScanCancelled:
                    raise
                except Exception as e:  # noqa: BLE001
                    err = e
            return ip, urls, vulns, er, err

        def _deep_done(ip, urls, vulns, er, err):
            """Scan thread: record one host's deep results (the DB write stays on this thread)."""
            if urls:
                crawl_urls[ip] = urls
            if ip in nuc_status:
                st = nuc_status[ip].get("status")
                if st in ("timeout", "error"):
                    # timed out / failed is not "0 findings": its silence must not fix nuclei findings,
                    # and a host whose slow engines never answered has no fingerprint worth skipping on.
                    with _apply_lock:
                        failed_by_ip.setdefault(ip, set()).add("nuclei")
                        nuclei_failed.append(f"{ip} {st}")
                    deep_hard.add(ip)
                elif st == "partial":
                    # nuclei dropped targets it judged unresponsive: its silence proves nothing about
                    # exactly those ports, so closure is suppressed per port instead of per host.
                    ports_ = skipped_port_set(nuc_status[ip].get("skipped") or ())
                    with _apply_lock:
                        nuclei_skipped_by_ip.setdefault(ip, set()).update(ports_)
                        nuclei_partial.append(f"{ip} {len(ports_)}")
                if vulns:
                    merge_into(ip, {"ports": [], "vulns": vulns})
            if err is not None:
                notes.append(f"web/TLS {ip}: {str(err)[:60]}")
                deep_hard.add(ip)
                with _apply_lock:
                    failed_by_ip.setdefault(ip, set()).update(_ENRICH_ENGINES)
            elif er is not None:
                if er.get("intercepted"):
                    with _apply_lock:
                        for port_, proxy_ in er["intercepted"].items():
                            intercepted.setdefault(proxy_, set()).add((ip, port_))
                if er.get("shot_errors"):
                    with _apply_lock:
                        shot_errs.update(er["shot_errors"])
                if er.get("tool_notes"):
                    with _apply_lock:
                        for n_ in er["tool_notes"]:
                            tool_notes.setdefault(n_.get("engine") or "web", []).append(str(n_.get("text") or ""))
                if er.get("silent"):
                    with _apply_lock:
                        for port_, why_ in er["silent"].items():
                            silent_web.setdefault(ip, {})[port_] = why_
                if er["ports"] or er["vulns"] or er["web"]:
                    merge_into(ip, er)
                # The host's other engines can all return data while one of them died, and
                # `enrich_host` still returns normally. Without this the dead engine is credited as
                # having run, and last scan's nikto / TLS finding on this host takes an authoritative
                # "miss" and is auto-closed on a probe that never answered.
                dead = set(er.get("failed") or ()) & _ENRICH_ENGINES
                if dead:
                    with _apply_lock:
                        failed_by_ip.setdefault(ip, set()).update(dead)
                    for t_ in dead:
                        enrich_dead[t_] = enrich_dead.get(t_, 0) + 1
            apply_ip(ip, partial=True)
            _fp_stamp(ip)
            if ip not in deep_hard and ip not in unreliable_ips and deep_fp.get(ip):
                # what a scan that resumes this one (after a restart) needs: this host's slow engines are done
                db.get_conn().execute("UPDATE hosts SET pass_scan_id=?, pass_fp=? WHERE ip=?", (sid, deep_fp[ip], ip))
            db.get_conn().commit()
            _post_ready(ip)

        # ---- per-host post steps: page snapshot, site mirror, page screenshots ----
        post_on = active_on and (s.get("snapshot_enabled", "1") == "1" or s.get("mirror_enabled", "1") == "1"
                                 or (int(s.get("page_shots_per_host") or 0) > 0 and s.get("screenshot_enabled", "1") == "1"))
        post_q = deque()      # hosts whose deep pass is over (or was skipped), waiting for their post steps
        post_queued = set()
        post_count = {"snap": 0, "mirror": 0}
        snap_dir = os.path.join(os.path.dirname(db.DB_PATH), "snapshots")
        mirror_dir = os.path.join(os.path.dirname(db.DB_PATH), "mirror")
        mirror_cap = int(s.get("mirror_pages_per_host") or 100)
        per_host = int(s.get("page_shots_per_host") or 0)
        tval_of = {}
        _NOT_PAGE = enrich._SKIP_EXT

        def _post_ready(ip):
            with _apply_lock:
                has_rec = bool(merged.get(ip))
            if post_on and has_rec and ip not in post_queued:
                post_queued.add(ip)
                post_q.append(ip)

        def _domains_for(row):
            host = (row.get("hostname") or "").lower()
            parts = host.split(".")
            base = ".".join(parts[-2:]) if len(parts) >= 2 else ""
            tid_ = row.get("target_id")
            if tid_ not in tval_of:
                tv = db.one("SELECT value FROM targets WHERE id=?", (tid_,)) if tid_ else None
                tval_of[tid_] = (tv or {}).get("value", "").lower()
            tval = tval_of[tid_]
            return {d for d in (base, tval if "." in tval and not re.match(r"^[\d.]+$", tval) else "") if d}

        def _page_rank(u):
            pth = urlparse(u).path or "/"
            return (pth.rstrip("/") != "", pth.count("/"), len(pth), pth)

        def _post_host(ip):
            """Post worker, once the host's deep pass is over: its page snapshots, site mirror and page screenshots.
            They used to run for every host of a seed only after the seed's last deep pass, as a tail of their own;
            now a host's run as soon as its own deep pass is done. Writes go through this thread's connection."""
            conn = db.get_conn()
            with _apply_lock:
                rec = merged.get(ip) or {}
                web_ports = enrich.web_targets(list(rec.get("ports") or []))
                web_rows_rec = list(rec.get("web") or [])
                urls_crawled = list(crawl_urls.get(ip) or [])
            # page snapshots: fetch each live web service's landing page once — text hash (change detection), HTML
            # copy, favicon hash, login-form presence and the e-mail addresses printed on the page (for the seed's
            # domains)
            if s.get("snapshot_enabled", "1") == "1":
                rows_ = db.rows("""SELECT w.ip, w.port, w.scheme, h.hostname, h.target_id FROM web w
                                   JOIN hosts h ON h.ip=w.ip WHERE w.ip=? AND h.last_scan_id=?""", (ip, sid))
                for r in rows_:
                    _checkpoint(job)
                    if r.get("hostname") and not _name_resolves_to(r["hostname"], r["ip"]):
                        r["hostname"] = None   # fetch by name only when the name really points at this address
                    try:
                        snap = enrich.page_snapshot(r["ip"], r["port"], r["scheme"] or "http", r.get("hostname"),
                                                    _domains_for(r), snap_dir)
                    except Exception:  # noqa: BLE001
                        snap = None
                    with _apply_lock:
                        post_count["snap"] += 1
                    if snap:
                        _store_snapshot(r, snap, sid)
            # site mirror: follow the web service's own links (same host, HTML pages, up to 3 clicks deep and
            # mirror_pages_per_host pages), plus the pages the crawl found, and keep each page's HTML. Scripts,
            # styles and images are not mirrored; forms are never submitted.
            mirrored = []   # (port, url, info) — also what the page screenshots below are taken of
            if s.get("mirror_enabled", "1") == "1" and web_ports:
                hn = (db.one("SELECT hostname FROM hosts WHERE ip=?", (ip,)) or {}).get("hostname") or ""
                if hn and not _name_resolves_to(hn, ip):
                    hn = ""   # a name that resolves elsewhere would mirror a different (out-of-scope) machine
                for port_, sch_ in web_ports:
                    _checkpoint(job)
                    try:
                        site = enrich.mirror_site(f"{sch_}://{hn or ip}:{port_}/", mirror_dir, mirror_cap)
                    except Exception:  # noqa: BLE001
                        site = {}
                    mirrored += [(port_, u, inf) for u, inf in (site or {}).items()]
                mirrored_keys = {(port_, urlparse(u).path or "/") for port_, u, _ in mirrored}
                # pages the crawl found that the link-following mirror did not reach
                extra = {}
                for u in urls_crawled:
                    pu = urlparse(u)
                    port_ = pu.port or (443 if pu.scheme == "https" else 80)
                    if (port_, pu.path or "/") in mirrored_keys or _NOT_PAGE.search(pu.path or ""):
                        continue
                    extra.setdefault(u, port_)
                if extra:
                    got = enrich.mirror_pages(list(extra), mirror_dir) or {}
                    mirrored += [(extra[u], u, inf) for u, inf in got.items()]
                t_now = db.iso()
                for port_, mu, mi in mirrored:
                    conn.execute("""INSERT INTO page_shots(url, ip, port, file, title, status, first_seen, last_seen, last_scan_id, html_path, body_hash, size, content_type)
                                    VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)
                                    ON CONFLICT(url) DO UPDATE SET title=COALESCE(NULLIF(excluded.title,''), page_shots.title),
                                    status=excluded.status, html_path=excluded.html_path, body_hash=excluded.body_hash,
                                    size=excluded.size, content_type=excluded.content_type, last_seen=excluded.last_seen,
                                    last_scan_id=excluded.last_scan_id, ip=excluded.ip, port=excluded.port""",
                                 (mu, ip, port_, None, mi["title"], mi["status"], t_now, t_now, sid,
                                  mi["html_path"], mi["body_hash"], mi["size"], mi["content_type"]))
                conn.commit()
                with _apply_lock:
                    post_count["mirror"] += len(mirrored)
            # page screenshots: the pages the mirror saved, so each page has its screenshot AND its HTML under one
            # URL. Per web service: the home page first, then the shallowest paths, up to page_shots_per_host.
            # Error pages are not mirrored, so they are not captured either. A host the mirror could not reach
            # falls back to the pages the crawl found on it. Never off-site links, never styles/scripts/images.
            if per_host <= 0 or s.get("screenshot_enabled", "1") != "1" or not (mirrored or urls_crawled):
                return
            by_svc = {}
            for port_, mu, mi in mirrored:
                if (mi.get("status") or 0) < 400 and not _NOT_PAGE.search(urlparse(mu).path or ""):
                    by_svc.setdefault(port_, []).append(mu)
            urls = []
            for _port, us in by_svc.items():
                urls.extend(sorted(dict.fromkeys(us), key=_page_rank)[:per_host])
            if not by_svc:
                pick = [u for u in urls_crawled if re.match(r"https?://\[?" + re.escape(ip) + r"(?:[:/\]]|$)", u)
                        and not _NOT_PAGE.search(urlparse(u).path or "")]
                urls = sorted(dict.fromkeys(pick), key=_page_rank)[:per_host]
            # A service's home page was already photographed by the web / TLS stage. Reuse that file for the page
            # row instead of launching Chrome a second time for the same page.
            shot_of = {w.get("port"): w for w in web_rows_rec if w.get("screenshot")}
            keep, t_now = [], db.iso()
            for u in urls:
                pu = urlparse(u)
                port_ = pu.port or (443 if pu.scheme == "https" else 80)
                w = shot_of.get(port_)
                if w and (pu.path or "/") == "/" and not pu.query:
                    conn.execute("""INSERT INTO page_shots(url, ip, port, file, title, status, first_seen, last_seen, last_scan_id)
                                    VALUES (?,?,?,?,?,?,?,?,?) ON CONFLICT(url) DO UPDATE SET file=excluded.file,
                                    title=COALESCE(NULLIF(excluded.title,''), page_shots.title), status=excluded.status,
                                    last_seen=excluded.last_seen, last_scan_id=excluded.last_scan_id""",
                                 (u, ip, port_, w["screenshot"], (w.get("title") or "")[:200], w.get("status") or 0, t_now, t_now, sid))
                else:
                    keep.append(u)
            if keep:
                _checkpoint(job)
                try:
                    shots = enrich.page_screenshots(ip, keep) or []
                except Exception as e:  # noqa: BLE001
                    with _apply_lock:
                        notes.append(f"page screenshots {ip}: {str(e)[:60]}")
                    shots = []
                t_now = db.iso()
                for sh in shots:
                    # same URL as the mirrored row → the shot lands on that row (HTML kept)
                    conn.execute("""INSERT INTO page_shots(url, ip, port, file, title, status, first_seen, last_seen, last_scan_id)
                                    VALUES (?,?,?,?,?,?,?,?,?) ON CONFLICT(url) DO UPDATE SET file=excluded.file,
                                    title=COALESCE(NULLIF(excluded.title,''), page_shots.title), status=excluded.status,
                                    last_seen=excluded.last_seen, last_scan_id=excluded.last_scan_id""",
                                 (sh["url"], ip, sh["port"], sh["file"], sh["title"], sh["status"], t_now, t_now, sid))
            conn.commit()

        def _silent(tid, ips, tips):
            fresh = [ip for ip in ips if ip not in all_tips]
            for ip in fresh:
                all_tips[ip] = tid
            silent_pending.extend(fresh)
            fresh_set = set(fresh)
            udp_pending.extend(ip for ip in tips if ip in fresh_set)

        def _prep_silent(tid):
            """Scan thread: a small seed its unit released as silent before the unit ended (_release_silent). Taken
            only when nothing — the sweep, a passive claim, a port known from before — gives it a port to verify;
            otherwise its unit's own completion handles it as usual."""
            t, ips = active_by_target[tid]
            if not ips or any(all_tips.get(ip) == tid for ip in ips) or _known_tcp(tid, t["value"]):
                return
            with _apply_lock:
                if any(discovered.get(ip) or (merged.get(ip) or {}).get("ports") for ip in ips):
                    return
            tips = excl.filter([ip for ip in ips if ip not in cdn_ips])
            _silent(tid, ips, tips)

        def _prep(tid, within=None, last=True, only=None):
            """Scan thread: hand one seed's hosts (or one block's) to the active phase — queue each live host's nmap
            verification, the silent small seeds' batch check, and the UDP pass. Runs once the seed's own discovery
            (or block) is in; `only` = just these hosts, whose sweep finished early (streamed)."""
            t, ips = active_by_target[tid]
            if only is not None:
                within = only.__contains__
                last = False
            # for a large (unexpanded) range, the IPs to version-scan are the ones discovery actually found
            if only is not None:
                tips = [ip for ip in only if tgt_of(ip) == tid]
            elif ips is not None:
                tips = list(ips)
            else:
                with _apply_lock:
                    tips = [ip for ip in discovered if tgt_of(ip) == tid and (within is None or within(ip))]
            # ports already known open on this seed's hosts are re-verified every scan, even when this sweep
            # (a top-port sweep) did not reach them — a cheap rescan that catches closures. A scoped (asset) scan
            # re-verifies only its chosen hosts; excluded / out-of-scope hosts are never touched.
            known_by_ip = _known_tcp(tid, t["value"])
            if scoped:
                known_by_ip = {ip: ps for ip, ps in known_by_ip.items() if ip in (ips or [])}
            if within is not None:
                known_by_ip = {ip: ps for ip, ps in known_by_ip.items() if within(ip)}
            # CDN / shared-edge addresses get the discovery sweep but never service probes / vuln scans: findings
            # there describe the provider's edge, not the tenant.
            tips = [ip for ip in dict.fromkeys(list(tips) + [ip for ip in known_by_ip if ip not in tips])
                    if ip not in cdn_ips]
            tips = excl.filter(tips)
            if last:
                prepped.add(tid)
            if "fast" in phases:
                # Version-scan ONLY the hosts the fast phase proved have open ports — never the whole CIDR.
                # Because the -sV pass uses -Pn, handing nmap a /24 makes it service-probe all 256 addresses
                # (dead ones included), which is the classic sparse-subnet stall that takes hours. Restricting
                # to the live IPs turns a /24 from ~2 h into seconds-to-minutes (masscan sweep → nmap -sV on
                # just the open hosts/ports).
                live_ips = []
                for ip in tips:
                    with _apply_lock:
                        pset = (set(discovered.get(ip, set())) | {p["port"] for p in merged.get(ip, {}).get("ports", [])}
                                | known_by_ip.get(ip, set()))
                    if pset and ip not in all_tips:
                        live_ips.append(ip)
                        all_tips[ip] = tid
                        # one nmap run per live host, each probing only its own discovered ports (+ the major and
                        # telecom set). A single run over the range's UNION of ports probed every host on every
                        # port any host had open — ~hosts × union probes instead of ~sum(ports).
                        vq.append(("v", ip, pset, known_by_ip.get(ip, set())))
                if live_ips:
                    udp_pending.extend(live_ips)
                elif only is not None:
                    pass   # a streamed group: the seed's own completion decides about its silent addresses
                elif ips is not None and 0 < len(ips) <= 64 and not any(all_tips.get(ip) == tid for ip in ips):
                    # a small / explicitly-chosen target with nothing found in discovery: still fingerprint the
                    # requested hosts directly (top ports) — cheap, it is a handful of IPs, not a whole range. They
                    # are checked in batches of silent_verify_batch addresses (one nmap run per seed before).
                    _silent(tid, ips, tips)
            else:
                # no discovery phase requested: one profile scan discovers and fingerprints together
                for ip in tips:
                    all_tips.setdefault(ip, tid)
                vq.append(("b", list(tips), "profile", tid, _scan_val(t, tips) if not excl else " ".join(tips)))
                udp_pending.extend(tips)

        if (disc_on or active_on) and active_by_target:
            if disc_on:
                STATUS.update(total=max(1, n_units_total), done=0, phase="fast port discovery")
            dx_pool = ThreadPoolExecutor(max_workers=min(tgt_workers, max(1, len(units) + len(chained))),
                                         thread_name_prefix=f"easm-disc-{sid}") if disc_on and units else None
            vworkers = max(1, _int("verify_workers", 16))
            vcap = max(1, min(vworkers, _int("max_tool_procs", 12)))
            budget = max(vcap, deep_workers)
            vx = dx = ux = px = None
            post_workers = max(1, _int("post_workers", 4))
            if active_on:
                vx = ThreadPoolExecutor(max_workers=vcap, thread_name_prefix="easm-verify")
                dx = ThreadPoolExecutor(max_workers=deep_workers, thread_name_prefix="easm-deep")
                if udp_on:
                    ux = ThreadPoolExecutor(max_workers=udp_workers, thread_name_prefix="easm-udp")
                if post_on:
                    px = ThreadPoolExecutor(max_workers=post_workers, thread_name_prefix="easm-post")
            running = {}          # future -> (kind, info)
            nv = nd = nu = np_ = 0
            p_done = 0
            v_done = d_done = u_done = n_disc_done = 0
            deep_names = " + ".join(n for n, on in (("crawl", crawl_on), ("nuclei", nuc_on), ("web & TLS", enr_on)) if on) or "deep"
            try:
                if dx_pool is not None:
                    for u in units:
                        running[dx_pool.submit(_disc_group, u[0], u[1], u[2], u[3], u[4])] = ("disc", u)
                # the active phase verifies passive claims too, so the side passes must be in before nmap starts
                _join_side()
                if active_on and not disc_on:
                    for tid in active_by_target:
                        _prep(tid)
                while True:
                    _checkpoint(job)
                    while ready:
                        kind_, got_ = ready.popleft()
                        if kind_ == "silent":
                            for tid in got_:
                                _prep_silent(tid)
                            continue
                        by_tid = {}
                        for ip in got_:
                            by_tid.setdefault(tgt_of(ip), set()).add(ip)
                        for tid, ips_ in by_tid.items():
                            if tid in active_by_target:
                                _prep(tid, only=ips_)
                    disc_left = any(k == "disc" for k, _ in running.values()) or any(chained.values())
                    if active_on:
                        if silent_pending and (len(silent_pending) >= silent_batch or not disc_left):
                            chunk, silent_pending[:] = silent_pending[:silent_batch], silent_pending[silent_batch:]
                            vq.append(("b", chunk, "silent", None, None))
                        while vq and nv < vcap and nv + nd < budget:
                            item = vq.popleft()
                            if item[0] == "v":
                                running[vx.submit(_verify_host, item[1], item[2], item[3])] = ("v", item)
                            else:
                                running[vx.submit(_verify_batch, item[1], item[2], item[3], item[4])] = ("b", item)
                            nv += 1
                        while deep_q and nd < deep_workers and nv + nd < budget:
                            plan = deep_q.popleft()
                            running[dx.submit(_deep_run, plan)] = ("d", plan["ip"])
                            nd += 1
                        while px is not None and post_q and np_ < post_workers:
                            ip_ = post_q.popleft()
                            running[px.submit(_post_host, ip_)] = ("p", ip_)
                            np_ += 1
                        while ux is not None and udp_pending and nu < udp_workers and (
                                len(udp_pending) >= udp_batch or not disc_left):
                            chunk, udp_pending[:] = udp_pending[:udp_batch], udp_pending[udp_batch:]
                            # recorded before the probe returns: a host with no UDP answer produces no record, and
                            # "we asked and nothing replied" is exactly the case where closing a previously-open UDP
                            # port is justified.
                            with _apply_lock:
                                udp_probe_ips.update(chunk)
                            running[ux.submit(_nmap_udp, " ".join(chunk), s, lambda m: None,
                                              STATUS.get("cancel_event"), udp_errs)] = ("u", chunk)
                            nu += 1
                    if not running and not ready and not vq and not deep_q and not silent_pending and not post_q \
                            and not (ux is not None and udp_pending) and not any(chained.values()):
                        break
                    n_deep = len(deep_plans)
                    n_verify = sum(1 for k, _ in running.values() if k in ("v", "b")) + len(vq) + v_done
                    head = (f"fast ports · {n_disc_done}/{n_units_total} sweep(s) · " if disc_left else "")
                    if active_on and (n_verify or n_deep):
                        STATUS.update(total=max(1, n_verify + n_deep), done=v_done + d_done,
                                      phase=head + (f"active scan · nmap {v_done}/{n_verify} · " if n_verify else "active scan · ")
                                      + f"{deep_names} {d_done} done · {nv + nd} running"
                                      + (f" · udp {u_done} batch(es)" if u_done or nu else "")
                                      + (f" · pages {p_done}/{len(post_queued)}" if post_queued else ""))
                    elif disc_left:
                        STATUS.update(total=max(1, n_units_total), done=n_disc_done)
                    # while discovery runs, look at the streamed hosts (`ready`) often: they are not futures
                    done_, _pending = wait(list(running), timeout=0.2 if disc_left else 1.0, return_when=FIRST_COMPLETED)
                    for f in done_:
                        kind, info = running.pop(f)
                        if kind == "disc":
                            f.result()   # re-raise ScanCancelled / surface a genuine error
                            n_disc_done += 1
                            members, value, _sz, within, last = info[:5]
                            tid0 = members[0][0]
                            if chained.get(tid0) and value is not None:
                                nxt = chained[tid0].pop(0)   # the range's next block, at the full rate
                                running[dx_pool.submit(_disc_group, nxt[0], nxt[1], nxt[2], nxt[3], nxt[4])] = ("disc", nxt)
                            if active_on:
                                for tid, _t, _ips in members:
                                    _prep(tid, within=within, last=last)
                        elif kind in ("v", "b"):
                            nv -= 1
                            v_done += 1
                            try:
                                r_ = f.result() or {}
                            except ScanCancelled:
                                raise
                            except Exception:  # noqa: BLE001 — one host's verify failing must not sink the others
                                r_ = {}
                                with _apply_lock:
                                    if kind == "v":
                                        unreliable_ips.add(info[1])
                                    else:
                                        unreliable_ips.update(info[1])
                            got = _merge_verified(r_)
                            # the host goes on to its deep pass even when nmap failed (on the ports discovery
                            # and passive sources know); it stays unreliable, so its silence closes nothing
                            first = [info[1]] if kind == "v" else list(info[1])
                            for ip_ in first + [x for x in got if x not in first]:
                                _plan_deep(ip_)
                        elif kind == "d":
                            nd -= 1
                            d_done += 1
                            _deep_done(*f.result())
                        elif kind == "p":
                            np_ -= 1
                            p_done += 1
                            try:
                                f.result()
                            except ScanCancelled:
                                raise
                            except Exception as e:  # noqa: BLE001 - a page step failing never fails the scan
                                notes.append(f"page steps {info}: {str(e)[:60]}")
                        else:   # "u": one UDP batch
                            nu -= 1
                            u_done += 1
                            try:
                                for ip, urec in (f.result() or {}).items():
                                    if tgt_of(ip) is not None and not excl.excluded(ip):
                                        with _apply_lock:
                                            active_seen.add(ip)
                                        merge_into(ip, urec)
                                        apply_ip(ip, partial=True)
                            except ScanCancelled:
                                raise
                            except Exception as e:  # noqa: BLE001
                                notes.append(f"udp scan: {str(e)[:60]}")
                                udp_errs.extend(info)
            finally:
                for pool in (dx_pool, vx, dx, ux, px):
                    if pool is not None:
                        pool.shutdown(wait=True, cancel_futures=True)
            if disc_errors:
                degraded.append(f"discovery failed ({'; '.join(sorted(set(disc_errors))[:2])})")
            if sweep_notes:
                n_live = sum(x[0] for x in sweep_notes)
                n_addr = sum(x[1] for x in sweep_notes)
                n_known = sum(x[2] for x in sweep_notes)
                notes.append(f"full sweep: {n_live} live host(s) of {n_addr} address(es) (answered a top port"
                             + (f", or already known: {n_known})" if n_known else ")"))
        else:
            _join_side()   # the active phase verifies passive claims too, so the side passes must be in

        if active_on:
            tips = list(all_tips)
            if udp_errs:
                # the UDP pass failed / timed out for these hosts: no UDP measurement, so no UDP closure
                with _apply_lock:
                    udp_probe_ips.difference_update(udp_errs)
                    degraded.append(f"udp scan incomplete on {len(set(udp_errs))} host(s)")
            if skip_deep:
                # Lead the notes: the scan summary keeps only the first few, and "the slow engines did not run"
                # is the one thing an operator must not miss — without this the run reads as a clean, complete
                # measurement (45.33.32.156's 21:35 scan showed only the BBOT notes).
                notes[:0] = [f"{len(skip_deep)} host(s) unchanged since the last deep pass · slow engines skipped"]
            if resumed:
                notes[:0] = [f"{len(resumed)} host(s) already finished by the interrupted scan this one resumes · "
                             "slow engines skipped"]
            if enrich_dead:
                # One aggregated note, not one per host: the scan summary only shows the first few notes.
                notes.append("web/TLS · " + ", ".join(f"{k} no answer on {v} host(s)" for k, v in sorted(enrich_dead.items()))
                             + " · their findings stay open")
            for ip in tips:   # hosts that never needed a deep worker (nothing slow to run on them)
                _fp_stamp(ip)
            db.get_conn().commit()
            if post_count["snap"]:
                notes.append(f"{post_count['snap']} page snapshot(s)")
            if post_count["mirror"]:
                notes.append(f"{post_count['mirror']} page(s) mirrored")
            for tid in active_by_target:
                db.get_conn().execute("UPDATE targets SET last_scan_at=?, last_scan_id=? WHERE id=?", (db.iso(), sid, tid))
            db.get_conn().commit()
        # ---------------- optional deep vulnerability scan (Nessus / OpenVAS) ----------------
        pol_deep = s.get("policy_deep")   # a scheduled scan's policy: off / due (the toggles below) / on
        if not deep and pol_deep == "on" and mode == "full" and not asset_ips and deep_engines_to_run(deep_engine_set(s), s):
            deep = True
            notes[:0] = ["Deep scan (scan policy)"]
        if not deep and mode == "full" and not asset_ips and pol_deep != "off":
            # the two Settings toggles that used to be read by nobody: a seed's first scan, and every
            # DEEP_RECHECK_DAYS after its last deep pass, run the engine without the operator clicking anything.
            reason = _auto_deep_reason(list(by_target), s, sid)
            if reason:
                deep = True
                notes[:0] = [f"Automatic deep scan ({reason})"]
        if deep or mode in ("nessus", "openvas"):
            # an explicit "deep scan · <engine>" request runs that engine, whatever the default engine setting says;
            # anything else obeys Settings → deep_scan_engine.
            engines = {mode} if mode in ("nessus", "openvas") else deep_engine_set(s)
            engines_to_run = deep_engines_to_run(engines, s)
            # the addresses the engine will assess, kept per seed so the cadence stamp lands only on seeds it
            # really covered — a whole sweep must not mark an untouched seed as deep scanned.
            hosts_by_tid = {tid: ([ip for ip in ips if db.one("SELECT 1 FROM hosts WHERE ip=? AND up=1", (ip,)) is not None]
                                  if ips is not None else
                                  [r["ip"] for r in db.rows("SELECT ip FROM hosts WHERE up=1 AND target_id=?", (tid,))])
                            for tid, (t, ips) in active_by_target.items()}
            scoped_hosts = excl.filter(sorted({ip for ips in hosts_by_tid.values() for ip in ips}))
            kept = set(scoped_hosts)
            deep_tids = [tid for tid, ips in hosts_by_tid.items() if any(ip in kept for ip in ips)]
            if not engines_to_run:
                blocked = deep_engine_blockers(engines, s)
                why = "; ".join(f"{DEEP_ENGINES.get(k, k)} {v}" for k, v in sorted(blocked.items())) \
                    or "no engine selected in Settings (deep_scan_engine is off)"
                notes.append("Deep scan: " + why + " — skipped")
            elif not scoped_hosts:
                notes.append("Deep scan: no host in scope to assess this run")
            else:
                for engine_key, engine_label in engines_to_run:
                    STATUS.update(total=1, done=0, phase=f"{engine_label.lower()} deep vulnerability scan")
                    # the engine polls a scanner of its own for as long as a whole scan, so it gets the cancel event:
                    # a cancelled scan stops the remote task instead of running on with nobody reading its results
                    cancel = STATUS.get("cancel_event")
                    if engine_key == "openvas":
                        res, err = sources.openvas_run(s, scoped_hosts, phase=lambda m: STATUS.update(phase=m), cancel=cancel)
                    else:
                        res, err = sources.nessus_run(s, scoped_hosts, phase=lambda m: STATUS.update(phase=m), cancel=cancel)
                    if err == sources.CANCELLED:
                        raise ScanCancelled(f"{engine_label} deep scan stopped")
                    if err:
                        notes.append(f"{engine_label}: {err}")
                        if engine_key == "nessus":
                            nessus_failed = True
                    else:
                        # It completed, so it may close findings of its own — even when this run found nothing. The
                        # cadence stamp used to sit inside `if res:`, so a clean deep pass overwrote nothing and the
                        # seed stayed "due" forever: `deep_scan_biweekly` then re-ran Nessus on every single scan.
                        deep_ran.add(engine_key)
                        for tid in deep_tids:
                            c.execute("UPDATE targets SET last_deep_scan_at=? WHERE id=?", (db.iso(), tid))
                        c.commit()
                    if res:
                        n = 0
                        for ip, nrec in res.items():
                            if tgt_of(ip) is None:
                                continue
                            _merge_rec(rec_for(ip), {"ports": [{"port": p, "proto": pr, "service": "", "product": "",
                                                                 "version": "", "source": engine_key} for p, pr in sorted(nrec["ports"])],
                                                      "vulns": nrec["vulns"], "source": engine_key,
                                                      "os_guess": nrec.get("os"), "os_source": nrec.get("os_source"),
                                                      "hostname": nrec.get("hostname")})
                            apply_ip(ip, partial=True)
                            n += 1
                        STATUS["done"] = 1
                        notes.append(f"{engine_label} imported findings for {n} hosts")

        if idpass["futs"]:
            pend = [f for f in idpass["futs"] if not f.done()]
            if pend:
                STATUS.update(phase=f"identifying unknown services · {len(pend)} host(s)")
                wait(pend, timeout=int(s.get("ident_host_timeout") or 120) + 90)
            idpass["pool"].shutdown(wait=False, cancel_futures=True)
        # ---------------- final apply: baseline diff (close ports, fix vulns, raise changes + alerts) ----------------
        # Only what this scan actually measured may close anything:
        #   * ports close only on hosts an active engine re-measured successfully (not excluded, nmap
        #     did not fail / time out, discovery did not fail in a fast-only scan), after N consecutive misses;
        #   * findings are fixed only by the engines that reported them, when those engines ran and did not fail for
        #     that host (a passive source that errored, a nuclei run that timed out, …), after N consecutive misses.
        final_partial = mode == "passive" or not (net_ran or deep_ran)
        close_vulns = "active" in phases or bool(deep_ran)
        # Any failed discovery lane means part of the scope was never measured; a successful nmap pass on the hosts we
        # did see cannot prove that a port on a host reached only by the failed shard is closed.
        ports_authoritative = net_ran and not disc_errors
        ran = set(deep_ran)
        passive_ips = set()
        if "passive" in phases:
            ran |= {x.strip().lower() for x in (s.get("passive_sources") or "internetdb").split(",") if x.strip()}
            ran.add("passive")
            ran |= bbot_ran   # only a BBOT run that completed may close the findings it reported
            passive_ips = {ip for _t, ip in small_ips}
        passive_names = {x.strip().lower() for x in (s.get("passive_sources") or "internetdb").split(",") if x.strip()} | {"passive"}
        if can_discover and "fast" in phases:
            choice = (s.get("tcp_discovery_engine") or "both").lower()
            chosen = {"naabu", "masscan"} if choice == "both" else {choice}
            ran |= {e for e in chosen if have(e)} or ({"nmap"} if use_nmap else set())
        if use_nmap and "active" in phases:
            ran |= {"nmap", "discovery", "active", "telecom"}
            # an engine that is not installed (or has no templates) did not run, whatever its toggle says
            if s.get("nuclei_enabled", "1") == "1" and have("nuclei") and sources.nuclei_templates():
                ran.add("nuclei")
            if s.get("enrich_enabled", "1") == "1":
                for eng in ("sslscan", "testssl", "whatweb", "wafw00f", "nikto"):
                    if s.get(f"{eng}_enabled", "1") == "1" and sources.tool_exe(eng):
                        ran.add(eng)
                if s.get("zap_enabled", "0") == "1" and sources.tool_exe("zap"):   # Complete profile only
                    ran.add("zap")
                # httpx / tlsx / katana, or the standard tool each falls back to when it is missing. Both names are
                # credited, so a header or certificate finding stored under either can close.
                for old, tool in (("httpx", "curl"), ("tlsx", "openssl"), ("katana", "hakrawler")):
                    if s.get(f"{old}_enabled", "1") == "1" and (sources.tool_exe(old) or sources.tool_exe(tool)):
                        ran.update({old, tool})
                if s.get("screenshot_enabled", "1") == "1":
                    ran.add("screenshot")

        def measured(ip):
            tid_ = tgt_of(ip)
            return (ports_authoritative and tid_ in active_by_target and tid_ not in unreliable_tids
                    and not excl.excluded(ip) and ip not in unreliable_ips)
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
                failed = set(failed_by_ip.get(ip, set()))
                nuc_skip = set(nuclei_skipped_by_ip.get(ip, ()))
            if ip not in passive_ips:
                failed |= passive_names   # no passive lookup for this address this scan (large range / scoped)
            if not measured(ip):
                failed |= {"nmap", "discovery", "active", "telecom", "naabu", "masscan"}
            _apply_host(sid, ip, r, s, fb(ip), partial=final_partial, target_id=tid,
                        close_vulns=close_vulns, udp_probed=probed_udp and measured(ip), ran_engines=ran,
                        close_ports=measured(ip), failed_engines=failed, nuclei_skipped=nuc_skip,
                        refuted=refuted_of(ip) if measured(ip) else ())
            if i % 10 == 0:
                c.commit()
        c.commit()
        for why_ in dict.fromkeys(disc_notes):
            if why_ not in notes:
                notes.append(why_)
        if silent_web:
            n_p = sum(len(v) for v in silent_web.values())
            notes.append(f"{n_p} web port(s) accepted the connection but sent no data")
        if shot_errs:
            notes.append(screenshot_note(shot_errs))
        notes += tool_notes_summary(tool_notes)
        if rate_stretch_note(STATUS):
            notes.append(rate_stretch_note(STATUS))
        if unreliable_ips:
            degraded.append(f"nmap verification incomplete on {len(unreliable_ips)} host(s) — their ports were not closed")
        if nuclei_failed:
            degraded.append(f"nuclei timed out / failed on {len(nuclei_failed)} host(s) — their findings stay open")
        for proxy_, eps in sorted(intercepted.items()):
            degraded.insert(0, f"TLS intercepted by {proxy_} on {len(eps)} port(s) of {len({ip for ip, _ in eps})} "
                               f"host(s) — the certificate was the scanner's own proxy, so no TLS result was kept there")
        if nuclei_partial:
            n_skips = sum(int(x.split()[-1]) for x in nuclei_partial)
            # leads the notes: the summary keeps only the first few, and "these ports were not re-measured" is
            # exactly the caveat that must not be pushed off the message by an informational one.
            notes[:0] = [f"nuclei gave up on {n_skips} target(s) across {len(nuclei_partial)} host(s) "
                         f"(unresponsive under load) · findings on those ports stay open"]
        # ---------------- identity: ASN + owner (whois/RDAP/routing) for every host that lacks it, so no table shows blanks ----------------
        stale = "COALESCE(identity_at,'')='' OR COALESCE(asn,'')=''"
        if by_target:
            tids = list(by_target)
            ph = ",".join("?" * len(tids))
            rows = c.execute(f"SELECT ip FROM hosts WHERE ({stale}) AND (target_id IN ({ph}) OR last_scan_id=?)", tids + [sid]).fetchall()
        else:
            rows = c.execute(f"SELECT ip FROM hosts WHERE ({stale})").fetchall()
        need = [r["ip"] for r in rows if db.ip_to_num(r["ip"]) is not None and intel.is_public(r["ip"])][:600]
        _ident_start(need)
        with ident["lock"]:
            futs = dict(ident["futs"])
        if futs:
            pending = [f for f in futs.values() if not f.done()]
            budget = max(0.0, float(s.get("identity_wait") or 20))
            STATUS.update(total=len(futs), done=len(futs) - len(pending),
                          phase=f"identity · ASN / whois · {len(futs)} hosts")
            deadline = time.monotonic() + budget
            while pending and time.monotonic() < deadline:
                _checkpoint(job)
                done_, pending = wait(pending, timeout=min(1.0, max(0.0, deadline - time.monotonic())))
                STATUS["done"] = len(futs) - len(pending)
            if pending:
                notes.append(f"owner lookup (RDAP / routing) still running for {len(pending)} host(s) after "
                             f"{int(budget)} s: their owner and ASN are filled in when it answers")
            with _apply_lock:
                why = sorted(set(ident_errs))
                n_bad = len(ident_errs)
            if why:
                notes.append(f"owner lookup failed for {n_bad} host(s): {why[0]}")
        if ident["pool"] is not None:
            # a lookup still running finishes in the background and writes its own host; a cancelled scan drops the queue
            ident["pool"].shutdown(wait=False, cancel_futures=bool(job.get("cancel_requested")))
        # ---------------- hosts in scope this authoritative scan could not reach: offline after N misses ----------------
        # Skip entirely if the scan was cancelled: a half-finished scan never reached most of its scope, so every
        # un-scanned host would be falsely marked offline. Same for an asset-level scan (it measured a handful of IPs)
        # and for a sweep whose discovery failed. A host is "seen" only when an ACTIVE engine got an answer from it —
        # an InternetDB record no longer keeps a dead host up. One silent scan is a miss; the host is marked offline
        # (and its ports closed) only after `port_close_misses` consecutive misses.
        down_tids = [tid for tid in active_by_target if tid not in baseline_tids and tid not in unreliable_tids]
        if (mode in ("full", "fast") and not asset_ips and net_ran and not disc_errors and down_tids
                and not job.get("cancel_requested")):
            ph = ",".join("?" * len(down_tids))
            need = _miss_threshold(s)
            cand = c.execute(f"SELECT ip, COALESCE(miss_count,0) mc FROM hosts WHERE up=1 AND target_id IN ({ph})", down_tids).fetchall()
            # and the live hosts inside each seed's range that another seed found first (hosts.target_id): this scan
            # swept their addresses too, so their silence is a miss like any other
            cand = list({r["ip"]: r for r in list(cand) + seed_range_live_hosts(
                c, [by_target[x][0].get("value") for x in down_tids])}.values())
            for row in cand:
                ip, mc = row["ip"], row["mc"] + 1
                if ip in active_seen or ip in unreliable_ips or excl.excluded(ip):
                    continue
                if mc < need:
                    c.execute("UPDATE hosts SET miss_count=? WHERE ip=?", (mc, ip))
                    continue
                c.execute("UPDATE hosts SET up=0, miss_count=? WHERE ip=?", (mc, ip))
                cid = _change(sid, ip, None, "host_down", "low", f"Host {ip} was reachable before but did not answer in {mc} consecutive scans")
                if s.get("alert_new_host") == "1":
                    _raise_alert("host_down", "low", ip, None, f"Host offline: {ip}", "Reachable before, unreachable now", cid)
                live = [(r_["port"], r_["proto"]) for r_ in db.rows(
                    "SELECT port, proto FROM ports WHERE ip=? AND state IN ('open','unverified')", (ip,))]
                # the host's ports have now been missed as often as the host itself: close them with it (UDP too,
                # and retire the findings they carried — a host that is offline has no open surface to report)
                for _ in range(need):
                    _miss_ports(sid, ip, live, s, False)
                    live = [(r_["port"], r_["proto"]) for r_ in db.rows(
                        "SELECT port, proto FROM ports WHERE ip=? AND state IN ('open','unverified')", (ip,))]
                    if not live:
                        break
                c.execute("UPDATE vulns SET status='fixed', miss_count=? WHERE ip=? AND status IN ('open','in-progress')",
                          (need, ip))
                c.execute("UPDATE hosts SET open_ports=0 WHERE ip=?", (ip,))
                findings.rescore_hosts([ip])   # nothing open is left to score: its old risk no longer applies
            c.commit()
        if cdn_ips:
            for ip, prov in cdn_ips.items():
                c.execute("UPDATE hosts SET cdn=? WHERE ip=?", (prov, ip))
            c.commit()
        # why each host this scan touched belongs to the organisation (seed, owned names in its certificate, RDAP
        # owner, owned ASN), and whether it is a CDN / shared-hosting / cloud address; a change of either is a change row
        try:
            from . import attribution
            attribution.refresh_hosts([r["ip"] for r in db.rows("SELECT ip FROM hosts WHERE last_scan_id=?", (sid,))],
                                      scan_id=sid, s=s)
        except Exception as e:  # noqa: BLE001 - attribution is context; it must never fail the scan
            logging.getLogger("easm.scanner").warning("attribution refresh failed: %s", e)
        for tid in by_target:
            c.execute("UPDATE targets SET last_scan_at=?, last_scan_id=? WHERE id=?", (db.iso(), sid, tid))
        total_ips = scope_total
        total_up = db.one("SELECT COUNT(*) n FROM hosts WHERE last_scan_id=? AND up=1", (sid,))["n"]
        total_ports = db.one("SELECT COUNT(*) n FROM ports WHERE last_scan_id=? AND state='open'", (sid,))["n"]
        # the scan summary counts the ACTIVE findings of this scan (easm/vulnview.py: open, measured by our engines or
        # confirmed / likely), the definition every page uses; vulns_found_all keeps every open finding it stored
        from . import vulnview
        vt_scan = vulnview.totals("v.last_scan_id=?", (sid,))
        total_vulns = vt_scan["active"]
        total_changes = db.one("SELECT COUNT(*) n FROM changes WHERE scan_id=?", (sid,))["n"]
        msg = "Baseline captured" if first_baseline else f"{total_changes} change(s)"
        if job.get("cancel_requested"):
            msg = "Cancelled · " + msg
        if degraded:
            # engine failures lead the message so a partial measurement never reads as a clean run
            msg += " · DEGRADED: " + "; ".join(degraded[:3])
        if notes:
            # The list carries everything the phases reported; the summary shows the first few, which the phases put
            # in front when a note says engines did not run. One more than three, so a material note never arrives
            # alone and pushes every other caveat off the message.
            msg += " · " + " · ".join(notes[:4])
        # A deep-scan engine being unreachable/blocked (Nessus, OpenVAS) is only a hard failure when the user
        # explicitly asked for a deep-only scan. In a full/fast/passive scan the deep stage is optional, so the
        # scan still succeeds (the skip is recorded as a note) instead of the whole run turning red.
        final_status = "error" if (nessus_failed and mode in ("nessus", "openvas")) else "ok"
        c.execute("""UPDATE scans SET status=?, finished_at=?, ips_total=?, ips_up=?, ports_found=?, vulns_found=?, vulns_found_all=?, changes=?, message=? WHERE id=?""",
                  (final_status, db.iso(), total_ips, total_up, total_ports, total_vulns, vt_scan["all"], total_changes, msg, sid))
        c.commit()
        db.backfill_os()   # the web/TLS phase learned banners the port phase never saw
        c.commit()
        STATUS.update(message=msg)
    except Exception as e:  # noqa: BLE001
        cancelled = isinstance(e, ScanCancelled)
        c.execute("UPDATE scans SET status=?, finished_at=?, message=? WHERE id=?", ("cancelled" if cancelled else "error", db.iso(), str(e)[:300], sid))
        c.commit()
        STATUS.update(message=str(e)[:300])
    finally:
        STATUS.update(running=False, phase="done")


_HOSTNAME_RE = re.compile(r"^(?=.{4,253}$)([a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z]{2,63}$")


_store_lock = threading.Lock()


def _store_subdomains(target_id, found, scan_id=None):
    """Upsert sub-domains; when the target already had some, raise a change/alert for each NEW one (change-driven feed).

    Locked: the "did this name exist before?" read and its write must not interleave, because the recon pass and BBOT
    now store names for the same seed concurrently — unguarded, both saw a brand-new name as absent and each raised
    its own change row and alert for it."""
    with _store_lock:
        return _store_subdomains_locked(target_id, found, scan_id)


def _store_subdomains_locked(target_id, found, scan_id=None):
    c = db.get_conn()
    t = db.iso()
    had = db.one("SELECT COUNT(*) n FROM subdomains WHERE target_id=?", (target_id,))["n"]
    n_new = 0
    for f in found:
        # only a real hostname may become a sub-domain row — single characters and punctuation from a malformed
        # source response were previously stored as "subdomains"
        host = str(f.get("host") or "").strip().lower()
        if not _HOSTNAME_RE.match(host) or "." not in host:
            continue
        f = {**f, "host": host}
        existed = db.one("SELECT 1 FROM subdomains WHERE target_id=? AND host=?", (target_id, f["host"]))
        c.execute("""INSERT INTO subdomains(target_id, host, ips, source, first_seen, last_seen) VALUES (?,?,?,?,?,?)
                     ON CONFLICT(target_id, host) DO UPDATE SET ips=excluded.ips, last_seen=excluded.last_seen""",
                  (target_id, f["host"], ",".join(f.get("ips") or []), f.get("source", ""), t, t))
        if not existed and had and scan_id:   # a genuinely new sub-domain appearing on an already-mapped target
            n_new += 1
            _change(scan_id, f["host"], 0, "new-subdomain", "info", f"New sub-domain discovered: {f['host']}")
    c.commit()
    return n_new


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
            _change(scan_id, f["host"], 443, "subdomain-takeover",
                    f["severity"], f"Dangling CNAME → {f['service']}: {f['evidence']}")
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


def _store_snapshot(r, snap, scan_id):
    """Record one page snapshot: text-change detection, favicon hash, login-form finding, and e-mail identities."""
    c = db.get_conn()
    ip, port = r["ip"], r["port"]
    prev = db.one("SELECT body_hash FROM web WHERE ip=? AND port=?", (ip, port)) or {}
    t = db.iso()
    c.execute("""UPDATE web SET body_hash=?, favicon_hash=COALESCE(?, favicon_hash), snapshot_path=COALESCE(?, snapshot_path),
                 login_form=? WHERE ip=? AND port=?""",
              (snap["body_hash"], snap.get("favicon_hash"), snap.get("snapshot_path"), snap["login_form"], ip, port))
    if prev.get("body_hash") and prev["body_hash"] != snap["body_hash"]:
        _change(scan_id, ip, port, "web-page-changed", "info", f"Page content changed since the last scan: {snap['url']}")
    # login form: a finding that exists only while the form is there (we never submit or test credentials)
    if snap["login_form"]:
        c.execute("""INSERT INTO vulns(ip, port, vuln_id, name, severity, cvss, source, status, first_seen, last_seen, last_scan_id, category, remediation)
                     VALUES (?,?,?,?,?,?,?, 'open', ?,?,?, 'Exposure', ?)
                     ON CONFLICT(ip,port,vuln_id) DO UPDATE SET last_seen=excluded.last_seen, last_scan_id=excluded.last_scan_id,
                     status=CASE WHEN vulns.status IN ('accepted','in-progress') THEN vulns.status ELSE 'open' END""",
                  (ip, port, "web-login-form", f"Login page exposed on {snap['url']}", "info", 0, "snapshot", t, t, scan_id,
                   "Restrict the login page to trusted networks or add MFA; confirm the form is expected to be public."))
    else:
        c.execute("UPDATE vulns SET status='fixed', last_seen=? WHERE ip=? AND port=? AND vuln_id='web-login-form' AND status='open'", (t, ip, port))
    # e-mail addresses printed on the page, for the seed the host belongs to
    if snap.get("emails") and r.get("target_id"):
        for em in snap["emails"]:
            c.execute("""INSERT INTO identities(target_id, value, type, source, context, scan_id, first_seen, last_seen)
                         VALUES (?,?,'email','web page',?,?,?,?) ON CONFLICT(target_id, value, type, source) DO UPDATE SET last_seen=excluded.last_seen""",
                      (r["target_id"], em, snap["url"], scan_id, t, t))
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


def seed_range_has_ports(c, value):
    """True when a host inside this IP / CIDR / range seed has a port on record, whichever seed found it."""
    span = db.seed_span(value)
    return bool(span and c.execute("""SELECT 1 FROM hosts h WHERE h.ip_num BETWEEN ? AND ?
                                      AND EXISTS (SELECT 1 FROM ports p WHERE p.ip=h.ip) LIMIT 1""", span).fetchone())


def seed_range_live_hosts(c, values):
    """Live hosts (ip, mc = miss_count) inside these IP / CIDR / range seeds, whichever seed found them."""
    out = []
    for v in values:
        span = db.seed_span(v)
        if span:
            out += c.execute("SELECT ip, COALESCE(miss_count,0) mc FROM hosts WHERE up=1 AND ip_num BETWEEN ? AND ?",
                             span).fetchall()
    return out


def due_targets(now=None):
    """Seeds whose own repeat interval has elapsed since their last scan ATTEMPT (finished, failed or cancelled).

    Keyed on the latest scans.started_at as well as targets.last_scan_at: a scan that errors before any phase stamps
    last_scan_at used to make the seed "due" again on the very next 60 s tick — a failing seed was relaunched every
    minute, forever. targets.last_attempt_at counts a batch scan's start too (its scan row has no target_id).

    A seed whose latest attempt was INTERRUPTED (the service restarted under it) is due again resume_interrupted_minutes
    after the restart instead of a whole interval later; the run that picks it up skips the slow engines on the hosts
    the interrupted one had finished (resume_window_hours)."""
    now = now or db.now()
    s = db.get_settings()
    weekly = s.get("weekly_scan_enabled") == "1"
    try:
        resume_min = max(0, int(s.get("resume_interrupted_minutes") or 0))
    except (TypeError, ValueError):
        resume_min = 0
    out = []
    for t in db.rows("""SELECT t.*, (SELECT MAX(s.started_at) FROM scans s WHERE s.target_id=t.id) last_attempt,
                               la.interrupted_at last_interrupted_at
                        FROM targets t LEFT JOIN scans la ON la.id=t.last_attempt_scan_id
                        WHERE t.enabled=1 AND (t.schedule_minutes>0 OR ?) ORDER BY t.id""", (1 if weekly else 0,)):
        # a seed's own repeat interval wins; with the weekly schedule on, every other seed repeats every 7 days
        minutes = int(t["schedule_minutes"] or 0) or 7 * 1440
        last = max([x for x in (t.get("last_scan_at"), t.get("last_attempt"), t.get("last_attempt_at")) if x] or [""])
        if not last or last < db.iso(now - timedelta(minutes=minutes)):
            out.append(t)
        elif resume_min and t.get("last_interrupted_at") and t["last_interrupted_at"] <= db.iso(now - timedelta(minutes=resume_min)):
            out.append(t)
    return out


def _seed_size(t):
    try:
        return max(1, int(db.parse_scope(t["value"])[2] or 1))
    except Exception:  # noqa: BLE001
        return 1


def plan_batches(due, s):
    """The scheduler's work list for these due seeds, in due order: [[seed row, ...], ...]. Seeds of up to
    scan_batch_ips addresses are packed together (at most scan_batch_ips addresses and scan_batch_seeds seeds per
    batch); a bigger seed, a seed pinned to a remote scanner, or every seed when batching is off (0) or the console
    is remote-only, is a list of its own."""
    try:
        cap_ips = max(0, int(s.get("scan_batch_ips") or 0))
        cap_seeds = max(1, min(4096, int(s.get("scan_batch_seeds") or 256)))   # sync push ids hold 4,096 per batch
    except (TypeError, ValueError):
        cap_ips, cap_seeds = 0, 256
    if cap_ips <= 0 or remote_only():
        return [[t] for t in due]
    items, cur, n = [], None, 0
    for t in due:
        size = _seed_size(t)
        if t.get("scanner_id") or size > cap_ips:
            items.append([t])
            continue
        if cur is None or n + size > cap_ips or len(cur) >= cap_seeds:
            cur, n = [], 0
            items.append(cur)
        cur.append(t)
        n += size
    return items


def _spread_quota(due_addrs, s, now):
    """daily_spread: how many addresses this tick may start, so the seeds due today are spread over the minutes left
    in the day (at least one item always starts when a slot is free). None = no limit."""
    if s.get("daily_spread", "0") != "1":
        return None
    local = now.astimezone() if now.tzinfo else now
    midnight = (local + timedelta(days=1)).replace(hour=0, minute=0, second=0, microsecond=0)
    ticks_left = max(1, int((midnight - local).total_seconds() // 60))
    return max(1, -(-due_addrs // ticks_left))


def scheduler_tick(now=None):
    """One scheduler pass. Returns the job ids started. A seed that is already being scanned (by itself, a batch or
    an all-seeds job) is skipped — it no longer stops the pass, which used to starve every seed after it — and the
    pass stops only when the concurrency cap is reached.

    Small due seeds are packed into batch scans (plan_batches): one masscan, one nmap / deep pool and one diff for up
    to scan_batch_ips addresses instead of a whole scan each. 2,000 due one-address seeds were 2,000 scans, three at
    a time, each paying masscan's start-up and 10 s wait, an nmap -sU and a job's fixed costs (bench_scale.py: ~32 h
    of tool time); as batches they are four scans."""
    s = db.get_settings()
    try:
        on = int(s.get("auto_scan_minutes") or 0) > 0 or s.get("weekly_scan_enabled") == "1"
    except (TypeError, ValueError):
        on = s.get("weekly_scan_enabled") == "1"
    if not on:
        return []
    now = now or db.now()
    cap = int(s.get("max_concurrent_scans") or 3)
    started = []
    from . import policy   # lazy: policy imports scanner for the full-sweep freshness rule
    busy, everything = busy_target_ids()
    if everything:
        return []   # an all-seeds job covers every seed
    due = [t for t in due_targets(now) if t["id"] not in busy]
    # a seed on its own profile is batched only with seeds on the same profile (one job runs one set of steps)
    by_prof, known = {}, (policy.profile_keys() if any(t.get("scan_profile") for t in due) else set())
    for t in due:
        by_prof.setdefault(policy.seed_profile(t, known) or "", []).append(t)
    items, item_prof = [], []
    for key, group in by_prof.items():
        for it in plan_batches(group, s):
            items.append(it)
            item_prof.append(key or None)
    quota = _spread_quota(sum(_seed_size(t) for t in due), s, now)
    sent = 0
    for item, prof in zip(items, item_prof):
        if quota is not None and sent >= quota:
            break
        # every recurring run gets the weekly policy, or the seed's own profile
        pol = policy.cadence_for(item[0], s, now)
        src = "seed" if prof else "cadence"   # already grouped by profile: run_scan need not look the seeds up again
        if len(item) == 1:
            jid = run_scan(item[0]["id"], trigger="scheduled", policy=pol, scan_profile=prof, profile_source=src,
                           seed_profiles=False)
        else:
            jid = run_scan(None, trigger="scheduled", policy=pol, target_ids=[t["id"] for t in item], scan_profile=prof,
                           profile_source=src, seed_profiles=False)
        if jid is not None:
            started.append(jid)
            sent += sum(_seed_size(t) for t in item)
            continue
        if sum(1 for j in jobs_snapshot() if j.get("running")) >= cap:
            break   # queue full — the rest stay due and go on a later tick
    return started


_SCHED = {"started": False}


def offline():
    """EASM_OFFLINE=1: this console has no internet (an offline VM install, scripts/vm.sh --offline). Nothing then
    reaches out on its own: no nuclei template refresh, no CVE score backfill at start-up. Scans and the laptop sync
    keep working; the templates are the ones baked into the image."""
    return os.environ.get("EASM_OFFLINE", "0").strip().lower() in ("1", "true", "yes")


def start_scheduler():
    """Start the background scheduler once per process (a second startup event — reload, tests — must not run two
    loops that race each other for the same due seeds)."""
    with _JOBS_LOCK:
        if _SCHED["started"]:
            return
        _SCHED["started"] = True

    def refresh_nuclei_templates():
        """nuclei's detection content is baked into the image at build time and goes stale: new CVE templates land
        every week. Refresh it once at start-up (after a delay) and then every `nuclei_template_days` (default 7)."""
        if not have("nuclei") or offline() or db.get_settings().get("nuclei_template_update", "0") != "1":
            return   # off by default: the image ships a pinned, stripped template set (egress.py)
        try:
            p = subprocess.run(["nuclei", "-update-templates", "-silent"], capture_output=True, text=True, timeout=900,
                               stdin=subprocess.DEVNULL, env=egress.tool_env())
            # a refresh brings back the templates that call out (interactsh / OAST): delete them again at once
            gone = egress.ensure_clean_templates(sources.nuclei_templates())
            logging.getLogger("easm.scheduler").info("nuclei templates refreshed rc=%s, %s that call out deleted",
                                                     p.returncode, gone)
        except Exception:  # noqa: BLE001 - offline scanners keep the templates they have
            logging.getLogger("easm.scheduler").exception("nuclei template refresh failed")

    def loop():
        last_backup = 0.0
        last_templates = time.time() - 6.9 * 86400   # first refresh ~2 hours after start-up, not on every restart
        while True:
            time.sleep(60)
            try:
                scheduler_tick()
            except Exception:  # noqa: BLE001 - the loop must survive, but a failure is logged, not hidden
                logging.getLogger("easm.scheduler").exception("scheduler tick failed")
            try:
                days = max(1, int(db.get_settings().get("nuclei_template_days") or 7))
            except (TypeError, ValueError):
                days = 7
            if time.time() - last_templates >= days * 86400 and not any_running():
                last_templates = time.time()
                threading.Thread(target=refresh_nuclei_templates, daemon=True, name="nuclei-template-refresh").start()
            # one consistent database backup a day; a failed backup is logged and retried on the next tick
            if time.time() - last_backup >= 86400:
                try:
                    db.backup_database()
                    last_backup = time.time()
                except Exception:  # noqa: BLE001
                    logging.getLogger("easm.scheduler").exception("database backup failed")
    threading.Thread(target=loop, daemon=True, name="easm-scheduler").start()


# ------------------------------------------------------------------ Scan Policies: what each step will run
def command_preview(pol, s=None, profile=None):
    """{step: [{tool, cmd, kind, note}]} — the commands a scan under this policy runs, built by the SAME builders the
    pipeline calls (_disc_cmd, _ping_cmd, _nmap_detail_cmd, _nmap_udp_cmd, nuclei_cmd) with the policy's effective
    settings, against documentation-range example targets. The web / TLS / crawl commands mirror easm/enrich.py.
    kind: "cmd" = a process the scanner starts, "http" = an API call (no packets to the target)."""
    from . import policy as _policy
    s = _policy.effective_settings(dict(s or db.get_settings()), pol, profile)   # profile: whose tuning applies
    rng, host, url = "198.51.100.0/24", "198.51.100.10", "https://198.51.100.10:443"
    top = f"<top-{s.get('warm_top_ports') or 1000}+major+known-open-ports>"
    rate = ratebudget.discovery_rate(s)
    engines = pol.get("engines") or []
    per = max(1, rate // max(1, len(engines)))
    mwait = ratebudget.masscan_wait(s)
    out = {}

    def add(step, tool, cmd, note="", kind="cmd"):
        out.setdefault(step, []).append({"tool": tool, "cmd": cmd if isinstance(cmd, str) else " ".join(str(c) for c in cmd),
                                         "kind": kind, "note": note})
    passive = set(pol.get("passive") or [])
    if "internetdb" in passive:
        add("passive", "internetdb", f"GET https://internetdb.shodan.io/{host}", "ports, CVEs and names Shodan already recorded", "http")
    if "crtsh" in passive:
        add("passive", "crtsh", "GET https://crt.sh/?q=%25.example.com&output=json", "certificate-transparency names", "http")
    if "reputation" in passive:
        feeds = [_policy.REPUTATION_LABEL[t] for t in _policy.REPUTATION_TOKENS if t in (pol.get("reputation_feeds") or [])]
        add("passive", "reputation", f"GET {' / '.join(feeds) or 'no feed chosen'} for {host}",
            "only the chosen feeds that have a key or keyless access", "http")
    if "subfinder" in passive:
        add("passive", "subfinder", enrich.subfinder_cmd("subfinder", "example.com", s), "domain seeds only; passive sources")
        add("passive", "assetfinder", ["assetfinder", "--subs-only", "example.com"], "beside subfinder, at the same time")
    if "dnsx" in passive:
        add("passive", "dnsx", enrich.dnsx_cmd("dnsx", s), "names on stdin, this machine's resolver (dig -f when dnsx is missing)")
    if "takeover" in passive:
        add("passive", "takeover", "resolve each sub-domain's CNAME and match it against known takeover fingerprints", "", "http")
    if "osint" in passive:
        srcs = [_policy.OSINT_LABEL[t] for t in _policy.OSINT_SOURCES if t in (pol.get("osint_sources") or [])]
        add("passive", "osint", f"GET {' · '.join(srcs) or 'no source chosen'} for example.com", "domain seeds only; keyed sources need their key", "http")
    if pol.get("ports") != "off" and engines:
        full = pol["ports"] == "full"
        if full:
            one_max = s.get("full_sweep_one_stage_max") or "256"
            for e in engines:
                add("ports", e, _disc_cmd(e, rng, True, None, per, wait=mwait),
                    f"one pass: all 65,535 ports on every address, for a range of up to {one_max} addresses whose pass "
                    f"fits full_sweep_one_stage_secs ({s.get('full_sweep_one_stage_secs') or 0} s; 0 = no time rule) at "
                    f"{rate:,} packets/s — one address takes ~{round(full_sweep_secs_per_addr(s))} s")
            if s.get("full_sweep_live_only", "1") == "1":
                add("ports", " + ".join(engines), f"a range larger than {one_max} addresses: two stages — top ports across the "
                    "range, then all 65,535 ports on the hosts that answered plus the hosts the seed already knows",
                    "larger ranges only", "http")
        else:
            for e in engines:
                add("ports", e, _disc_cmd(e, rng, full, None if full else top, per, wait=mwait),
                    "all 65,535 ports" if full else "top ports")
            if pol["ports"] == "auto":
                add("ports", "nmap + " + " + ".join(engines), "when this seed's full sweep is due (Settings → full sweep days): the "
                    "two-stage full sweep instead — top ports across the range, then all 65,535 ports on the hosts that answered or are already known",
                    "full sweep when due", "http")
    if pol.get("ports") != "off" and engines:
        add("ports", "rate", f"packet-rate ceiling {ratebudget.total(s):,} packets/s for every scanner at once "
            f"(Settings → scan_rate_pps): discovery sweeps at {rate:,}/s, each nmap verify / UDP run at up to "
            f"{ratebudget.probe_rate(s):,}/s; a run waits for its share when the ceiling is in use",
            "rate", "http")
    if pol.get("verify"):
        add("verify", "nmap", _nmap_detail_cmd(host, [22, 80, 443], "standard", s),
            f"nmap mode {s.get('nmap_mode') or 'standard'}, on the ports discovery found (example: 22, 80, 443); "
            "one nmap per live host, several hosts at once (verify_workers)")
        if (s.get("nmap_mode") or "standard") != "fast" and s.get("nmap_identify_unknown", "1") == "1":
            add("verify", "nmap", _nmap_ident_cmd(host, [5060, 7000], s),
                "second look, only at ports the first pass could not identify (example: 5060, 7000): every version "
                "probe + the port's own banner; a port nothing identifies stays 'unknown', never named from its number")
    if pol.get("udp"):
        add("udp", "nmap", _nmap_udp_cmd(host, s)[0], "major UDP services")
    if pol.get("katana"):
        add("katana", "katana", enrich.katana_cmd("katana", "<web-urls.txt>", int(s.get("katana_timeout") or 90)),
            "same host only (hakrawler when katana is missing)")
    if pol.get("nuclei"):
        add("nuclei", "nuclei", nuclei_cmd("<web-urls.txt>", "<findings.jsonl>", "web", s),
            "web pass · non-intrusive templates; no interactsh (-ni), no update (-duc), OAST templates deleted from the image")
        add("nuclei", "nuclei", nuclei_cmd("<ip:port of the other services.txt>", "<findings.jsonl>", "network", s),
            "network pass · SSH / FTP / SMTP / TLS templates only")
    web = {
        "httpx": enrich.httpx_cmd("httpx", s),
        "tlsx": enrich.tlsx_cmd("tlsx", host, 443),
        "sslscan": ["sslscan", "--no-colour", "--no-failed", "--xml=-", f"{host}:443"],
        "testssl": ["testssl", *enrich.TESTSSL_ARGS, "--jsonfile", "<report.json>", f"{host}:443"],
        "nikto": enrich.nikto_command("nikto", host, 443, "https", int(s.get("nikto_timeout") or 40), "<report.json>"),
        "zap": ["java", "-Xmx512m", "-jar", "/opt/zap/zap-<version>.jar", "-cmd", "-silent", "-dir", "<fresh home>",
                "-host", "127.0.0.1", "-port", "<free port>", "-config", "start.checkForUpdates=false", "...",
                "-config", "network.connection.timeoutInSecs=10",
                "-autorun", "<plan.yaml: spider 1 min, passiveScan-wait, report traditional-json>"],
        "whatweb": ["whatweb", "--log-json=-", "--no-errors", "-a", "1", url],
        "wafw00f": ["wafw00f", "-a", "-o", "-", url],
    }
    for t in pol.get("web") or []:
        if t in web:
            add("web", t, web[t],
                {"httpx": "each host's web URLs on stdin, one run (curl + whatweb when httpx is missing)",
                 "tlsx": "each TLS port (openssl s_client when tlsx is missing)", "nikto": "first two web ports of each host that answered HTTP, with the scheme that answered",
                 "testssl": f"first TLS port per host, {s.get('testssl_timeout') or 90} s; a run cut short keeps the checks it finished",
                 "zap": f"passive baseline (no active scan) on the first two web ports of each host that answered HTTP and do not "
                        f"only redirect elsewhere, {s.get('zap_timeout') or 180} s each"}.get(t, ""))
    if pol.get("screenshots", pol.get("mirror")):
        add("screenshots", "chromium", ["chromium", "--headless=new", "--disable-background-networking", "--disable-component-update",
                                        "--host-resolver-rules=MAP * ~NOTFOUND", "--window-size=1280,800", "--screenshot=<file>", url + "/"],
            "screenshot of each service's home page; nothing but the target is contacted")
    if pol.get("mirror"):
        add("mirror", "mirror", f"GET each page linked from https://{host}/ (same host, 3 clicks deep, up to "
                                f"{s.get('mirror_pages_per_host') or 100} pages), keep its HTML, then screenshot up to "
                                f"{s.get('page_shots_per_host') or 8} of them", "site mirror", "http")
    if pol.get("identity"):
        add("identity", "rdap", f"GET https://rdap.org/ip/{host} · RIPEstat routing for the ASN", "owner / ASN / country", "http")
    if pol.get("deep") != "off":
        add("deep", (s.get("deep_scan_engine") or "nessus").split(",")[0],
            "Nessus / OpenVAS REST API: create a scan for the live hosts, launch it, poll, import the results",
            "every run" if pol.get("deep") == "on" else "when due (first scan / every 14 days)", "http")
    # the discovery and nmap-mode steps show the same commands as the sweep and the verification they set
    if out.get("ports"):
        out["engines"] = list(out["ports"])
    if out.get("verify"):
        out["nmap_mode"] = list(out["verify"])
    return out

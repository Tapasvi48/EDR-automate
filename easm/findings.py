"""Finding logic that sits on top of what the engines measured, with no network of its own:

  service exposure   an open port whose service should not face the internet (RDP, SMB, Telnet, databases, Docker API,
                     VNC, X11, ICS protocols ...) becomes a finding, graded by how it is usually abused. Only for ports
                     one of our engines confirmed open: a third-party claim or a bare masscan sighting earns nothing.
  NSE exposure       the safe nmap scripts that ask a service what it is (redis-info, mongodb-info, memcached-info,
                     vnc-info, ftp-anon, x11-access, smb2-security-mode, sshv1, rsync-list-modules, nfs-showmount,
                     couchdb-databases) read as "answers without authentication" findings.
  host risk          one 0-100 number per host from its open ports and open findings: severity, CISA KEV, EPSS,
                     how exposed the service is, and how many serious findings pile up.

Everything here is pure (records in, records out) so the unit tests drive it with recorded tool output."""
import re

# ------------------------------------------------------------------ service exposure
# (id, services (nmap service names, exact), product regex, usual ports (documentation only: a finding needs the
#  service identified), name, severity, cvss, remediation)
_DB_FIX = "Keep the database on a private network; allow only the application servers (firewall / security group)."
EXPOSURE_RULES = (
    ("exposed-docker-api", {"docker"}, r"\bDocker\b", {2375}, "Docker Engine API exposed to the internet", "critical", 9.8,
     "Never expose the Docker API; use SSH or TLS client certificates and a firewall."),
    ("exposed-rdp", {"ms-wbt-server", "rdp"}, r"Remote Desktop|Terminal Services|xrdp", {3389},
     "Remote Desktop (RDP) exposed to the internet", "high", 7.5,
     "Put RDP behind a VPN or an RD Gateway with MFA; do not expose 3389."),
    ("exposed-smb", {"microsoft-ds", "netbios-ssn", "smb"}, r"\bSamba\b|Windows .*microsoft-ds", {445, 139},
     "SMB / NetBIOS file sharing exposed to the internet", "high", 8.1,
     "Block 139/445 at the edge; SMB must never face the internet."),
    ("exposed-telnet", {"telnet"}, r"telnetd", {23}, "Telnet (clear-text remote login) exposed", "high", 7.5,
     "Turn Telnet off and use SSH; block 23 at the edge."),
    ("exposed-vnc", {"vnc", "vnc-http"}, r"\bVNC\b", {5900, 5901}, "VNC remote control exposed to the internet", "high", 7.5,
     "Put VNC behind a VPN; never expose it directly."),
    ("exposed-x11", {"x11"}, r"\bX11\b", set(range(6000, 6010)), "X11 display server exposed", "high", 7.5,
     "Disable TCP listening on the X server (-nolisten tcp) and block 6000-6063."),
    ("exposed-database-nosql", {"redis", "mongodb", "mongod", "memcached", "couchdb", "cassandra", "elasticsearch",
                                "riak", "neo4j", "influxdb", "zookeeper"},
     r"Redis|MongoDB|Memcached|CouchDB|Cassandra|Elasticsearch|InfluxDB|Neo4j|ZooKeeper|etcd", {6379, 27017, 11211, 5984, 9042, 9200, 9300},
     "Database exposed to the internet (often without authentication by default)", "high", 7.5, _DB_FIX),
    ("exposed-database", {"mysql", "postgresql", "ms-sql-s", "ms-sql", "oracle-tns", "oracle", "db2", "ibm-db2", "sybase",
                          "mssql"}, r"MySQL|MariaDB|PostgreSQL|Microsoft SQL Server|Oracle TNS", {3306, 5432, 1433, 1521},
     "Database server exposed to the internet", "medium", 6.5, _DB_FIX),
    ("exposed-kubernetes", {"etcd", "etcd-client", "kubernetes", "kubelet"}, r"Kubernetes|kubelet|etcd", {2379, 6443, 10250},
     "Kubernetes / etcd control plane exposed to the internet", "high", 8.1,
     "Restrict the API server, kubelet and etcd to the cluster network or an allow-list."),
    ("exposed-nfs", {"nfs", "rpcbind", "mountd", "nfs_acl"}, r"\bNFS\b|rpcbind", {111, 2049},
     "NFS / RPC portmapper exposed to the internet", "medium", 5.3, "Block 111 and 2049 at the edge."),
    ("exposed-ldap", {"ldap", "ldaps", "ldapssl", "globalcatLDAP", "globalcatLDAPssl"}, r"Active Directory LDAP|OpenLDAP",
     {389, 636, 3268, 3269}, "LDAP directory exposed to the internet", "medium", 5.3,
     "Do not expose directory services; allow only the systems that need them."),
    ("exposed-snmp", {"snmp"}, r"\bSNMP", {161}, "SNMP exposed to the internet", "medium", 5.3,
     "Block SNMP at the edge, use SNMPv3 with authentication, and drop the default communities."),
    ("exposed-winrm", {"wsman", "wsmans", "winrm"}, r"WinRM", {5985, 5986}, "Windows Remote Management (WinRM) exposed",
     "medium", 5.3, "Allow WinRM only from management networks."),
    ("exposed-rsync", {"rsync"}, r"\brsync\b", {873}, "rsync daemon exposed to the internet", "medium", 5.3,
     "Require authentication on every module and keep rsync off the internet."),
    ("exposed-rmi", {"java-rmi", "rmiregistry"}, r"Java RMI", {1099}, "Java RMI registry exposed to the internet", "medium", 6.5,
     "Keep RMI off the internet: it is a common deserialization attack path."),
    ("exposed-ipmi", {"asf-rmcp", "ipmi"}, r"\bIPMI\b", {623}, "IPMI / BMC management exposed to the internet", "high", 8.1,
     "Put BMC / IPMI interfaces on an isolated management network."),
    ("exposed-tftp", {"tftp"}, r"\bTFTP\b", {69}, "TFTP (no authentication) exposed to the internet", "medium", 5.3,
     "Turn TFTP off or restrict it to the devices that boot from it."),
    ("exposed-ftp", {"ftp"}, r"FTP", {21}, "FTP (clear-text file transfer) exposed", "low", 3.7,
     "Replace FTP with SFTP / FTPS, or restrict it to known addresses."),
    ("exposed-mqtt", {"mqtt"}, r"\bMQTT\b|Mosquitto", {1883}, "MQTT broker without TLS exposed", "medium", 5.3,
     "Use MQTT over TLS (8883) with authentication; block 1883 at the edge."),
    ("exposed-ics", {"modbus", "iso-tsap", "s7comm", "dnp", "dnp3", "bacnet", "EtherNetIP-2", "enip", "iec-104", "fins"},
     r"Modbus|Siemens S7|BACnet|DNP3|EtherNet/IP|IEC 60870", {502, 102, 20000, 44818, 47808, 2404},
     "Industrial control (ICS / OT) protocol exposed to the internet", "critical", 9.1,
     "Take the controller off the internet; reach it only through a secured OT remote-access path."),
)
_UNKNOWN_SVC = {"", "unknown", "tcpwrapped"}
# An exposure finding says "this service faces the internet"; a probe on the same port that proved the service hands
# out data without authentication is the same issue, measured more precisely. One row per real issue: the proven
# finding stands, the exposure is folded into it (its engine stays on the row's source).
SUBSUMED_BY = {
    "exposed-docker-api": ("docker-api-unauthenticated",),
    "exposed-vnc": ("vnc-no-auth",),
    "exposed-x11": ("x11-open-access",),
    "exposed-database-nosql": ("redis-unauthenticated", "mongodb-unauthenticated", "memcached-unauthenticated",
                               "couchdb-unauthenticated", "elasticsearch-unauthenticated"),
    "exposed-ftp": ("ftp-anonymous-login",),
    "exposed-snmp": ("snmp-public-community",),
    "exposed-nfs": ("nfs-exports-listed",),
    "exposed-rsync": ("rsync-modules-listed",),
}


def subsumed(vulns):
    """(kept, folded): the exposure findings that a stronger finding on the same port subsumes are taken out of
    `vulns`; folded lists (exposure id, port, the stronger id) so the caller can fold a stored row too."""
    have = {(v.get("vuln_id"), v.get("port") or 0) for v in vulns or []}
    kept, folded = [], []
    for v in vulns or []:
        strong = next((x for x in SUBSUMED_BY.get(v.get("vuln_id"), ()) if (x, v.get("port") or 0) in have), None)
        if strong:
            folded.append((v["vuln_id"], v.get("port") or 0, strong))
        else:
            kept.append(v)
    return kept, folded


def exposure_findings(ports, have=()):
    """Exposure findings for confirmed-open ports. `ports`: [{port, proto, service, product, extrainfo, state?}];
    a port dict with state other than "open" is skipped. `have`: {(vuln_id, port)} already recorded."""
    out, have = [], set(have)
    for p in ports or []:
        if p.get("state", "open") != "open" or not p.get("port"):
            continue
        svc = str(p.get("service") or "").lower()
        svc = svc.split("/", 1)[1] if svc.startswith("ssl/") else svc
        prod = " ".join(str(p.get(k) or "") for k in ("product", "extrainfo"))
        for vid, names, prx, fports, name, sev, cvss, fix in EXPOSURE_RULES:
            # the service nmap (or a banner we read) identified — never the port number: an unidentified 3389 is an
            # open port, not "RDP exposed" (user rule, Dec 24). `fports` stays only as documentation of the usual port.
            hit = svc in {n.lower() for n in names} or (prod.strip() and re.search(prx, prod, re.I))
            if not hit:
                continue
            if vid == "exposed-docker-api" and (p["port"] == 2376 or svc.startswith("docker-s")):
                break   # 2376 is the TLS (client-certificate) port: not an unauthenticated API by itself
            if any((x, p["port"]) in have for x in SUBSUMED_BY.get(vid, ())):
                break   # a probe already proved the stronger issue on this port
            if (vid, p["port"]) not in have:
                have.add((vid, p["port"]))
                what = " ".join(x for x in (p.get("product") or svc or "", p.get("version") or "") if x).strip()
                out.append({"port": p["port"], "vuln_id": vid, "name": name + (f" ({what})" if what else ""),
                            "severity": sev, "cvss": cvss, "source": "nmap", "category": "Service exposure",
                            "kev": 0, "epss": 0, "remediation": fix,
                            "info": {"service": svc, "product": p.get("product") or "", "proto": p.get("proto") or "tcp"}})
            break
        # SNMP that answered nmap's version probe with the "public" community
        if svc == "snmp" and re.search(r"\bpublic\b", str(p.get("extrainfo") or ""), re.I) and ("snmp-public-community", p["port"]) not in have:
            have.add(("snmp-public-community", p["port"]))
            out.append({"port": p["port"], "vuln_id": "snmp-public-community", "name": "SNMP answers the default 'public' community",
                        "severity": "high", "cvss": 7.5, "source": "nmap", "category": "Unauthenticated service",
                        "kev": 0, "epss": 0, "remediation": "Remove the public / private communities; use SNMPv3 with authentication.",
                        "info": {"extrainfo": str(p.get("extrainfo") or "")[:200]}})
    return subsumed(out)[0]


# ------------------------------------------------------------------ nmap safe scripts that show missing authentication
# Every one is in nmap's "safe" category and talks only to the port it runs on (its portrule limits it to that service,
# so a host without the service pays nothing). ftp-anon and x11-access are also in "default", which the standard and
# thorough nmap modes already ran. None brute-forces: ftp-anon tries the anonymous account only.
NSE_EXPOSURE_SCRIPTS = ("ftp-anon", "redis-info", "mongodb-info", "mongodb-databases", "memcached-info", "vnc-info",
                        "x11-access", "smb2-security-mode", "sshv1", "rsync-list-modules", "nfs-showmount",
                        "couchdb-databases")
_AUTH_ERR = re.compile(r"authentication required|requires authentication|not authorized|unauthorized|NOAUTH|"
                       r"auth(entication)? failed|^\s*ERROR", re.I | re.M)


def _redis(text):
    if re.search(r"Version:\s*\d", text) and not _AUTH_ERR.search(text):
        return ("redis-unauthenticated", "Redis answers without authentication", "critical", 9.8,
                "Require a password / ACL (requirepass), bind Redis to private addresses and block 6379 at the edge.")


def _mongo(text):
    if re.search(r"Server status|databases|totalSize|\bname\s*=", text, re.I) and not _AUTH_ERR.search(text):
        return ("mongodb-unauthenticated", "MongoDB answers without authentication", "critical", 9.8,
                "Turn on MongoDB authentication (security.authorization), bind to private addresses, block 27017.")


def _memcached(text):
    if re.search(r"Process ID|Uptime|Server time|Version", text, re.I) and not _AUTH_ERR.search(text):
        return ("memcached-unauthenticated", "Memcached answers without authentication", "high", 7.5,
                "Bind memcached to private addresses (-l), disable UDP (-U 0) and block 11211 at the edge.")


def _vnc(text):
    if re.search(r"None \(1\)|does not require authentication", text, re.I):
        return ("vnc-no-auth", "VNC server requires no authentication", "critical", 9.8,
                "Set a VNC password (or SSO), and keep VNC off the internet.")


def _ftp(text):
    if re.search(r"Anonymous FTP login allowed", text, re.I):
        writable = bool(re.search(r"writ(e)?able", text, re.I))
        return ("ftp-anonymous-login", "Anonymous FTP login allowed" + (" (writable)" if writable else ""),
                "high" if writable else "medium", 7.5 if writable else 5.3,
                "Disable anonymous FTP unless it is a deliberate public mirror; never allow anonymous writes.")


def _x11(text):
    if re.search(r"X server access is granted", text, re.I):
        return ("x11-open-access", "X11 server accepts any client", "critical", 9.1,
                "Enable X access control (xhost -) and stop the X server listening on TCP.")


def _smb_signing(text):
    if re.search(r"signing enabled but not required|signing is disabled|disabled \(dangerous", text, re.I):
        return ("smb-signing-not-required", "SMB message signing not required", "medium", 5.3,
                "Require SMB signing (RequireSecuritySignature) and keep SMB off the internet.")


def _sshv1(text):
    if re.search(r"supports SSHv1", text, re.I):
        return ("ssh-protocol-v1", "SSH protocol version 1 supported", "high", 7.4,
                "Disable SSH protocol 1 (Protocol 2 only).")


def _rsync(text):
    mods = [ln.strip() for ln in text.splitlines() if ln.strip() and not _AUTH_ERR.search(ln)]
    if mods:
        return ("rsync-modules-listed", "rsync lists its modules without authentication", "medium", 5.3,
                "Hide the module list (list = false) and require auth users on every module.")


def _nfs(text):
    exports = [ln.strip() for ln in text.splitlines() if ln.strip().startswith("/")]
    if exports:
        world = any(re.search(r"(\s|^)\*(\s|$)|everyone", e) for e in exports)
        return ("nfs-exports-listed", "NFS exports listed to the internet" + (" (world-mountable)" if world else ""),
                "high" if world else "medium", 7.5 if world else 5.3,
                "Restrict exports to named clients and block 111 / 2049 at the edge.")


def _couch(text):
    if text.strip() and not _AUTH_ERR.search(text) and re.search(r"\w", text):
        return ("couchdb-unauthenticated", "CouchDB lists its databases without authentication", "high", 7.5,
                "Turn on CouchDB authentication (require_valid_user) and keep 5984 off the internet.")


_NSE_EXPOSURE = {"redis-info": _redis, "mongodb-info": _mongo, "mongodb-databases": _mongo, "memcached-info": _memcached,
                 "vnc-info": _vnc, "ftp-anon": _ftp, "x11-access": _x11, "smb2-security-mode": _smb_signing,
                 "smb-security-mode": _smb_signing, "sshv1": _sshv1, "rsync-list-modules": _rsync,
                 "nfs-showmount": _nfs, "couchdb-databases": _couch}


def nse_exposure(sid, text, port):
    """A finding from one exposure script's output, or None."""
    fn = _NSE_EXPOSURE.get(sid)
    got = fn(text or "") if fn else None
    if not got:
        return None
    vid, name, sev, cvss, fix = got
    return {"port": port, "vuln_id": vid, "name": name, "severity": sev, "cvss": cvss, "source": "nmap-nse",
            "category": "Unauthenticated service" if "unauth" in vid or "no-auth" in vid or "anonymous" in vid or "open-access" in vid
            else "Misconfiguration", "kev": 0, "epss": 0, "remediation": fix,
            "info": {"script": sid, "output": (text or "")[:600]}}


# ------------------------------------------------------------------ host risk (0-100)
_SEV_BASE = {"critical": 85, "high": 65, "medium": 40, "low": 15, "info": 0, "unknown": 5}
# a CVE matched only by the product version (vulners / cve-match) is a lead, not a measured weakness
_VERSION_ONLY = {"nmap-vulners", "cve-match", "internetdb", "shodan", "vulners"}


def finding_score(v):
    """0-100 for one open finding: its severity, raised by CISA KEV (exploited in the wild) and by EPSS (likely to be
    exploited in the next 30 days), lowered a little when it rests on a version match alone."""
    sev = str(v.get("severity") or "unknown").lower()
    score = _SEV_BASE.get(sev, 5)
    try:
        cvss = float(v.get("cvss") or 0)
    except (TypeError, ValueError):
        cvss = 0.0
    if cvss:
        score = max(score, int(cvss * 9))       # CVSS 9.8 -> 88, 7.5 -> 67
    try:
        epss = float(v.get("epss") or 0)
    except (TypeError, ValueError):
        epss = 0.0
    if v.get("kev"):
        score = max(score, 95)
    elif epss >= 0.5:
        score += 12
    elif epss >= 0.1:
        score += 6
    srcs = {t.strip().lower() for t in re.split(r"[+,]", str(v.get("source") or "")) if t.strip()}
    if str(v.get("confidence") or "") == "possible" and not v.get("kev"):
        # a version match on a distro build / an imprecise version, or a third-party claim (easm/confidence.py): a
        # lead that must not make the host read as critical on its own
        score = int(score * 0.6)
    elif srcs and srcs <= _VERSION_ONLY and not v.get("kev"):
        score -= 10
    return max(0, min(100, score))


def host_risk(port_risks, vulns):
    """One 0-100 number for a host. The worst of (most exposed open service, worst open finding), plus a little for
    each further serious finding (two KEV CVEs are worse than one), capped at 100.
    `port_risks`: exposure weights of the confirmed-open ports (scanner.port_risk). `vulns`: open finding dicts."""
    exposure = max([int(x or 0) for x in port_risks] or [0])
    scores = sorted((finding_score(v) for v in vulns or []), reverse=True)
    worst = scores[0] if scores else 0
    serious = [x for x in scores[1:] if x >= 60]
    bonus = min(10, 2 * len(serious)) + (3 if sum(1 for v in vulns or [] if v.get("kev")) > 1 else 0)
    return max(0, min(100, max(exposure, worst) + (bonus if worst >= 40 else 0)))


def rescore_hosts(ips):
    """Re-score these hosts from their stored open ports and open / in-progress findings, as a scan would. A triage
    change (false positive, risk accepted, fixed, re-opened) changes what counts, and the host's risk used to stay
    at the old number until its next scan. -> hosts whose score changed."""
    from . import db   # lazy: this module is also imported where no database is set up
    c = db.get_conn()
    n = 0
    for ip in sorted({str(x) for x in ips or () if x}):
        h = db.one("SELECT risk FROM hosts WHERE ip=?", (ip,))
        if not h:
            continue
        ports = [r["risk"] or 0 for r in db.rows("SELECT risk FROM ports WHERE ip=? AND state='open'", (ip,))]
        vulns = db.rows("SELECT severity, cvss, kev, epss, source, confidence FROM vulns WHERE ip=? AND status IN ('open','in-progress')", (ip,))
        new = host_risk(ports, vulns)
        if new != (h["risk"] or 0):
            c.execute("UPDATE hosts SET risk=? WHERE ip=?", (new, ip))
            n += 1
    return n

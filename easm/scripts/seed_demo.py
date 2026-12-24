"""Fill an EMPTY Aether EASM database with realistic demo data, so the console can be reviewed, demoed and screenshotted
without scanning anything. Addresses come from 198.18.0.0/15 (reserved for benchmarking, RFC 2544) so nothing real is
ever named.

    EASM_DB_PATH=/tmp/demo.db python -m easm.scripts.seed_demo --hosts 1500

Refuses to touch a database that already holds hosts unless --force is given. Never run it against a real console.
"""
import argparse
import ipaddress
import json
import os
import random
import sys
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
from easm import db  # noqa: E402

SERVICES = [(443, "https", "nginx", "1.24.0"), (80, "http", "nginx", "1.24.0"), (22, "ssh", "OpenSSH", "8.9p1"),
            (8443, "https-alt", "Apache httpd", "2.4.57"), (3389, "ms-wbt-server", "Microsoft Terminal Services", ""),
            (25, "smtp", "Postfix smtpd", ""), (53, "domain", "ISC BIND", "9.16.1"), (161, "snmp", "net-snmp", "5.9"),
            (8080, "http-proxy", "Jetty", "9.4.43"), (3306, "mysql", "MySQL", "5.7.42"), (5432, "postgresql", "PostgreSQL", "13.4"),
            (23, "telnet", "Cisco IOS telnetd", ""), (179, "bgp", "", ""), (500, "isakmp", "", ""), (1723, "pptp", "", ""),
            (9200, "http", "Elasticsearch REST API", "7.10.2"), (6379, "redis", "Redis key-value store", "6.0.9")]
RISKY = {23: 80, 3389: 70, 3306: 75, 5432: 70, 6379: 85, 9200: 85, 161: 55, 1723: 50}
VULNS = [("CVE-2023-44487", "HTTP/2 Rapid Reset", "high", 7.5, 1), ("CVE-2024-6387", "OpenSSH regreSSHion", "critical", 8.1, 0),
         ("CVE-2021-44228", "Log4Shell in Jetty app", "critical", 10.0, 1), ("CVE-2023-38408", "OpenSSH agent forwarding RCE", "critical", 9.8, 0),
         ("CVE-2022-0778", "OpenSSL infinite loop in BN_mod_sqrt", "high", 7.5, 0), ("SSL-WEAK-CIPHERS", "Weak TLS cipher suites offered", "medium", 5.3, 0),
         ("TLS-EXPIRED", "Certificate expired", "medium", 5.0, 0), ("HTTP-MISSING-HSTS", "Strict-Transport-Security header missing", "low", 3.1, 0),
         ("SNMP-PUBLIC", "SNMP answers to community 'public'", "high", 7.5, 0), ("REDIS-NOAUTH", "Redis without authentication", "critical", 9.8, 0),
         ("CVE-2021-41773", "Apache httpd path traversal", "critical", 9.8, 1), ("TELNET-OPEN", "Telnet exposed to the internet", "high", 7.4, 0),
         ("CVE-2023-20198", "Cisco IOS XE web UI privilege escalation", "critical", 10.0, 1), ("INFO-SERVER-BANNER", "Server banner discloses version", "info", 0.0, 0)]
TECH = ["nginx", "Apache", "jQuery 3.5.1", "Bootstrap 4", "WordPress 6.2", "PHP 8.1", "React", "Cloudflare", "Microsoft IIS 10.0", "Jetty"]
ASNS = [("AS64500", "DEMO-TELCO-MOBILE", "IN"), ("AS64501", "DEMO-TELCO-BROADBAND", "IN"), ("AS64502", "DEMO-ENTERPRISE", "IN"), ("AS64503", "DEMO-INFRA", "SG")]


# certificates reused on several endpoints (one wildcard deployed on many load balancers): same serial everywhere
SHARED_CERTS = [("*.demo.example", "DigiCert TLS RSA SHA256 2020 CA1", "0a1b2c3d4e5f6071", 210),
                ("*.cdn.demo.example", "Sectigo RSA DV", "5c0ffee0ddba11", 18),
                ("vpn.demo.example", "R11 (Let's Encrypt)", "3be11e5ca7", 4)]


def vary_tls(tls, r, now):
    """Variety the certificate view needs (own RNG, so every other demo row stays exactly as before): named hosts,
    deprecated TLS 1.0 / 1.1, certificates shared across endpoints, and a few blobs without days_left or any date."""
    if r.random() < .5:
        tls["subject"] = "CN=" + r.choice(["portal", "vpn", "mail", "api", "www", "sso", "owa", "selfcare"]) + ".demo.example"
    if r.random() < .12:
        tls["protocols"] = tls["protocols"] + (["TLSv1.1", "TLSv1.0"] if r.random() < .5 else ["TLSv1.0"])
        tls["grade"] = "C" if tls.get("grade") in ("A", "B") else tls.get("grade")
    if r.random() < .09:
        cn, issuer, serial, dl = r.choice(SHARED_CERTS)
        tls.update({"subject": "CN=" + cn, "issuer": issuer, "serial": serial, "self_signed": False, "days_left": dl,
                    "expires": iso(now + timedelta(days=dl))})
    roll = r.random()
    if roll < .03:
        tls.pop("days_left", None)               # older engines stored only the date
    elif roll < .045:
        tls.pop("days_left", None)
        tls.pop("expires", None)                 # no date at all: the "no expiry date" bucket
    return tls


def iso(d):
    return d.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--hosts", type=int, default=1500)
    ap.add_argument("--seed", type=int, default=7)
    ap.add_argument("--force", action="store_true")
    a = ap.parse_args(argv)
    rnd = random.Random(a.seed)
    tls_rnd = random.Random(a.seed + 1)
    db.init_db()
    c = db.get_conn()
    if c.execute("SELECT COUNT(*) FROM hosts").fetchone()[0] and not a.force:
        sys.exit("This database already has hosts; refusing to add demo data (use --force on a throw-away copy).")
    now = datetime.now(timezone.utc)
    net = list(ipaddress.ip_network("198.18.0.0/20").hosts())
    ips = [str(ip) for ip in rnd.sample(net, a.hosts)]
    seeds = [("Mobile core", "cidr", "198.18.0.0/22"), ("Broadband", "cidr", "198.18.4.0/22"),
             ("Enterprise", "cidr", "198.18.8.0/22"), ("Infra", "cidr", "198.18.12.0/22")]
    for i, (label, kind, value) in enumerate(seeds, 1):
        c.execute("INSERT OR IGNORE INTO targets(id,label,kind,value,owner,authorized,enabled,profile,created_at,last_scan_at,last_scan_id) "
                  "VALUES(?,?,?,?,?,1,1,'standard',?,?,?)", (i, label, kind, value, "secops", iso(now - timedelta(days=30)), iso(now - timedelta(hours=3)), 2))
    s1, s2 = now - timedelta(days=1, hours=3), now - timedelta(hours=3)
    c.execute("INSERT OR IGNORE INTO scans(id,target_id,scope,kind,profile,status,started_at,finished_at,ips_total,ips_up,ports_found,vulns_found,changes,tool,trigger) "
              "VALUES(1,1,'198.18.0.0/20','full','standard','ok',?,?,4094,?,?,?,?, 'masscan+nmap','schedule')",
              (iso(s1), iso(s1 + timedelta(minutes=47)), a.hosts - 40, a.hosts * 3, 300, 0))
    c.execute("INSERT OR IGNORE INTO scans(id,target_id,scope,kind,profile,status,started_at,finished_at,ips_total,ips_up,ports_found,vulns_found,changes,tool,trigger) "
              "VALUES(2,1,'198.18.0.0/20','full','standard','ok',?,?,4094,?,?,?,?, 'masscan+nmap','manual')",
              (iso(s2), iso(s2 + timedelta(minutes=41)), a.hosts, a.hosts * 3, 340, 120))
    nports = nvulns = 0
    for n, ip in enumerate(ips):
        tid = int(ip.split(".")[2]) // 4 + 1
        asn = ASNS[tid - 1]
        first = now - timedelta(days=rnd.randint(1, 120))
        picks = rnd.sample(SERVICES, rnd.choice([1, 1, 2, 2, 3, 4, 5]))
        risk = max([RISKY.get(p[0], 15) for p in picks]) + rnd.randint(-10, 10)
        c.execute("INSERT OR REPLACE INTO hosts(ip,ip_num,target_id,hostname,os_guess,up,first_seen,last_seen,last_scan_id,open_ports,risk,asn,asn_holder,netname,country,org) "
                  "VALUES(?,?,?,?,?,1,?,?,2,?,?,?,?,?,?,?)",
                  (ip, db.ip_to_num(ip), tid, (f"edge-{n}.demo.example" if rnd.random() < .4 else ""), rnd.choice(["Linux 5.x", "Cisco IOS XE", "Windows Server 2019", "FreeBSD", ""]),
                   iso(first), iso(s2), len(picks), max(0, min(100, risk)), asn[0], asn[1], asn[1].lower(), asn[2], "Demo Telco"))
        for port, svc, prod, ver in picks:
            tls = None
            if svc.startswith("https"):
                dl = rnd.choice([-12, -1, 5, 12, 25, 40, 90, 200, 300, 365])
                tls = {"subject": f"CN={'*.' if rnd.random() < .2 else ''}demo.example", "issuer": rnd.choice(["R11 (Let's Encrypt)", "DigiCert TLS RSA SHA256 2020 CA1", "Sectigo RSA DV"]),
                       "self_signed": rnd.random() < .1, "days_left": dl, "expires": iso(now + timedelta(days=dl)), "protocols": ["TLSv1.3", "TLSv1.2"],
                       "key": "RSA 2048", "sig_algo": "sha256-with-rsa", "serial": f"{rnd.getrandbits(64):x}", "grade": rnd.choice(["A", "A", "B", "C", "F"])}
                vary_tls(tls, tls_rnd, now)
            c.execute("INSERT OR REPLACE INTO ports(ip,port,proto,service,product,version,state,tls,risk,first_seen,last_seen,last_scan_id) VALUES(?,?,?,?,?,?,'open',?,?,?,?,2)",
                      (ip, port, "udp" if port in (161, 500) else "tcp", svc, prod, ver, json.dumps(tls) if tls else None, RISKY.get(port, 10), iso(first), iso(s2)))
            nports += 1
            if svc.startswith("http"):
                scheme = "https" if "https" in svc else "http"
                c.execute("INSERT OR REPLACE INTO web(ip,port,scheme,url,status,title,server,tech,missing_headers,tls_grade,first_seen,last_seen,last_scan_id) "
                          "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,2)", (ip, port, scheme, f"{scheme}://{ip}:{port}/", rnd.choice([200, 200, 301, 403, 404]),
                                                                rnd.choice(["Login", "Welcome to nginx!", "Router admin", "Customer portal", "403 Forbidden"]), prod,
                                                                json.dumps(rnd.sample(TECH, 3)), json.dumps(["strict-transport-security", "content-security-policy"][: rnd.randint(0, 2)]),
                                                                (tls or {}).get("grade", ""), iso(first), iso(s2)))
            if rnd.random() < .22:
                vid, name, sev, cvss, kev = rnd.choice(VULNS)
                c.execute("INSERT OR IGNORE INTO vulns(ip,port,vuln_id,name,severity,cvss,source,status,first_seen,last_seen,last_scan_id,category,kev,epss) "
                          "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)", (ip, port, vid, name, sev, cvss, rnd.choice(["nmap-vulners", "sslscan", "whatweb", "zap"]),
                                                                 rnd.choice(["open"] * 6 + ["fixed", "accepted"]), iso(first), iso(s2), 2, "network", kev, round(rnd.random() * .9, 3)))
                nvulns += 1
        if rnd.random() < .08:
            port = picks[0][0]
            kind = rnd.choice(["new_port", "new_host", "port_closed", "new_vuln", "cert_change"])
            c.execute("INSERT INTO changes(at,ip,port,kind,severity,detail,scan_id) VALUES(?,?,?,?,?,?,2)",
                      (iso(s2 + timedelta(minutes=rnd.randint(1, 40))), ip, port, kind, rnd.choice(["high", "medium", "low"]), f"{kind.replace('_', ' ')} on {ip}:{port}"))
    for i, (tool, phase, ms) in enumerate([("masscan", "discovery", 182000), ("nmap", "verify", 640000), ("sslscan", "tls", 91000),
                                            ("whatweb", "web", 120000), ("curl", "web", 30000), ("dig", "dns", 4000), ("zap", "web-vuln", 300000)]):
        for j in range(4):
            ip = ips[(i * 4 + j) % len(ips)]
            c.execute("INSERT INTO scan_artifacts(scan_id,job_id,target_id,ip,phase,tool,command,exit_code,duration_ms,bytes_out,output,created_at) "
                      "VALUES(2,NULL,1,?,?,?,?,0,?,?,?,?)", (ip, phase, tool, f"{tool} --demo {ip}", ms // (j + 1), 2048, f"demo output from {tool} for {ip}\n",
                                                             iso(s2 + timedelta(seconds=i * 300 + j * 20))))
    c.commit()
    print(f"demo data: {a.hosts} hosts, {nports} open ports, {nvulns} findings in {db.DB_PATH}")


if __name__ == "__main__":
    main()

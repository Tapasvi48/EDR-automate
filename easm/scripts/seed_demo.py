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


def port_source(r, port):
    """Engines that observed a demo port, as the scanner records them: mostly the masscan sweep confirmed by nmap, some
    also reported by a third-party database, a few legacy rows written before engines were tracked (no source)."""
    roll = r.random()
    if roll < .03:
        return None
    if roll < .10:
        return "masscan+nmap+internetdb"
    return "masscan+nmap-udp" if port in (161, 500) else "masscan+nmap"


def seed_recon(c, r, ips, now):
    """Sub-domains of the demo domain (resolving to demo hosts) and a few harvested e-mail identities, so the domain
    and identity counts on the Overview are not empty."""
    words = ["www", "vpn", "mail", "portal", "api", "sso", "cdn", "dev", "test", "m", "selfcare", "owa", "billing", "status",
             "partners", "noc", "radius", "ftp", "smtp", "webmail", "intranet", "jira", "git", "grafana", "kibana", "backup",
             "remote", "citrix", "ns1", "ns2", "mx1", "mx2", "crm", "erp", "shop", "media", "static", "assets", "auth", "admin"]
    for w in words:
        first = iso(now - timedelta(days=r.randint(2, 200)))
        c.execute("INSERT OR IGNORE INTO subdomains(target_id,host,ips,source,first_seen,last_seen) VALUES(1,?,?,?,?,?)",
                  (f"{w}.demo.example", json.dumps(r.sample(ips, r.choice([1, 1, 2]))), r.choice(["assetfinder", "crtsh", "findomain"]), first, iso(now)))
    for local in ["admin", "noc", "security", "j.rao", "p.iyer", "support", "billing", "hostmaster", "a.khan", "devops", "s.mehta", "postmaster"]:
        c.execute("INSERT OR IGNORE INTO identities(target_id,value,type,source,context,first_seen,last_seen) VALUES(1,?,'email',?,?,?,?)",
                  (f"{local}@demo.example", r.choice(["theharvester", "cert-san"]), "demo", iso(now - timedelta(days=r.randint(1, 90))), iso(now)))


def iso(d):
    return d.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


NMAP_XML = ('<?xml version="1.0" encoding="UTF-8"?>\n<nmaprun scanner="nmap" args="{args}" version="7.94">\n<host><status state="up" reason="user-set"/>'
            '<address addr="{ip}" addrtype="ipv4"/><ports>{ports}</ports>{os}</host>\n<runstats><finished elapsed="{el:.2f}" exit="success"/></runstats></nmaprun>')


def _pool(rnd, jobs, workers, t0):
    """Schedule (duration, payload) jobs on a pool of workers from t0 (seconds); returns [(start, dur, payload)]."""
    free = [t0 + rnd.uniform(0, 2) for _ in range(max(1, workers))]
    out = []
    for dur, payload in jobs:
        i = min(range(len(free)), key=free.__getitem__)
        st = free[i] + rnd.uniform(.05, .6)
        out.append((st, dur, payload))
        free[i] = st + dur
    return out


def seed_artifacts(c, rnd, sid, t0, ips, scope, scale=1.0, until=None):
    """Insert a realistic command ledger for scan `sid` that started at `t0`: recon, host and port discovery, the nmap
    service scan (16 workers), UDP, web & TLS checks, crawling, nuclei / ZAP, screenshots and identity look-ups, each
    stage on its own worker pool with lognormal durations, a few failures and time-outs. `until` (a datetime) keeps
    only the commands that had finished by then, for a scan that is still running. Returns when the last one ended."""
    ports_by_ip = {}
    for r in c.execute("SELECT ip, port, proto, service, product, version FROM ports WHERE state='open'"):
        ports_by_ip.setdefault(r[0], []).append(r[1:])
    ipset = set(ips)
    web = [r for r in c.execute("SELECT ip, port, url FROM web ORDER BY ip, port") if r[0] in ipset]
    tls = [r for r in c.execute("SELECT ip, port FROM ports WHERE tls IS NOT NULL ORDER BY ip, port") if r[0] in ipset]
    rnd.shuffle(web)
    rnd.shuffle(tls)
    n = lambda k: max(1, int(k * scale))  # noqa: E731
    logn = lambda mu, sigma, lo, hi: min(hi, max(lo, rnd.lognormvariate(mu, sigma)))  # noqa: E731
    net = ipaddress.ip_network(scope)
    shards = list(net.subnets(new_prefix=min(32, max(net.prefixlen, 24))))
    rows = []

    def add(stage_t, dur, tool, cmd, ip, phase, out, exit_code=0, timed_out=0, err=""):
        rows.append((stage_t, dur, tool, cmd, ip, phase, out, exit_code, timed_out, err))

    # passive recon + reverse DNS (alongside the sweep)
    jobs = [(logn(3.4, .6, 8, 140), ("assetfinder", d)) for d in ("demo.example", "portal.demo.example", "mail.demo.example")]
    jobs += [(logn(3.0, .5, 5, 90), ("findomain", d)) for d in ("demo.example", "demo-telco.example")]
    jobs += [(logn(-1.2, .8, .05, 3), ("dig", f"edge-{i}.demo.example")) for i in range(n(30))]
    for st, dur, (tool, d) in _pool(rnd, jobs, 4, 0):
        if tool == "dig":
            add(st, dur, tool, f"dig +short +time=2 +tries=1 A {d}", "", "passive recon · sub-domains + BBOT (in parallel)",
                f"198.18.{rnd.randint(0, 15)}.{rnd.randint(1, 254)}\n")
        else:
            subs = "".join(f"{w}.{d}\n" for w in rnd.sample(["www", "vpn", "mail", "portal", "api", "sso", "cdn", "dev", "test", "m"], 5))
            add(st, dur, tool, f"{tool} --subs-only {d}" if tool == "assetfinder" else f"findomain -t {d} -q", "",
                "passive recon · sub-domains + BBOT (in parallel)", subs)
    # host discovery: one ping sweep per /22
    sweep = _pool(rnd, [(logn(3.4, .3, 15, 70), str(b)) for b in net.subnets(new_prefix=min(32, max(net.prefixlen, 22)))], 4, 0)
    for st, dur, block in sweep:
        up = [ip for ip in ips if ipaddress.ip_address(ip) in ipaddress.ip_network(block)]
        add(st, dur, "nmap", f"nmap -sn -n -T4 --max-retries 1 -PE -PP -PS21,22,25,80,443,445,3389,8080,8443 -PA80,443 -oX - {block}",
            block, "fast ports · host discovery (ping sweep)",
            "".join(f'<host><status state="up" reason="echo-reply"/><address addr="{ip}" addrtype="ipv4"/></host>\n' for ip in up[:60]))
    t_sweep = max(st + dur for st, dur, _b in sweep)
    # port discovery: masscan shards
    disc = _pool(rnd, [(logn(5.5, .25, 120, 420), (k, str(b))) for k, b in enumerate(shards, 1)], 4, t_sweep)
    for st, dur, (k, block) in disc:
        lines = [f"open {p[1]} {p[0]} {ip} 17000{rnd.randint(10000, 99999)}" for ip in ips if ipaddress.ip_address(ip) in ipaddress.ip_network(block)
                 for p in ports_by_ip.get(ip, [])][:600]
        add(st, dur, "masscan", f"masscan {block} -p 1-65535 --rate 20000 --wait 10 -oL -", block,
            f"fast ports · masscan · shard {k}/{len(shards)}", "\n".join(lines) + "\n",
            err=f"rate: 19.98-kpps, 100.00% done, waiting 0-secs, found={len(lines)}")
    t_disc = max(st + dur for st, dur, _p in disc)
    # service scan: nmap per host on the ports the sweep found
    vhosts = [ip for ip in ips if ports_by_ip.get(ip)][: n(600)]
    vjobs = []
    for ip in vhosts:
        slow = rnd.random() < .015
        vjobs.append((300 if slow else logn(3.0, .65, 4, 240), (ip, slow)))
    verify = _pool(rnd, vjobs, 16, t_disc + 3)
    for k, (st, dur, (ip, slow)) in enumerate(sorted(verify), 1):
        plist = ",".join(str(p[0]) for p in ports_by_ip[ip])
        xports = "".join(f'<port protocol="{p[1]}" portid="{p[0]}"><state state="open" reason="syn-ack"/><service name="{p[2]}"'
                         + (f' product="{p[3]}"' if p[3] else "") + (f' version="{p[4]}"' if p[4] else "") + "/></port>" for p in ports_by_ip[ip])
        args = f"nmap -sV -Pn -T4 --open -oX - --host-timeout 300s --version-light --script-timeout 30s -p {plist} {ip}"
        add(st, dur, "nmap", args, ip, f"active scan · nmap {k}/{len(vhosts)} hosts · ",
            NMAP_XML.format(args=args, ip=ip, ports="" if slow else xports, os="", el=dur), None if slow else 0, int(slow))
    t_ver = max(st + dur for st, dur, _p in verify)
    # UDP on a sample, overlapping the service scan
    udp = _pool(rnd, [(logn(3.8, .4, 15, 180), ip) for ip in rnd.sample(vhosts, min(len(vhosts), n(40)))], 4, t_disc + 200)
    for st, dur, ip in udp:
        add(st, dur, "nmap", f"nmap -sU -sV --version-intensity 0 -Pn -T4 --open -oX - -p 53,123,161,500,1900 {ip}", ip,
            f"udp scan · {n(40)} host(s)", NMAP_XML.format(args="nmap -sU", ip=ip, ports='<port protocol="udp" portid="161"><state state="open" reason="udp-response"/><service name="snmp" product="net-snmp"/></port>' if rnd.random() < .3 else "", os="", el=dur))
    # web & TLS: curl + whatweb per URL, sslscan + openssl per TLS port
    t_web = t_disc + (t_ver - t_disc) * .55
    wj = []
    for ip, port, url in web[: n(250)]:
        wj.append((logn(-.2, .8, .15, 8), ("curl", ip, port, url)))
        wj.append((logn(1.5, .5, 1.5, 25), ("whatweb", ip, port, url)))
    for ip, port in tls[: n(150)]:
        wj.append((logn(2.4, .5, 3, 45), ("sslscan", ip, port, "")))
        wj.append((logn(-.5, .6, .2, 6), ("openssl", ip, port, "")))
    rnd.shuffle(wj)
    for st, dur, (tool, ip, port, url) in _pool(rnd, wj, 8, t_web):
        ph = "web & tls · checks"
        if tool == "curl":
            r = rnd.random()
            if r < .03:
                add(st, dur, tool, f"curl -sk -L --max-redirs 3 --max-time 8 -D - -o /dev/null {url}", ip, ph, "", 7, err="curl: (7) Failed to connect: Connection refused")
            elif r < .05:
                add(st, 8.0, tool, f"curl -sk -L --max-redirs 3 --max-time 8 -D - -o /dev/null {url}", ip, ph, "", 28, err="curl: (28) Operation timed out after 8001 milliseconds with 0 bytes received")
            else:
                code = rnd.choice([200, 200, 200, 301, 403, 404])
                add(st, dur, tool, f"curl -sk -L --max-redirs 3 --max-time 8 -D - -o /dev/null {url}", ip, ph,
                    f"HTTP/1.1 {code} {'OK' if code == 200 else 'Moved Permanently' if code == 301 else 'Forbidden' if code == 403 else 'Not Found'}\nServer: nginx\nContent-Type: text/html\nX-Frame-Options: SAMEORIGIN\n")
        elif tool == "whatweb":
            plug = rnd.sample(["Bootstrap", "JQuery", "PHP", "WordPress", "Apache", "Nginx", "Cookies", "Script"], 3)
            add(st, dur, tool, f"whatweb --log-json=- --no-errors -a 1 {url}", ip, ph,
                '[{"target":"%s","http_status":200,"plugins":{"HTTPServer":{"string":["nginx"]},%s}}]\n' % (url, ",".join('"%s":{}' % p for p in plug)))
        elif tool == "sslscan":
            bad = rnd.random() < .03
            add(st, dur, tool, f"sslscan --xml=- --no-colour {ip}:{port}", ip, ph,
                "" if bad else f'<document><ssltest host="{ip}" port="{port}"><protocol type="tls" version="1.2" enabled="1"/><protocol type="tls" version="1.3" enabled="1"/>'
                f'<cipher status="preferred" sslversion="TLSv1.3" bits="256" cipher="TLS_AES_256_GCM_SHA384"/></ssltest></document>\n',
                1 if bad else 0, err="ERROR: Could not open a connection to host" if bad else "")
        else:
            add(st, dur, tool, f"openssl s_client -connect {ip}:{port} -servername {ip} -showcerts", ip, ph,
                "CONNECTED(00000003)\ndepth=0 CN = demo.example\nverify return:1\n---\nProtocol  : TLSv1.3\nCipher    : TLS_AES_256_GCM_SHA384\n")
    # crawl + vulnerability checks + screenshots
    t_vuln = t_ver - 120
    urls = [u for _i, _p, u in web]
    for st, dur, url in _pool(rnd, [(logn(3.0, .6, 5, 120), u) for u in urls[: n(40)]], 4, t_vuln):
        add(st, dur, "hakrawler", f"hakrawler -d 2 -t 8 -insecure -u -timeout 20", url.split("/")[2].split(":")[0],
            "web & tls · crawl", "\n".join(f"{url}{p}" for p in rnd.sample(["login", "static/app.js", "api/v1/health", "about", "contact", "admin/"], 3)) + "\n")
    vj = [(480 if rnd.random() < .05 else logn(4.2, .7, 15, 470), ("nuclei", ip)) for ip in sorted({w[0] for w in web})[: n(120)]]
    vj += [(logn(5.3, .3, 90, 320), ("zap", u)) for u in urls[: n(8)]]
    for st, dur, (tool, tgt) in _pool(rnd, vj, 5, t_vuln + 30):
        if tool == "nuclei":
            to = dur >= 480
            sev = rnd.choice(["info", "low", "medium", "medium", "high"])
            add(st, dur, tool, f"nuclei -jsonl -nc -severity low,medium,high,critical -ni -etags oast,interactsh -timeout 10 -u {tgt}", tgt,
                f"nuclei {tgt}", "" if to or rnd.random() < .6 else '{"template-id":"http-missing-security-headers","severity":"%s","host":"%s","matched-at":"https://%s/"}\n' % (sev, tgt, tgt),
                None if to else 0, int(to))
        else:
            ip = tgt.split("/")[2].split(":")[0]
            add(st, dur, tool, f"java -Xmx512m -jar /opt/zap/zap-2.15.0.jar -cmd -autorun /tmp/zap-plan.yaml -host 127.0.0.1 {tgt}", ip,
                "web & tls · ZAP baseline", f"Job spider found {rnd.randint(12, 140)} URLs\nJob passiveScan-wait finished\n")
    t_shot = t_ver + 60
    for st, dur, url in _pool(rnd, [(logn(1.3, .5, 1.2, 15), u) for u in urls[: n(150)]], 6, t_shot):
        add(st, dur, "chromium", f"chromium --headless=new --no-sandbox --disable-gpu --window-size=1366,768 --screenshot=/tmp/shot.png {url}",
            url.split("/")[2].split(":")[0], f"page screenshots · {n(150)} pages", "", err="Written to file /tmp/shot.png.")
    shots_end = max(r[0] + r[1] for r in rows)
    for st, dur, ip in _pool(rnd, [(logn(-1.5, .7, .05, 2.5), ip) for ip in vhosts[: n(120)]], 8, shots_end + 5):
        add(st, dur, "dig", f"dig +short -x {ip}", ip, f"identity · ASN / whois · {n(120)} hosts",
            f"edge-{ip.split('.')[-1]}.demo.example.\n" if rnd.random() < .4 else "")

    cutoff = (until - t0).total_seconds() if until else None
    last = 0
    for st, dur, tool, cmd, ip, phase, out, rc, to, err in sorted(rows, key=lambda r: r[0] + r[1]):
        end = st + dur
        if cutoff is not None and end > cutoff:
            continue
        last = max(last, end)
        text = (f"stdout:\n{out}" if out else "") + (("\n" if out else "") + f"stderr:\n{err}\n" if err else "")
        c.execute("INSERT INTO scan_artifacts(scan_id,job_id,target_id,ip,phase,tool,command,exit_code,duration_ms,bytes_out,timed_out,output,created_at) "
                  "VALUES(?,NULL,1,?,?,?,?,?,?,?,?,?,?)",
                  (sid, ip, phase, tool, cmd, rc, int(dur * 1000), len(text.encode()), to, text, iso(t0 + timedelta(seconds=end))))
    return t0 + timedelta(seconds=last)


# remediation guidance the scanners attach to a finding (Risks view, Remediation hub)
REMEDIATION = {
    "CVE-2023-44487": "Upgrade the web server / reverse proxy to a release with the HTTP/2 Rapid Reset fix, or cap concurrent streams per connection.",
    "CVE-2024-6387": "Upgrade OpenSSH to 9.8p1 or later; until then set LoginGraceTime 0 in sshd_config.",
    "CVE-2021-44228": "Upgrade Log4j to 2.17.1 or later in the Jetty application and redeploy; remove the JndiLookup class from older jars.",
    "CVE-2023-38408": "Upgrade OpenSSH to 9.3p2 or later and disable agent forwarding to untrusted hosts.",
    "CVE-2022-0778": "Upgrade OpenSSL to 1.1.1n / 3.0.2 or later and restart every service linked against it.",
    "SSL-WEAK-CIPHERS": "Disable RC4, 3DES, NULL and export cipher suites; offer TLS 1.2+ AEAD suites only.",
    "TLS-EXPIRED": "Renew the certificate and install the full chain on every endpoint that serves it.",
    "HTTP-MISSING-HSTS": "Send Strict-Transport-Security: max-age=31536000; includeSubDomains on every HTTPS response.",
    "SNMP-PUBLIC": "Disable SNMP v1/v2c or change the community string, and allow SNMP only from the management network.",
    "REDIS-NOAUTH": "Bind Redis to an internal address, enable requirepass / ACLs and block TCP 6379 at the edge.",
    "CVE-2021-41773": "Upgrade Apache httpd to 2.4.51 or later and set 'Require all denied' on the file-system root.",
    "TELNET-OPEN": "Disable Telnet and manage the device over SSH from the management network only.",
    "CVE-2023-20198": "Disable the IOS XE HTTP/HTTPS server (no ip http server / no ip http secure-server) and apply Cisco's fixed release.",
    "INFO-SERVER-BANNER": "Hide the product version in the Server header (server_tokens off / ServerTokens Prod).",
}
TAKEOVERS = [("shop.demo.example", "demo-shop.azurewebsites.net", "Azure App Service", "confirmed", "open"),
             ("promo.demo.example", "demo-promo.s3-website.ap-south-1.amazonaws.com", "AWS S3", "confirmed", "open"),
             ("help.demo.example", "demotelco.zendesk.com", "Zendesk", "potential", "open"),
             ("careers.demo.example", "demo-careers.herokuapp.com", "Heroku", "confirmed", "acknowledged"),
             ("blog-old.demo.example", "demotelco.ghost.io", "Ghost", "potential", "open"),
             ("status.demo.example", "demotelco.statuspage.io", "Statuspage", "potential", "ignored"),
             ("events.demo.example", "demo-events.netlify.app", "Netlify", "confirmed", "resolved")]


def seed_risk_extras(c, rnd, now, s2):
    """What the Risks view needs on top of the rows above (own RNG, so every other demo row stays as it was):
    remediation text on findings, a few findings and services first seen in the latest scan ("new since last scan"),
    and sub-domain takeover candidates."""
    for vid, text in REMEDIATION.items():
        c.execute("UPDATE vulns SET remediation=? WHERE vuln_id=?", (text, vid))
    for (vid,) in c.execute("SELECT id FROM vulns WHERE status='open' ORDER BY id").fetchall():
        if rnd.random() < .07:
            c.execute("UPDATE vulns SET first_seen=? WHERE id=?", (iso(s2 + timedelta(minutes=rnd.randint(2, 38))), vid))
    for (ip, port) in c.execute("SELECT ip, port FROM ports ORDER BY ip, port").fetchall():
        if rnd.random() < .03:
            c.execute("UPDATE ports SET first_seen=? WHERE ip=? AND port=?", (iso(s2 + timedelta(minutes=rnd.randint(2, 38))), ip, port))
    for host, cname, svc, conf, state in TAKEOVERS:
        first = now - timedelta(days=rnd.randint(2, 60))
        ev = (f"CNAME target {cname} does not resolve (NXDOMAIN)" if conf == "confirmed"
              else f"Sub-domain points at {svc} ({cname}); could not confirm the resource is claimed")
        c.execute("INSERT OR IGNORE INTO takeovers(target_id,host,cname,service,severity,status,confidence,state,evidence,first_seen,last_seen,last_scan_id) "
                  "VALUES(1,?,?,?,?,?,?,?,?,?,?,2)", (host, cname, svc, "high" if conf == "confirmed" else "low", "vulnerable",
                                                     conf, state, ev, iso(first), iso(s2)))


def seed_asset_extras(c, rnd, now):
    """What the asset side panel shows per source (own RNG, every other demo row stays as it was): registry (RDAP)
    and BGP records in hosts.whois and VirusTotal verdicts for a share of the hosts."""
    rows = c.execute("SELECT ip, asn, asn_holder, netname, country, org FROM hosts ORDER BY ip_num").fetchall()
    for ip, asn, holder, netname, country, org in rows:
        if rnd.random() < .7:
            net = ipaddress.ip_network(f"{ip}/22", strict=False)
            whois = {"rdap": {"handle": f"NET-{str(net.network_address).replace('.', '-')}-1", "name": (netname or "demo-net").upper(),
                              "org": org or "", "description": [f"{org or 'Demo'} customer and infrastructure block"],
                              "range": f"{net.network_address} – {net.broadcast_address}", "cidr": str(net), "country": country or "",
                              "type": "ASSIGNED PA", "registry": "APNIC", "abuse": "IRT-DEMO", "abuse_email": "abuse@demo.example",
                              "registered": "2014-03-11", "last_changed": "2025-08-02"},
                     "routing": {"prefix": str(ipaddress.ip_network(f"{ip}/20", strict=False)), "announced": True,
                                 "asns": [{"asn": asn, "holder": holder}], "origin": asn, "holder": holder, "rir_block": "APNIC"}}
            c.execute("UPDATE hosts SET whois=?, identity_at=? WHERE ip=?", (json.dumps(whois), iso(now - timedelta(hours=rnd.randint(4, 60))), ip))
        if rnd.random() < .35:
            mal = rnd.choice([0, 0, 0, 0, 1, 2, 5])
            data = {"malicious": mal, "suspicious": rnd.choice([0, 0, 1]), "harmless": rnd.randint(55, 70), "undetected": rnd.randint(20, 30),
                    "reputation": -mal * 3, "as_owner": holder or "", "country": country or "", "network": str(ipaddress.ip_network(f"{ip}/20", strict=False))}
            c.execute("INSERT OR REPLACE INTO threat_intel(ip, source, malicious, suspicious, harmless, undetected, reputation, data, fetched_at) "
                      "VALUES(?,?,?,?,?,?,?,?,?)", (ip, "virustotal", mal, data["suspicious"], data["harmless"], data["undetected"], data["reputation"],
                                                    json.dumps(data), iso(now - timedelta(hours=rnd.randint(1, 72)))))
DEMO_QUERIES = [
    ("RDP open on high-risk hosts", "type:hosts risk>=80 has:services(port:3389)", 1),
    ("Critical findings known to be exploited", "type:findings severity:critical kev:true status:open", 1),
    ("Certificates expiring within 30 days", "type:certificates days_left<=30 days_left>=0", 1),
    ("Web entities running PHP with a high finding", "type:web tech~php has:findings(severity:[critical,high] status:open)", 0),
    ("Telnet or FTP exposed", "type:services (port:23 OR port:21)", 1),
    ("Hosts with no open finding", "type:hosts has_no:findings(status:open)", 0),
]
DEMO_WIDGETS = [  # title, chart, saved query index or None, text, group, width
    ("Open findings by severity", "donut", None, "type:findings status:open", "severity", 1),
    ("Critical findings, known exploited", "number", 1, None, None, 1),
    ("Hosts by country", "bar", None, "type:hosts", "country", 1),
    ("Exposed services by port", "hbar", None, "type:services", "port", 1),
    ("RDP on high-risk hosts — daily count", "trend", 0, None, None, 2),
    ("SLA compliance", "table", "sla", None, None, 3),
    ("Data hygiene summary", "table", "hygiene", None, None, 3),
]


def seed_queries(c, rnd, now):
    """Saved queries (some tracked, with 60 days of daily counts ending at today's real count) and a "My dashboard"
    for the Queries area. Own RNG, so every other demo row stays as it was."""
    from easm import ui_query
    if c.execute("SELECT COUNT(*) FROM saved_queries").fetchone()[0]:
        return
    ids = []
    for i, (name, text, tracked) in enumerate(DEMO_QUERIES):
        q = ui_query.parse_text(text)
        cur = c.execute("INSERT INTO saved_queries(name, description, entity, query, tracked, created_by, created_at, updated_at) VALUES(?,?,?,?,?,?,?,?)",
                        (name, "", q["entity"], json.dumps(q), tracked, "secops", iso(now - timedelta(days=61)), iso(now - timedelta(days=rnd.randint(0, 20)))))
        ids.append(cur.lastrowid)
        if tracked:
            n = ui_query.count(q)
            for d in range(0, 61):     # today first, walking back in time
                c.execute("INSERT OR IGNORE INTO query_trend(query_id, day, count) VALUES(?,?,?)",
                          (cur.lastrowid, (now - timedelta(days=d)).strftime("%Y-%m-%d"), max(0, n)))
                n = max(0, n + rnd.choice([0, 0, 0, 1, -1, 2, -2, 3]) * (1 if rnd.random() < .5 else -1))
    for pos, (title, chart, src, text, group, width) in enumerate(DEMO_WIDGETS, 1):
        builtin = src if isinstance(src, str) else None
        saved = ids[src] if isinstance(src, int) else None
        cfg = json.dumps({"query": ui_query.parse_text(text)}) if text else "{}"
        c.execute("INSERT INTO dash_widgets(title, chart, saved_id, builtin, group_by, config, width, position, created_at) VALUES(?,?,?,?,?,?,?,?,?)",
                  (title, chart, saved, builtin, group, cfg, width, pos, iso(now)))
# ------------------------------------------------------------------ ops pages: scan records, logbook, rules, domain security
OPS_DNS = {
    # demo.example: SPF soft-fail, DMARC monitoring only, two MX, no CAA -> a mix of passes and warnings
    "demo.example": [("A", "198.18.0.10"), ("MX", "10 mx1.demo.example"), ("MX", "20 mx2.demo.example"),
                     ("NS", "ns1.demo.example"), ("NS", "ns2.demo.example"),
                     ("TXT", "v=spf1 include:_spf.mailhost.example include:spf.protection.example ip4:198.18.0.0/22 ~all"),
                     ("TXT", "demo-site-verification=4f1c2a9e")],
    "_dmarc.demo.example": [("TXT", "v=DMARC1; p=none; rua=mailto:dmarc-reports@demo.example; pct=100")],
    "mail.demo.example": [("A", "198.18.0.25"), ("MX", "10 mail.demo.example"), ("TXT", "v=spf1 +all")],
    "billing.demo.example": [("A", "198.18.1.40"), ("MX", "10 mx1.demo.example")],
    "partners.demo.example": [("CNAME", "partners.saas-portal.example"), ("TXT", "v=spf1 a mx ?all")],
    "www.demo.example": [("CNAME", "demo.example")],
    "vpn.demo.example": [("A", "198.18.2.7")],
    # demo-shop.example: a parked brand domain done right (null MX, SPF -all, DMARC reject, CAA)
    "demo-shop.example": [("A", "198.18.4.50"), ("NS", "ns1.dnshost.example"), ("NS", "ns2.dnshost.example"),
                          ("MX", "0 ."), ("TXT", "v=spf1 -all"), ("CAA", '0 issue "letsencrypt.org"'),
                          ("CAA", '0 iodef "mailto:security@demo-shop.example"')],
    "_dmarc.demo-shop.example": [("TXT", "v=DMARC1; p=reject; rua=mailto:dmarc@demo-shop.example")],
    "www.demo-shop.example": [("A", "198.18.4.50")],
}


def _demo_png(path, title, host, rnd):
    """A small fake web-page screenshot (header bar, title, a few text lines), so the screenshot viewer has pictures."""
    try:
        from PIL import Image, ImageDraw
    except ImportError:
        return False
    w, h = 960, 600
    bg = rnd.choice([(246, 247, 249), (255, 255, 255), (243, 240, 233)])
    accent = rnd.choice([(47, 88, 240), (22, 101, 52), (180, 40, 30), (40, 40, 48), (199, 119, 0)])
    im = Image.new("RGB", (w, h), bg)
    d = ImageDraw.Draw(im)
    d.rectangle([0, 0, w, 64], fill=accent)
    d.text((28, 24), host, fill=(255, 255, 255))
    d.text((60, 120), title, fill=(30, 30, 36))
    d.rectangle([60, 150, 60 + rnd.randint(220, 520), 158], fill=(205, 208, 214))
    y = 200
    for _ in range(rnd.randint(4, 8)):
        d.rectangle([60, y, 60 + rnd.randint(380, 820), y + 8], fill=(222, 225, 230))
        y += 26
    if "Login" in title or "admin" in title.lower():
        d.rectangle([330, 300, 630, 340], outline=(170, 175, 185))
        d.rectangle([330, 356, 630, 396], outline=(170, 175, 185))
        d.rectangle([330, 414, 630, 450], fill=accent)
    im.save(path, "PNG", optimize=True)
    return True


def seed_ops_extras(c, rnd, now, s2, sid=2):
    """What Scan Records, the Logbook, Rules & alerts and Domain security need on top of the rows above (own RNG, so
    every other demo row stays as it was): two domain seeds with their DNS records, alerts with delivery results,
    engine failures and unanswered hosts in the latest scan, and landing-page screenshots."""
    for tid, label, value in ((5, "Corporate domain", "demo.example"), (6, "Brand shop", "demo-shop.example")):
        c.execute("INSERT OR IGNORE INTO targets(id,label,kind,value,owner,authorized,enabled,profile,created_at,last_scan_at,last_scan_id) "
                  "VALUES(?,?,'host',?,'secops',1,1,'standard',?,?,?)", (tid, label, value, iso(now - timedelta(days=60)), iso(s2), sid))
    for host, recs in OPS_DNS.items():
        tid = 6 if host.endswith("demo-shop.example") else 5
        for typ, val in recs:
            first = now - timedelta(days=rnd.randint(1, 90), hours=rnd.randint(0, 23))
            c.execute("INSERT OR IGNORE INTO dns_records(target_id,host,type,value,first_seen,last_seen) VALUES(?,?,?,?,?,?)",
                      (tid, host, typ, val, iso(first), iso(s2)))
    # a cancelled run of the Enterprise block and a quick scan of the domain seeds that found nothing
    c.execute("INSERT OR IGNORE INTO scans(id,target_id,scope,kind,profile,status,started_at,finished_at,ips_total,ips_up,ports_found,vulns_found,changes,tool,message,trigger,scan_profile) "
              "VALUES(5,3,'198.18.8.0/22','full','standard','cancelled',?,?,1022,212,388,0,0,'masscan+nmap','Cancelled by admin during the service scan','manual','medium')",
              (iso(now - timedelta(days=3, hours=2)), iso(now - timedelta(days=3, hours=1, minutes=38))))
    c.execute("INSERT OR IGNORE INTO scans(id,target_id,scope,kind,profile,status,started_at,finished_at,ips_total,ips_up,ports_found,vulns_found,changes,tool,trigger,scan_profile,target_ids) "
              "VALUES(6,5,'demo.example, demo-shop.example','full','standard','ok',?,?,3,3,4,0,0,'masscan+nmap','seed-added','fast','[5, 6]')",
              (iso(now - timedelta(days=5)), iso(now - timedelta(days=5) + timedelta(minutes=4, seconds=12))))
    # the latest scan: a few hosts that answered before and not now, and engines that failed on some addresses
    ips = [r[0] for r in c.execute("SELECT ip FROM hosts ORDER BY ip_num")]
    for ip in rnd.sample(ips, 6):
        c.execute("INSERT INTO changes(at,ip,port,kind,severity,detail,scan_id) VALUES(?,?,NULL,'host_down','low',?,?)",
                  (iso(s2 + timedelta(minutes=rnd.randint(30, 40))), ip, f"Host {ip} was reachable before but did not answer in 2 consecutive scans", sid))
    for ip, eng, err in [(rnd.choice(ips), "internetdb", "HTTP 429 Too Many Requests"), (rnd.choice(ips), "nuclei", "timed out after 300 s"),
                         (rnd.choice(ips), "testssl", "handshake aborted by peer"), (rnd.choice(ips), "crtsh", "HTTP 502 Bad Gateway")]:
        tid = c.execute("SELECT target_id FROM hosts WHERE ip=?", (ip,)).fetchone()[0]
        c.execute("INSERT OR IGNORE INTO scan_engine_failures(scan_id,target_id,ip,engine,error,status,attempts,created_at,updated_at) "
                  "VALUES(?,?,?,?,?,'failed',2,?,?)", (sid, tid, ip, eng, err, iso(s2 + timedelta(minutes=12)), iso(s2 + timedelta(minutes=20))))
    # alerts over the last two weeks, each with what every channel did with it
    ports = c.execute("SELECT ip, port FROM ports WHERE state='open' ORDER BY ip, port").fetchall()
    cves = ["CVE-2024-6387", "CVE-2023-44487", "CVE-2021-41773", "CVE-2023-20198", "CVE-2022-0778"]
    for i in range(46):
        kind = rnd.choice(["new_port"] * 5 + ["new_vuln"] * 4 + ["vuln_reopened", "host_down", "cert_expiring", "cert_expiring"])
        ip, port = rnd.choice(ports)
        at = now - timedelta(days=rnd.random() * 13.5, hours=rnd.randint(0, 3))
        if kind == "new_port":
            sev, title, detail = rnd.choice(["high", "medium", "low"]), f"Port {port} opened on {ip}", f"{port}/tcp open"
        elif kind in ("new_vuln", "vuln_reopened"):
            cve = rnd.choice(cves)
            sev = rnd.choice(["critical", "high", "medium"])
            title = f"{cve} {'came back' if kind == 'vuln_reopened' else 'found'} on {ip}"
            detail = f"{cve}: confirmed by nmap-vulners on {ip}:{port}"
        elif kind == "host_down":
            sev, port, title, detail = "low", None, f"Host offline: {ip}", "Reachable before, unreachable now"
        else:
            dl = rnd.choice([3, 9, 14, 21, -2])
            sev = "high" if dl <= 7 else "medium"
            title = f"TLS certificate {'expired' if dl < 0 else f'expires in {dl} days'} on {ip}:{port}"
            detail = f"portal.demo.example: certificate {'expired' if dl < 0 else f'expires in {dl} days'}; issuer R11 (Let's Encrypt)"
        status = rnd.choice(["open"] * 5 + ["ack", "closed"])
        aid = c.execute("INSERT INTO alerts(at,kind,severity,ip,port,title,detail,status,acked_at,remark) VALUES(?,?,?,?,?,?,?,?,?,?)",
                        (iso(at), kind, sev, ip, port, title, detail, status, iso(at + timedelta(hours=2)) if status != "open" else None,
                         "Expected change: new load balancer" if status == "closed" else None)).lastrowid
        # no channel is configured in the demo (a demo console must never post anywhere), so nothing was delivered
        for ch, st, dt in (("webhook", "not_configured", "Not configured"), ("teams", "not_configured", "Not configured"),
                           ("splunk", "not_configured", "Not configured")):
            c.execute("INSERT OR REPLACE INTO alert_delivery(alert_id,channel,status,detail,updated_at) VALUES(?,?,?,?,?)",
                      (aid, ch, st, dt, iso(at + timedelta(seconds=2))))
    # the alerts the latest scan itself raised, tied to the change rows they came from
    for cid, at, ip, port, kind, sev in c.execute("""SELECT id, at, ip, port, kind, severity FROM changes WHERE scan_id=? AND kind IN ('new_port','new_vuln')
                                                    ORDER BY id LIMIT 12""", (sid,)).fetchall():
        title = f"Port {port} opened on {ip}" if kind == "new_port" else f"New vulnerability found on {ip}"
        aid = c.execute("INSERT INTO alerts(at,kind,severity,ip,port,title,detail,status,change_id) VALUES(?,?,?,?,?,?,?,'open',?)",
                        (at, kind, sev, ip, port, title, f"{kind.replace('_', ' ')} on {ip}:{port}", cid)).lastrowid
        for ch, st, dt in (("webhook", "not_configured", "Not configured"), ("teams", "not_configured", "Not configured"), ("splunk", "not_configured", "Not configured")):
            c.execute("INSERT OR REPLACE INTO alert_delivery(alert_id,channel,status,detail,updated_at) VALUES(?,?,?,?,?)", (aid, ch, st, dt, at))
    c.execute("UPDATE scans SET changes=(SELECT COUNT(*) FROM changes WHERE scan_id=?) WHERE id=?", (sid, sid))   # the run's own total
    # landing-page screenshots of the latest scan (PNG files beside the database, like the real screenshot step)
    shots = os.path.join(os.path.dirname(db.DB_PATH), "screenshots")
    os.makedirs(shots, exist_ok=True)
    web = c.execute("SELECT ip, port, scheme, url, title FROM web WHERE status IN (200, 403) ORDER BY ip, port").fetchall()
    for n, (ip, port, scheme, url, title) in enumerate(rnd.sample(web, min(24, len(web)))):
        name = f"demo-shot-{n:02d}.png"
        host = c.execute("SELECT hostname FROM hosts WHERE ip=?", (ip,)).fetchone()[0] or ip
        if not _demo_png(os.path.join(shots, name), title or "Untitled", host, rnd):
            break
        at = iso(s2 + timedelta(minutes=rnd.randint(20, 38)))
        c.execute("UPDATE web SET screenshot=? WHERE ip=? AND port=?", (name, ip, port))
        c.execute("INSERT OR REPLACE INTO page_shots(url,ip,port,file,title,status,first_seen,last_seen,last_scan_id) VALUES(?,?,?,?,?,200,?,?,?)",
                  (url, ip, port, name, title, at, at, sid))


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--hosts", type=int, default=1500)
    ap.add_argument("--seed", type=int, default=7)
    ap.add_argument("--force", action="store_true")
    ap.add_argument("--no-running", action="store_true", help="leave out the demo scan that is still running")
    a = ap.parse_args(argv)
    rnd = random.Random(a.seed)
    tls_rnd = random.Random(a.seed + 1)
    src_rnd = random.Random(a.seed + 4)   # engine provenance + recon rows: own RNG, every other demo row stays as before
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
            c.execute("INSERT OR REPLACE INTO ports(ip,port,proto,service,product,version,state,tls,risk,first_seen,last_seen,last_scan_id,source) VALUES(?,?,?,?,?,?,'open',?,?,?,?,2,?)",
                      (ip, port, "udp" if port in (161, 500) else "tcp", svc, prod, ver, json.dumps(tls) if tls else None, RISKY.get(port, 10), iso(first), iso(s2),
                       port_source(src_rnd, port)))
            nports += 1
            if svc.startswith("http"):
                scheme = "https" if "https" in svc else "http"
                c.execute("INSERT OR REPLACE INTO web(ip,port,scheme,url,status,title,server,tech,missing_headers,tls_grade,first_seen,last_seen,last_scan_id,source) "
                          "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,2,'curl+whatweb')", (ip, port, scheme, f"{scheme}://{ip}:{port}/", rnd.choice([200, 200, 301, 403, 404]),
                                                                rnd.choice(["Login", "Welcome to nginx!", "Router admin", "Customer portal", "403 Forbidden"]), prod,
                                                                json.dumps(rnd.sample(TECH, 3)), json.dumps(["strict-transport-security", "content-security-policy"][: rnd.randint(0, 2)]),
                                                                (tls or {}).get("grade", ""), iso(first), iso(s2)))
                c.execute("UPDATE web SET source=? WHERE ip=? AND port=?", ("curl+whatweb+openssl" if scheme == "https" else "curl+whatweb", ip, port))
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
    seed_recon(c, src_rnd, ips, now)
    # the command ledger: every stage of a real run, on many hosts, with worker-pool timings (Scan Artifacts, Run details)
    t_end2 = seed_artifacts(c, random.Random(a.seed + 2), 2, s2, ips, "198.18.0.0/20")
    c.execute("UPDATE scans SET finished_at=? WHERE id=2", (iso(t_end2 + timedelta(seconds=35)),))
    # the run's own totals, as the scanner writes them (it used to say 4,500 ports next to 3,897 in the inventory)
    c.execute("""UPDATE scans SET ports_found=(SELECT COUNT(*) FROM ports WHERE state='open' AND last_scan_id=2),
                                  vulns_found=(SELECT COUNT(*) FROM vulns WHERE status='open' AND last_scan_id=2),
                                  changes=(SELECT COUNT(*) FROM changes WHERE scan_id=2) WHERE id=2""")
    t_end1 = seed_artifacts(c, random.Random(a.seed + 1), 1, s1, ips, "198.18.0.0/20", scale=.45)
    c.execute("UPDATE scans SET finished_at=? WHERE id=1", (iso(t_end1 + timedelta(seconds=40)),))
    if not a.no_running:
        # a scan still running on the Infra block: its first stages are done, the service scan is under way
        s3 = now - timedelta(minutes=13)
        infra = [ip for ip in ips if ipaddress.ip_address(ip) in ipaddress.ip_network("198.18.12.0/22")]
        c.execute("INSERT OR IGNORE INTO scans(id,target_id,scope,kind,profile,status,started_at,ips_total,ips_up,ports_found,vulns_found,changes,tool,trigger) "
                  "VALUES(4,4,'198.18.12.0/22','full','standard','running',?,1022,?,?,0,0,'masscan+nmap','schedule')",
                  (iso(s3), len(infra), len(infra) * 2))
        c.execute("INSERT OR IGNORE INTO scans(id,target_id,scope,kind,profile,status,started_at,finished_at,ips_total,ips_up,ports_found,vulns_found,changes,tool,trigger) "
                  "VALUES(3,4,'198.18.12.0/22','full','standard','ok',?,?,1022,?,?,40,3,'masscan+nmap','schedule')",
                  (iso(now - timedelta(days=2)), iso(now - timedelta(days=2) + timedelta(minutes=26)), len(infra), len(infra) * 2))
        seed_artifacts(c, random.Random(a.seed + 3), 4, s3, infra, "198.18.12.0/22", until=now)
    seed_risk_extras(c, random.Random(a.seed + 4), now, s2)
    seed_asset_extras(c, random.Random(a.seed + 5), now)
    seed_queries(c, random.Random(a.seed + 5), now)
    seed_ops_extras(c, random.Random(a.seed + 5), now, s2)
    c.commit()
    print(f"demo data: {a.hosts} hosts, {nports} open ports, {nvulns} findings in {db.DB_PATH}")


if __name__ == "__main__":
    main()

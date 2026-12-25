"""Add Discovery Seeds demo rows to a demo database made by seed_demo.py: a domain seed with hosts it resolved outside
the four demo ranges, an IP seed, an IP range, a blocked (disabled) seed, a seed synced from a laptop scanner,
attribution proposals and a few reviewed discoveries. Addresses stay in 198.18.0.0/15 (RFC 2544 benchmarking).

    EASM_DB_PATH=/tmp/demo.db python -m easm.scripts.seed_demo_seeds

Only for a throw-away demo database: it refuses a database without the demo hosts.
"""
import json
import os
import random
import sys
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
from easm import attribution, db, ui_seeds  # noqa: E402


def iso(d):
    return d.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def main():
    db.init_db()
    attribution.ensure()
    ui_seeds.ensure()
    c = db.get_conn()
    if not c.execute("SELECT 1 FROM hosts WHERE hostname LIKE '%.demo.example' LIMIT 1").fetchone():
        sys.exit("No demo hosts here; run seed_demo.py first (and never run this against a real console).")
    r = random.Random(11)
    now = datetime.now(timezone.utc)
    seeds = [  # id, label, kind, value, enabled, tags, note, created_by, days ago
        (5, "Corporate domain", "host", "demo.example", 1, "corp,web", "Primary brand domain", "aether.admin", 40),
        (6, "Partner portal", "host", "partner.demo.example", 1, "partner", "Hosted partner extranet", "t.rao", 12),
        (7, "Payment gateway", "ip", "198.19.7.25", 1, "pci", "Card-processing gateway (static)", "aether.admin", 25),
        (8, "DR site range", "range", "198.19.9.10-198.19.9.60", 1, "dr", "Disaster-recovery block", "aether.admin", 20),
        (9, "Old hosting (sold)", "cidr", "198.19.200.0/24", 0, "legacy", "Returned to the provider — keep out of scans", "aether.admin", 90),
        (10, "Laptop lab range", "cidr", "198.19.50.0/28", 1, "lab", "", "aether.admin", 6),
    ]
    for sid, label, kind, value, en, tags, note, who, ago in seeds:
        c.execute("""INSERT OR IGNORE INTO targets(id,label,kind,value,owner,tags,authorized,enabled,profile,note,created_at,created_by,
                     schedule_minutes,max_ips,last_scan_at) VALUES(?,?,?,?,?,?,1,?,'standard',?,?,?,10080,1024,?)""",
                  (sid, label, kind, value, r.choice(["secops", "netops", "web-team"]), tags, en, note, iso(now - timedelta(days=ago)), who,
                   iso(now - timedelta(hours=r.randint(2, 70))) if en else None))
    # a scanner node that synced the lab range
    c.execute("INSERT OR IGNORE INTO scanner_nodes(id,name,token_hash,created_at,status) VALUES(1,'Tapasvi laptop','demo-hash',?,'online')", (iso(now),))
    c.execute("UPDATE targets SET scanner_id=1 WHERE id=10")
    c.execute("INSERT OR IGNORE INTO sync_pushes(node_id,source_scan_id,target_value,source_started_at,created_at) VALUES(1,41,'198.19.50.0/28',?,?)",
              (iso(now - timedelta(days=1)), iso(now - timedelta(days=1))))
    # hosts the domain seeds resolved to, outside every IP seed (external discoveries)
    words = ["shop", "careers", "blog", "status", "docs", "cdn-origin", "files", "events", "support", "beta", "investor", "news",
             "store", "sandbox", "uat", "edge-lb", "auth-new", "pay", "promo", "survey"]
    for i, w in enumerate(words):
        ip = f"198.19.{30 + i // 8}.{10 + i * 7 % 240}"
        first = now - timedelta(days=r.choice([2, 5, 9, 14, 21, 28, 45, 70, 120]))
        sid = 6 if w in ("files", "support", "uat") else 5
        name = f"{w}.{'partner.' if sid == 6 else ''}demo.example"
        c.execute("""INSERT OR IGNORE INTO hosts(ip,ip_num,target_id,hostname,os_guess,up,first_seen,last_seen,last_scan_id,open_ports,risk,
                     asn,asn_holder,netname,country,org) VALUES(?,?,?,?,?,1,?,?,2,?,?,'AS64510','DEMO-HOSTING','demo-hosting','DE','Demo Hosting GmbH')""",
                  (ip, db.ip_to_num(ip), sid, name, r.choice(["Linux 5.x", ""]), iso(first), iso(now - timedelta(hours=r.randint(1, 60))),
                   0, r.randint(10, 90)))
        ports = r.sample([(443, "https"), (80, "http"), (22, "ssh"), (8443, "https-alt"), (3306, "mysql")], r.choice([1, 2, 2, 3]))
        for port, svc in ports:
            c.execute("""INSERT OR IGNORE INTO ports(ip,port,proto,service,product,state,risk,first_seen,last_seen,last_scan_id,source)
                         VALUES(?,?,'tcp',?,?,'open',?,?,?,2,'masscan+nmap')""",
                      (ip, port, svc, "nginx" if "http" in svc else "", 75 if port == 3306 else 10, iso(first), iso(now)))
        c.execute("UPDATE hosts SET open_ports=? WHERE ip=?", (len(ports), ip))
        if r.random() < .45:
            c.execute("""INSERT OR IGNORE INTO vulns(ip,port,vuln_id,name,severity,cvss,source,status,first_seen,last_seen,last_scan_id,category)
                         VALUES(?,?,?,?,?,?,'nmap-vulners','open',?,?,2,'network')""",
                      (ip, ports[0][0], *r.choice([("CVE-2024-6387", "OpenSSH regreSSHion", "critical", 8.1),
                                                   ("CVE-2023-44487", "HTTP/2 Rapid Reset", "high", 7.5),
                                                   ("SSL-WEAK-CIPHERS", "Weak TLS cipher suites offered", "medium", 5.3),
                                                   ("HTTP-MISSING-HSTS", "Strict-Transport-Security header missing", "low", 3.1)]),
                       iso(first), iso(now)))
        c.execute("INSERT OR IGNORE INTO subdomains(target_id,host,ips,source,first_seen,last_seen) VALUES(?,?,?,?,?,?)",
                  (sid, name, json.dumps([ip]), r.choice(["crtsh", "findomain", "assetfinder"]), iso(first), iso(now)))
    # the payment gateway and the DR range have live hosts of their own
    for ip, sid in (("198.19.7.25", 7), ("198.19.9.12", 8), ("198.19.9.31", 8), ("198.19.9.44", 8), ("198.19.50.3", 10), ("198.19.50.9", 10)):
        c.execute("""INSERT OR IGNORE INTO hosts(ip,ip_num,target_id,hostname,up,first_seen,last_seen,last_scan_id,open_ports,risk,asn,asn_holder,country,org)
                     VALUES(?,?,?,'',1,?,?,2,1,20,'AS64502','DEMO-ENTERPRISE','IN','Demo Telco')""",
                  (ip, db.ip_to_num(ip), sid, iso(now - timedelta(days=15)), iso(now)))
        c.execute("INSERT OR IGNORE INTO ports(ip,port,proto,service,product,state,risk,first_seen,last_seen,last_scan_id,source) VALUES(?,443,'tcp','https','nginx','open',10,?,?,2,'masscan+nmap')",
                  (ip, iso(now - timedelta(days=15)), iso(now)))
    # attribution proposals
    for kind, value, score, status, ago in (("domain", "demo-example.net", 82, "pending", 3), ("domain", "demoexample-shop.com", 64, "pending", 8),
                                            ("ip", "198.19.77.14", 71, "pending", 4), ("domain", "demo-telco.in", 90, "owned", 30),
                                            ("ip", "198.19.77.90", 38, "third-party", 25), ("domain", "mydemo-login.com", 55, "pending", 1)):
        c.execute("""INSERT OR IGNORE INTO attribution_candidates(seed_id,kind,value,score,confidence,reasons,status,first_seen,last_seen)
                     VALUES(5,?,?,?,?,?,?,?,?)""", (kind, value, score, "high" if score >= 75 else "medium" if score >= 50 else "low",
                                                    json.dumps([{"type": "cert_san", "detail": "named in a certificate"}]), status,
                                                    iso(now - timedelta(days=ago)), iso(now)))
    # a few decisions already made
    for kind, value, st in (("domain", "shop.demo.example", "accepted"), ("domain", "careers.demo.example", "accepted"),
                            ("domain", "promo.demo.example", "rejected"), ("ip", "198.19.30.17", "accepted")):
        c.execute("INSERT OR IGNORE INTO asset_review(kind,value,status,reviewed_at,reviewed_by) VALUES(?,?,?,?, 'admin')",
                  (kind, value, st, iso(now - timedelta(days=1))))
    c.commit()
    print("seed demo rows added")


if __name__ == "__main__":
    main()

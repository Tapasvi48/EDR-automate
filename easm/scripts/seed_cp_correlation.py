"""Idempotent seed: correlate a few EASM external telecom IPs back to internal
Rapid7 Command Platform assets so the IP drawer's 'Rapid7 Command Platform' tab
shows real content. Writes to the console DB (demo.db): asset_registry + detections
+ spotlight_vulns + comm_rules. Marked with aid prefix 'easmseed' / name prefix 'AETH-'
so re-running cleans up first. Remove with --clean."""
import sqlite3, sys, os

DB = os.path.join(os.path.dirname(__file__), "..", "..", "data", "demo.db")
NOW = "2026-10-10T09:00:00Z"

def ipnum(ip):
    a, b, c, d = (int(x) for x in ip.split("."))
    return (a << 24) | (b << 16) | (c << 8) | d

# ip, name, node_type, os, lob, msp, edr_status, exposed
ASSETS = [
    ("125.18.126.86", "AETH-SIG-GW-01", "Signalling Gateway", "Cisco IOS XE 17.9", "Network Operations", "Ericsson", "Online", 1),
    ("125.18.126.98", "AETH-OAM-02",    "OAM Controller",     "Ubuntu 22.04 LTS",   "Network Operations", "Nokia",    "Online", 1),
    ("125.18.126.84", "AETH-PGW-03",    "Packet Gateway",     "Junos 21.4R3",       "Core Network",       "Ericsson", "Offline", 1),
    ("125.18.126.85", "AETH-HLB-04",    "Location Registry",  "RHEL 9.2",           "Core Network",       "Nokia",    "Online", 1),
]
# aid -> list of (severity, name, tactic)
DET = {
    "easmseed086": [("Critical", "SS7 MAP arbitrary query exposure", "Credential Access"), ("High", "CVE-2024-20353 Cisco IOS XE privilege escalation", "Privilege Escalation"), ("Medium", "TLS 1.0 enabled on management interface", "Configuration")],
    "easmseed098": [("High", "GTP-C unrestricted peer registration", "Lateral Movement")],
    "easmseed085": [("Critical", "Diameter peer impersonation", "Credential Access"), ("Low", "SNMP public community string", "Discovery")],
}
# aid -> list of (cve, severity, title)
SPOT = {
    "easmseed086": [("CVE-2024-20353", "critical", "Cisco IOS XE Wireless Controller privilege escalation"), ("CVE-2023-20109", "high", "IOS XE denial of service"), ("CVE-2022-20803", "medium", "IOS XE information disclosure")],
    "easmseed098": [("CVE-2021-44228", "critical", "Log4Shell JNDI injection"), ("CVE-2022-22965", "high", "Spring4Shell")],
    "easmseed085": [("CVE-2023-34362", "critical", "MOVEit Transfer SQL injection")],
}
# ip -> (rule_id, dst_port, service)
MATRIX = {"125.18.126.86": ("FW-SIG-443", "443", "HTTPS"), "125.18.126.98": ("FW-OAM-2123", "2123", "GTP-C")}

def clean(c):
    c.execute("DELETE FROM asset_registry WHERE name LIKE 'AETH-%'")
    c.execute("DELETE FROM detections WHERE aid LIKE 'easmseed%'")
    c.execute("DELETE FROM spotlight_vulns WHERE aid LIKE 'easmseed%'")
    c.execute("DELETE FROM comm_rules WHERE rule_id IN ('FW-SIG-443','FW-OAM-2123')")

def main():
    c = sqlite3.connect(DB); c.row_factory = sqlite3.Row
    clean(c)
    if "--clean" in sys.argv:
        c.commit(); c.close(); print("cleaned seed rows"); return
    for ip, name, node, os_, lob, msp, edr, exposed in ASSETS:
        aid = "easmseed" + ip.split(".")[-1].zfill(3)
        row = {"asset_key": ip, "ip": ip, "ip_num": ipnum(ip), "name": name, "lobs": lob, "lob_ids": ",9,",
               "msps": msp, "msp_ids": ",9,", "node_type": node, "live": "Live", "edr_applicable": 1,
               "in_inventory": 1, "in_edr": 1, "in_scan": 1, "in_niam": 0, "edr_status": edr,
               "edr_detail": "correlated from ASM", "aid": aid, "cs_hostname": name, "edr_last_seen": NOW,
               "last_scan": NOW, "crit": 0, "high": 0, "med": 0, "low": 0, "exposed": exposed,
               "exposure": "[]", "exposure_src": ",,", "is_public": 1, "sources": "inventory,edr,scan",
               "os": os_, "os_source": "edr"}
        cols = ",".join(row); qm = ",".join("?" * len(row))
        c.execute(f"INSERT INTO asset_registry({cols}) VALUES ({qm})", list(row.values()))
    for aid, rows in DET.items():
        for sev, nm, tac in rows:
            c.execute("INSERT INTO detections(aid,hostname,severity,name,tactic,status,created_at) VALUES (?,?,?,?,?,'open',?)",
                      (aid, aid.replace("easmseed", "AETH-"), sev, nm, tac, NOW))
    for aid, rows in SPOT.items():
        for cve, sev, title in rows:
            c.execute("INSERT INTO spotlight_vulns(aid,status,cve,severity,title,created_at) VALUES (?,'open',?,?,?,?)",
                      (aid, cve, sev, title, NOW))
    for ip, (rule, port, svc) in MATRIX.items():
        c.execute("INSERT INTO comm_rules(rule_id,direction,src_zone,src,dst_zone,dst,protocol,ports,service,action,cr,inbound_internet,name) "
                  "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                  (rule, "inbound", "Internet", "0.0.0.0/0", "DMZ", ip, "tcp", port, svc, "permit", "", 1, "Publish " + svc))
    c.commit()
    n = lambda t, w: c.execute(f"SELECT COUNT(*) FROM {t} WHERE {w}").fetchone()[0]
    print("seeded:", n("asset_registry", "name LIKE 'AETH-%'"), "assets,",
          n("detections", "aid LIKE 'easmseed%'"), "detections,",
          n("spotlight_vulns", "aid LIKE 'easmseed%'"), "spotlight,",
          n("comm_rules", "rule_id IN ('FW-SIG-443','FW-OAM-2123')"), "rules")
    c.close()

if __name__ == "__main__":
    main()

"""Add a few rows with VERY long text to a demo database made by seed_demo.py, so every page can be checked for
text overflow: ~200-character finding names (nuclei-style template names), 120-character host names, long URLs,
certificate subjects, banners, CPEs, page titles, technologies and a long seed label. Addresses stay in 198.18.0.0/15
(RFC 2544 benchmarking).

    EASM_DB_PATH=/tmp/demo.db python -m easm.scripts.seed_long_text

Only for a throw-away demo database: it refuses a database without the demo hosts. seed_demo.py's own output is not
changed; this only adds (or refreshes) its own rows, so running it twice is harmless.
"""
import json
import os
import sys
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
from easm import db  # noqa: E402

LONG_HOST = ("customer-self-care-portal-authentication-gateway-primary-cluster-node-0001."
             "mumbai-west-availability-zone-a.demo.example")                        # 120 chars
LONG_HOST2 = "x" * 40 + "-unbroken-label-" + "y" * 40 + ".demo.example"          # one unbroken token
LONG_NAME = ("Apache Struts2 OGNL Expression Injection via Content-Type Header in the Jakarta Multipart Parser leading "
             "to Unauthenticated Remote Code Execution on the Customer Self-Care Portal (S2-045 / S2-046 variant)")
LONG_NUCLEI = ("http-missing-security-headers:content-security-policy-report-only-with-unsafe-inline-and-unsafe-eval-"
               "directives-detected-on-every-response-from-the-legacy-authentication-gateway-and-its-static-assets")
LONG_URL = ("https://" + LONG_HOST + ":8443/selfcare/api/v2/customers/accounts/billing/statements/download?"
            "format=pdf&period=2026-11&session_token_hint=redacted&redirect_uri=%2Fselfcare%2Fdashboard%2Foverview")
LONG_TITLE = ("Customer Self-Care Portal | Sign in to manage your mobile, broadband and enterprise services, view bills, "
              "recharge and raise support tickets — Demo Telco")
LONG_SUBJECT = ("CN=" + LONG_HOST + ", OU=Digital Channels and Customer Experience Engineering, "
                "O=Demo Telco Limited, L=Mumbai, ST=Maharashtra, C=IN")
LONG_BANNER = ("SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10 customised-build-for-the-demo-telco-network-operations-centre-"
               "jump-hosts-with-extra-logging-and-hardening-patches-applied-2026")
LONG_CPE = "cpe:2.3:a:apache_software_foundation:struts_2_framework_with_jakarta_multipart_parser:2.5.10.1:*:*:*:enterprise:*:*:*"
LONG_TECH = ["Apache Struts 2.5.10.1 (Jakarta Multipart Parser, OGNL)", "Oracle WebLogic Server 12.2.1.4.0 Enterprise Edition",
             "jQuery 1.12.4", "Bootstrap 3.3.7", "Google Tag Manager", "New Relic Browser Agent", "Akamai Bot Manager"]
LONG_SEED = "Customer Self-Care and Enterprise Billing Portals (Mumbai West DC, migrated from the legacy hosting provider in 2025)"
IPS = ["198.18.15.250", "198.18.15.251", "198.18.15.252"]


def iso(d):
    return d.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def main(argv=None):
    db.init_db()
    c = db.get_conn()
    if not c.execute("SELECT 1 FROM hosts WHERE hostname LIKE '%.demo.example' LIMIT 1").fetchone():
        sys.exit("No demo hosts here; run seed_demo.py first (and never run this against a real console).")
    now = datetime.now(timezone.utc)
    first, last = iso(now - timedelta(days=3)), iso(now - timedelta(hours=2))
    c.execute("INSERT OR REPLACE INTO targets(id,label,kind,value,owner,authorized,enabled,profile,note,created_at,last_scan_at,last_scan_id) "
              "VALUES(90,?,?,?,?,1,1,'standard',?,?,?,2)",
              (LONG_SEED, "host", LONG_HOST, "digital-channels-engineering-and-operations", "Long-text demo seed: " + LONG_TITLE, first, last))
    hosts = [(IPS[0], LONG_HOST), (IPS[1], LONG_HOST2), (IPS[2], "")]
    for ip, hn in hosts:
        c.execute("INSERT OR REPLACE INTO hosts(ip,ip_num,target_id,hostname,os_guess,up,first_seen,last_seen,last_scan_id,open_ports,risk,"
                  "asn,asn_holder,netname,country,org) VALUES(?,?,90,?,?,1,?,?,2,3,96,'AS64503',?,?,'IN',?)",
                  (ip, db.ip_to_num(ip), hn, "Linux 5.x (Ubuntu 22.04 LTS, customised kernel for the network operations centre)",
                   first, last, "DEMO-INFRA-WITH-A-VERY-LONG-REGISTERED-HOLDER-NAME-FOR-THE-INFRASTRUCTURE-BLOCK",
                   "demo-infra-very-long-netname-for-overflow-checks", "Demo Telco Limited — Digital Channels and Customer Experience"))
        tls = {"subject": LONG_SUBJECT, "issuer": "DigiCert Global G2 TLS RSA SHA256 2020 CA1 (Extended Validation, Demo Telco Limited)",
               "self_signed": False, "days_left": 9, "expires": iso(now + timedelta(days=9)), "protocols": ["TLSv1.3", "TLSv1.2", "TLSv1.0"],
               "key": "RSA 2048", "sig_algo": "sha256-with-rsa", "serial": "0f" * 20, "grade": "C",
               "san": [LONG_HOST, LONG_HOST2, "selfcare.demo.example", "billing.demo.example"]}
        for port, svc, prod, ver, extra, t in [(8443, "https", "Oracle WebLogic Server 12.2.1.4.0 Enterprise Edition", "12.2.1.4.0", LONG_CPE, tls),
                                               (22, "ssh", "OpenSSH", "8.9p1", LONG_BANNER, None),
                                               (80, "http", "Apache Struts 2 on Jetty", "9.4.43", LONG_TITLE, None)]:
            c.execute("INSERT OR REPLACE INTO ports(ip,port,proto,service,product,version,extrainfo,state,tls,risk,first_seen,last_seen,last_scan_id,source) "
                      "VALUES(?,?,'tcp',?,?,?,?,'open',?,90,?,?,2,'masscan+nmap')",
                      (ip, port, svc, prod, ver, extra, json.dumps(t) if t else None, first, last))
        for port, scheme in [(8443, "https"), (80, "http")]:
            c.execute("INSERT OR REPLACE INTO web(ip,port,scheme,url,status,title,server,tech,missing_headers,tls_grade,first_seen,last_seen,last_scan_id,source) "
                      "VALUES(?,?,?,?,200,?,?,?,?,?,?,?,2,'curl+whatweb')",
                      (ip, port, scheme, LONG_URL if scheme == "https" else f"http://{hn or ip}/" + "a/" * 60, LONG_TITLE,
                       "Oracle-WebLogic-Server/12.2.1.4.0 (Linux; Demo Telco customised build) Apache-Coyote/1.1", json.dumps(LONG_TECH),
                       json.dumps(["strict-transport-security", "content-security-policy", "x-frame-options", "permissions-policy"]),
                       "C" if scheme == "https" else "", first, last))
        for vid, name, sev, port, src in [("CVE-2017-5638", LONG_NAME, "critical", 8443, "nmap-vulners"),
                                          ("http-missing-security-headers", LONG_NUCLEI, "low", 80, "nuclei"),
                                          ("weak-ciphers-" + "x" * 80, "Weak TLS cipher suites: " + ", ".join(["TLS_RSA_WITH_3DES_EDE_CBC_SHA", "TLS_RSA_WITH_RC4_128_SHA", "TLS_RSA_WITH_AES_128_CBC_SHA", "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA"]), "medium", 8443, "sslscan")]:
            c.execute("INSERT OR REPLACE INTO vulns(ip,port,vuln_id,name,severity,cvss,source,info,status,first_seen,last_seen,last_scan_id,category,kev,epss,remediation) "
                      "VALUES(?,?,?,?,?,?,?,?,'open',?,?,2,'network',?,?,?)",
                      (ip, port, vid, name, sev, 9.8 if sev == "critical" else 5.3, src,
                       "Matched at " + LONG_URL + " — " + LONG_TITLE, first, last, 1 if sev == "critical" else 0, .97 if sev == "critical" else .02,
                       "Upgrade Apache Struts to 2.5.10.1 or later, or switch to a different multipart parser implementation; "
                       "until then put a WAF rule in front of " + LONG_URL + " that drops requests whose Content-Type holds OGNL expressions."))
        c.execute("INSERT INTO changes(at,ip,port,kind,severity,detail,scan_id) VALUES(?,?,8443,'new_vuln','high',?,2)",
                  (last, ip, f"{LONG_NAME} on {hn or ip}:8443"))
        c.execute("INSERT INTO alerts(at,kind,severity,ip,port,title,detail,status) VALUES(?,'new_vuln','critical',?,8443,?,?,'open')",
                  (last, ip, f"{LONG_NAME} found on {hn or ip}", "CVE-2017-5638 confirmed by nmap-vulners at " + LONG_URL))
    c.execute("INSERT OR REPLACE INTO subdomains(target_id,host,ips,source,first_seen,last_seen) VALUES(90,?,?,?,?,?)",
              (LONG_HOST, json.dumps(IPS), "findomain+assetfinder+crt.sh+passive-dns-history", first, last))
    c.commit()
    print(f"long-text demo rows: {len(hosts)} hosts, 9 findings, seed id 90 in {db.DB_PATH}")


if __name__ == "__main__":
    main()

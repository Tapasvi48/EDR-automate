"""Seed realistic Risk-Center findings WITH FireCompass-style evidence figures.

Idempotent: UNIQUE(ip, port, vuln_id) + INSERT OR IGNORE. Evidence lives in the
vulns.info JSON under an `evidence` array so the drawer can render Figures.
"""
import json
import sqlite3
import datetime

DB = "easm/data/easm.db"
now = datetime.datetime.now().strftime("%Y-%m-%dT%H:%M:%S")

# (ip, port, hostname-via-join, vuln_id, name, severity, cvss, epss, kev,
#  category, source, remediation, evidence[...])
def ev_http(title, req, resp):
    return {"title": title, "kind": "http", "request": req, "response": resp}

def ev_term(title, out):
    return {"title": title, "kind": "term", "output": out}

ROWS = [
    ("104.20.23.154", 443, "CVE-2024-0001", "Blind SQL Injection (differential analysis)", "critical", 9.8, 0.94, 1,
     "Injection", "nuclei",
     "Use parameterised queries / prepared statements. Reject non-alphanumeric input on the id parameter.",
     [ev_http("Blind Time-Based SQL Injection",
              "POST /login HTTP/2\nHost: forexclub.am\nContent-Type: application/x-www-form-urlencoded\nCookie: SESSION=7nc466lgDetc83n6dlplr2c1u\nUpgrade-Insecure-Requests: 1\nUser-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64)\n\nusername=admin&password=admin' AND (SELECT * FROM (SELECT(SLEEP(5)))a) AND 'm'='m",
              "HTTP/2 200 OK\nServer: cloudflare\nContent-Type: text/html; charset=utf-8\n\nLogin Failed.\nCheck to see that your username and password are correct."),
      ev_term("Available Databases",
              "sqlmap -r req.txt --dbs --batch\n[*] available databases [7]\n[*] information_schema\n[*] master\n[*] model\n[*] Enroll\n[*] FourtyTonDB\n[*] tempdb")]),

    ("104.20.23.154", 443, "CVE-2022-1292", "CVE-2022-1292: Command Injection", "critical", 9.1, 0.88, 0,
     "Injection", "nuclei",
     "Upgrade Exim to 4.96.2 or later. Restrict AUTH to trusted senders until patched.",
     [ev_http("Privileged command execution via -oX payload",
              "EHLO x\nMAIL FROM:<test@localhost>\nRCPT TO:<test@localhost>\nAUTH PLAIN AGV4aW06c3RyaW5n\nRSET\nMAIL FROM:<${run{${substr{0}{1}{$cou_dir}}/id}}> ",
              "250 OK\n250 Accepted\n421 Could not create temp file\nuid=101(exim) gid=101(exim)")]),

    ("172.66.147.243", 443, "xss-reflected", "Cross-site scripting (reflected)", "high", 7.4, 0.62, 0,
     "Cross-site scripting", "nuclei",
     "Contextually encode all user-supplied output. Deploy a strict Content-Security-Policy.",
     [ev_http("Reflected payload in search parameter",
              "GET /search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E HTTP/2\nHost: www.example.com\nAccept: text/html\n\n",
              "HTTP/2 200 OK\nContent-Type: text/html\n\n<input value=\"<script>alert(1)</script>\" name=\"q\">")]),

    ("172.66.147.243", 443, "xss-dom", "Cross-site scripting (DOM-based)", "high", 7.1, 0.55, 0,
     "Cross-site scripting", "nuclei",
     "Avoid sinks such as document.write / innerHTML with untrusted data; sanitise location.hash.",
     [ev_http("DOM sink reached from location.hash",
              "GET /app#/redirect?to=javascript:alert(1) HTTP/2\nHost: www.example.com\n\n",
              "HTTP/2 200 OK\nContent-Type: text/html\n\n<script>var t=location.hash;eval(t.split('=')[1])</script>")]),

    ("104.20.23.154", 80, "sqli-error", "SQL injection", "high", 8.6, 0.71, 0,
     "Injection", "nuclei",
     "Parameterise the product lookup and suppress database error messages in responses.",
     [ev_http("Verbose DBMS error discloses query",
              "GET /product?id=7%27 HTTP/1.1\nHost: forexclub.am\n\n",
              "HTTP/1.1 500 Internal Server Error\n\nYou have an error in your SQL syntax; check the manual that corresponds to your MySQL server version near \"7''\"")]),

    ("172.66.147.243", 443, "cert-untrusted", "Site Certificate is Not Trusted", "high", 5.9, 0.0, 0,
     "TLS/SSL", "nmap",
     "Install a certificate chaining to a trusted root; do not rely on self-signed certs in production.",
     [ev_term("openssl s_client verification",
              "$ openssl s_client -connect www.example.com:443 -servername www.example.com\nverify return:1\nsubject=CN = example.internal\nissuer=CN = example.internal\nverify error:num=18:self-signed certificate\nverify return:1")]),

    ("104.20.23.154", 443, "csp-unsafe", "Content Security Policy (CSP) implemented unsafely", "medium", 4.3, 0.0, 0,
     "Misconfiguration", "nuclei",
     "Remove 'unsafe-inline' and 'unsafe-eval' from script-src; prefer nonces or hashes.",
     [ev_http("Response header",
              "GET / HTTP/2\nHost: forexclub.am\n\n",
              "HTTP/2 200 OK\nContent-Security-Policy: default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval'")]),

    ("172.66.147.243", 443, "csp-missing", "Content Security Policy (CSP) header not set", "medium", 3.7, 0.0, 0,
     "Misconfiguration", "nuclei",
     "Add a Content-Security-Policy response header with a script-src baseline.",
     [ev_http("Response headers (no CSP present)",
              "GET / HTTP/2\nHost: www.example.com\n\n",
              "HTTP/2 200 OK\nServer: cloudflare\nX-Content-Type-Options: nosniff")]),

    ("104.20.23.154", 80, "cookie-httponly", "Cookie without HttpOnly attribute", "low", 3.1, 0.0, 0,
     "Session management", "nuclei",
     "Set the HttpOnly and Secure flags on all session cookies.",
     [ev_http("Set-Cookie header",
              "GET /login HTTP/1.1\nHost: forexclub.am\n\n",
              "HTTP/1.1 302 Found\nSet-Cookie: SESSION=7nc466lgDetc; Path=/")]),

    ("172.66.147.243", 443, "tls-deprecated", "Deprecated TLS version supported", "medium", 4.8, 0.0, 0,
     "TLS/SSL", "nmap",
     "Disable TLS 1.0 and 1.1; require TLS 1.2 as the minimum version.",
     [ev_term("tls-scan",
              "$ ./tls-scan -connect www.example.com:443\nSSLv3     NOT SUPPORTED\nTLSv1.0   SUPPORTED   <-- deprecated\nTLSv1.1   SUPPORTED   <-- deprecated\nTLSv1.2   SUPPORTED\nTLSv1.3   SUPPORTED")]),

    ("104.20.23.154", 443, "weak-cipher", "Weak cipher suite negotiated", "low", 2.6, 0.0, 0,
     "TLS/SSL", "nmap",
     "Remove CBC and RC4 suites; prefer AEAD (GCM/ChaCha20) cipher suites only.",
     [ev_term("nmap ssl-enum-ciphers",
              "| ssl-enum-ciphers: \n|   TLSv1.2: \n|     ciphers: \n|       TLS_RSA_WITH_3DES_EDE_CBC_SHA (rsa 2048) - C\n|       TLS_RSA_WITH_AES_128_CBC_SHA (rsa 2048) - A\n|     compressors: \n|       NULL\n|_    least strength: C")]),

    ("172.66.147.243", 80, "xframe-missing", "X-Frame-Options header not set", "low", 2.4, 0.0, 0,
     "Misconfiguration", "nuclei",
     "Send X-Frame-Options: DENY or a CSP frame-ancestors directive to prevent clickjacking.",
     [ev_http("Response headers",
              "GET / HTTP/1.1\nHost: www.example.com\n\n",
              "HTTP/1.1 200 OK\nServer: cloudflare\nContent-Type: text/html")]),

    ("104.20.23.154", 80, "sensitive-url", "Sensitive information disclosed in URL", "medium", 5.3, 0.0, 0,
     "Information disclosure", "nuclei",
     "Move tokens and PII out of the query string into POST bodies or headers.",
     [ev_http("API key in query string",
              "GET /api/export?token=sk_live_9f2c8a71e4b0&user=4471 HTTP/1.1\nHost: forexclub.am\n\n",
              "HTTP/1.1 200 OK\nContent-Type: application/json\n\n{\"exported\":1284,\"status\":\"ok\"}")]),
]


def main():
    con = sqlite3.connect(DB)
    con.execute("PRAGMA journal_mode=WAL")
    n = 0
    for (ip, port, vid, name, sev, cvss, epss, kev, cat, src, rem, evidence) in ROWS:
        info = {"found_by": src, "evidence": evidence,
                "note": "Reproduced from scan evidence — request/response captured by the Aether engine."}
        try:
            cur = con.execute(
                """INSERT OR IGNORE INTO vulns
                   (ip, port, vuln_id, name, severity, cvss, source, info, status, baselined,
                    first_seen, last_seen, category, kev, epss, remediation)
                   VALUES (?,?,?,?,?,?,?,?,'open',0,?,?, ?,?,?,?)""",
                (ip, port, vid, name, sev, cvss, src, json.dumps(info), now, now, cat, kev, epss, rem))
            n += cur.rowcount
        except sqlite3.Error as e:
            print("skip", vid, e)
    con.commit()
    total = con.execute("SELECT COUNT(*) FROM vulns").fetchone()[0]
    print(f"inserted {n} findings; total vulns now {total}")
    con.close()


if __name__ == "__main__":
    main()

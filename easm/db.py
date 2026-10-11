"""EASM database: a small SQLite store for the external attack-surface site. Separate file (easm/data/easm.db) from the main
console, so this site stands alone. WAL mode, a few indexes; everything the scanner finds lands here and the API reads it.

Tables
  targets    the authorized scope you add (a CIDR, an IP range, a single IP or a host) — nothing is scanned unless it is here
             and marked authorized. Each target has an owner, tags, an optional schedule and a per-run IP cap.
  scans      one scan run: what it covered, its status/progress, counts and which tool produced it.
  hosts      the current state of each discovered IP (up/down, hostname, OS guess, when first/last seen).
  ports      the current open port/service inventory, one row per ip+port+proto, with product/version and TLS/HTTP detail.
  vulns      findings (CVE or template id) per ip/port, with severity and source; status open/fixed/accepted.
  changes    the diff of every scan against the baseline: new_port, closed_port, service_change, new_host, new_vuln, …
  alerts     changes that matter (a new open port, a new high/critical vuln, a soon-to-expire cert) raised for action.
  baseline   the accepted "known good" state: a port/vuln that is baselined is expected; anything new is a change + alert.
"""
import ipaddress
import os
import re
import sqlite3
import threading
from datetime import datetime, timezone

ROOT = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.environ.get("EASM_DB_PATH") or os.path.join(ROOT, "data", "easm.db")
ISO = "%Y-%m-%dT%H:%M:%SZ"
_local = threading.local()


def now():
    return datetime.now(timezone.utc)


def iso(d=None):
    return (d or now()).strftime(ISO)


def get_conn():
    c = getattr(_local, "conn", None)
    if c is None:
        os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
        c = _local.conn = sqlite3.connect(DB_PATH, timeout=30)
        c.row_factory = sqlite3.Row
        c.execute("PRAGMA journal_mode=WAL")
        c.execute("PRAGMA synchronous=NORMAL")
        c.execute("PRAGMA foreign_keys=ON")
        c.execute("PRAGMA cache_size=-32000")   # ~32 MB page cache — keeps big (lakhs-of-rows) dashboards warm
        c.execute("PRAGMA mmap_size=268435456")  # 256 MB memory-mapped I/O for large reads
        c.execute("PRAGMA temp_store=MEMORY")
    return c


SCHEMA = """
CREATE TABLE IF NOT EXISTS targets (
  id INTEGER PRIMARY KEY AUTOINCREMENT, label TEXT, kind TEXT, value TEXT UNIQUE, owner TEXT, tags TEXT,
  authorized INTEGER DEFAULT 0, enabled INTEGER DEFAULT 1, schedule_minutes INTEGER DEFAULT 0, max_ips INTEGER DEFAULT 1024,
  profile TEXT DEFAULT 'standard', note TEXT, created_at TEXT, last_scan_at TEXT, last_scan_id INTEGER);

CREATE TABLE IF NOT EXISTS scans (
  id INTEGER PRIMARY KEY AUTOINCREMENT, target_id INTEGER, scope TEXT, kind TEXT, profile TEXT, status TEXT,
  started_at TEXT, finished_at TEXT, ips_total INTEGER DEFAULT 0, ips_up INTEGER DEFAULT 0, ports_found INTEGER DEFAULT 0,
  vulns_found INTEGER DEFAULT 0, changes INTEGER DEFAULT 0, tool TEXT, message TEXT, trigger TEXT);

CREATE TABLE IF NOT EXISTS hosts (
  ip TEXT PRIMARY KEY, ip_num INTEGER, target_id INTEGER, hostname TEXT, os_guess TEXT, up INTEGER DEFAULT 1,
  first_seen TEXT, last_seen TEXT, last_scan_id INTEGER, open_ports INTEGER DEFAULT 0, risk INTEGER DEFAULT 0,
  asn TEXT, asn_holder TEXT, netname TEXT, country TEXT, org TEXT, identity_at TEXT);
CREATE INDEX IF NOT EXISTS ix_hosts_num ON hosts(ip_num);
CREATE INDEX IF NOT EXISTS ix_hosts_tgt ON hosts(target_id);

CREATE TABLE IF NOT EXISTS ports (
  ip TEXT, port INTEGER, proto TEXT, service TEXT, product TEXT, version TEXT, state TEXT DEFAULT 'open',
  tls TEXT, http TEXT, risk INTEGER DEFAULT 0, baselined INTEGER DEFAULT 0, first_seen TEXT, last_seen TEXT,
  last_scan_id INTEGER, PRIMARY KEY (ip, port, proto));
CREATE INDEX IF NOT EXISTS ix_ports_ip ON ports(ip);
CREATE INDEX IF NOT EXISTS ix_ports_state ON ports(state);
CREATE INDEX IF NOT EXISTS ix_ports_risk ON ports(state, risk);

CREATE TABLE IF NOT EXISTS vulns (
  id INTEGER PRIMARY KEY AUTOINCREMENT, ip TEXT, port INTEGER, vuln_id TEXT, name TEXT, severity TEXT, cvss REAL,
  source TEXT, info TEXT, status TEXT DEFAULT 'open', baselined INTEGER DEFAULT 0, first_seen TEXT, last_seen TEXT,
  last_scan_id INTEGER, category TEXT, kev INTEGER DEFAULT 0, epss REAL DEFAULT 0, remediation TEXT, UNIQUE(ip, port, vuln_id));
CREATE INDEX IF NOT EXISTS ix_vulns_ip ON vulns(ip);
CREATE INDEX IF NOT EXISTS ix_vulns_sev ON vulns(severity);
CREATE INDEX IF NOT EXISTS ix_vulns_status ON vulns(status);

-- fingerprinted web services (one row per http/https endpoint): tech stack, security headers, TLS grade, screenshot
CREATE TABLE IF NOT EXISTS web (
  ip TEXT, port INTEGER, scheme TEXT, url TEXT, status INTEGER, title TEXT, server TEXT, tech TEXT, headers TEXT,
  missing_headers TEXT, tls_grade TEXT, tls TEXT, cdn TEXT, waf TEXT, screenshot TEXT, first_seen TEXT, last_seen TEXT,
  last_scan_id INTEGER, PRIMARY KEY (ip, port));
CREATE INDEX IF NOT EXISTS ix_web_ip ON web(ip);

CREATE TABLE IF NOT EXISTS changes (
  id INTEGER PRIMARY KEY AUTOINCREMENT, at TEXT, ip TEXT, port INTEGER, kind TEXT, severity TEXT, detail TEXT,
  scan_id INTEGER, acknowledged INTEGER DEFAULT 0);
CREATE INDEX IF NOT EXISTS ix_changes_at ON changes(at);
CREATE INDEX IF NOT EXISTS ix_changes_ip ON changes(ip);

CREATE TABLE IF NOT EXISTS alerts (
  id INTEGER PRIMARY KEY AUTOINCREMENT, at TEXT, kind TEXT, severity TEXT, ip TEXT, port INTEGER, title TEXT, detail TEXT,
  status TEXT DEFAULT 'open', change_id INTEGER, acked_at TEXT);
CREATE INDEX IF NOT EXISTS ix_alerts_at ON alerts(at);
CREATE INDEX IF NOT EXISTS ix_alerts_status ON alerts(status);

-- sub-domains found by passive recon for domain targets (intelligence only; never scanned automatically)
CREATE TABLE IF NOT EXISTS subdomains (
  target_id INTEGER, host TEXT, ips TEXT, source TEXT, first_seen TEXT, last_seen TEXT, PRIMARY KEY (target_id, host));

-- DNS records (A / AAAA / CNAME / MX / TXT / NS) resolved for domain targets and their sub-domains
CREATE TABLE IF NOT EXISTS dns_records (
  target_id INTEGER, host TEXT, type TEXT, value TEXT, first_seen TEXT, last_seen TEXT,
  PRIMARY KEY (target_id, host, type, value));
CREATE INDEX IF NOT EXISTS ix_dns_host ON dns_records(host);

-- leaked / breached credentials for the organisation's accounts (from a breach-data source or CSV import)
CREATE TABLE IF NOT EXISTS leaked_creds (
  id INTEGER PRIMARY KEY AUTOINCREMENT, account TEXT, domain TEXT, source TEXT, password_hint TEXT,
  breach_date TEXT, first_seen TEXT, UNIQUE(account, source));
CREATE INDEX IF NOT EXISTS ix_leaked_domain ON leaked_creds(domain);

-- AI/ML autonomous assessment campaigns (playbooks/campaigns style): a technique, a target and an
-- attack-flow of steps. Discovery/assessment only — steps never exploit, they chain what scans already proved.
CREATE TABLE IF NOT EXISTS pentest_campaigns (
  id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT, technique TEXT, target TEXT, mode TEXT DEFAULT 'Fully Automated',
  region TEXT DEFAULT 'auto', access_key TEXT DEFAULT '', timeout_minutes INTEGER DEFAULT 120,
  status TEXT DEFAULT 'ready', progress REAL DEFAULT 0, step_index INTEGER DEFAULT -1, steps TEXT,
  findings INTEGER DEFAULT 0, created_at TEXT, updated_at TEXT, last_run_at TEXT);

CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT);
"""

DEFAULT_SETTINGS = {
    # ---- pipeline ----
    "scan_profile": "standard",            # fast | standard | thorough (nmap port set + script depth)
    "passive_enabled": "1",                # phase 1: passive lookup from internet databases (no packets to the target)
    "passive_sources": "internetdb,shodan,censys,crtsh",  # which passive sources to try
    "fast_enabled": "1",                   # phase 2: fast SYN/top-port discovery (naabu, masscan or nmap without -sV)
    "fast_rate": "5000",                   # discovery rate (packets/sec) for naabu/masscan/nmap
    "active_enabled": "1",                 # phase 3: active service/version scan + nuclei templates
    "auto_scan_minutes": "0",              # background scheduler: scan due targets every N minutes (0 = off)
    # ---- alerts ----
    "alert_new_port": "1",                 # raise an alert when a new open port appears
    "alert_new_vuln": "1",                 # raise an alert on a new vulnerability
    "alert_min_vuln_severity": "medium",   # lowest vuln severity that raises an alert
    "alert_cert_days": "30",               # warn when a TLS certificate expires within this many days
    "webhook_url": "",                     # optional: POST alerts here (Slack-compatible / generic JSON)
    # ---- alert delivery: Microsoft Teams + Splunk HEC ----
    "notify_teams": "0",                   # send each alert to a Microsoft Teams incoming webhook
    "teams_webhook_url": "",               # the Teams channel connector URL
    "notify_splunk": "0",                  # send each alert to Splunk via the HTTP Event Collector
    "splunk_hec_url": "",                  # e.g. https://splunk.example.com:8088
    "splunk_hec_token": "",                # Splunk HEC token
    "splunk_index": "main",                # Splunk index to write to
    "splunk_sourcetype": "easm:alert",     # Splunk sourcetype
    "splunk_verify": "0",                  # verify the Splunk server's TLS certificate
    # ---- engines & tools ----
    "enrich_enabled": "1",                 # web & TLS enrichment after the active scan (httpx, tlsx, sslscan)
    "httpx_enabled": "1",                  # web probe: status, title, server, technologies, CDN, security headers
    "tlsx_enabled": "1",                   # certificate facts for TLS ports
    "sslscan_enabled": "1",                # protocol / cipher audit, Heartbleed
    "nikto_enabled": "1",                  # web-server misconfiguration scan (only runs in the thorough profile)
    "screenshot_enabled": "1",             # capture a page screenshot of each web service (httpx + local Chrome)
    "subfinder_enabled": "1",              # passive sub-domain discovery for domain targets
    "amass_enabled": "1",                  # OWASP Amass passive sub-domain enumeration for domain targets
    "dnsx_enabled": "1",                   # resolve the discovered sub-domains
    "enrich_workers": "6",                 # parallel hosts during web & TLS enrichment
    "nuclei_enabled": "1",                 # use nuclei for web vulns when it is installed
    "nmap_enabled": "1",                   # use nmap when it is installed (otherwise the built-in simulator runs)
    "rate_limit": "1000",                  # nmap --min-rate cap, packets/sec
    "host_timeout": "420",                  # nmap --host-timeout (sec): give up on a filtered host instead of hanging
    # ---- scale (large ranges) ----
    "passive_max_ips": "8192",             # above this scope size the passive per-IP phase is skipped (it cannot do lakhs)
    "max_scope": "16777216",               # largest scope (addresses) a single target may hold (default /8 = 16.7M)
    "screenshot_cap": "60",                # most web screenshots to capture per scan (keeps big scans bounded)
    "max_concurrent_scans": "3",           # how many scans may run at the same time
    # ---- passive internet databases ----
    "shodan_key": "",                      # optional Shodan API key (InternetDB itself needs no key)
    "hibp_key": "",                        # optional Have I Been Pwned API key for the Leaked Credentials feed
    "censys_id": "",                       # optional Censys API ID
    "censys_secret": "",                   # optional Censys API secret
    # ---- Sn1per (github.com/1N3/Sn1per) reconnaissance engine, opt-in ----
    "sn1per_enabled": "0",
    "sn1per_path": "sn1per",               # binary or /path/to/sn1per
    "sn1per_mode": "stealth",              # passive | stealth | discovery | normal (never autopilot/killer)
    # ---- Nessus (Community now; Professional when a licence is added), REST API on :8834 ----
    "nessus_enabled": "0",
    "nessus_url": "https://127.0.0.1:8834",
    "nessus_access_key": "",
    "nessus_secret_key": "",
    "nessus_user": "",                     # alternative to keys: cookie login
    "nessus_pass": "",
    "nessus_policy": "",                   # scan policy / template UUID (Community: "Basic Network Scan")
    "nessus_verify": "0",                  # verify the TLS certificate of the Nessus server
    # ---- asset context from the main console (read-only) ----
    "console_db": "",                      # optional read-only path to the main console DB for asset context
    "ctx_inventory": "1",                  # LOB / MSP / node type / OS from the inventory
    "ctx_matrix": "1",                     # communication-matrix rules that expose this IP
    "ctx_detections": "1",                 # CrowdStrike detections + Spotlight findings for the asset
}


def init_db():
    c = get_conn()
    c.executescript(SCHEMA)
    # lightweight migrations for columns added after a DB was first created
    cols = {r[1] for r in c.execute("PRAGMA table_info(vulns)")}
    for col, decl in [("category", "TEXT"), ("kev", "INTEGER DEFAULT 0"), ("epss", "REAL DEFAULT 0"), ("remediation", "TEXT")]:
        if col not in cols:
            c.execute(f"ALTER TABLE vulns ADD COLUMN {col} {decl}")
    pcols = {r[1] for r in c.execute("PRAGMA table_info(ports)")}
    if "source" not in pcols:  # which engine found the port: passive | discovery | active | simulated
        c.execute("ALTER TABLE ports ADD COLUMN source TEXT")
    hcols = {r[1] for r in c.execute("PRAGMA table_info(hosts)")}
    for col in ("asn", "asn_holder", "netname", "country", "org", "identity_at"):  # whois / ASN identity per host
        if col not in hcols:
            c.execute(f"ALTER TABLE hosts ADD COLUMN {col} TEXT")
    for k, v in DEFAULT_SETTINGS.items():
        c.execute("INSERT OR IGNORE INTO settings(key, value) VALUES (?,?)", (k, v))
    c.commit()


def get_settings():
    c = get_conn()
    s = dict(DEFAULT_SETTINGS)
    for r in c.execute("SELECT key, value FROM settings"):
        s[r["key"]] = r["value"]
    return s


def set_settings(vals):
    c = get_conn()
    for k, v in vals.items():
        c.execute("INSERT INTO settings(key, value) VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", (k, str(v)))
    c.commit()


def rows(sql, params=()):
    return [dict(r) for r in get_conn().execute(sql, params).fetchall()]


def one(sql, params=()):
    r = get_conn().execute(sql, params).fetchone()
    return dict(r) if r else None


def ip_to_num(ip):
    try:
        a = ipaddress.ip_address(ip)
        return int(a) if a.version == 4 else None
    except ValueError:
        return None


def parse_scope(value):
    """A target's value -> (kind, [list of IP strings], count). Supports CIDR, a-b range, single IP, and host names.
    Large CIDRs are expanded lazily by the caller; here we validate and size them."""
    v = str(value or "").strip()
    if not v:
        return None, [], 0
    if "/" in v:
        try:
            net = ipaddress.ip_network(v, strict=False)
            return "cidr", net, net.num_addresses
        except ValueError:
            return None, [], 0
    if "-" in v and v.count(".") >= 3:
        try:
            a, b = v.split("-", 1)
            a = ipaddress.ip_address(a.strip())
            b = ipaddress.ip_address(b.strip()) if "." in b else ipaddress.ip_address(".".join(str(a).split(".")[:3] + [b.strip()]))
            return "range", (a, b), int(b) - int(a) + 1
        except ValueError:
            return None, [], 0
    try:
        ipaddress.ip_address(v)
        return "ip", [v], 1
    except ValueError:
        pass
    if re.fullmatch(r"[a-z0-9.-]+\.[a-z]{2,}", v, re.I):
        return "host", [v], 1
    return None, [], 0


def iter_scope(value, cap=4096):
    """Yield up to `cap` IP strings for a target value (for the simulator and for feeding a scanner)."""
    kind, data, _ = parse_scope(value)
    n = 0
    if kind == "cidr":
        hosts = data.hosts() if data.num_addresses > 2 else iter(data)
        for ip in hosts:
            yield str(ip)
            n += 1
            if n >= cap:
                return
    elif kind == "range":
        a, b = data
        for i in range(int(a), min(int(b), int(a) + cap - 1) + 1):
            yield str(ipaddress.ip_address(i))
    elif kind in ("ip", "host"):
        yield from data

"""EASM database: a small SQLite store for the external attack-surface site. Separate file (easm/data/easm.db) from the main
console, so this site stands alone. WAL mode, a few indexes; everything the scanner finds lands here and the API reads it.

Tables
  targets    the scope you add (a CIDR, an IP range, a single IP, a host or an ASN) — nothing is touched unless it is here.
             Each target has an owner, tags, an optional schedule and a per-run IP cap.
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
  surface TEXT DEFAULT 'external',
  profile TEXT DEFAULT 'standard', note TEXT, created_at TEXT, last_scan_at TEXT, last_scan_id INTEGER);

CREATE TABLE IF NOT EXISTS scans (
  id INTEGER PRIMARY KEY AUTOINCREMENT, target_id INTEGER, scope TEXT, kind TEXT, profile TEXT, status TEXT,
  started_at TEXT, finished_at TEXT, ips_total INTEGER DEFAULT 0, ips_up INTEGER DEFAULT 0, ports_found INTEGER DEFAULT 0,
  vulns_found INTEGER DEFAULT 0, changes INTEGER DEFAULT 0, tool TEXT, message TEXT, trigger TEXT, asset_ips TEXT);
CREATE TABLE IF NOT EXISTS scan_engine_failures (
  id INTEGER PRIMARY KEY AUTOINCREMENT, scan_id INTEGER, target_id INTEGER, ip TEXT NOT NULL, engine TEXT NOT NULL,
  error TEXT, status TEXT DEFAULT 'failed', attempts INTEGER DEFAULT 0, created_at TEXT, updated_at TEXT,
  UNIQUE(scan_id, ip, engine));
CREATE INDEX IF NOT EXISTS ix_engine_failures_status ON scan_engine_failures(status, updated_at);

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
  missing_headers TEXT, tls_grade TEXT, tls TEXT, cdn TEXT, waf TEXT, screenshot TEXT, source TEXT,
  first_seen TEXT, last_seen TEXT,
  last_scan_id INTEGER, PRIMARY KEY (ip, port));
CREATE INDEX IF NOT EXISTS ix_web_ip ON web(ip);

CREATE TABLE IF NOT EXISTS changes (
  id INTEGER PRIMARY KEY AUTOINCREMENT, at TEXT, ip TEXT, port INTEGER, kind TEXT, severity TEXT, detail TEXT,
  scan_id INTEGER, acknowledged INTEGER DEFAULT 0);
CREATE INDEX IF NOT EXISTS ix_changes_at ON changes(at);
CREATE INDEX IF NOT EXISTS ix_changes_ip ON changes(ip);

CREATE TABLE IF NOT EXISTS alerts (
  id INTEGER PRIMARY KEY AUTOINCREMENT, at TEXT, kind TEXT, severity TEXT, ip TEXT, port INTEGER, title TEXT, detail TEXT,
  status TEXT DEFAULT 'open', change_id INTEGER, acked_at TEXT, remark TEXT);
CREATE INDEX IF NOT EXISTS ix_alerts_at ON alerts(at);
CREATE INDEX IF NOT EXISTS ix_alerts_status ON alerts(status);
CREATE TABLE IF NOT EXISTS alert_delivery (
  alert_id INTEGER NOT NULL, channel TEXT NOT NULL, status TEXT NOT NULL, detail TEXT, updated_at TEXT,
  PRIMARY KEY(alert_id, channel));

-- sub-domains found by passive recon for domain targets (intelligence only; never scanned automatically)
CREATE TABLE IF NOT EXISTS subdomains (
  target_id INTEGER, host TEXT, ips TEXT, source TEXT, first_seen TEXT, last_seen TEXT, PRIMARY KEY (target_id, host));

-- DNS records (A / AAAA / CNAME / MX / TXT / NS) resolved for domain targets and their sub-domains
CREATE TABLE IF NOT EXISTS dns_records (
  target_id INTEGER, host TEXT, type TEXT, value TEXT, first_seen TEXT, last_seen TEXT,
  PRIMARY KEY (target_id, host, type, value));
CREATE INDEX IF NOT EXISTS ix_dns_host ON dns_records(host);

-- identities observed by external reconnaissance only (this app has no directory / agent integration):
-- e-mail addresses harvested by theHarvester or taken from a certificate SAN. Value is lower-cased for dedupe.
CREATE TABLE IF NOT EXISTS identities (
  target_id INTEGER, value TEXT, type TEXT, source TEXT, context TEXT DEFAULT '', scan_id INTEGER,
  first_seen TEXT, last_seen TEXT, PRIMARY KEY (target_id, value, type, source));
CREATE INDEX IF NOT EXISTS ix_identities_value ON identities(value);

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

-- subdomain-takeover candidates (dangling CNAMEs pointing at claimable third-party services)
CREATE TABLE IF NOT EXISTS takeovers (
  id INTEGER PRIMARY KEY AUTOINCREMENT, target_id INTEGER, host TEXT, cname TEXT, service TEXT,
  severity TEXT, status TEXT, confidence TEXT, state TEXT DEFAULT 'open', evidence TEXT,
  first_seen TEXT, last_seen TEXT, last_scan_id INTEGER, UNIQUE(host, cname));
CREATE INDEX IF NOT EXISTS ix_takeovers_state ON takeovers(state);

-- per-page screenshots of the pages katana crawled on an in-scope web service (one row per URL)
CREATE TABLE IF NOT EXISTS page_shots (
  url TEXT PRIMARY KEY, ip TEXT, port INTEGER, file TEXT, title TEXT, status INTEGER,
  first_seen TEXT, last_seen TEXT, last_scan_id INTEGER);
CREATE INDEX IF NOT EXISTS ix_page_shots_ip ON page_shots(ip);

-- remediation hub: one row per remediation action (grouped findings), with owner / SLA / status tracking
CREATE TABLE IF NOT EXISTS remediation (
  sig TEXT PRIMARY KEY, title TEXT, severity TEXT, category TEXT, owner TEXT DEFAULT '',
  status TEXT DEFAULT 'open', due_at TEXT, note TEXT DEFAULT '', created_at TEXT, updated_at TEXT);

CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT);
"""

DEFAULT_SETTINGS = {
    # ---- pipeline ----
    "scan_profile": "standard",            # legacy compatibility; new scans use the unified default pipeline
    "passive_enabled": "1",                # phase 1: passive lookup from internet databases (no packets to the target)
    "passive_sources": "internetdb,crtsh,alienvault,virustotal,abuseipdb,leakix,urlhaus",  # which passive sources to try
    "fast_enabled": "1",                   # phase 2: fast SYN/top-port discovery (naabu, masscan or nmap without -sV)
    "fast_rate": "2000",                   # discovery rate (packets/sec) for naabu/masscan/nmap
    "tcp_discovery_engine": "both",        # which engine does TCP port discovery: masscan | naabu | both (nmap is the fallback)
    "discovery_shard_ips": "65536",        # split a single range seed larger than this into shards swept in parallel (0 = never shard)
    "udp_enabled": "1",                    # phase 3b: UDP service discovery + version via nmap -sU on the UDP port set
    "udp_ports": "",                       # extra UDP ports to probe (comma list); always probes the built-in major + telecom UDP set
    "verify_major_ports": "1",             # always version-verify the major TCP ports (22,21,25,…) on a live host even if discovery missed them
    "active_enabled": "1",                 # phase 3: active service/version scan + nuclei templates
    "auto_scan_minutes": "0",              # background scheduler: scan due targets every N minutes (0 = off)
    # ---- alerts ----
    "alert_new_port": "1",                 # raise an alert when a new open port appears
    "alert_new_vuln": "1",                 # raise an alert on a new vulnerability
    "alert_new_subdomain": "1",            # raise an alert when a new sub-domain appears on an already-mapped target
    "alert_new_host": "1",                 # raise an alert when a host first appears, comes back online, or drops offline
    "alert_min_vuln_severity": "medium",   # lowest vuln severity that raises an alert
    "alert_cert_days": "30",               # warn when a TLS certificate expires within this many days
    "webhook_url": "",                     # optional: POST alerts here (Slack-compatible / generic JSON)
    # ---- alert delivery: Microsoft Teams + Splunk HEC ----
    "notify_teams": "1",                   # send alerts whenever the Teams webhook is configured
    "teams_webhook_url": "",               # the Teams channel connector URL
    "notify_splunk": "1",                  # send alerts whenever Splunk HEC is configured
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
    "testssl_enabled": "1",                # fast protocol and cipher checks on the first TLS port per host
    "nikto_enabled": "1",                  # bounded safe web checks on up to two web ports per discovered host (installed in image)
    "screenshot_enabled": "1",             # capture a page screenshot of each web service (httpx + local Chrome)
    "subfinder_enabled": "1",              # passive sub-domain discovery for domain targets
    "amass_enabled": "0",                  # OWASP Amass passive sub-domain enumeration for domain targets
    "dnsx_enabled": "1",                   # resolve the discovered sub-domains
    "takeover_enabled": "1",               # check resolved CNAMEs for dangling subdomain-takeover candidates
    "takeover_http": "1",                  # also HTTP-probe each candidate to confirm the unclaimed fingerprint
    # ---- newly wired engines ----
    "asnmap_enabled": "1",                 # expand an ASN / org seed to its announced CIDRs before scanning
    "pdcp_key": "",                        # optional free ProjectDiscovery Cloud key (needed for asnmap org lookups)
    "katana_enabled": "1",                 # crawl live web services for endpoints, feed them to nuclei
    "theharvester_enabled": "0",           # theHarvester OSINT (sub-domains + emails) for domain targets (installed from GitHub)
    "wafw00f_enabled": "1",                # WAF fingerprint on web hosts (use if installed)
    "whatweb_enabled": "1",                # WhatWeb technology fingerprint on web hosts (use if installed)
    "cdncheck_enabled": "1",               # cdncheck CDN/WAF classification (use if installed)
    "mapcidr_enabled": "1",                # slice large CIDR/range seeds into shards so discovery runs in parallel
    # ---- concurrency (the effective deep-scan model) ----
    "scan_target_workers": "2",            # how many seed targets to scan in parallel (multi-seed speed)
    "passive_workers": "4",                # parallel passive internet-DB lookups across IPs
    "deep_workers": "6",                  # bounded worker pool size for the deep phase (nuclei / katana / enrich)
    # ---- free passive OSINT sources (keyless unless a free key is supplied) ----
    "osint_hackertarget": "1",             # hackertarget.com host search (keyless, rate-limited)
    "osint_wayback": "1",                  # Wayback Machine CDX host extraction (keyless)
    "osint_certspotter": "1",              # Cert Spotter certificate transparency (keyless free tier)
    "osint_anubis": "1",                   # Anubis sub-domain DB (anubisdb.com, keyless)
    "osint_rapiddns": "1",                 # RapidDNS.io sub-domain list (keyless HTML table)
    "gau_enabled": "1",                    # gau: hostnames from Wayback/CommonCrawl/OTX/urlscan URL archives (slow, ~100 s)
    "osint_alienvault": "1",               # AlienVault OTX passive DNS — only runs when otx_key is set (anonymous calls get HTTP 429)
    "otx_key": "",                         # free AlienVault OTX API key; required for this source to return anything
    "osint_virustotal": "0",               # VirusTotal passive host report (needs a free API key)
    "vt_key": "",                          # optional free VirusTotal API v3 key
    "securitytrails_key": "",              # optional free-tier SecurityTrails API key
    "chaos_key": "",                       # optional free ProjectDiscovery Chaos API key
    "urlscan_key": "",                     # optional free urlscan.io API key
    # ---- tag library: custom tags offered when tagging seeds and assets (JSON array of names) ----
    "tag_library": "[]",
    # ---- deep vulnerability scan cadence (Nessus or OpenVAS) ----
    "deep_scan_engine": "openvas",          # nessus | openvas | nessus,openvas | off — which deep vuln scanner(s) to drive (Nessus kept, switched off)
    "first_scan_deep": "1",                # run a deep vuln scan automatically on a target's first scan
    "deep_scan_biweekly": "1",             # re-run the deep vuln scan every 14 days automatically
    # ---- OpenVAS / Greenbone GVM (free deep scanner), GMP over TLS ----
    "openvas_enabled": "1",
    "openvas_host": "127.0.0.1",
    "openvas_port": "9390",
    "openvas_user": "",
    "openvas_pass": "",
    "openvas_config": "Full and fast",     # GVM scan config name
    "enrich_workers": "4",                 # parallel hosts during web & TLS enrichment
    "nuclei_enabled": "1",                 # use nuclei for web vulns when it is installed
    "nmap_enabled": "1",                   # use nmap when it is installed (off or absent → the active phase is skipped, never simulated)
    "os_detect_enabled": "1",              # nmap -O OS / device fingerprint on the live-host set (needs raw sockets)
    "rate_limit": "1000",                  # nmap --min-rate cap, packets/sec
    "host_timeout": "420",                  # nmap --host-timeout (sec): give up on a filtered host instead of hanging
    # ---- scale (large ranges) ----
    "passive_max_ips": "8192",             # above this scope size the passive per-IP phase is skipped (it cannot do lakhs)
    "max_scope": "16777216",               # largest scope (addresses) a single target may hold (default /8 = 16.7M)
    "screenshot_cap": "60",                # most web screenshots to capture per scan (keeps big scans bounded)
    "page_shots_per_host": "8",            # extra screenshots of crawled pages per web host (0 = service landing page only)
    "max_concurrent_scans": "3",           # how many scans may run at the same time
    # ---- passive internet databases ----
    "nvd_max_lookups": "10",               # CVEs per scan scored by a NIST NVD CVSS lookup (its limit: 5 req/30s keyless, 50 with a key); answers cache for a day, so later scans pick up the rest
    "nvd_api_key": "",                     # optional NIST NVD API key (higher rate limits, otherwise 5 req / 30s)
    "abuseipdb_key": "",                   # optional free AbuseIPDB API key (reputation + geolocation, 1k lookups/day)
    "leakix_key": "",                      # optional free LeakIX API key (breach / exposure data, generous limits)
    "urlhaus_key": "",                     # free URLhaus API key (malicious URLs / payloads; abuse.ch requires a key on every call)
    "hibp_key": "",                        # removed — Have I Been Pwned is a paid key with no wiring (tile removed from Connectors)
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

# Settings keys that hold a credential. They are stored like any other setting, but the API returns SECRET_MASK
# instead of the value (server.py masks on the way out and ignores the mask on the way in), so a key never
# leaves the process in a response body, browser cache, proxy log or support screenshot.
SECRET_SETTINGS = frozenset({
    "vt_key", "otx_key", "urlscan_key", "securitytrails_key", "chaos_key",
    "hibp_key", "pdcp_key", "nvd_api_key", "abuseipdb_key", "leakix_key", "urlhaus_key",
    "nessus_access_key", "nessus_secret_key", "nessus_pass", "splunk_hec_token", "openvas_pass",
    # a Slack / Teams / generic webhook URL carries the delivery token in its path, so the URL itself is a credential
    "webhook_url", "teams_webhook_url",
})
SECRET_MASK = "********"


def init_db():
    c = get_conn()
    c.executescript(SCHEMA)
    # retire settings whose engine no longer exists, so an upgraded DB cannot carry (or the API leak) config nothing reads
    for dead in ("shodan_key", "censys_id", "censys_secret", "sn1per_enabled", "sn1per_path", "sn1per_mode",
                 "reconng_enabled", "osint_urlscan"):
        c.execute("DELETE FROM settings WHERE key=?", (dead,))
    c.execute("UPDATE targets SET profile='standard' WHERE lower(COALESCE(profile,''))='telco'")
    c.execute("UPDATE settings SET value='standard' WHERE key='scan_profile' AND lower(value)='telco'")
    passive = c.execute("SELECT value FROM settings WHERE key='passive_sources'").fetchone()
    if passive:
        allowed = {"internetdb", "crtsh", "virustotal", "alienvault", "abuseipdb", "leakix", "urlhaus"}
        parts = {part.strip().lower() for part in str(passive[0] or "").split(",") if part.strip()}
        # only rewrite when the stored list holds names the pipeline no longer knows (legacy junk)
        if parts - allowed:
            normalized = ",".join(sorted(parts & allowed) or ["internetdb"])
            c.execute("UPDATE settings SET value=? WHERE key='passive_sources'", (normalized,))
    # lightweight migrations for columns added after a DB was first created
    cols = {r[1] for r in c.execute("PRAGMA table_info(vulns)")}
    for col, decl in [("category", "TEXT"), ("kev", "INTEGER DEFAULT 0"), ("epss", "REAL DEFAULT 0"), ("remediation", "TEXT"), ("remark", "TEXT")]:
        if col not in cols:
            c.execute(f"ALTER TABLE vulns ADD COLUMN {col} {decl}")
    c.execute("UPDATE vulns SET status='in-progress' WHERE status='accepted'")  # unify the in-progress state label
    pcols = {r[1] for r in c.execute("PRAGMA table_info(ports)")}
    if "source" not in pcols:  # which engine found the port: passive | discovery | active | simulated
        c.execute("ALTER TABLE ports ADD COLUMN source TEXT")
    wcols = {r[1] for r in c.execute("PRAGMA table_info(web)")}
    if "source" not in wcols:  # same provenance for the fingerprinted web service (httpx | tlsx | nmap | passive)
        c.execute("ALTER TABLE web ADD COLUMN source TEXT")
    tcols = {r[1] for r in c.execute("PRAGMA table_info(targets)")}
    if "surface" not in tcols:
        c.execute("ALTER TABLE targets ADD COLUMN surface TEXT DEFAULT 'external'")
    if "last_deep_scan_at" not in tcols:  # biweekly deep-scan cadence tracking
        c.execute("ALTER TABLE targets ADD COLUMN last_deep_scan_at TEXT")
    if "lob" not in tcols:  # line of business for the seed (alongside owner/tags)
        c.execute("ALTER TABLE targets ADD COLUMN lob TEXT DEFAULT ''")
    if "created_by" not in tcols:  # who added the seed (distinct from `owner`, which is the asset's business owner)
        c.execute("ALTER TABLE targets ADD COLUMN created_by TEXT DEFAULT 'aether.admin'")
    scols = {r[1] for r in c.execute("PRAGMA table_info(scans)")}
    if "asset_ips" not in scols:
        c.execute("ALTER TABLE scans ADD COLUMN asset_ips TEXT")
    hcols = {r[1] for r in c.execute("PRAGMA table_info(hosts)")}
    for col in ("asn", "asn_holder", "netname", "country", "org", "identity_at"):  # whois / ASN identity per host
        if col not in hcols:
            c.execute(f"ALTER TABLE hosts ADD COLUMN {col} TEXT")
    if "attribution" not in hcols:  # discovery attribution review: unverified | owned | third-party | out-of-scope
        c.execute("ALTER TABLE hosts ADD COLUMN attribution TEXT DEFAULT 'unverified'")
    if "whois" not in hcols:  # full RDAP/whois + BGP record per host, stored as JSON at identity time
        c.execute("ALTER TABLE hosts ADD COLUMN whois TEXT")
    if "tags" not in hcols:  # user-assigned custom tags (comma separated), shown as an optional table column
        c.execute("ALTER TABLE hosts ADD COLUMN tags TEXT DEFAULT ''")
    sdcols = {r[1] for r in c.execute("PRAGMA table_info(subdomains)")}
    if "attribution" not in sdcols:
        c.execute("ALTER TABLE subdomains ADD COLUMN attribution TEXT DEFAULT 'unverified'")
    acols = {r[1] for r in c.execute("PRAGMA table_info(alerts)")}
    if "remark" not in acols:
        c.execute("ALTER TABLE alerts ADD COLUMN remark TEXT")
    chcols = {r[1] for r in c.execute("PRAGMA table_info(changes)")}
    if "remark" not in chcols:  # closure remark for change-type events
        c.execute("ALTER TABLE changes ADD COLUMN remark TEXT")
    for k, v in DEFAULT_SETTINGS.items():
        c.execute("INSERT OR IGNORE INTO settings(key, value) VALUES (?,?)", (k, v))
    # Jobs are process-local; a running row after restart has no worker left to finish it.
    c.execute("UPDATE scans SET status='error', message=COALESCE(NULLIF(message,''), 'Interrupted when the scan service restarted') WHERE lower(status)='running'")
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

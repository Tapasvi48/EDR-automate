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

from . import evidence, osmap

ROOT = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.environ.get("EASM_DB_PATH") or os.path.join(ROOT, "data", "easm.db")
ISO = "%Y-%m-%dT%H:%M:%SZ"
_local = threading.local()


def backup_database(keep=14):
    """Write a consistent copy of the database to <data>/backups/ and prune all but the newest `keep` copies.

    Uses SQLite's online backup API, so it is safe while scans are writing (a plain file copy of a WAL database can
    be torn). Returns the backup path."""
    backup_dir = os.path.join(os.path.dirname(DB_PATH), "backups")
    os.makedirs(backup_dir, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    dest = os.path.join(backup_dir, f"easm-{stamp}.db")
    src = sqlite3.connect(DB_PATH, timeout=30)
    try:
        dst = sqlite3.connect(dest)
        try:
            src.backup(dst)
        finally:
            dst.close()
    finally:
        src.close()
    copies = sorted(f for f in os.listdir(backup_dir) if f.startswith("easm-") and f.endswith(".db"))
    for old in copies[:-keep] if keep > 0 else []:
        os.remove(os.path.join(backup_dir, old))
    return dest


def now():
    return datetime.now(timezone.utc)


def iso(d=None):
    """UTC 'YYYY-MM-DDTHH:MM:SSZ'. An aware datetime in another zone is converted first (it used to be written with
    its own wall-clock time and a Z, hours off); a naive one is taken as UTC."""
    d = d or now()
    if d.tzinfo is not None:
        d = d.astimezone(timezone.utc)
    return d.strftime(ISO)


def get_conn():
    c = getattr(_local, "conn", None)
    if c is None:
        os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
        # isolation_level=None -> autocommit: every statement commits immediately, so a write holds SQLite's single
        # write lock only for that one statement (milliseconds), never across the slow network I/O of a scan's OSINT
        # phase. Without this, Python's implicit deferred transaction stayed open from the first write until the next
        # .commit(), so a long passive phase held the lock for minutes and every web request's session-heartbeat
        # write hit "database is locked" past the busy timeout. The explicit .commit() calls elsewhere are harmless
        # no-ops in this mode. No code uses `with conn:` or rollback(), so there is nothing relying on deferred txns.
        c = _local.conn = sqlite3.connect(DB_PATH, timeout=30, isolation_level=None)
        c.row_factory = sqlite3.Row
        c.execute("PRAGMA busy_timeout=30000")  # wait up to 30s for the lock instead of erroring immediately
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

-- every external command a scan ran: the exact argv, exit code, duration and a bounded output tail. This is the
-- audit trail behind a finding ("which tool said this, with what arguments, and what did it print?").
-- threat-intelligence verdicts per address (VirusTotal today): what the reputation services say about an IP we scanned,
-- kept even when nobody flags it ("0 of 94 vendors" is an answer too), refreshed by every passive lookup
CREATE TABLE IF NOT EXISTS threat_intel (
  ip TEXT, source TEXT, malicious INTEGER DEFAULT 0, suspicious INTEGER DEFAULT 0, harmless INTEGER DEFAULT 0,
  undetected INTEGER DEFAULT 0, reputation INTEGER DEFAULT 0, data TEXT, fetched_at TEXT, PRIMARY KEY (ip, source));

CREATE TABLE IF NOT EXISTS scan_artifacts (
  id INTEGER PRIMARY KEY AUTOINCREMENT, scan_id INTEGER, job_id INTEGER, target_id INTEGER, ip TEXT,
  phase TEXT, tool TEXT, command TEXT, exit_code INTEGER, duration_ms INTEGER, bytes_out INTEGER DEFAULT 0,
  truncated INTEGER DEFAULT 0, timed_out INTEGER DEFAULT 0, cancelled INTEGER DEFAULT 0, output TEXT, created_at TEXT);
CREATE INDEX IF NOT EXISTS ix_artifacts_scan ON scan_artifacts(scan_id, id);
CREATE INDEX IF NOT EXISTS ix_artifacts_job ON scan_artifacts(job_id, id);
CREATE INDEX IF NOT EXISTS ix_artifacts_tool ON scan_artifacts(tool, created_at);
CREATE INDEX IF NOT EXISTS ix_artifacts_ip ON scan_artifacts(ip, id);

CREATE TABLE IF NOT EXISTS hosts (
  ip TEXT PRIMARY KEY, ip_num INTEGER, target_id INTEGER, hostname TEXT, os_guess TEXT, up INTEGER DEFAULT 1,
  first_seen TEXT, last_seen TEXT, last_scan_id INTEGER, open_ports INTEGER DEFAULT 0, risk INTEGER DEFAULT 0,
  asn TEXT, asn_holder TEXT, netname TEXT, country TEXT, org TEXT, identity_at TEXT, watched INTEGER DEFAULT 0);
CREATE INDEX IF NOT EXISTS ix_hosts_num ON hosts(ip_num);
CREATE INDEX IF NOT EXISTS ix_hosts_tgt ON hosts(target_id);
CREATE INDEX IF NOT EXISTS ix_hosts_scan ON hosts(last_scan_id);
CREATE INDEX IF NOT EXISTS ix_hosts_up ON hosts(up, target_id);

CREATE TABLE IF NOT EXISTS ports (
  ip TEXT, port INTEGER, proto TEXT, service TEXT, product TEXT, version TEXT, extrainfo TEXT,
  state TEXT DEFAULT 'open',
  tls TEXT, http TEXT, risk INTEGER DEFAULT 0, baselined INTEGER DEFAULT 0, first_seen TEXT, last_seen TEXT,
  last_scan_id INTEGER, PRIMARY KEY (ip, port, proto));
CREATE INDEX IF NOT EXISTS ix_ports_ip ON ports(ip);
CREATE INDEX IF NOT EXISTS ix_ports_ip_state_risk ON ports(ip, state, risk);
CREATE INDEX IF NOT EXISTS ix_ports_state ON ports(state);
CREATE INDEX IF NOT EXISTS ix_ports_risk ON ports(state, risk);

CREATE TABLE IF NOT EXISTS vulns (
  id INTEGER PRIMARY KEY AUTOINCREMENT, ip TEXT, port INTEGER, vuln_id TEXT, name TEXT, severity TEXT, cvss REAL,
  source TEXT, info TEXT, status TEXT DEFAULT 'open', baselined INTEGER DEFAULT 0, first_seen TEXT, last_seen TEXT,
  last_scan_id INTEGER, category TEXT, kev INTEGER DEFAULT 0, epss REAL DEFAULT 0, remediation TEXT, UNIQUE(ip, port, vuln_id));
CREATE INDEX IF NOT EXISTS ix_vulns_ip ON vulns(ip);
CREATE INDEX IF NOT EXISTS ix_vulns_sev ON vulns(severity);
CREATE INDEX IF NOT EXISTS ix_vulns_status ON vulns(status);
-- hot per-scan lookups (live scan view, scan summary, per-target breakdown, change feed, scheduler back-off)
CREATE INDEX IF NOT EXISTS ix_ports_scan ON ports(last_scan_id, state);
CREATE INDEX IF NOT EXISTS ix_vulns_scan ON vulns(last_scan_id);
CREATE INDEX IF NOT EXISTS ix_vulns_ip_status ON vulns(ip, status);
CREATE INDEX IF NOT EXISTS ix_vulns_ip_status_sev ON vulns(ip, status, severity);

-- fingerprinted web services (one row per http/https endpoint): tech stack, security headers, TLS grade, screenshot
CREATE TABLE IF NOT EXISTS web (
  ip TEXT, port INTEGER, scheme TEXT, url TEXT, status INTEGER, title TEXT, server TEXT, tech TEXT, headers TEXT,
  missing_headers TEXT, tls_grade TEXT, tls TEXT, cdn TEXT, waf TEXT, screenshot TEXT, source TEXT,
  first_seen TEXT, last_seen TEXT, last_scan_id INTEGER, miss_count INTEGER DEFAULT 0, PRIMARY KEY (ip, port));
CREATE INDEX IF NOT EXISTS ix_web_ip ON web(ip);

CREATE TABLE IF NOT EXISTS changes (
  id INTEGER PRIMARY KEY AUTOINCREMENT, at TEXT, ip TEXT, port INTEGER, kind TEXT, severity TEXT, detail TEXT,
  scan_id INTEGER, acknowledged INTEGER DEFAULT 0);
CREATE INDEX IF NOT EXISTS ix_changes_at ON changes(at);
CREATE INDEX IF NOT EXISTS ix_changes_ip ON changes(ip);
CREATE INDEX IF NOT EXISTS ix_changes_ip_at ON changes(ip, at);
CREATE INDEX IF NOT EXISTS ix_changes_scan ON changes(scan_id);
CREATE INDEX IF NOT EXISTS ix_scans_target ON scans(target_id, id);
-- start-up recovery and the scheduler look scans up by status ('running' rows left by a restart, interrupted runs)
CREATE INDEX IF NOT EXISTS ix_scans_status ON scans(status, id);

CREATE TABLE IF NOT EXISTS alerts (
  id INTEGER PRIMARY KEY AUTOINCREMENT, at TEXT, kind TEXT, severity TEXT, ip TEXT, port INTEGER, title TEXT, detail TEXT,
  status TEXT DEFAULT 'open', change_id INTEGER, acked_at TEXT, remark TEXT);
CREATE INDEX IF NOT EXISTS ix_alerts_at ON alerts(at);
CREATE INDEX IF NOT EXISTS ix_alerts_status ON alerts(status);
CREATE INDEX IF NOT EXISTS ix_alerts_kind_ip ON alerts(kind, ip, port, status);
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

-- leaked / breached credentials for the organisation's accounts (from a breach-data source or CSV import).
-- password_hint is retired and kept empty: imports discard passwords on purpose, so a "Passwords" column could
-- only ever be blank — and a plaintext credential would be one bad INSERT away.
CREATE TABLE IF NOT EXISTS leaked_creds (
  id INTEGER PRIMARY KEY AUTOINCREMENT, account TEXT, domain TEXT, source TEXT, password_hint TEXT DEFAULT '',
  breach_date TEXT, first_seen TEXT, UNIQUE(account, source));
CREATE INDEX IF NOT EXISTS ix_leaked_domain ON leaked_creds(domain);

-- AI/ML autonomous assessment campaigns (playbooks/campaigns style): a technique, a target and an
-- attack-flow of steps. Discovery/assessment only — steps never exploit, they chain what scans already proved.
-- access_key is retired and kept empty: no engine reads it, and a plaintext credential would come back on every list.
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

-- Queries area (easm/ui_query.py): saved queries (the builder's JSON), the daily count of each tracked one (recorded
-- lazily when a page that shows it loads, at most once a day), and the widgets on the Dashboards "My dashboard" tab
CREATE TABLE IF NOT EXISTS saved_queries (
  id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, description TEXT DEFAULT '', entity TEXT, query TEXT NOT NULL,
  tracked INTEGER DEFAULT 0, created_by TEXT, created_at TEXT, updated_at TEXT);
CREATE TABLE IF NOT EXISTS query_trend (
  query_id INTEGER NOT NULL, day TEXT NOT NULL, count INTEGER NOT NULL, PRIMARY KEY (query_id, day));
CREATE TABLE IF NOT EXISTS dash_widgets (
  id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT NOT NULL, chart TEXT NOT NULL, saved_id INTEGER, builtin TEXT,
  group_by TEXT, config TEXT, width INTEGER DEFAULT 1, position INTEGER DEFAULT 0, created_at TEXT);

-- remediation hub: one row per remediation action (grouped findings), with owner / SLA / status tracking
CREATE TABLE IF NOT EXISTS remediation (
  sig TEXT PRIMARY KEY, title TEXT, severity TEXT, category TEXT, owner TEXT DEFAULT '',
  status TEXT DEFAULT 'open', due_at TEXT, note TEXT DEFAULT '', created_at TEXT, updated_at TEXT);

-- remediation plans (Vulnerabilities → Remediation plans): a named group of unified findings (one per address +
-- finding id) with an owner and a due date. Items keep their (ip, vuln_id) so a plan survives port changes.
CREATE TABLE IF NOT EXISTS remed_plans (
  id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, owner TEXT DEFAULT '', due_at TEXT DEFAULT '',
  status TEXT DEFAULT 'open', note TEXT DEFAULT '', solution TEXT DEFAULT '', created_at TEXT, created_by TEXT, updated_at TEXT);
CREATE TABLE IF NOT EXISTS remed_plan_items (
  plan_id INTEGER NOT NULL, ip TEXT NOT NULL, vuln_id TEXT NOT NULL, added_at TEXT, PRIMARY KEY (plan_id, ip, vuln_id));
CREATE INDEX IF NOT EXISTS ix_remed_plan_items_vuln ON remed_plan_items(ip, vuln_id);

CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT);

-- remote scanner workers: a machine you control polls the console for a queued seed, runs the same scan
-- pipeline locally, and posts the results back. Only the SHA-256 hash of the node token is stored.
CREATE TABLE IF NOT EXISTS scanner_nodes (
  id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, token_hash TEXT NOT NULL UNIQUE, token_hint TEXT,
  created_at TEXT, created_by TEXT, last_seen_at TEXT, last_ip TEXT, version TEXT,
  status TEXT DEFAULT 'offline', note TEXT);

-- one scan handed to one scanner node. `progress` is the worker's last heartbeat (phase, counts, live rows);
-- `result` is the small summary kept after ingest. Cancellation is cooperative: the worker polls and stops its
-- own local scan at its next safe checkpoint.
CREATE TABLE IF NOT EXISTS remote_jobs (
  id INTEGER PRIMARY KEY AUTOINCREMENT, node_id INTEGER NOT NULL, scan_id INTEGER, target_id INTEGER,
  mode TEXT, deep INTEGER DEFAULT 0, policy TEXT, asset_ips TEXT,
  status TEXT DEFAULT 'queued', created_at TEXT, started_at TEXT, finished_at TEXT, heartbeat_at TEXT,
  message TEXT, progress TEXT, cancel_requested INTEGER DEFAULT 0, result TEXT,
  FOREIGN KEY(node_id) REFERENCES scanner_nodes(id) ON DELETE CASCADE);
CREATE INDEX IF NOT EXISTS ix_remote_jobs_node ON remote_jobs(node_id, status, id);
-- scans a laptop console pushed here (easm/sync.py): one row per (scanner, laptop scan id), so a retried push is
-- ingested once and an older scan can never be applied over a newer one of the same seed
CREATE TABLE IF NOT EXISTS sync_pushes (
  node_id INTEGER NOT NULL, source_scan_id INTEGER NOT NULL, target_value TEXT, source_started_at TEXT,
  scan_id INTEGER, remote_job_id INTEGER, created_at TEXT, PRIMARY KEY (node_id, source_scan_id));
CREATE INDEX IF NOT EXISTS ix_remote_jobs_status ON remote_jobs(status, id);
CREATE INDEX IF NOT EXISTS ix_remote_jobs_target ON remote_jobs(target_id, status);
"""

DEFAULT_SETTINGS = {
    # ---- prioritisation (easm/priority.py): weights and factors in percent ----
    "vuln_priority_enabled": "0",   # finding priority scoring off: prioritisation lives in VulnManagement (owner, Dec 24)
    "prio_w_cvss": "55", "prio_w_threat": "30", "prio_w_exposure": "15",
    "prio_conf_confirmed": "100", "prio_conf_likely": "85", "prio_conf_possible": "50",
    "prio_crit_high": "125", "prio_crit_normal": "100", "prio_crit_low": "70",
    "prio_internal_factor": "80", "prio_kev_floor": "70",
    # ---- asset attribution (easm/attribution.py explain_host): the organisation's own names, ASNs and domains ----
    "org_names": "",                       # comma-separated legal / brand names RDAP and certificates may carry
    "org_asns": "",                        # comma-separated ASNs the organisation announces (AS9498, 45609)
    "org_domains": "",                     # comma-separated owned registrable domains beyond the domain seeds
    # ---- pipeline ----
    "passive_enabled": "1",                # phase 1: passive lookup from internet databases (no packets to the target)
    "passive_sources": "internetdb,crtsh,alienvault,virustotal,abuseipdb,leakix,urlhaus",  # which passive sources to try
    "fast_enabled": "1",                   # phase 2: fast SYN/top-port discovery (naabu, masscan or nmap without -sV)
    "full_sweep_days": "30",               # every seed/host gets a full 1-65535 TCP sweep this often; other scans sweep the top ports
    "full_sweep_one_stage_max": "256",     # a range up to this many addresses gets ONE masscan pass of all 65,535 ports on every address
    "full_sweep_live_only": "1",           # on a range, give the 65,535-port sweep only to hosts that answer a top port or are already known (0 = every address)
    "full_sweep_batch_one_stage": "0",     # small seeds swept together (a batch) are judged as one range: top ports
                                           # first, all 65,535 only on hosts that answer or are known. 1 = every
                                           # seed keeps its own one-stage rule above (~22 s per address at 3,000 pps)
    "weekly_scan_enabled": "0",            # the Weekly scan policy: re-scan every enabled seed 7 days after its last scan
    "nuclei_template_update": "0",         # 1 = refresh nuclei's templates on a schedule (off: the image ships a pinned set with the
                                           # interactsh / OAST templates deleted; a refresh re-deletes them, egress.py)
    "nuclei_template_days": "7",           # how often the nuclei templates are refreshed
    "deep_recheck_hours": "12",            # a host whose measured service set is unchanged gets its slow engines
                                           # (nuclei / web+TLS / crawl / screenshots) this often, not every scan; 0 = every scan
    "warm_top_ports": "1000",              # ports in the top-port sweep (nmap's frequency ranking) plus the major/telecom set
    "scan_rate_pps": "1000",               # ONE ceiling (packets/sec) for every scanner running at once: masscan / naabu / nmap discovery,
                                           # nmap verify, UDP and identification share it (easm/ratebudget.py). Home laptop + consumer
                                           # router: 100-500 · office / VPN: 1000 · data centre: 3000+ · lowest 10. 3,000 pps of
                                           # masscan plus 16 nmaps at --min-rate 1,000 filled a home router's NAT table (Dec 24)
    "fast_rate": "1000",                   # discovery rate (packets/sec), never above scan_rate_pps: 10k lost ports on a 1-host test
    "masscan_wait": "5",                   # masscan --wait: seconds after the last probe for late SYN-ACKs (was a fixed 10)
    "full_sweep_one_stage_secs": "30",     # a one-pass 65,535-port sweep only when it fits this many seconds at the discovery rate
                                           # (1 address at 1,000 pps = 66 s: two stages); otherwise top ports first, then all ports on
                                           # the hosts that answered or are known, so a silent address costs seconds. 0 = by count only
    "full_sweep_max_minutes": "60",        # time limit for one unit's all-port sweep of live hosts; hosts that do not fit wait for
                                           # the next scan (noted, not stamped as swept). 0 = no limit
    "tcp_discovery_engine": "masscan",     # one engine by default (masscan: fastest raw SYN sweep); naabu or both are optional
    "discovery_shard_ips": "65536",        # split a single range seed larger than this into shards swept in parallel (0 = never shard)
    "udp_enabled": "1",                    # phase 3b: UDP service discovery + version via nmap -sU on the UDP port set
    "udp_ports": "",                       # extra UDP ports to probe (comma list); always probes the built-in major + telecom UDP set
    "tcp_major_ports": "",                 # TCP ports nmap always verifies on a live host (empty = the built-in major + telecom list)
    "udp_major_ports": "",                 # UDP ports the UDP pass probes (empty = the built-in major + telecom list)
    "verify_major_ports": "1",             # always version-verify the major TCP ports (22,21,25,…) on a live host even if discovery missed them
    "active_enabled": "1",                 # phase 3: active service/version scan + nuclei templates
    "auto_scan_minutes": "1",              # background scheduler on (1) / off (0): each seed runs when its own repeat is due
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
    # ---- outside integrations (easm/integrations.py) ----
    "jira_enabled": "0",                   # ticketing: Jira (Cloud: e-mail + API token; Server/DC: personal access token)
    "jira_url": "",                        # e.g. https://yourcompany.atlassian.net
    "jira_email": "",                      # Jira Cloud account e-mail (leave empty for a Server/DC personal access token)
    "jira_token": "",                      # Jira API token / personal access token
    "jira_project": "",                    # project key tickets are created in, e.g. SEC
    "jira_issue_type": "Task",             # issue type name
    "jira_verify": "1",                    # verify the Jira server's TLS certificate
    "servicenow_enabled": "0",             # ticketing: ServiceNow Table API
    "servicenow_url": "",                  # e.g. https://yourinstance.service-now.com
    "servicenow_user": "",
    "servicenow_pass": "",
    "servicenow_table": "incident",        # table records are created in
    "servicenow_verify": "1",
    "ticket_auto_enabled": "0",            # auto-rule: ticket new confirmed findings at or above the severity below
    "ticket_auto_system": "jira",          # jira | servicenow
    "ticket_auto_min_severity": "critical",
    "siem_splunk_enabled": "0",            # SIEM export: push new changes + findings over the Splunk HEC settings above
    "siem_webhook_enabled": "0",           # SIEM export: push the same events to a generic JSON webhook
    "siem_webhook_url": "",
    "siem_webhook_secret": "",             # optional HMAC-SHA256 key; signature sent as X-EASM-Signature
    "siem_push_minutes": "15",             # how often new events are pushed
    "export_enabled": "0",                 # scheduled inventory export to <data>/exports
    "export_hours": "24",
    "export_format": "csv",                # csv | json | both
    "export_keep": "30",                   # files kept per export kind
    "report_enabled": "0",                 # scheduled summary report through the alert channels (webhook / Teams / Splunk)
    "report_hours": "168",
    # ---- engines & tools ----
    "enrich_enabled": "1",                 # web & TLS enrichment after the active scan (httpx, tlsx, sslscan)
    "httpx_enabled": "1",                  # web probe: status, title, server, technologies, CDN, security headers
    "web_exposure_checks": "1",            # web probe also GETs a few leak paths per web port (content-checked, no redirects)
    "web_exposure_paths": "/.git/HEAD,/.env,/.DS_Store,/server-status,/phpinfo.php",   # which of the known leak paths
    "tlsx_enabled": "1",                   # certificate facts for TLS ports
    "sslscan_enabled": "1",                # protocol / cipher audit, Heartbleed
    "testssl_enabled": "1",                # fast protocol and cipher checks on the first TLS port per host
    "nikto_enabled": "1",                  # bounded safe web checks on up to two web ports per discovered host (installed in image)
    "zap_enabled": "0",                    # OWASP ZAP passive baseline (spider + passive rules, no active scan); set by the
                                           # scan policy: on in the Complete profile only
    "screenshot_enabled": "1",             # capture a page screenshot of each web service (httpx + local Chrome)
    "subfinder_enabled": "1",              # passive sub-domain discovery for domain targets
    "amass_enabled": "0",                  # OWASP Amass passive sub-domain enumeration for domain targets
    "bbot_enabled": "0",                   # BBOT recursive recon engine in the passive/recon phase (easm/bbot_engine.py)
    "bbot_preset": "aether-free",          # "aether-free" = keyless modules that do what Aether's pipeline does not (bbot_engine); or BBOT preset names
    "bbot_active": "0",                    # allow BBOT's active modules — off means BBOT stays passive
    "bbot_modules": "",                    # extra BBOT modules to enable (-m)
    "bbot_exclude_modules": "",            # BBOT modules to exclude (-em)
    "bbot_timeout": "180",                 # seconds per seed before BBOT is stopped (partial results are kept). The
                                           # duplicate modules that used to eat a 900 s budget are dropped (bbot_engine)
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
    "cdncheck_enabled": "1",               # CDN / cloud-edge check from the providers' published IP ranges (easm/cdnranges.py; cdncheck removed)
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
    "nmap_vuln_scripts": "1",              # nmap verify also runs ssl-heartbleed / smb-protocols / the safe vuln NSE checks
    "nmap_exposure_scripts": "1",          # nmap verify also asks redis / mongodb / memcached / vnc / ftp ... whether they need auth (safe NSE)
    "vt_key": "",                          # optional free VirusTotal API v3 key; the on/off switch is passive_sources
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
    "rate_limit": "1000",                  # nmap --min-rate floor, packets/sec (lowered to each nmap's share of scan_rate_pps)
    "host_timeout": "420",                  # nmap --host-timeout (sec): give up on a filtered host instead of hanging
    "nmap_version_intensity": "",          # nmap -sV probes: light (fast/standard default), full (thorough default) or 0-9
    "nmap_script_timeout": "",             # nmap --script-timeout per script (s); empty = by nmap mode (fast 30, standard 45, thorough 90)
    "nmap_identify_unknown": "1",          # a second nmap (version intensity 5 + banner) on ports the verify pass left unidentified (not in fast mode)
    "ident_version_intensity": "5",        # that second pass's --version-intensity (0-9)
    "ident_max_ports": "8",                # at most this many unidentified ports per host get the second pass
    "ident_host_timeout": "120",           # its nmap --host-timeout (s)
    "nmap_full_sweep_without_masscan": "0",  # 1 = run an nmap -p- sweep when masscan is missing (many minutes per host)
    "outside_connect_timeout": "5",        # outside lookups (RDAP, InternetDB, CVEDB, KEV, EPSS, NVD, feeds): connect limit (s)
    "outside_backoff_seconds": "300",      # after a lookup service fails to connect / answer, skip it this long (doubling, max 30 min) for every scan
    "outside_tls_insecure": "1",           # 1 = outside lookups (RDAP, RIPEstat, InternetDB, crt.sh, feeds) skip certificate checks, for a network that re-signs HTTPS (Zscaler); 0 = verify (put the proxy root CA in easm/certs)
    "verify_workers": "16",                # nmap verification runs at once (one per live host)
    "identity_workers": "8",               # RDAP / whois owner lookups at once (they start as each host is verified)
    "identity_wait": "20",                 # at the end of a scan, wait at most this long (s) for owner lookups still running; the rest finish in the background
    "curl_timeout": "8",                   # curl web probe per URL (s)
    "whatweb_timeout": "40",               # whatweb run (s), plus 10 s per URL
    "openssl_timeout": "15",               # openssl s_client certificate read per port (s)
    "tls_legacy_probe": "1",               # without sslscan (Basic): 3 short openssl handshakes per TLS port for TLS 1.0 / 1.1 and weak suites
    "sslscan_timeout": "90",               # sslscan per TLS port (s)
    "nikto_timeout": "40",                 # nikto -maxtime per web port (s)
    "zap_timeout": "180",                  # one ZAP passive baseline run per web port, JVM start to report (s)
    "zap_include_info": "0",               # 1 = keep ZAP's informational alerts as findings too
    "zap_parallel": "2",                   # ZAP runs (one JVM, -Xmx512m, each) at once in this scanner
    "wafw00f_timeout": "40",               # wafw00f per URL (s)
    "assetfinder_timeout": "120",          # assetfinder per domain (s)
    "gau_timeout": "60",                   # gau per domain (s)
    "dig_timeout": "60",                   # dig batch (s), plus 1 s per 4 names
    "screenshot_timeout": "25",            # Chromium per page (s)
    # ---- tools added Dec 2026 (each switchable, each with its own time limit; Connectors page) ----
    "findomain_enabled": "1",              # findomain passive sub-domains (CT logs, passive APIs) beside gau, in OSINT sources
    "findomain_timeout": "60",             # findomain per domain (s); what it printed before the limit is kept
    "gospider_enabled": "0",               # gospider crawl beside hakrawler (same site only, no archive sources); 0 keeps Standard fast
    "gospider_timeout": "60",              # gospider per host (s); what it printed before the limit is kept
    "xnlinkfinder_enabled": "0",           # xnLinkFinder endpoints from the crawled HTML / JS (pages fetched by the scanner, same host)
    "xnlinkfinder_timeout": "60",          # xnLinkFinder per host (s), page fetches included
    "xnlinkfinder_pages": "30",            # most crawled pages per host handed to xnLinkFinder
    "cdn_ranges_refresh_days": "7",        # refresh the CDN / cloud-edge range lists (easm/cdnranges.py) this often; 0 = never
    "cdn_ranges_timeout": "20",            # each provider's range-list download (s)
    # ---- per-step time limits: a step that runs out keeps what it found, is marked "no answer" (so it closes
    #      nothing) and the scan goes on. Each limit ends the tool's whole process group, helpers included. ----
    "nuclei_web_timeout": "300",           # one host's nuclei web pass (s)
    "nuclei_net_timeout": "120",           # one host's nuclei network pass (SSH, FTP, SMTP, TLS ... services) (s)
    "nuclei_parallel": "4",                # nuclei runs at once in this scanner (each already sends -rate-limit requests/s)
    # ---- sync to a central console (a console on a laptop that sends its finished scans to the VM, easm/sync.py) ----
    "sync_enabled": "0",                   # 1 = send each finished scan to the central console below
    "sync_url": "",                        # the central console, e.g. https://10.20.30.40 (over the VPN)
    "sync_node_id": "",                    # the scanner entry made for this laptop on the central console
    "sync_token": "",                      # that scanner's token (sealed at rest, never returned by the API)
    "sync_ca_pem": "",                     # CA certificate(s) of the central console's HTTPS certificate (PEM)
    "sync_insecure": "0",                  # 1 = do not verify the central console's certificate (testing only)
    "nuclei_crawled_urls": "0",            # 1 = also give nuclei up to 25 crawled pages per host (each runs every template again)
    "nuclei_system_resolvers": "1",        # nuclei resolves names with this machine's own DNS servers, not public ones
    "testssl_timeout": "90",               # one testssl.sh run (s); each connect / openssl call also has its own 5 s limit
    "katana_timeout": "90",                # one host's katana crawl (s)
    "udp_host_timeout": "180",             # nmap --host-timeout for the UDP pass (s); UDP on a filtered host is the slowest probe
    "port_close_misses": "2",              # consecutive authoritative scans a port/finding must be missing before it is closed/fixed
    "default_scanner_id": "",              # remote-only console (EASM_SCAN_MODE=remote): the scanner that gets every scan; empty = least busy online one
    "artifacts_enabled": "1",              # record every command a scan runs (Scan Artifacts); 0 records nothing, live or stored
    "artifact_max_kb": "64",                # per-command output tail kept in scan_artifacts (0 disables persistence)
    "artifact_max_rows": "2000",            # most command rows one scan may persist (live view keeps the latest 200)
    "artifact_max_mb": "16",                # most output bytes one scan may persist, across all of its commands
    "artifact_retention_days": "30",       # prune stored command artifacts older than this; live scan view is unaffected
    "max_tool_procs": "12",                # process-wide cap on concurrent heavy scan tools (nmap/masscan/naabu/nuclei) across all scans
    "scan_exclusions": "",                 # never send packets here: comma/space list of IPs, CIDRs or a-b ranges (overrides any seed)
    "cdn_skip_full_sweep": "1",            # CDN-check IPs before the sweep; CDN / shared-edge IPs get the top-port sweep only
    # ---- scale (large ranges) ----
    "passive_max_ips": "8192",             # above this scope size the passive per-IP phase is skipped (it cannot do lakhs)
    "max_scope": "16777216",               # largest scope (addresses) a single target may hold (default /8 = 16.7M)
    "screenshot_cap": "60",                # most web screenshots to capture per scan (keeps big scans bounded)
    "page_shots_per_host": "8",            # extra screenshots of crawled pages per web host (0 = service landing page only)
    "mirror_pages_per_host": "100",        # pages the site mirror keeps per web host (the mirror stores each page's HTML)
    "max_concurrent_scans": "3",           # how many scans may run at the same time
    # ---- daily capacity (1,000-2,000 addresses a day from one scanner; easm/scanner.py scheduler + pipeline) ----
    "scan_batch_ips": "512",               # the scheduler packs due seeds of up to this many addresses each into one
                                           # batch scan of at most this many addresses (one masscan, one shared
                                           # nmap / deep pool) instead of one scan per seed; 0 = one scan per seed
    "scan_batch_seeds": "256",             # most seeds in one batch scan
    "daily_spread": "0",                   # 1 = spread the seeds due today over the day: each scheduler tick starts at
                                           # most its share (due seeds / ticks left until midnight), within
                                           # max_concurrent_scans; 0 = start every due seed as soon as a slot is free
    "discovery_batch_ips": "1024",         # in one scan, small seeds are swept together, this many addresses per
                                           # masscan run (one run's 10 s wait and start-up instead of one per seed)
    "discovery_stream_ips": "4096",        # a large range is swept in blocks of this many addresses, one after another,
                                           # and each block's live hosts go on to nmap while the next block is swept
                                           # (0 = sweep the whole range before nmap starts)
    "discovery_parallel": "1",             # discovery sweeps (masscan / naabu runs) at once across ALL scans; each
                                           # sends fast_rate / this, so the wire rate is fast_rate whatever runs
    "discovery_stream_hosts": "16",        # a 65,535-port sweep of many hosts runs in groups of this many, and each
                                           # group's hosts go on to nmap as soon as it is done (0 = one run)
    "udp_batch_hosts": "32",               # hosts per nmap UDP run (nmap probes them in parallel)
    "udp_workers": "2",                    # nmap UDP runs at once in one scan
    "silent_verify_batch": "64",           # small seeds whose sweep found nothing are still nmap-checked on the major
                                           # ports, this many addresses per nmap run (one run per seed before)
    "post_workers": "4",                   # page snapshots / site mirror / page screenshots at once, across the scan
    "resume_interrupted_minutes": "15",    # a seed whose last scan was interrupted (service restart) is due again
                                           # this many minutes later, not after its whole repeat interval; 0 = off
    "resume_window_hours": "24",           # the scan that resumes an interrupted one skips the slow engines (crawl /
                                           # nuclei / web & TLS) on hosts the interrupted scan already finished, when
                                           # their services are unchanged and it started within this window; 0 = off
    # ---- passive internet databases ----
    "nvd_max_lookups": "10",               # CVEs per scan scored by a NIST NVD CVSS lookup (its limit: 5 req/30s keyless, 50 with a key); answers cache for a day, so later scans pick up the rest
    "nvd_api_key": "",                     # optional NIST NVD API key (higher rate limits, otherwise 5 req / 30s)
    "abuseipdb_key": "",                   # optional free AbuseIPDB API key (reputation + geolocation, 1k lookups/day)
    "leakix_key": "",                      # optional free LeakIX API key (breach / exposure data, generous limits)
    "urlhaus_key": "",                     # free URLhaus API key (malicious URLs / payloads; abuse.ch requires a key on every call)
    # ---- Nessus (Community now; Professional when a licence is added), REST API on :8834 ----
    "nessus_enabled": "0",
    "nessus_url": "https://127.0.0.1:8834",
    "nessus_access_key": "",
    "nessus_secret_key": "",
    "nessus_user": "",                     # alternative to keys: cookie login
    "nessus_pass": "",
    "nessus_policy": "",                   # scan policy / template UUID (Community: "Basic Network Scan")
    "nessus_verify": "0",                  # verify the TLS certificate of the Nessus server
    # ---- single sign-on: OpenID Connect (Entra ID / Azure AD, Okta, Keycloak — any OIDC issuer) ----
    "sso_enabled": "0",                      # off until an issuer and client are configured; local password login always stays on
    "sso_label": "Entra ID",                 # the name shown on the sign-in button
    "sso_issuer": "",                        # e.g. https://login.microsoftonline.com/<tenant-id>/v2.0 — metadata is discovered from here
    "sso_client_id": "",                     # the app registration's (client) application ID
    "sso_client_secret": "",                 # the app registration's client secret; sealed at rest, never returned by the API
    "sso_scopes": "openid profile email",    # scopes requested; groups need the Group.Read.All app consent in Entra for the claim to appear
    "sso_auto_provision": "1",               # first sign-in creates the account with the default role below
    "sso_default_role": "viewer",            # role given to a provisioned account an admin has not promoted yet
    "sso_allowed_groups": "",                # comma-separated IdP group object IDs or names that may sign in at all (empty = no group gate)
    "sso_analyst_groups": "",                # retired with the analyst role (kept so old settings still load); ignored
    "sso_admin_groups": "",                  # members of any of these get the admin role on every sign-in
    "sso_allowed_domains": "",               # comma-separated e-mail domains allowed to sign in (empty = any domain the IdP vouches for)
    "sso_verify_tls": "1",                   # verify the IdP's TLS certificate on the token and JWKS endpoints
    "sso_provider": "entra",                 # entra | adfs | okta | keycloak | oidc — picks the setup form and the defaults below
    "sso_ca_pem": "",                        # PEM CA certificate(s) the IdP's TLS chains to (AD FS on an internal PKI); empty = system CAs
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
    "pdcp_key", "nvd_api_key", "abuseipdb_key", "leakix_key", "urlhaus_key",
    "nessus_access_key", "nessus_secret_key", "nessus_pass", "splunk_hec_token", "openvas_pass",
    # a Slack / Teams / generic webhook URL carries the delivery token in its path, so the URL itself is a credential
    "webhook_url", "teams_webhook_url",
    # outside integrations (easm/integrations.py)
    "jira_token", "servicenow_pass", "siem_webhook_url", "siem_webhook_secret",
    # single sign-on (easm/sso.py)
    "sso_client_secret",
    # the central console's scanner token used by the sync (easm/sync.py)
    "sync_token",
})
SECRET_MASK = "********"


def init_db(recover=True):
    """Create / migrate the schema. `recover` marks scans left 'running' as interrupted (recover_interrupted): right
    for the process that runs the scans, at its start. A CLI run next to a live console on the same database
    (python -m easm.sync --check inside the console container) passes False, or it would mark the console's scans
    in progress as interrupted errors."""
    c = get_conn()
    c.executescript(SCHEMA)
    # retire settings whose engine no longer exists, so an upgraded DB cannot carry (or the API leak) config nothing reads
    for dead in ("shodan_key", "censys_id", "censys_secret", "sn1per_enabled", "sn1per_path", "sn1per_mode",
                 "reconng_enabled", "osint_urlscan", "osint_virustotal", "scan_profile", "hibp_key",
                 # a CVE claimed from a product version is not a finding (easm/vulnview.py): the version matchers are gone
                 "cve_match_enabled", "cve_match_budget", "cve_match_max_per_port", "vulners_min_cvss"):
        c.execute("DELETE FROM settings WHERE key=?", (dead,))
    # the campaign access key was never read by any engine, so a pasted credential sat in a plaintext column and came
    # back on every list call; the form no longer asks, and values saved before that are dropped
    c.execute("UPDATE pentest_campaigns SET access_key='' WHERE COALESCE(access_key,'')<>''")
    c.execute("UPDATE leaked_creds SET password_hint='' WHERE COALESCE(password_hint,'')<>''")
    c.execute("UPDATE targets SET profile='standard' WHERE lower(COALESCE(profile,''))='telco'")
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
    # confidence (confirmed | likely | possible) + its plain-English reason, and the 0-100 priority (easm/confidence.py,
    # easm/priority.py): computed from stored rows, so they are filled by the scan and back-filled below
    for col, decl in [("category", "TEXT"), ("kev", "INTEGER DEFAULT 0"), ("epss", "REAL DEFAULT 0"), ("remediation", "TEXT"), ("remark", "TEXT"),
                      ("confidence", "TEXT"), ("confidence_why", "TEXT"), ("priority", "INTEGER")]:
        if col not in cols:
            c.execute(f"ALTER TABLE vulns ADD COLUMN {col} {decl}")
    # NOTE: 'accepted' (risk accepted) and 'in-progress' are distinct triage states the API and UI both offer. An older
    # build rewrote every 'accepted' row to 'in-progress' on each start-up, silently undoing risk acceptances.
    if "miss_count" not in cols:  # consecutive authoritative scans that did not re-observe an open finding
        c.execute("ALTER TABLE vulns ADD COLUMN miss_count INTEGER DEFAULT 0")
    pcols = {r[1] for r in c.execute("PRAGMA table_info(ports)")}
    if "source" not in pcols:  # which engine found the port: passive | discovery | active
        c.execute("ALTER TABLE ports ADD COLUMN source TEXT")
    if "miss_count" not in pcols:  # consecutive authoritative scans that did not re-observe an open port
        c.execute("ALTER TABLE ports ADD COLUMN miss_count INTEGER DEFAULT 0")
    if "extrainfo" not in pcols:  # nmap's version extra-info — where a banner names its own OS ("... Ubuntu 2ubuntu2.13")
        c.execute("ALTER TABLE ports ADD COLUMN extrainfo TEXT")
    # service_hint: what the port NUMBER usually carries (nmap's nmap-services guess, method="table") for a port whose
    # service nothing identified — a hint, never shown as the service. check_note: why a port a passive source or
    # masscan reported is not listed open (nmap probed it and found it closed / filtered).
    for col in ("service_hint", "check_note"):
        if col not in pcols:
            c.execute(f"ALTER TABLE ports ADD COLUMN {col} TEXT")
    wcols = {r[1] for r in c.execute("PRAGMA table_info(web)")}
    if "source" not in wcols:  # same provenance for the fingerprinted web service (httpx | tlsx | nmap | passive)
        c.execute("ALTER TABLE web ADD COLUMN source TEXT")
    tcols = {r[1] for r in c.execute("PRAGMA table_info(targets)")}
    if "surface" not in tcols:
        c.execute("ALTER TABLE targets ADD COLUMN surface TEXT DEFAULT 'external'")
    if "last_full_sweep_at" not in tcols:  # when the seed's full 1-65535 sweep last ran; drives the full/top cadence
        c.execute("ALTER TABLE targets ADD COLUMN last_full_sweep_at TEXT")
    if "last_deep_scan_at" not in tcols:  # biweekly deep-scan cadence tracking
        c.execute("ALTER TABLE targets ADD COLUMN last_deep_scan_at TEXT")
    if "lob" not in tcols:  # line of business for the seed (alongside owner/tags)
        c.execute("ALTER TABLE targets ADD COLUMN lob TEXT DEFAULT ''")
    if "created_by" not in tcols:  # who added the seed (distinct from `owner`, which is the asset's business owner)
        c.execute("ALTER TABLE targets ADD COLUMN created_by TEXT DEFAULT 'aether.admin'")
    if "criticality" not in tcols:  # business criticality of the seed's assets (low | normal | high), weights priority
        c.execute("ALTER TABLE targets ADD COLUMN criticality TEXT DEFAULT 'normal'")
    if "scanner_id" not in tcols:  # the remote scanner every scan of this seed runs on (NULL = the default choice)
        c.execute("ALTER TABLE targets ADD COLUMN scanner_id INTEGER")
    scols = {r[1] for r in c.execute("PRAGMA table_info(scans)")}
    if "asset_ips" not in scols:
        c.execute("ALTER TABLE scans ADD COLUMN asset_ips TEXT")
    if "target_ids" not in scols:   # a batch scan's seeds (JSON list); target_id is NULL on a batch, as on all-seeds
        c.execute("ALTER TABLE scans ADD COLUMN target_ids TEXT")
    if "interrupted_at" not in scols:   # set when a restart found the scan still 'running' (it stays status 'error')
        c.execute("ALTER TABLE scans ADD COLUMN interrupted_at TEXT")
    if "vulns_found_all" not in scols:   # every open finding a scan stored; vulns_found counts its active ones (vulnview.py)
        c.execute("ALTER TABLE scans ADD COLUMN vulns_found_all INTEGER")
    if "last_attempt_at" not in tcols:   # when a scan that covers this seed last STARTED (batch scans included)
        c.execute("ALTER TABLE targets ADD COLUMN last_attempt_at TEXT")
    if "last_attempt_scan_id" not in tcols:
        c.execute("ALTER TABLE targets ADD COLUMN last_attempt_scan_id INTEGER")
    from . import policy   # scan policies: their table and scans.policy (lazy import: policy imports db)
    policy.init_schema(c)
    hcols = {r[1] for r in c.execute("PRAGMA table_info(hosts)")}
    for col in ("asn", "asn_holder", "netname", "country", "org", "identity_at"):  # whois / ASN identity per host
        if col not in hcols:
            c.execute(f"ALTER TABLE hosts ADD COLUMN {col} TEXT")
    if "watched" not in hcols:  # analyst star / watchlist flag; filterable in the asset table
        c.execute("ALTER TABLE hosts ADD COLUMN watched INTEGER DEFAULT 0")
    # created after the migration above: on an older DB the SCHEMA pass would reference a column that does not exist yet
    c.execute("CREATE INDEX IF NOT EXISTS ix_hosts_watched ON hosts(watched, up)")
    # deep-pass freshness: the fingerprint of the service set the last slow engines (nuclei / web+TLS / crawl) were
    # run against, and when. An unchanged fingerprint within deep_recheck_hours lets the next scan skip them.
    for col, decl in (("deep_fp", "TEXT"), ("deep_at", "TEXT")):
        if col not in hcols:
            c.execute(f"ALTER TABLE hosts ADD COLUMN {col} {decl}")
    wcols = {r[1] for r in c.execute("PRAGMA table_info(web)")}
    for col, decl in (("body_hash", "TEXT"), ("favicon_hash", "INTEGER"), ("snapshot_path", "TEXT"), ("login_form", "INTEGER DEFAULT 0")):
        if col not in wcols:   # page snapshot: text hash for change detection, favicon hash, HTML copy, login form
            c.execute(f"ALTER TABLE web ADD COLUMN {col} {decl}")
    if "miss_count" not in wcols:  # a fingerprint not re-observed by a scan that ran httpx ages out, like a port
        c.execute("ALTER TABLE web ADD COLUMN miss_count INTEGER DEFAULT 0")
        # one-time backlog: the table is upsert-only, so fingerprints left on ports a later scan closed were still
        # counted as live web surface. Only rows whose port is explicitly closed count: a missing, 'claimed' or
        # 'unverified' port row proves nothing about the service.
        c.execute("""DELETE FROM web WHERE EXISTS (SELECT 1 FROM ports p WHERE p.ip=web.ip AND p.port=web.port
                     AND p.proto='tcp' AND p.state='closed')""")
    pcols = {r[1] for r in c.execute("PRAGMA table_info(page_shots)")}
    for col, decl in (("html_path", "TEXT"), ("body_hash", "TEXT"), ("size", "INTEGER"), ("content_type", "TEXT")):
        if col not in pcols:   # site mirror: each crawled page's HTML (gzipped), its text hash and size
            c.execute(f"ALTER TABLE page_shots ADD COLUMN {col} {decl}")
    if "owner" not in hcols:  # per-asset owner and line of business; they override the seed's when set
        c.execute("ALTER TABLE hosts ADD COLUMN owner TEXT")
    if "lob" not in hcols:
        c.execute("ALTER TABLE hosts ADD COLUMN lob TEXT")
    for col, decl in (("pass_scan_id", "INTEGER"), ("pass_fp", "TEXT")):
        if col not in hcols:   # the scan in which the host's slow engines last completed, and on what fingerprint
            c.execute(f"ALTER TABLE hosts ADD COLUMN {col} {decl}")
    if "full_sweep_at" not in hcols:  # last all-port (1-65,535) sweep that covered this host; a newcomer gets one
        c.execute("ALTER TABLE hosts ADD COLUMN full_sweep_at TEXT")
    if "attribution" not in hcols:  # discovery attribution review: unverified | owned | third-party | out-of-scope
        c.execute("ALTER TABLE hosts ADD COLUMN attribution TEXT DEFAULT 'unverified'")
    if "whois" not in hcols:  # full RDAP/whois + BGP record per host, stored as JSON at identity time
        c.execute("ALTER TABLE hosts ADD COLUMN whois TEXT")
    if "os_source" not in hcols:  # how the OS was learned: nmap (fingerprint) | banner (inferred from a service)
        c.execute("ALTER TABLE hosts ADD COLUMN os_source TEXT")
    if "miss_count" not in hcols:  # consecutive authoritative scans in which this live host did not answer
        c.execute("ALTER TABLE hosts ADD COLUMN miss_count INTEGER DEFAULT 0")
    if "cdn" not in hcols:  # CDN / shared-edge provider (cdncheck) — such IPs are not given full-port sweeps
        c.execute("ALTER TABLE hosts ADD COLUMN cdn TEXT")
    if "criticality" not in hcols:  # per-asset criticality override (low | normal | high); NULL = the seed's
        c.execute("ALTER TABLE hosts ADD COLUMN criticality TEXT")
    for col, decl in (("attr_score", "INTEGER"), ("attr_confidence", "TEXT"), ("attr_reasons", "TEXT"), ("attr_flag", "TEXT")):
        if col not in hcols:  # why the asset belongs to the organisation (easm/attribution.py explain_host)
            c.execute(f"ALTER TABLE hosts ADD COLUMN {col} {decl}")
    if "tags" not in hcols:  # user-assigned custom tags (comma separated), shown as an optional table column
        c.execute("ALTER TABLE hosts ADD COLUMN tags TEXT DEFAULT ''")
    sdcols = {r[1] for r in c.execute("PRAGMA table_info(subdomains)")}
    if "attribution" not in sdcols:
        c.execute("ALTER TABLE subdomains ADD COLUMN attribution TEXT DEFAULT 'unverified'")
    acols = {r[1] for r in c.execute("PRAGMA table_info(alerts)")}
    if "remark" not in acols:
        c.execute("ALTER TABLE alerts ADD COLUMN remark TEXT")
    ncols = {r[1] for r in c.execute("PRAGMA table_info(scanner_nodes)")}
    if ncols and "tools" not in ncols:  # tools the worker reported it has installed (JSON list) and its hostname
        c.execute("ALTER TABLE scanner_nodes ADD COLUMN tools TEXT")
        c.execute("ALTER TABLE scanner_nodes ADD COLUMN hostname TEXT")
        c.execute("ALTER TABLE scanner_nodes ADD COLUMN token_rotated_at TEXT")
    chcols = {r[1] for r in c.execute("PRAGMA table_info(changes)")}
    if "remark" not in chcols:  # closure remark for change-type events
        c.execute("ALTER TABLE changes ADD COLUMN remark TEXT")
    # Ports that only a third-party database claims (InternetDB, OSINT) are 'claimed', not 'open': open-port totals
    # count what our own engines measured. Idempotent — a port an active engine confirms is re-stated 'open' by the scan.
    passive_sql, passive_prm = evidence.clause("source", "passive")
    c.execute(f"UPDATE ports SET state='claimed' WHERE state='open' AND {passive_sql}", passive_prm)
    # An older cache bug stored a source's name list as its string repr, so every character ("a", ")", "'") became a
    # "subdomain". Writers validate names now; drop the rows that slipped in before that.
    host_ok = re.compile(r"^(?=.{4,253}$)([a-z0-9_*](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z]{2,63}$")
    junk = [h for (h,) in c.execute("SELECT DISTINCT host FROM subdomains").fetchall()
            if not host_ok.match(str(h or "").strip().lower())]
    for h in junk:
        c.execute("DELETE FROM subdomains WHERE host=?", (h,))
    for k, v in DEFAULT_SETTINGS.items():
        c.execute("INSERT OR IGNORE INTO settings(key, value) VALUES (?,?)", (k, v))
    if recover:
        recover_interrupted(c)
    # Older builds appended the engine to a row's `source` on every scan without de-duplicating, so a port can read
    # "internetdb+internetdb+masscan+naabu+internetdb+masscan+naabu+nessus". The token list is a set, so rewrite any
    # stored string that still repeats (or malforms) a token — the writers are fixed, the rows are not.
    for table in ("ports", "web", "vulns", "subdomains"):
        for rid, val in c.execute(f"SELECT rowid AS rid, source FROM {table} WHERE COALESCE(source,'')<>''").fetchall():
            parts = [p for p in re.split(r"[+,]", str(val or "")) if p.strip()]
            fixed = evidence.merge(val)
            # only collapse a repeat: a string that lost tokens to a malformed fragment is left as it is, so a broken
            # row stays visible instead of being silently emptied.
            if fixed and fixed != val and len(fixed.split("+")) < len(parts):
                c.execute(f"UPDATE {table} SET source=? WHERE rowid=?", (fixed, rid))
    backfill_os()
    # a CVE claimed only from a product version (nmap vulners / the old CVE matcher) is not a finding: retire such
    # rows (status 'retired' + a remark, history kept) and drop the version-only token from mixed rows (vulnview.py)
    from . import vulnview   # lazy: vulnview reads the db at call time
    vulnview.retire_version_only(commit=False)
    # findings stored before the confidence model (or by an older build): assess them once, so the default view and
    # the priority order are right before the next scan
    from . import confidence, priority   # lazy: both import db
    todo = [r[0] for r in c.execute("SELECT DISTINCT ip FROM vulns WHERE confidence IS NULL OR priority IS NULL").fetchall()]
    if todo:
        confidence.refresh(todo, commit=False)
        priority.refresh(todo, commit=False)
    c.commit()
    try:
        from . import auth   # users / sessions / audit_log live with the auth module (imported late: auth imports db)
    except ImportError:      # the remote-scanner image ships without the console's login code
        auth = None
    if auth:
        auth.init_schema(c)


_OS_RANK = {"nessus": 3, "nmap": 2, "banner": 1}


def better_os(prev_os, prev_src, new_os, new_src):
    """Keep the stronger OS claim: Nessus's native fingerprint > nmap -O > an inference from a service banner.
    A weaker source never replaces a stronger one, but a stronger one always replaces a weaker one."""
    if not new_os:
        return (prev_os or "", prev_src or "") if prev_os else ("", "")
    if prev_os and _OS_RANK.get(prev_src or "", 0) > _OS_RANK.get(new_src or "", 0):
        return prev_os, prev_src
    return new_os, new_src


def backfill_os():
    """Name the OS for a host whose services announce one, when no fingerprint was ever obtained.

    Most firewalled hosts give nmap nothing to fingerprint, yet their own banners carry the distribution
    (`Apache/2.4.7 (Ubuntu)`). The result is stored as os_source='banner' so the UI presents it as an inference.
    Run at startup and after every scan — a later web/TLS phase often learns the banner the port phase missed."""
    c = get_conn()
    hosts = [r["ip"] for r in c.execute("SELECT ip FROM hosts WHERE COALESCE(os_guess,'')=''").fetchall()]
    for ip in hosts:
        texts = ["".join(str(x or "") for x in row) for row in c.execute(
            "SELECT service, product, version, extrainfo FROM ports WHERE ip=?", (ip,))]
        texts += ["".join(str(x or "") for x in row) for row in c.execute("SELECT server, tech FROM web WHERE ip=?", (ip,))]
        name = osmap.from_texts(texts)
        if name:
            c.execute("UPDATE hosts SET os_guess=?, os_source='banner' WHERE ip=? AND COALESCE(os_guess,'')=''", (name, ip))
    return len(hosts)


# ------------------------------------------------------------------ credentials at rest (Fernet / AES-128-CBC + HMAC)
_FERNET = {"f": None, "checked": False}


def _fernet():
    """The cipher for stored credentials. Key: EASM_SECRET_KEY (a Fernet key) when set, else a random key file beside
    the database, created owner-only (0600) on first use. Losing the key means re-entering the credentials."""
    if _FERNET["f"] is None:
        from cryptography.fernet import Fernet
        key = os.environ.get("EASM_SECRET_KEY", "").strip().encode()
        if not key:
            path = os.path.join(os.path.dirname(DB_PATH), "secret.key")
            if not os.path.exists(path):
                fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(fd, "wb") as fh:
                    fh.write(Fernet.generate_key())
            with open(path, "rb") as fh:
                key = fh.read().strip()
        _FERNET["f"] = Fernet(key)
    return _FERNET["f"]


def _seal(value):
    return "enc:" + _fernet().encrypt(str(value).encode()).decode()


def _open(value):
    if not str(value).startswith("enc:"):
        return value          # stored before encryption existed; re-sealed by _seal_existing()
    try:
        return _fernet().decrypt(str(value)[4:].encode()).decode()
    except Exception:  # noqa: BLE001 — a key change must not crash the app; the credential is simply unusable
        return ""


def _seal_existing(c):
    """One-time: seal any credential that is still stored in plain text."""
    if _FERNET["checked"]:
        return
    _FERNET["checked"] = True
    for r in c.execute("SELECT key, value FROM settings WHERE key IN (%s)" % ",".join("?" * len(SECRET_SETTINGS)), tuple(SECRET_SETTINGS)).fetchall():
        if r["value"] and not str(r["value"]).startswith("enc:"):
            c.execute("UPDATE settings SET value=? WHERE key=?", (_seal(r["value"]), r["key"]))
    c.commit()


def recover_interrupted(c=None):
    """Jobs are process-local: a scan row still 'running' when the service starts has no worker left to finish it.
    Mark it as an interrupted error (never left 'running', which blocked the seed's history and read as live in the
    console) and stamp interrupted_at, which lets the scheduler run its seeds again soon and lets the next run skip
    the slow engines on hosts the interrupted run had already finished. Returns the scan ids marked."""
    c = c or get_conn()
    t = iso()
    # A scan a remote scanner runs (or a laptop push) is not process-local: the worker keeps scanning through a console
    # restart and uploads its result when it finishes. Marking its row interrupted showed a live scan as failed and,
    # with interrupted_at left on a scan that later finished, made the scheduler re-run the seed. Only an ingest
    # is process-local: a job left 'ingesting' goes back to 'running', so the worker's retried upload (or the laptop's
    # retried push) is ingested; it used to be answered "already closed" and the results were dropped.
    c.execute("UPDATE remote_jobs SET status='running', heartbeat_at=?, "
              "message='The console restarted while it stored this result; waiting for the upload again' "
              "WHERE status='ingesting'", (t,))
    ids = [r[0] for r in c.execute("""SELECT id FROM scans WHERE lower(status)='running' AND id NOT IN
                                      (SELECT scan_id FROM remote_jobs WHERE scan_id IS NOT NULL
                                       AND status IN ('queued','running'))""").fetchall()]
    for sid in ids:
        c.execute("""UPDATE scans SET status='error', finished_at=COALESCE(finished_at, ?), interrupted_at=?,
                     message=CASE WHEN COALESCE(message,'')='' THEN 'Interrupted when the scan service restarted'
                                  ELSE 'Interrupted when the scan service restarted · ' || message END
                     WHERE id=?""", (t, t, sid))
    return ids


# A scan covers a seed when it is that seed's own scan or a batch scan that lists it (scans.target_ids; target_id is
# NULL on a batch). Code that looked scans up by target_id alone did not see a batch-scanned seed's scans at all.
# Use with the scans table aliased `s` and the seed id passed twice.
SCAN_COVERS_SEED = ("(s.target_id=? OR (s.target_id IS NULL AND COALESCE(s.target_ids,'') NOT IN ('','[]')"
                    " AND EXISTS (SELECT 1 FROM json_each(s.target_ids) j WHERE j.value=?)))")
# One row per (scan, seed it covers): a seed scan, each seed of a batch, and an all-seeds scan (seed NULL).
# Use as a CTE body with a WHERE over `s` spliced in at {where}.
SCAN_SEEDS_SQL = """SELECT s.id AS id, s.target_id AS tid FROM scans s
                    WHERE ({where}) AND (s.target_id IS NOT NULL OR COALESCE(s.target_ids,'') IN ('','[]'))
                    UNION ALL
                    SELECT s.id, CAST(j.value AS INTEGER) FROM scans s, json_each(s.target_ids) j
                    WHERE ({where}) AND s.target_id IS NULL AND COALESCE(s.target_ids,'') NOT IN ('','[]')"""


def get_settings():
    c = get_conn()
    _seal_existing(c)
    s = dict(DEFAULT_SETTINGS)
    for r in c.execute("SELECT key, value FROM settings"):
        s[r["key"]] = _open(r["value"]) if r["key"] in SECRET_SETTINGS else r["value"]
    return s


def set_settings(vals):
    c = get_conn()
    for k, v in vals.items():
        stored = str(v)
        if k in SECRET_SETTINGS and stored and stored != SECRET_MASK:
            stored = _seal(stored)
        c.execute("INSERT INTO settings(key, value) VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", (k, stored))
    c.commit()


def save_intel(c, ip, intel):
    """Store threat-intel verdicts {source: record} for one address (record from sources.virustotal_ip & co)."""
    import json
    for src, d in (intel or {}).items():
        if not isinstance(d, dict):
            continue
        c.execute("""INSERT INTO threat_intel(ip, source, malicious, suspicious, harmless, undetected, reputation, data, fetched_at)
                     VALUES (?,?,?,?,?,?,?,?,?) ON CONFLICT(ip, source) DO UPDATE SET malicious=excluded.malicious,
                     suspicious=excluded.suspicious, harmless=excluded.harmless, undetected=excluded.undetected,
                     reputation=excluded.reputation, data=excluded.data, fetched_at=excluded.fetched_at""",
                  (ip, src, int(d.get("malicious") or 0), int(d.get("suspicious") or 0), int(d.get("harmless") or 0),
                   int(d.get("undetected") or 0), int(d.get("reputation") or 0), json.dumps(d), iso()))


def intel_for(ips):
    """{ip: {source: record}} for these addresses."""
    import json
    out, ips = {}, list(ips)
    for i in range(0, len(ips), 500):
        ch = ips[i:i + 500]
        for r in rows(f"SELECT ip, source, data, fetched_at FROM threat_intel WHERE ip IN ({','.join('?' * len(ch))})", ch):
            try:
                d = json.loads(r["data"] or "{}")
            except (ValueError, TypeError):
                d = {}
            d["fetched_at"] = r["fetched_at"]
            out.setdefault(r["ip"], {})[r["source"]] = d
    return out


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
            # a reversed range (or one mixing v4/v6) used to size as zero/negative and slip past the max_scope check
            if a.version != b.version or int(b) < int(a):
                return None, [], 0
            return "range", (a, b), int(b) - int(a) + 1
        except ValueError:
            return None, [], 0
    try:
        ipaddress.ip_address(v)
        return "ip", [v], 1
    except ValueError:
        pass
    # every label must start and end with an alphanumeric: the old `[a-z0-9.-]+` pattern accepted "-iL.com", which a
    # scan tool's argv parser reads as an option rather than a target name
    if re.fullmatch(r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}", v, re.I):
        return "host", [v], 1
    return None, [], 0


def seed_span(value):
    """(first, last) integer IPv4 addresses a seed covers (single IP, CIDR or a-b range), else None (a name, IPv6)."""
    kind, data, _ = parse_scope(value)
    try:
        if kind == "cidr" and data.version == 4:
            return int(data.network_address), int(data.broadcast_address)
        if kind == "range" and data[0].version == 4:
            return int(data[0]), int(data[1])
        if kind == "ip":
            n = ip_to_num(data[0])
            return (n, n) if n is not None else None
    except (AttributeError, IndexError, TypeError, ValueError):
        return None
    return None


def seed_match_sql(seeds, alias="h"):
    """(SQL, params) true for a host row that belongs to any of these seeds: it was last scanned under the seed
    (target_id), its address lies inside the seed's IP / CIDR / range, or its name is the seed's domain or under it.
    `seeds` = [{"id", "value"}]. A host keeps one target_id (the last seed that scanned it), so a host found by a
    batch, an overlapping seed or a larger range used to be missing from a subnet seed's list."""
    parts, prm = [], []
    for sd in seeds:
        sub, sp = [f"{alias}.target_id=?"], [int(sd["id"])]
        span = seed_span(sd.get("value"))
        if span:
            sub.append(f"{alias}.ip_num BETWEEN ? AND ?")
            sp += [span[0], span[1]]
        elif parse_scope(sd.get("value"))[0] == "host":
            v = str(sd["value"]).strip().lower()
            # ... or an address one of its sub-domains resolves to (the Discovery Seeds page counted these, the lists
            # did not: 689 assets on the seed, 662 in the list it opened)
            sub.append(f"""(LOWER(COALESCE({alias}.hostname,''))=? OR LOWER(COALESCE({alias}.hostname,'')) LIKE ?
                       OR {alias}.ip IN (SELECT j.value FROM subdomains s, json_each(CASE WHEN json_valid(s.ips) THEN s.ips ELSE '[]' END) j
                                        WHERE LOWER(s.host)=? OR LOWER(s.host) LIKE ?))""")
            sp += [v, "%." + v, v, "%." + v]
        parts.append("(" + " OR ".join(sub) + ")")
        prm += sp
    if not parts:
        return "0", []
    return "(" + " OR ".join(parts) + ")", prm


def seed_host_sql(tid, alias="h"):
    """(SQL, params) true for a host row (aliased `alias`) of seed `tid`: one it found first, or one inside its range /
    under its domain (seed_match_sql). An unknown seed id matches by target_id alone."""
    t = one("SELECT id, value FROM targets WHERE id=?", (int(tid),))
    return seed_match_sql([t], alias) if t else (f"{alias}.target_id=?", [int(tid)])


def seed_change_sql(tid, alias="c"):
    """(SQL, params) true for a change row (aliased `alias`) that belongs to seed `tid`: written by one of its own scans,
    or on one of its hosts (seed_host_sql). The Exposure page's "Since last scan" tiles and the change lists they open
    (#changes / #events / #logbook ?target=N) all use this one rule, so a tile's number equals its list's total."""
    msql, mprm = seed_host_sql(tid, "sh")
    return (f"({alias}.scan_id IN (SELECT ss.id FROM scans ss WHERE ss.target_id=?)"
            f" OR {alias}.ip IN (SELECT sh.ip FROM hosts sh WHERE {msql}))", [int(tid), *mprm])


def iter_scope(value, cap=4096):
    """Yield up to `cap` IP strings for a target value (for the simulator and for feeding a scanner). A CIDR seed
    yields EVERY address in it, network and broadcast included: a seed like 1.2.3.0/26 is usually a slice of a
    larger routed block, where .0 and .63 are ordinary hosts. (It used to skip them while the same seed, swept
    unexpanded by masscan, covered them, so a small and a large seed disagreed on what "the range" is.)"""
    kind, data, _ = parse_scope(value)
    n = 0
    if kind == "cidr":
        for ip in iter(data):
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

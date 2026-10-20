# Aether EASM — gap analysis against enterprise EASM

Written 2026-10-20. Based on reading the code on branch `edr-connectors-splunk-mcp` (`server.py`, `scanner.py`,
`enrich.py`, `sources.py`, `osint.py`, `takeover.py`, `evidence.py`, `ml.py`, `db.py`, `notify.py`, `Dockerfile`,
`tests/`) and the docs in this folder. The vendor information comes from vendor documentation and reseller
listings, not hands-on testing. Treat vendor capability claims as claims; the references are listed at the end.

The short version: Aether is a well-instrumented **single-operator scanner over a seed list**. Its evidence model
(active vs passive, engine-attributed closure) is more careful than most open-source tooling. What it lacks
compared with enterprise EASM is (a) **discovery that grows the inventory by itself**: attribution with
confidence, and discovered names flowing into scanning; (b) a **hostname/application-centric asset model**;
(c) **multi-user platform basics** (auth, RBAC, audit, a job queue, a real DB); and (d) **workflow integrations**
(ticketing, SIEM export, CMDB).

---

## 1. What Aether has today

This is checked against the code. Where it differs from the docs, the code wins.

| Area | What exists | Where |
|---|---|---|
| Seeds | IP, CIDR, range, host name, ASN (resolved to prefixes via RIPEstat); owner/LOB; per-seed repeat | `db.parse_scope`, `enrich.asn_cidrs`, `targets` table |
| Passive intel | Shodan InternetDB, crt.sh, OTX, VirusTotal, AbuseIPDB, LeakIX, URLhaus; KEV, EPSS, budgeted NVD; RDAP/RIPEstat identity | `sources.passive_lookup`, `sources._kev_epss_nvd`, `intel.py` |
| Sub-domain recon | subfinder, amass (passive), crt.sh, HackerTarget, Wayback, CertSpotter, Anubis, RapidDNS, gau, keyed urlscan/SecurityTrails/Chaos; dnsx | `enrich.subdomains`, `osint.gather_subdomains` |
| Takeover | CNAME fingerprint + optional HTTP body check | `takeover.detect` |
| Port discovery | naabu and/or masscan, mapcidr sharding, full sweep every 30 d, top-1000 otherwise | `scanner._fast_discover`, `_shard_scope` |
| Verification | nmap `-sV -O` per live host on its discovered ports + a fixed major/telecom set; second pass with retries before closing | `scanner._nmap_detail`, `_verify_host` |
| UDP / telecom | nmap `-sU` on major + telecom UDP ports; telecom port classification | `scanner._nmap_udp`, `TELCO` |
| Web / TLS | httpx, katana, nuclei, nikto, whatweb, wafw00f, cdncheck, tlsx/sslscan/testssl, screenshots, HTML snapshots, favicon hash, login-form detection | `enrich.py`, `scanner._run_nuclei` |
| Deep scan | OpenVAS (GMP), Nessus run / import (Essentials-safe import path) | `sources.openvas_run`, `sources.nessus_*` |
| Evidence model | Active/Passive/No-engine per row; a finding is closed only by the engines that reported it | `evidence.py`, `scanner._apply_host` |
| Change detection | new host/port/vuln, service version change, cert expiring, port closed, host down/back, new sub-domain, takeover, page changed | `scanner._change` call sites |
| Triage | vuln states, bulk update, attribution (unverified/owned/third-party/out-of-scope), remediation hub with owner/SLA | `server.py` `/vulns`, `/attribution`, `/remediation` |
| Prioritisation | Explainable 0–100 host score (severity, CVSS, KEV, EPSS, risky service, breadth) | `ml.asset_priority` |
| Identities / leaks | E-mails from OSINT and pages; leaked creds by CSV import only | `/identities`, `/leaked/import` |
| Notifications | Generic webhook, Teams, Splunk HEC | `notify.py` |
| Export / API | CSV export per kind; REST API under `/api/easm/*`; optional single bearer token | `server.py` |
| Secrets | Settings credentials encrypted with Fernet (`EASM_SECRET_KEY` or a generated key file). `PLATFORM.md` §8 still says this is "planned"; that is out of date | `db._seal` |
| Runtime | One FastAPI process; scans are daemon threads; scheduler is a thread; SQLite WAL | `scanner.run_scan`, `start_scheduler` |
| Tests | 16 unit tests (scope parsing, evidence, murmur3, sealing). No CI, no integration tests | `tests/test_core.py` |

---

## 2. Feature gaps vs enterprise EASM

Effort: S ≈ under 1 week, M ≈ 1–4 weeks, L ≈ over 1 month for one engineer. Priority: P0 means production use is
unsafe or misleading without it; P1 is expected by any enterprise buyer; P2 is a differentiator.

| # | Gap | Who has it | Impact | Effort | Prio |
|---|---|---|---|---|---|
| G1 | **Attribution engine with confidence.** Discovery from seeds via WHOIS org/registrant e-mail, cert SAN/org, reverse-DNS, ASN, shared NS/MX, and favicon/tracker IDs. Each edge carries a confidence score and depth, and low-confidence assets go to a review queue | Defender EASM (seeds → discovered assets, confidence falls with depth; Approved/Dependency/Monitor-only states), Censys (attribution tree, threshold to add a branch), Tenable ASM (suggested domains with reasons), CyCognito, Xpanse, IONIX | High. This is the core of what "EASM" means. Today the inventory is only what the operator typed plus sub-domain names | L | P0 |
| G2 | **Discovered assets flow into scanning.** Today sub-domains are "intelligence only, never scanned" (`db.py` comment on `subdomains`; `scanner._worker` recon block) | All of the above. ProjectDiscovery Cloud auto-enumerates and scans from a root domain | High. Most web exposure lives on names, not on the seed IPs | M | P0 |
| G3 | **Hostname / web-app as first-class assets.** `web` and `vulns` are keyed by `(ip, port)`, so 50 vhosts on one IP collapse into one row | Mandiant ASM (typed entities: URI, domain, netblock with ancestors), Defender EASM (page, host, domain, IP, ASN, SSL cert, contact as separate types), Censys | High. Without it, findings on CDN-fronted or shared-hosting apps are wrong or missing | L | P0 |
| G4 | **Authentication, RBAC, SSO.** Today there is no login; one optional shared bearer token; `created_by` is taken from the request body | Every SaaS vendor (SSO/SAML/OIDC, roles) | High. A shared console with no identity cannot be audited or delegated | M | P0 |
| G5 | **Audit log** of who changed scope, attribution, finding state, settings, and who launched which scan | Enterprise standard | High (compliance) | S | P0 |
| G6 | **Ticketing / ITSM** (Jira, ServiceNow) with two-way state sync from the remediation hub | IONIX (Jira, ServiceNow, XSOAR), Rapid7, Tenable | High. The remediation hub exists, but nothing leaves the app | M | P1 |
| G7 | **SIEM / data-lake export of the inventory**, not only alerts (Sentinel/Log Analytics, Splunk index, S3 parquet) | Defender EASM data connections (Log Analytics, Azure Data Explorer), IONIX (Splunk, Sentinel), Mandiant ASM in Google SecOps | Medium-high | M | P1 |
| G8 | **Cloud-provider connectors** (AWS/Azure/GCP public IPs, load balancers, DNS zones, buckets) used as authoritative seeds and for ownership | runZero (cloud imports carry external IPs/hosts), Tenable, IONIX, Rapid7 (120+ connectors) | High. This removes guesswork from attribution for cloud | M | P1 |
| G9 | **Risk scoring that uses only confirmed evidence plus asset context** (business criticality, attribution state, internet-reachability, WAF). `ml.asset_priority` counts every open vuln, including passive InternetDB CVE claims, which contradicts the "counted = active" rule used elsewhere | CyCognito (attacker interest, discoverability, exploitability, business context), Rapid7 Active Risk, Tenable VPR/ExPRT | Medium-high. Today 138 banner-derived CVEs on one host dominate its score | S | P0 (fix) / M (context) |
| G10 | **Exposure validation**: a safe, non-destructive check that a specific CVE or misconfiguration is reachable and exploitable, with evidence stored | IONIX Exposure Validation, CyCognito active testing, ProjectDiscovery | Medium. Cuts false positives on version-based findings | M | P1 |
| G11 | **Brand / typosquat / lookalike domains** (dnstwist-style permutations + new-registration and CT monitoring) | Defender EASM, Mandiant, Recorded-Future-class tools, most EASM suites | Medium | S–M | P1 |
| G12 | **Leaked credentials and secrets feed** (HIBP domain search, code-repo secret leaks, paste sites). Today it is CSV import only | CrowdStrike (identity intelligence), Mandiant, CyCognito | Medium | M | P2 |
| G13 | **Third-party / supply-chain view**: Defender-style "Dependency" state, SaaS and CDN providers your assets rely on, and vendor risk | Defender EASM (Dependency), IONIX (digital supply chain), CyCognito (subsidiaries) | Medium | M | P2 |
| G14 | **Subsidiary / org mapping** (M&A, Crunchbase/registry-driven seed suggestions) | Censys (Crunchbase org seeding), CyCognito (business-structure mapping) | Medium for large orgs | L | P2 |
| G15 | **Reporting**: scheduled PDF/HTML executive report, trend over time (surface size, mean exposure duration), SLA breach report | Censys Trends & Benchmarks, all vendors | Medium | S–M | P1 |
| G16 | **Compliance mapping** of finding types to CIS / NIST CSF / PCI DSS 4.0 / ISO 27001 / DORA | Tenable, Rapid7, Qualys | Low-medium | S | P2 |
| G17 | **Multi-tenancy / business units** (MSSP or subsidiary isolation of seeds, assets, users) | Defender EASM (per-resource workspaces), Xpanse, Censys (workspaces) | Medium (needed for MSSP use) | L | P2 |
| G18 | **Published, documented, versioned API** (OpenAPI with auth scopes, pagination, rate limits, webhooks with signatures) | Censys, Tenable, Mandiant APIs | Medium | S–M | P1 |
| G19 | **IPv6** seeds and discovery. Host seeds resolve with `socket.gethostbyname` (one IPv4 only) | Most vendors scan known IPv6 assets | Medium | M | P1 |
| G20 | **Attributable scanner identity**: published source IPs, reverse DNS, an info page, and an opt-out/exclusion list | Xpanse publishes scanner ranges; ZMap / ONYPHE practice | Medium (abuse complaints, blue-team noise) | S | P1 |

The features that look present but are thin:
- **"AI Center / Anomaly / Query"** (`ml.py`) is heuristics and keyword parsing. That is fine, but it should not be
  sold as ML.
- **Workflows / Reference lists / Saved queries** exist in the UI, but nothing runs on a trigger outside the app
  (there are no SOAR hooks).

---

## 3. Scan logic: what is missing and how to improve it

Items are ordered by how much they change the correctness of results.

### 3.1 Safety and scope (fix first)

1. **nuclei can try default credentials.** `_run_nuclei` excludes only `dos,fuzz,intrusive`
   (`scanner.py`, the `-exclude-tags` argument). The public template set has a `default-logins` directory tagged
   `default-login`, and those templates submit vendor default username/password pairs. That contradicts
   `PLATFORM.md` §6 ("never tries a password, default credential"). Fix: add
   `default-login,brute,bruteforce,login` to `-etags`, or also `-exclude-templates http/default-logins/`. Pin the
   template release, and record the template version and template path in `vulns.info` so a finding can be
   reproduced. Add a unit test that asserts the exclusion list.
2. **The scope gate is not enforced.** `targets.authorized` is stored, and hosts carry `attribution`
   (`out-of-scope`, `third-party`), but nothing in `scanner.py` reads either. An operator who marks an IP
   out-of-scope still has it actively scanned next week. Fix: in `_worker`, before the `fast` and `active` phases,
   drop IPs whose `hosts.attribution IN ('out-of-scope','third-party')`. Refuse active phases for seeds with
   `authorized=0`, or require an explicit acknowledgement that is written to the audit log. Add a global
   do-not-scan list (CIDRs plus names), passed to masscan as `--excludefile` and to naabu as `-exclude-hosts`.
3. **Shared CDN and cloud IPs are scanned as if they were yours.** `cdncheck` runs only during enrichment, after
   ports have been swept and verified. A seed or resolved name on Cloudflare, Akamai, or Fastly will report the
   provider's edge ports as your exposure. Fix: classify IPs with `cdncheck` (or the provider's published ranges)
   *before* `_fast_discover`. Mark them `dependency`, skip the port sweep, and scan them only by hostname at the
   HTTP layer (see 3.2).
4. **Rate budget is per process, not global.** nuclei runs per host with `-rate-limit 300 -c 50`, inside
   `deep_workers` (default 10) threads, inside `scan_target_workers` (4) seeds. Worst case is about 12k req/s
   offered from one box. masscan/naabu divide `fast_rate` across lanes, but concurrent *scans*
   (`max_concurrent_scans` = 3) each get the full rate. Fix: use a single token-bucket budget per scanner node and
   per destination /24 (or per ASN), enforced in `_run_cancellable` callers. Also add nuclei
   `-mhe` (max host errors) and `-ss host-spray`.

### 3.2 Discovery coverage

5. **Names never reach the active pipeline.** The recon block stores sub-domains and DNS records, then stops. Fix:
   after `dns_records`, promote names whose resolved IPs fall inside an owned seed, or whose attribution confidence
   is above a threshold (G1), into a per-scan **name set**. Give that set to httpx/katana/nuclei/tlsx as
   `https://name:port`. Port-scan their IPs only if the IP is not CDN/shared (3.1.3).
6. **Web probes use `scheme://ip:port`** (`enrich.httpx_probe`, `scanner._run_nuclei`, the `_crawl` lambda in
   `_worker`). Name-based virtual hosts, SNI-routed TLS, and CDN-fronted apps return a default page or a
   certificate error, so nuclei misses most web findings and TLS checks grade the wrong certificate. Only the
   screenshot uses `hostname`, and only one per IP. Fix: build the target list from (name, ip, port) tuples
   (DNS A/AAAA + cert SANs from `ssl-cert` + PTR). Run httpx with the name as the URL. Key `web` by
   `(host, port, scheme)` and vulns by `(asset_id, port, vuln_id)` (G3).
7. **Host seed resolution is lossy.** `socket.gethostbyname` in `_worker` returns one IPv4. Use dnsx or
   `getaddrinfo` to get all A/AAAA records and keep the name→IP mapping. nuclei's `-scan-all-ips` does the same
   for nuclei targets.
8. **Certificate SAN pivoting is not used for discovery.** nmap's `ssl-cert` and tlsx already return SANs. Feed SAN
   names (same registrable domain as a seed = high confidence; other domains = review queue) back into recon. This
   is the cheapest attribution signal there is.
9. **Reverse pivots are missing**: reverse-WHOIS on registrant org/e-mail, reverse-NS/MX, favicon hash and
   analytics-ID pivots (the favicon hash is already computed in `enrich.favicon_hash` and could be looked up in
   Shodan/Censys), and reverse-IP to co-hosted names. Each needs a confidence weight and a depth limit (G1).
10. **Host-seed-only sub-domain recon returns nothing** (`scan-tool-audit.md` item 7). Suggest the registrable
    domain (via the Public Suffix List) as a seed, with a review step rather than silent widening.

### 3.3 Verification and false-positive control

11. **Passive CVEs feed the risk score.** `ml.asset_priority` selects open vulns without `evidence.counted_sql`,
    so InternetDB's banner-derived CVEs (138 on the test host) drive priority. Apply `CONF` there as everywhere
    else, or score passive CVEs at a heavy discount and label them "version-inferred".
12. **Version-to-CVE findings need corroboration.** Distro backports (Ubuntu OpenSSH 6.6.1p1-2ubuntu2.13) make
    raw version→CVE matches mostly wrong. Mark CVEs from banners as `inferred` unless an active template
    (nuclei/OpenVAS) or a vendor-patch-aware check confirms them. Use the `extrainfo` distro string that is now
    stored to suppress known-backported CVEs.
13. **"Host down" after a single miss.** The final apply marks a host `up=0` and raises `host_down` the first time
    a full scan does not reach it. Use an N-consecutive-miss rule (e.g. 2–3 scans, or a lightweight re-probe from
    a second vantage point) before declaring offline. Apply the same to `closed_port` for ports that flap.
14. **Discovery has no consensus or retry.** naabu and masscan run once (`--wait 10`, no retries). On lossy
    paths, a port found by one engine is kept as `unverified`, which is correct, but a port found by neither is
    simply absent. For full sweeps, run a second pass over the top ports on live hosts with a different source
    port and timing.
15. **nuclei output is lost on timeout.** `_run_cancellable(..., 300)` reads stdout after exit. When the
    300 s cap kills the process, everything it found is lost, and "0 findings" is indistinguishable from "timed
    out". Write `-jsonl -o file` and parse it incrementally. Record per-engine status (`ok / timeout / error`) on
    the scan, as `scan_engine_failures` already does for passive sources.
16. **Wildcard DNS and catch-all servers.** Sub-domain lists from permissive sources (Anubis returned 743 names)
    contain wildcard and parked entries. Detect wildcard zones (resolve a random label) and drop names that
    resolve only via the wildcard. For HTTP, compare body similarity with a random-Host response before storing a
    "new web app".

### 3.4 Scale (10k+ assets)

17. **Arithmetic of the current sweep policy.** A full 1–65535 sweep is 65,535 probes per IP. At the default
    `fast_rate` 5,000 pps, 10k IPs is about 131M probes, or about 36 hours, every 30 days, *plus* an immediate
    full sweep for every newly answering host. Workable at 10k IPs only if the full sweep is spread across the
    month rather than triggered per seed. Recommended:
    - **Tiered cadence per asset class**: daily known-port re-check and top-100 on all live assets; weekly top-1000;
      full range rolling (1/30 of the estate each night), not per-seed bursts.
    - **Live-host sampling for big ranges** (runZero-style subnet sampling): probe a handful of common ports on
      every address first, and do deep sweeps only on addresses that answered. Dead /24s get a cheap revisit
      cadence.
    - **Distributed scanner workers** with per-node rate budgets (3.1.4), each with a fixed, published source IP.
18. **Batch tools across hosts instead of per host.** nuclei, katana, httpx and tlsx all take lists and do their
    own concurrency. Running one process per IP (the `_run_nuclei` per-host pool) multiplies template loading
    (seconds per process) and defeats the tools' host-spray scheduling. Run one nuclei per scan shard with all
    targets, `-ss host-spray`, `-bs`/`-c` tuned, and streaming JSONL.
19. **Scheduler**: `start_scheduler` polls every 60 s, launches every due seed in one burst (all weekly seeds
    created on the same day fire together), and runs inside the web process. Add jitter, priority (critical
    assets first), a per-tenant concurrency limit, and leader election or move it to the worker tier (§4).
20. **Change-detection breadth.** Missing change kinds that enterprise tools alert on: new/changed certificate
    (issuer, SAN set, key), DNS record changes (A/CNAME re-pointing, NS/MX changes, new TXT/SPF/DMARC
    weakening), tech-stack change (new CMS/framework/version), WAF or CDN removed, security-header regression,
    new login page, and new exposed admin panel. The data for most of these is already collected; it only needs
    diffing in `_apply_host` / `_store_dns`.
21. **Snapshot/baseline is global.** `first_baseline = COUNT(*) FROM ports == 0` is computed across the whole
    DB, so a new seed added later is diffed as if it already had a baseline and raises "new port" alerts for its
    first scan. Make the baseline per target, and suppress alerts on a target's first full scan.

### 3.5 Hygiene

22. Unpinned tool supply chain: `kalilinux/kali-rolling`, `go install ...@latest`, and amass `@master` in the
    `Dockerfile`. Pin versions and digests, record tool versions per scan (the banner probing in
    `sources._version_banner` can be replaced by a static manifest written at build time), and build with an SBOM.
23. Per-tool output caps and memory limits: katana `cap=1000` URLs is fine, but nuclei target lists are capped at
    1,500 per host only by slicing. Use cgroup memory limits per tool via the sandbox wrapper (`_sandbox_cmd`).

---

## 4. Production-readiness gaps

| Area | Today | Needed | Effort | Prio |
|---|---|---|---|---|
| AuthN | None. Optional single `EASM_API_TOKEN`. UI expects a reverse proxy | OIDC/SAML SSO (or at least local users with argon2 + TOTP), session cookies with CSRF protection, personal API keys with scopes | M | P0 |
| AuthZ / RBAC | None | Roles: viewer, analyst (triage), scan operator (launch scans), admin (scope, settings, connectors). Scope approval separate from scan launch | M | P0 |
| Audit log | `created_by` is client-supplied text | Append-only `audit_log` (actor, action, object, before/after, IP, time), exportable to SIEM | S | P0 |
| Job execution | Daemon threads in the API process; `JOBS` is an in-memory dict; a restart orphans `running` scans and loses progress; scheduler is in-process | Separate worker processes with a durable queue (Postgres `SKIP LOCKED`, or Redis/RQ/Celery/Arq); idempotent phase checkpoints per (scan, target, phase); a startup reaper that marks orphaned scans `interrupted` | M | P0 |
| Database | SQLite WAL, `busy_timeout` 20 s, ad-hoc `ALTER TABLE` migrations in `db.init` | PostgreSQL for multi-user and multi-worker; Alembic migrations; history tables (observations per scan) instead of overwrite-in-place, so "what did this look like on date X" is answerable; retention policy | L | P1 (P0 for multiple workers) |
| Backups | `backups/` holds one manual pre-delete copy | Scheduled online backups (`sqlite3 .backup` now, `pg_dump`/PITR later), restore test, screenshot/snapshot volume included | S | P0 |
| Secrets | Fernet-encrypted settings; key in env or a key file next to the DB | Key outside the data volume (env/KMS/Vault); key rotation; never return secrets in exports; per-connector least-privilege docs | S | P1 |
| Observability | Phase strings in the UI; no structured logs, metrics or tracing | JSON logs with scan_id/target_id; Prometheus metrics (scan duration per phase, tool exit codes, queue depth, rate used, findings/scan); health and readiness endpoints; alert when an engine returns rc≠0 repeatedly (the audit found three engines silently dead) | M | P0 |
| Rate limits / abuse | None on the API; scanner rate per process | API rate limits per key; global scan rate budget (§3.1.4); exclusion list; published scanner identity | S | P1 |
| Tests / CI | 16 unit tests, no CI | GitHub Actions: lint (ruff), unit tests, a docker build, and an **integration scan against a fixture network** (docker-compose with nginx vhosts, an SSH box, a wildcard DNS server, a dangling CNAME) asserting expected rows; a tool-version smoke test that fails the build when nuclei has no templates or nikto lacks modules | M | P0 |
| Packaging | One image, `docker compose`, binds 127.0.0.1 | Split images (api, worker, scanner); Helm chart; non-root API container (only the scanner needs `NET_RAW`); pinned tool versions; signed images | M | P1 |
| UI security | CSP allows `unsafe-inline` and `unsafe-eval` plus three CDNs | Self-host assets, nonce-based CSP | S | P1 |
| Data model | IP-keyed tables | Asset table with type (domain, hostname, IP, netblock, cert, web app, ASN), relationships (resolves-to, serves, issued-for, belongs-to) and per-edge provenance/confidence. This is the foundation for G1–G3 | L | P0 |
| Docs | Good, partly stale (`PLATFORM.md` says secret encryption is planned; it exists) | Keep docs generated or checked in CI | S | P2 |

---

## 5. Recommended roadmap

### Next 2 weeks (correctness and safety; mostly S items)

1. Add `default-login,brute,bruteforce` to nuclei `-etags`, pin the template version, store the template id and
   version in evidence. Add a test. (§3.1.1)
2. Enforce scope: skip `out-of-scope`/`third-party` hosts and unauthorised seeds in active phases; add a global
   exclusion list wired into masscan/naabu/nmap/nuclei. (§3.1.2)
3. Pre-classify CDN/shared IPs with cdncheck before port discovery. (§3.1.3)
4. Apply `evidence.counted_sql` in `ml.asset_priority`; label banner CVEs as inferred. (§3.3.11–12)
5. Persist nuclei JSONL to a file; record per-engine `ok/timeout/error` per scan; surface it on the scan row.
   (§3.3.15)
6. Per-target first-baseline flag; N-consecutive-miss rule for host-down and port-closed. (§3.3.13, §3.4.21)
7. Add an `audit_log` table and write it from every mutating endpoint; take the actor from the authenticated
   principal, not the body. (§4)
8. Add scheduled DB + data-volume backups and a restore script. (§4)
9. Add CI: ruff, unit tests, docker build, and a "tool health" smoke test. (§4)
10. Startup reaper for orphaned `running` scans; scheduler jitter. (§3.4.19)

### Next quarter (platform)

1. **Asset graph data model** (G3) on PostgreSQL with Alembic: typed assets, relationships, per-observation history.
   Migrate `hosts/ports/web/vulns` to reference `asset_id`.
2. **Hostname-aware scanning** (§3.2.5–7): name set from DNS + SANs, httpx/nuclei/tlsx on names, `-scan-all-ips`,
   IPv6.
3. **Attribution engine v1** (G1): seeds → pivots (cert SAN, WHOIS org/e-mail, NS/MX, PTR, favicon) with
   confidence and depth; review queue with Approved / Dependency / Monitor-only / Declined states; auto-promote
   above a threshold.
4. **Worker tier** (§4): durable queue, separate scanner workers with global rate budgets, tiered rolling sweep
   schedule (§3.4.17), batched tool runs (§3.4.18).
5. **SSO + RBAC** (G4).
6. **Integrations**: Jira and ServiceNow two-way sync from the remediation hub (G6); inventory export to
   Splunk/Sentinel (G7); AWS/Azure/GCP connectors as authoritative seeds (G8).
7. **Change-detection breadth** (§3.4.20) and a scheduled executive/trend report (G15).
8. **Integration test harness** with a fixture network, run in CI.

Later (P2): typosquat monitoring, leaked-credential feeds, supply-chain/dependency view, subsidiary mapping,
multi-tenancy, compliance mapping, safe exposure-validation checks.

---

## References

Vendor capability sources (mostly vendor documentation or reseller listings):
- Microsoft Defender EASM — discovery from seeds: https://learn.microsoft.com/azure/external-attack-surface-management/what-is-discovery
- Microsoft Defender EASM — inventory states (Approved, Dependency, Monitor only): https://learn.microsoft.com/en-us/azure/external-attack-surface-management/understanding-inventory-assets
- Microsoft Defender EASM — asset modification: https://learn.microsoft.com/en-us/azure/external-attack-surface-management/modifying-inventory-assets
- Microsoft Defender EASM — data connections (Log Analytics, Azure Data Explorer): https://learn.microsoft.com/en-us/azure/external-attack-surface-management/data-connections
- Cortex Xpanse — scanning cadence and attributed scanning infrastructure: https://docs-cortex.paloaltonetworks.com/r/Cortex-XPANSE/1.0/Cortex-Xpanse-User-Guide/Scanning and https://docs-cortex.paloaltonetworks.com/r/1/Cortex-Xpanse/Scanning-activity
- Cortex Xpanse — ASM automation playbooks: https://www.paloaltonetworks.com/blog/security-operations/playbook-of-the-week-automating-attack-surface-management.md/
- CrowdStrike Falcon Surface launch: https://www.crowdstrike.com/en-us/press-releases/crowdstrike-expands-falcon-platform-with-external-attack-surface-management-technology/
- CrowdStrike Exposure Management feature list (G-Cloud listing): https://www.applytosupply.digitalmarketplace.service.gov.uk/g-cloud/services/163506717496952
- Censys ASM — attribution and seeds: https://censys.com/blog/custom-attribution-for-your-attack-surface-using-the-censys-python-cli/ ; https://docs.censys.com/docs/asm-understand-investigate-attack-surface ; https://censys-python.readthedocs.io/en/stable/_sources/usage-asm.rst.txt
- Rapid7 Surface Command: https://docs.rapid7.com/surface-command/surface-command ; https://docs.rapid7.com/surface-command-offering/ ; https://www.rapid7.com/blog/post/2025/02/25/command-platform-innovations-eliminate-data-blind-spots-through-complete-visibility-and-context-driven-risk-prioritization/
- Tenable ASM (reseller datasheet): https://webobjects2.cdw.com/is/content/CDW/cdw/on-domain-cdw/brands/tenable/cdw-tenable-attack-surface-management.pdf ; asset discovery: https://zh-tw.tenable.com/products/vulnerability-management/use-cases/asset-discovery
- CyCognito platform: https://www.cycognito.com/platform ; datasheet: https://cycognito.com/documents/datasheets/CyCognito_Platform_Overview.pdf
- IONIX exposure validation and integrations: https://ionix.io/news-and-events/press-releases/ionix-enhances-asm-platform-with-automated-exposure-validation-for-continuous-exploitability-testing ; https://www.ionix.io/resources/datasheet/ionix-external-exposure-management/
- runZero exposure management, hosted external scanning and subnet sampling: https://help.runzero.com/docs/exposure-management/ ; https://www.runzero.com/blog/how-unmanaged-devices/
- Mandiant ASM entity model (Google SecOps integration): https://docs.cloud.google.com/chronicle/docs/soar/marketplace-integrations/mandiant-asm
- ProjectDiscovery Cloud (root-domain discovery, scheduled scanning): https://docs.projectdiscovery.io/quickstart ; https://docs.projectdiscovery.io/cloud/scanning

Scanning practice:
- ZMap README and scanning best practices: https://cdn.jsdelivr.net/gh/zmap/zmap@main/README.md ; https://github.com/zmap/zmap/wiki/Scanning-Best-Practices
- ONYPHE ethical scanning guidelines: https://onyphe.io/docs/write-ups/our-10-commandments-for-ethical-internet-scanning
- Opt-out effectiveness study (IEEE Access 2025): https://ieeeaccess.ieee.org/featured-article/please-stop-knocking-on-my-door-an-empirical-study-on-opt-out-of-internet-wide-scanning/
- nuclei usage (`-scan-all-ips`, list input): https://www.mintlify.com/projectdiscovery/nuclei/usage/running-scans
- Virtual-host discovery and catch-all false positives: https://trickest.com/tools/hosthunter ; https://cirosec.de/en/?p=26550

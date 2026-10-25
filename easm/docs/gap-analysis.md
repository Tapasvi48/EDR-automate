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

---

## 6. Open-source EASM comparison

Written 2026-10-20. Sources: each project's README and docs (URLs below), BBOT 3.0.2 installed and run on the dev
container (`bbot -l`, `bbot -lp`, and one passive run against scanme.nmap.org), and the Osmedeus v5.1.2 instance
running locally at `http://localhost:8002`. That instance's dashboard exposes workflows with an editor, schedules,
workspaces and orgs, artifacts, a binary registry, event logs and an LLM playground. Capabilities were read from
documentation and not benchmarked, except for BBOT and the Osmedeus UI.

### 6.1 Feature matrix

`Y` means built in, `P` means partial or via a plug-in or import, `N` means absent, and `—` means not applicable.
"Aether" is this branch, including the new optional BBOT engine (`easm/bbot_engine.py`, off by default).

| Capability | Aether | BBOT | reNgine | Osmedeus | SpiderFoot | Amass | PD stack | Faraday | IVRE | Sn1per CE | Axiom/ax |
|---|---|---|---|---|---|---|---|---|---|---|---|
| Passive sub-domain enum (CT, APIs) | Y | Y | Y | Y | Y | Y | Y (subfinder, chaos) | — (imports) | P (passive DNS) | Y | — (runs tools) |
| DNS brute force / permutations with wildcard handling | N (BBOT `dnsbrute` only if active is allowed) | Y | P | Y | P | Y | Y (shuffledns, alterx) | — | N | Y | Y (distributed) |
| Recursive, event-driven discovery (each new fact feeds other modules) | N (fixed linear phases) | Y | N | P (conditional flows) | Y | Y | N (pipes) | N | N | N | N |
| Asset graph / typed relationships | P (seed→sub-domain→IP, ASN, attribution) | Y (parent chain, Neo4j output) | N | N | Y (GEXF graph) | Y (Open Asset Model) | N | N | N | N | N |
| Port discovery | Y (naabu/masscan + nmap) | Y (`portscan`) | Y (naabu) | Y | P | N | Y (naabu) | — | Y (nmap/masscan import) | Y | Y |
| Service verification, OS, UDP | Y (nmap `-sV -O`, `-sU`) | P (`fingerprintx`) | P | Y | N | N | P | — | Y | Y | Y (modules) |
| Web probe, crawl, screenshots | Y | Y (`http`, `gowitness`, excavate) | Y | Y | P | N | Y (httpx, katana) | — | P | Y | Y |
| Template / vuln scanning | Y (nuclei, nikto, OpenVAS, Nessus) | Y (nuclei, badsecrets, lightfuzz) | Y (nuclei, dalfox, crlfuzz) | Y | N | N | Y (nuclei) | — (80+ importers) | P (nuclei import) | Y | Y |
| User-supplied checks (custom nuclei templates, GF patterns, rules) | N | Y (YARA, module config) | Y (upload templates, GF) | Y | Y (YAML correlation rules) | P | Y | — | N | P | Y |
| Per-row evidence class (measured vs third-party claim) | **Y** (strict, engine-attributed closure) | P (module flags, scope distance) | N | N | P | P (`-active`) | N | N | N | N | N |
| Change detection and alerting | Y (new/closed port, vuln, sub-domain, cert, takeover) | P (event outputs, no diff) | Y (new/removed sub-domains, endpoints) | P (event triggers) | N | Y (`track`) | P (notify) | N | N | P | N |
| Scheduling | Y | N | Y | Y (cron, file-watch, event) | N | N | N (cloud: Y) | N | N | Y | N |
| User-editable workflows / scan profiles | N (toggles only) | Y (YAML presets) | Y (YAML engines, subscans) | Y (YAML flows, UI editor) | P (module sets) | P (config) | P (nuclei workflows) | N | N | P (modes) | Y (module JSON) |
| Distributed / horizontal workers | N (one process, threads) | N | P (Celery on one host) | Y (Redis master-worker, cloud runners) | N | N | N | Y (agent dispatcher) | P | N | **Y** (cloud fleets) |
| Workspaces / projects / orgs | N | N | Y (projects) | Y (workspaces, orgs) | N | N | N | Y | N | Y | N |
| Auth and roles | P (auth/SSO modules landing on this branch) | — | Y (3 roles) | Y | N | — | — | Y | N | N (Pro: Y) | — |
| Ticketing / SIEM out | P (webhook, Teams, Splunk HEC; Jira/ServiceNow landing) | Y (Splunk, Elastic, Kafka, webhook outputs) | P (Slack, Discord, Telegram, HackerOne) | P (webhooks) | N | P (Maltego) | P (notify) | Y | P (DB backends) | P (Pro) | N |
| PDF / executive reports | N (CSV only) | N | Y (branded PDF) | P | P (CSV/JSON/GEXF) | N | N | Y | N | P (Pro) | N |
| Cloud asset / bucket enumeration | N (BBOT `cloud-enum` now possible) | Y | P (S3) | P | Y | N | Y (cloudlist) | — | N | P | — |
| Code / secret leak discovery (GitHub, Docker, Postman) | N (BBOT `code-enum` now possible) | Y (trufflehog, github_*, postman) | N | P | Y | N | N | — | N | P | — |
| E-mail / identity enumeration | P (theHarvester, page e-mails, BBOT `EMAIL_ADDRESS`) | Y (`email-enum`) | P | P | Y | N | N | — | N | P | — |
| Typosquat / lookalike domains | N | N | N | P | Y (dnstwist) | N | N | — | N | N | — |
| Out-of-band (blind) detection | N | P (interactsh in some modules) | P | P | N | N | Y (interactsh) | — | N | N | — |
| Tool-output import (parsers) | P (Nessus `.nessus`, now BBOT JSON) | — | P | P | N | N | — | **Y** (80+) | **Y** (nmap, masscan, zgrab2, nuclei, httpx, dnsx, tlsx) | N | — |
| Binary / tool registry and pinning | P (pinned Dockerfile, `tool_status`) | Y (auto deps) | P | Y (binary registry) | — | — | Y (pdtm) | — | — | P | Y (Packer images) |
| LLM assistance | N | N | Y (GPT descriptions, local LLMs) | Y (agentic steps, LLM playground) | N | N | P (aix) | N | Y (MCP server) | N | N |
| Self-hosted internet-scan data store / passive DNS | N | N | N | N | N | P (asset DB) | N | N | Y | N | N |

What Aether already does better than every project here is the honesty of its data. Each port and finding records the engines that saw it. A third-party claim is never counted as measured, and a finding is closed only by the engine that reported it. KEV/EPSS prioritisation, telecom-port classification and attribution review are also beyond what these tools do out of the box. The BBOT integration keeps all of this: every BBOT event is classified by the module that emitted it (`evidence.bbot_token`).

### 6.2 What Aether lacks, and what to adopt

Effort and priority use the scale from §2 (S under 1 week, M 1–4 weeks, L over 1 month; P0, P1, P2).

| # | Gap | Who does it well | What to adopt in Aether | Effort | Prio |
|---|---|---|---|---|---|
| O1 | **Recursive discovery loop.** Aether runs fixed phases, so a name or IP found late never feeds earlier stages | BBOT (event graph + scope distance), SpiderFoot, Amass engine | Turn the recon stage into a queue. Each new DNS_NAME, IP or CERT is resolved and scope-checked against seeds and attribution. In-scope items go back into recon, and owned items go into a scoped active scan. BBOT's `scope_distance` model works as the scope rule. Closes G1/G2 | M–L | P0 |
| O2 | **DNS brute force and permutations** with wildcard detection | shuffledns/puredns + alterx (PD), Amass, BBOT `dnsbrute`/`dnsbrute_mutations` | Add an authorised-seed-only stage: alterx permutations of known names, then shuffledns or puredns with trusted resolvers and wildcard filtering. Today the quickest route is BBOT with `bbot_active=1` on an authorised seed | S | P1 |
| O3 | **Typed asset graph** (domain → FQDN → IP → netblock → ASN → org; cert, URL) | Amass Open Asset Model, BBOT parent chain, SpiderFoot graph | Persist BBOT's `parent`/`discovery_path` and Aether's own edges in an `asset_edges` table. Render it in the existing graph view and use it for attribution confidence. `bbot_events` already keeps the raw events | M | P1 |
| O4 | **User-editable scan profiles and workflows** | reNgine YAML engines and subscans, Osmedeus YAML flows with a UI editor, BBOT presets, ax modules | Version scan profiles as YAML: per-stage engines, rate limits, templates and timeouts, chosen per seed. Expose "subscan this asset with profile X". The first cut can be named presets over the existing Settings keys | M | P1 |
| O5 | **Distributed workers** | Osmedeus (Redis master-worker, cloud runners), Axiom/ax (disposable fleets and split input), Faraday agent dispatcher | Split scheduling from execution: a job queue plus a worker that runs the existing Docker image's tool chain, pulls shards (mapcidr already shards) and posts results to the API. Workers should have published egress IPs (G20). This is needed past a few thousand assets | L | P1 |
| O6 | **Custom checks.** Upload nuclei templates, GF patterns and correlation rules | reNgine (template and GF upload), SpiderFoot (37 YAML correlation rules), BBOT (YARA) | Add a per-install templates directory mounted into nuclei with `-t`, plus an upload UI with signature/lint (`nuclei -validate`). Add a small rule engine for "if X and Y then finding", e.g. a login form + no MFA header + KEV product | S–M | P1 |
| O7 | **Generic tool-output import** | Faraday (80+ parsers), IVRE (nmap, masscan, zgrab2, nuclei, httpx, dnsx, tlsx) | Reuse the scanner parsers (`_parse_nmap`, `_parse_nuclei_jsonl`, `bbot_engine.parse_events`) behind one `POST /import/{tool}` endpoint. Imported rows keep their engine token, so the evidence model still holds | S | P1 |
| O8 | **Cloud, bucket and code-leak exposure** | BBOT `cloud-enum` / `code-enum` (buckets, Azure tenant, GitHub, Docker Hub, Postman, trufflehog), SpiderFoot, PD cloudlist | Turn on BBOT presets per seed and give STORAGE_BUCKET, CODE_REPOSITORY and secret FINDINGs a proper table and view. Today they land in `bbot_events` only. Pair with cloud-provider connectors (G8) for authoritative inventory | S (BBOT) / M (connectors) | P1 |
| O9 | **Executive and PDF reports** | reNgine (branded PDF with executive summary), Faraday | Add a scheduled HTML-to-PDF report: surface size trend, new exposures, SLA breaches, top KEV. Uses the Chromium already in the image. Same as G15 | S–M | P1 |
| O10 | **Event triggers and subscans** | Osmedeus (cron, file-watch and event triggers with dedupe), reNgine subscans | Add rules such as "new sub-domain attributed owned → scoped scan" and "new KEV on asset → nuclei re-check". The change feed already has the events | M | P1 |
| O11 | **Workspaces, orgs and projects** | reNgine projects, Osmedeus workspaces and orgs, Faraday, Sn1per | Add a `workspace_id` on seeds and every derived table, scoped by the new auth roles. Same as G17 | L | P2 |
| O12 | **LLM assistance and an MCP server** | reNgine (GPT remediation text, local LLMs), Osmedeus (agentic steps), IVRE (`ivre mcp-server`) | Start with a read-only MCP server over the Aether API, since the repo already ships Falcon/Splunk MCP work. Then add optional LLM-written remediation summaries, always labelled and never used as evidence | S–M | P2 |
| O13 | **Typosquat / lookalike monitoring** | SpiderFoot (dnstwist) | Run dnstwist permutations of each domain seed, resolve and track them, and alert on newly registered lookalikes with MX or web. Same as G11 | S | P1 |
| O14 | **Tool registry and self-update** | Osmedeus binary registry, PD `pdtm`, ax Packer images | Show each pinned tool version against upstream, and offer a one-click template/tool update in the scanner image. `tool_status` already reports versions | S | P2 |
| O15 | **Out-of-band detection** for blind SSRF/RCE templates | PD interactsh, nuclei | Allow interactsh (self-hosted server) for authorised seeds only, so OOB nuclei templates can confirm instead of guess | S | P2 |
| O16 | **Inventory output connectors** (not only alerts) | BBOT output modules (Neo4j, Elastic, Splunk, Kafka, webhook), IVRE DB backends | Stream asset and finding deltas to Splunk/Elastic/Kafka with the evidence class attached. Same as G7 | M | P1 |
| O17 | **Own passive-DNS / scan history store** | IVRE | Keep historic resolutions and banners per name, using `dns_records` with first/last seen extended to history, to answer "when did this point there" | M | P2 |

**Recommended order:** O2 and O7 (small, immediate coverage), then O1 and O3 (the real EASM gap), O6, O4, O10, then O5 when scale demands it. BBOT already covers O2 and O8 partly, and it is the cheapest way to try O1: run its `subdomain-enum` preset with active modules on an authorised seed, and the recursion comes from BBOT itself.

### 6.3 BBOT integration (added in this branch)

- Engine: `easm/bbot_engine.py`. It runs in the passive/recon phase, one BBOT subprocess per eligible seed, **in its own worker beside subfinder/amass/crt.sh** rather than after them. Output is `--json`, `-om json` is the fallback file, and there is a per-seed wall clock (`bbot_timeout`, default **180 s**). BBOT writes every event to its output file as it finds it, so a run stopped at the budget keeps what it had already answered; that is reported as the note `BBOT <seed>: stopped at the 180s budget with what it had already found`, **not** as `DEGRADED` — the budget is a policy choice, not an engine failing. A real error (binary missing, bad preset, crash) still goes to `scan_engine_failures` and marks the scan DEGRADED.
- **Only modules that cover extra run.** `DUPLICATE_OF` names, for each BBOT module, the engine already in the pipeline that does the same job; `extra_modules(settings, allow_active)` drops a module when its duplicate is on — `crt_db`/`myssl` when crt.sh or subfinder is enabled, `sslcert` when tlsx/sslscan/testssl is, `baddns`/`baddns_direct`/`baddns_zone` because Aether's own takeover check (`takeover.py`) already covers the DNS records. The scan message lists every module it did not run together with the engine that already does it (`BBOT modules not run, already covered: crt_db (crt.sh / subfinder), myssl (crt.sh)`), and `bbot_modules` / `bbot_exclude_modules` still override.
- **Address seeds are skipped.** `eligible()` is domain-only: on an address BBOT can only reverse-DNS it and re-probe its web ports, because its curated modules (certificate logs, tenants, code hosts, e-mail, social, buckets, apps) are keyed by domain name. Measured on `45.33.32.156`: 23 s for 3 events, every one of them already in the inventory. The scan says `BBOT skipped <seed>: BBOT's sources are keyed by domain name — on an address it re-checks what nmap already measured`.
- Settings: `bbot_enabled` (default `0`), `bbot_preset` (default `aether-free`, the curated keyless profile; bare names only, never a YAML path), `bbot_active` (default `0`), `bbot_modules`, `bbot_exclude_modules`, `bbot_timeout` (default 180 s, validated 10–1800 in `server._NUM_SETTINGS` — an unvalidated value crashed every BBOT scan).
- Scope: by default BBOT runs with `-rf passive -ef active`, and `dnsbrute`, `dnsbrute_mutations` and `portscan` are excluded. Active modules run only when `bbot_active=1` and the seed is authorised. `scan_exclusions` and out-of-scope / third-party attributed hosts and sub-domains go to BBOT as `-b` and are filtered again on ingest. Only `scope_distance == 0` events become assets. Ports, findings and web records attach only to addresses inside the seed, the same rule as the rest of the pipeline. Per-asset (scoped) scans skip BBOT.
- Mapping: DNS_NAME → `subdomains` + `dns_records`; OPEN_TCP_PORT / PROTOCOL → `ports`; URL / HTTP_RESPONSE / TECHNOLOGY → `web`; FINDING / VULNERABILITY → `vulns` (Shodan CVE listings are split into one CVE claim each); EMAIL_ADDRESS → `identities` (source `BBOT`); ASN → `hosts.asn` where empty; IP_ADDRESS → resolved addresses for the above. Every in-scope event, including STORAGE_BUCKET, CODE_REPOSITORY, ORG_STUB and cloud tags, is kept in `bbot_events`.
- Evidence: `evidence.bbot_token(module)` gives `bbot` for passive and internal modules (passive class: claimed ports, not counted), `bbot_portscan` for portscan (discovery: unverified until nmap confirms it), and `bbot_active` for any other module BBOT flags `active` (measured). An unknown module is treated as passive.
- Image: BBOT 3.0.2 in its own venv (`/opt/bbot`, `ARG BBOT_VERSION`) so its pinned dependencies do not collide with the app's. The layer is a build-time install; images built before it was added have no `/usr/local/bin/bbot` at all, and the app then reports the engine missing and skips it (`docker history | grep bbot` is the check).
- What the curated profile actually runs: `bbot -t <seed> -m <41 free modules> -ef invasive loud` resolves to **exactly those 41 modules** — measured with `--current-preset-full`, no extras leak in from BBOT's default preset, so the overlap sources named at the top of `bbot_engine.py` are genuinely never queried twice.
- Verified 2026-10-20 (passive run against scanme.nmap.org): 318 s, 4 ports and 138 CVE claims corroborating InternetDB (source `internetdb+bbot`, ports stay `claimed` not `open`), the AS63949 label and `bbot_events`.
- Verified 2026-10-20 on an **IP seed** (`45.33.32.156`, active+passive, scan 30 on `easm-verify`): BBOT took 23 s and added 1 port, 1 web record and 3 events — all of which the other engines had already found. The reason is structural: BBOT's raw output for an address is the seed itself plus a PTR name that sits one hop *out* of scope, and its curated modules (certificate logs, tenants, code hosts, e-mail, social, buckets, apps) are keyed by domain name. **BBOT is worth enabling on domain seeds; on an IP seed it costs a web check and nothing else.**
- Bugs found by that measurement and fixed: a `URL` event whose URL BBOT carries only in `data_json` used to be stored with the literal string `None` and made a phantom web service (guard in `parse_events`), and the `web` upsert wrote that record's empty `title` / `server` / `tech` over what httpx and whatweb had measured minutes earlier — the same "never blank a measured field with a leaner record" rule `ports` and `vulns` already followed.
- Why the 180 s budget: per-module wall clock measured on `airtel.com` with the extra-only module set. The modules that cover something new answer first — `azure_tenant` 82 s, `viewdns` 91 s, `affiliates` 92 s, `dnsbimi` 104 s — while the certificate mirrors keep going: `myssl` 144 s, and `crt_db`, `subdomaincenter` and `dnscaa` were still running at 170 s. `crt_db` is the duplicate of crt.sh/subfinder and `myssl` is a second certificate log, so dropping them costs nothing Aether cannot get elsewhere. The first 180 s of a domain run deliver 18 sub-domains, 49 e-mail identities and 76 intelligence events; the same pass allowed to run to BBOT's own completion took 900 s and timed out.
- Verified 2026-10-20, whole-scan, on `easm-verify`: **`airtel.com` passive 1053 s → 195 s** (extra-only modules, 180 s budget, BBOT running beside the keyless recon) and **`45.33.32.156` full scan 400 s → 220 s → 105 s** (address seed no longer runs BBOT; the deep pass is skipped on an unchanged service fingerprint, so the run reported `nuclei · 0 hosts` with the skip note leading the message while all 154 open findings stayed open).
- Tests: `easm/tests/test_bbot_engine.py` (29 tests — a recorded BBOT JSON sample, synthetic active events, `extra_modules` drop rules, and `PipelineStepTests` over budget-cut vs. real-error note semantics), `DeepPassSkipTests` and `ApplyHostTests.test_lean_web_record_does_not_blank_measured_detail` in `easm/tests/test_scan_pipeline.py`, and `NiktoParsingTests` in `easm/tests/test_core.py`.

### 6.4 Evidence honesty in the parsers (added in this branch)

Every value the product shows must be traceable to a measurement, and an alert must say what class of evidence it is. A parser audit of the engines that turn third-party text into findings produced these fixes:

- **An engine that died is not a measurement.** `enrich._run` returns `""` both for "looked and found nothing" and for "never answered"; the scanner closes a previous finding only on the first. `_run` now also records the engine's token in a per-host sink, `enrich_host` returns it under `failed` (re-bound inside every pooled probe, so a timeout in a worker thread is credited to the host that asked for it), and the scanner folds those tokens into `failed_by_ip`. Before this, six engines answering while nikto timed out made the host look fully measured and its old nikto / TLS finding took an authoritative "miss" → auto-fixed.
- **A half-finished sweep is a failure.** `scanner._check_rc` used to accept a non-zero exit as long as the engine printed something. Measured in the scan image, masscan and naabu both exit 0 on a completed sweep whether or not anything was open, so any other code means the lane stopped early — and a lane cut off half way is silent about the ports it never reached, which would close last scan's open ports on that silence.
- **A partial nuclei pass is not a deep baseline.** Scan 38 (`45.33.32.156`, `easm-verify`) reported nuclei `partial` and still rewrote `hosts.deep_fp` / `deep_at`, so the next scan would skip the slow engines on a fingerprint nuclei never completed. `timeout`, `error` **and** `partial` now all mark the host not-a-baseline.
- **testssl.sh grades in its own words.** Its JSON array mixes findings with the engine's own death: against a filtered 443 it emits exactly one row, `{"id": "scanProblem", "severity": "FATAL", "finding": "Can't connect to '45.33.32.156:443' …"}` (measured 2026-10-20). `enrich.testssl_items` (extracted from `testssl_probe` so the rule is testable) drops FATAL/ERROR/OK/N-A and the negative phrasings ("not vulnerable / not offered / not present"), keeps low/medium/high/critical as graded, and stores FPR/WARN as `info` under the tool's own words.
- **LeakIX cannot invent a finding or a severity.** A `Leaks` row with no `leak.type` is dropped instead of being renamed "exposure" and graded medium; a severity word outside the modelled set becomes `unknown`, never rounded up to medium (`sources._leakix_leaks`, extracted for testing).
- **Nessus "info" plugins are recon facts, not findings.** Both results paths drop them — the CSV upload (`server.import_nessus`) and the API pull (`sources._nessus_read_scan`), the latter keeping the ports those plugins reported. As open findings they inflated every host's risk count and the vulnerabilities tile. The unused `.nessus` XML parser is deleted: Essentials Free licence-blocks every export format, so the JSON result endpoints are the only Nessus results path that answers.
- **A passive claim alerts as a claim.** `evidence.PASSIVE` gained `abuseipdb`, `leakix`, `urlhaus` (their rows used to classify `unverified`, which dropped them out of the UI's Passive filter), and the new-finding alert now names the class: `New high passive intel claim on 203.0.113.9` versus `New high vulnerability on 45.33.32.156`. A VirusTotal vendor count previously produced the second wording and sent someone to patch a port that was never open.
- **BBOT cannot rate an address it never touched.** A passive-emitting module's "possible vulnerabilities" banner listing (e.g. `shodan_idb`) is stored `unknown` / cvss 0 with the database's own numbers under `info.database_severity` / `database_cvss`, exactly like a direct InternetDB CVE. An active BBOT module keeps its measured grade.
- **A modal must not survive navigation.** Every body-appended overlay (asset drawer, connector panel, workflow run, add-seeds, port-tool modal, page-viewer) carries the `easm-drawer` marker so the single `hashchange` sweep removes it, and that sweep now also closes the command palette. Verified in the browser on `easm-verify`: overlays opened from the asset row, a connector tile and the workflows Run button are all gone after one navigation (the toast rail is the only fixed element that stays, by design).
- **A web fingerprint expires; a URL claim does not create one.** `web` was upsert-only, so a site that stopped answering HTTP kept its row — the exposed-web tile, the Web view, the certificates UNION and the per-asset page all still showed it, with last week's title and server. Rows now age on `web.miss_count` under the same rule as ports and findings (two consecutive scans in which httpx answered for the host and got no page for a port it measured open; a re-sighting resets the counter, a skipped deep pass or a failed httpx proves nothing), a closing port takes its fingerprint with it, and a record with no response code can refresh an existing row but cannot mint one — BBOT's non-active modules report URLs with `status: null`. Startup drops the backlog of rows sitting on explicitly closed ports (a missing / `claimed` / `unverified` port row is not proof).
- **A nuclei run that gave up on some targets is a partial pass, not a dead engine.** Measured on scanme: nuclei exits 0 after `Skipped 45.33.32.156:22 from target list as found unresponsive permanently` while `:80` returns 7 findings. That was classified as a failure, so the host was `deep_hard` — never baselined, re-running the whole slow pass on every scan and reporting `DEGRADED … nuclei` on every scan, for skips that recurred identically. That is precisely the "scan is never fast" symptom. A partial run now records the deep fingerprint and only suppresses closure for the exact ports nuclei dropped (`skipped_port_set()` reads the port off a bare `ip:port`, a URL or an IPv6 target; the finding must carry `nuclei` in its source *and* sit on that port to be protected). Measured on `easm-verify`: scan 41 301 s (baseline set) → scan 42 47 s, `0 change(s)`, all 159 open findings — including the 7 nuclei ones — still open, none fixed.
- **The two deep-scan cadence switches are switches.** `first_scan_deep` and `deep_scan_biweekly` were rendered in Settings → Deep-Scan Policy and read by nothing in the code: the Nessus/OpenVAS pass only ran when the operator ticked *Include deep scan*. `scanner._auto_deep_reason()` now decides before the deep stage, and it stays silent when no engine can run — off, disabled, no URL, or **no credentials** (the shipped defaults leave `openvas_enabled=1` with no Greenbone password, so a fresh install launches nothing and logs no doomed attempt). The 14-day lookback reads `targets.last_deep_scan_at` — a column the writer updated **only when the engine returned findings**, so a clean deep pass left the seed permanently "due" and the stamp sat next to a reader that didn't exist. The stamp now moves with the completed pass, over the seeds it actually covered, and the scan message leads with `Automatic deep scan (first scan of this seed)` / `(no deep scan of this seed in 14 days)`. Verified live: seed `103.178.50.245`, whose Nessus answers, had no stamp, so scan 43 ran the engine by itself — 21 m 44 s, one Nessus finding imported, `last_deep_scan_at` set — and the next scan skips the pass.
- **The alert-delivery switches are switches.** The Connectors page gives Microsoft Teams and Splunk HEC an on/off
  switch (`notify_teams`, `notify_splunk`) next to the URL, and `notify.dispatch()` read neither: any configured endpoint
  received every alert, so a card that honestly displayed "off" was a card that lied about what left the box. Delivery
  now asks `notify.channel_state()` for `ready` / `off` / `not_configured` — the same answer the scanner writes into
  `alert_delivery` and the summary report uses, so one switch state cannot mean two things. Three consequences worth
  naming: the generic webhook (which has no switch, so a URL *is* "on") is finally recorded per alert instead of being
  sent and left unmentioned; a channel that is configured but switched off reads `Switched off on the Connectors page`
  rather than `Not configured`, which used to send an operator to fill in a URL that was already there; and `test()`
  deliberately ignores the switch, because the Test button is how a channel gets verified before it is turned on.
  Verified in the browser on `easm-verify`: one alert carrying all three states at once —
  `Webhook: Delivered · HTTP 200`, `Microsoft Teams: Switched off`, `Splunk HEC: Failed · HTTP 403: forbidden` — in the
  event drawer, the alerts list and the events table.
- **One question decides whether a deep engine can run.** `scanner.deep_engine_blockers()` now answers it for the
  automatic cadence rule, the scan's `Deep scan: … — skipped` note, `POST /api/easm/scan {mode:"nessus"|"openvas"}` and
  Connectors → *Import results*. Before, those were four hand-written checks: the API gate tested only the switch and
  the URL, so it launched a job whose deep phase immediately skipped itself for want of credentials, and the import
  endpoint could send an operator to fix a URL that was already set when the missing piece was the API key pair.
  OpenVAS gained the host check its API gate had and the deep phase lacked.
- Tests: `EngineFailureAccountingTests`, `TestsslParsingTests`, `LeakIXParsingTests` in `easm/tests/test_core.py`, `test_half_finished_sweep_is_a_failure_not_a_short_list`, `test_passive_claim_alert_does_not_read_as_a_measurement`, `WebFingerprintClosureTests`, `test_a_target_nuclei_gave_up_on_is_never_called_fixed`, `DeepScanCadenceTests`, the two worker-level cadence tests, `test_the_blocker_says_what_to_fix`, `test_an_on_demand_deep_scan_is_refused_before_it_wastes_a_run` and `AlertDeliveryLedgerTests` in `test_scan_pipeline.py`, `test_skipped_ports_read_from_bare_targets_urls_and_ipv6`, `test_skipped_run_is_reported_and_closes_nothing` and `test_a_partial_run_still_sets_the_deep_baseline` in `test_nuclei_and_claimed_ports.py`, `AlertDeliveryTests` in `test_integrations.py`, and the reworked `test_shodan_cve_listing_becves_stay_unrated` in `test_bbot_engine.py`. Suite: **306 tests, OK** at the time of writing (373 after §6.6–§6.9).

### 6.6 This round: two named policies, and an SSO door with three fields

**Scan policies went from four derived cadences to two the operator can name** (`easm/policy.py`, `static/policy.js`,
`docs/scanning.md`). The old model asked *when* a seed was due and then inferred a tier (`first` / `monthly` / `weekly`
/ `daily`) from sweep stamps, so the answer to "what will this scan actually run?" was a four-way branch through
`cadence_for()` plus the Settings switches plus the pipeline's own skip rules — unanswerable from the UI, and the
reason a "Scan now" on a seed could sit behind a 20-minute Nessus pass nobody chose. Now:

- **`ondemand`** is every hand-started scan and every newly added seed; **`weekly`** is the recurring one. Each names
  its steps tool by tool — passive sources as a list of providers, the discovery engine (`masscan`, `naabu`, or both),
  sweep depth (`off` / `top` / `full`), nmap verification, UDP, katana, nuclei, the seven web / TLS tools, mirror,
  identity, BBOT, and the deep scan (`off` / `due` / `on`).
- A policy can only switch steps **off** relative to Settings, so BBOT stays off while `bbot_enabled` is `0`, and an
  uninstalled engine stays off whatever the matrix says. The narrowing happens by handing `_worker` a settings dict
  with the toggles already applied (`effective_settings`), so the pipeline's own honesty rules — which engines ran and
  may therefore close their findings, the deep-pass fingerprint, the sweep stamps — follow the policy with no second
  copy of that logic. A light `ondemand` run therefore cannot stamp `hosts.deep_fp`, which is what kept it from
  skipping nuclei on the next scan.
- `deep: "off"` on `ondemand` also suppresses the two Settings auto-deep toggles for a hand-started scan: ticking
  *Include deep scan* still runs the engine, and the weekly policy keeps `deep: "due"`.
- Validation refuses a policy that cannot work: `verify: false` alongside anything that runs on verified ports, an
  engine-less sweep, a port-less verification, an unknown or missing step key, a web tool outside the seven. `PUT
  /api/easm/policies` writes nothing unless every policy in the request is valid, and the stored row is merged onto
  the default so a step added later still gets a value. Rows saved by the four-cadence model are ignored (or
  migrated: `passive: true` → the full provider list).
- Scheduling became one question — *is this seed seven days past its last attempt?* — answered by
  `weekly_scan_enabled`, with a seed's own repeat interval still winning over it. `cadence_for()` exists only so the
  scheduler hands every due seed the same named policy.

Measured after this, on `easm-verify`: the same `45.33.32.156` seed that used to take a full 65,535-port sweep on
"Scan now" now takes the `ondemand` top-port pass, and the **full sweep of a range is two-stage** — `nmap -sn -PE
-PP -PS… -PA…` pings the range first and the 1–65,535 pass runs only over the addresses that answered, which is
~1.6 M probes instead of ~16.8 M on a /24 (`full_sweep_live_only`, with `full sweep: N live host(s) of M
address(es)` written into the scan message so the breadth actually covered is on the record). nuclei templates are
refreshed out-of-band (`nuclei -update-templates`, `nuclei_template_days` default 7) and never during a scan.

**Single sign-on now asks for three things** (`easm/sso.py`, `static/auth.js`, `docs/sso-entra.md`). The corporate
answer to "what do we need for AD?" is a directory address and a certificate; the form was asking for an issuer URL,
client id, secret, scopes, button label, domain gate, group gate, role, JIT switch and a TLS toggle. Authlib stays as
the protocol library — it already owns the JWT verification, the ID-token claims and the S256 challenge — so this is a
smaller *surface*, not a new dependency:

- One **Directory address** field accepts whatever the directory calls itself. A tenant domain or GUID is expanded to
  `https://login.microsoftonline.com/<that>/v2.0`, a farm URL gets `/adfs` (and `allatclaims`, so the group claim
  arrives as names), a bare host becomes `https://<host>`, and a pasted discovery URL has its
  `/.well-known/openid-configuration` trimmed. The typed value is URL-quoted before it is placed in a Microsoft
  authority, so `contoso.com/../evil` stays one path segment rather than inventing a host or a path. The card previews
  "Issuer used:" whenever the derived value differs from what was typed.
- Everything else moved into an **Advanced** disclosure that stays closed until the three fields are filled.
- **A local IdP can be tested without a certificate.** `discover()` used to refuse any endpoint that was not
  `https://`, which made the door untestable off a TLS-terminating host. `http://` is now cleared for a loopback
  issuer *and* loopback endpoints only (`localhost`, `127.x.x.x`, `::1`, `0.0.0.0`, `host.docker.internal`); a local
  provider whose `token_endpoint` points at a routable host is still refused, so the exception cannot downgrade one
  leg of the flow. The checks that protect the code exchange — PKCE, single-use `state`, `iss`/`aud`/`nonce`/`at_hash`
  — do not depend on TLS; TLS is what keeps the code off a wire, and on loopback there is no wire.
- **Session-substitution hole closed, and a 500 with it.** `/start` is public, but a browser holding a session cookie
  sends it, so the `sso_state` row now records `user_id` and the callback refuses when the directory vouches for a
  *different* account than the one that opened the door (`this sign-in was started by a different account than the
  directory vouched for`) instead of replacing one person's session with another's. Writing that column exposed the
  pre-existing defect behind it: the INSERT named an `ip` column that `sso_state` never had, so **any signed-in
  browser clicking the directory button got a 500**. Both columns are now in `auth.SCHEMA`, with an `ALTER TABLE`
  migration for existing databases.

Tests: `easm/tests/test_policy.py` rewritten for the two-policy model (validation, storage, the effective-settings
gates, the scheduler handing out `weekly`, `_worker` narrowing a real run, the API), plus `DirectoryAddressTests`,
`TransportRulesTests` and `StartedByWhomTests` in `easm/tests/test_sso.py`. Suite: **346 tests, OK**.

### 6.8 This round: Stop reaches the deep engines, and deleting a seed deletes it

**A cancelled scan used to leave the scanner running** (`easm/sources.py`, `easm/scanner.py`). Every stage of the
pipeline takes the job's `cancel_event` — `_run_cancellable` kills masscan/nmap/nuclei, `_checkpoint` bails between
hosts, BBOT gets the event — except the two deep engines, which poll a scanner of their own for as long as a whole
scan (`nessus_run` polls to a 30-minute deadline, `openvas_run` to two hours). Pressing Stop during a Nessus pass
therefore stopped nothing: the worker sat in `time.sleep(6)` until Nessus finished, and on the *import* path walked
every completed scan and every host in it. Worse than the wasted licence and the packets nobody asked for, the engine
then returned its findings with no error, so the run wrote `status='ok'` and stamped `targets.last_deep_scan_at`, and
the seed was considered assessed for fourteen days by a scan the operator stopped in the first minute.

- `nessus_run`, `_nessus_read_scan`, `_nessus_import_completed` and `openvas_run` take `cancel=None`, check it before
  every poll and every per-host call, and **stop the remote task** — `POST /scans/<id>/stop` for Nessus,
  `gmp.stop_task()` for GVM — so the engine's own queue is cleared, not just EASM's reading of it.
- They return the sentinel `sources.CANCELLED` instead of `({}, "")`. That distinction is the whole fix: "no findings"
  is a completed pass, and the deep stage stamps its cadence on a completed pass (§6.6). `scanner` turns the sentinel
  into `ScanCancelled`, so the run lands on the existing `status='cancelled'` path, seeds stay due, and nothing is
  baselined from a half-scan.
- `cancel` defaults to `None`, so a caller with no job behind it is unaffected — including the deep stage's own
  `phase` callback and the Connectors self-test, which only ever asks `nessus_status`/`openvas_status`.

**Deleting a seed left three tables behind** (`easm/server.py::del_target`). It swept the tables an IP-keyed asset
view reads, plus `subdomains`, `dns_records`, `takeovers`, `scans` and `scan_engine_failures` — but not `identities`
or `bbot_events`, both keyed by `target_id`, and not `attribution_candidates`, which keys on `seed_id`. A removed
organisation kept its harvested emails and BBOT event rows in the database forever, and stayed in the ownership
review queue as a pending candidate pointing at a seed that no longer exists (`attribution_candidates.seed_id` is
`NOT NULL` with no FK). The delete now covers all three, tolerating a database that predates any of them.

Tests: `easm/tests/test_deep_cancel.py` (a cancel landing mid-poll stops the Nessus task and is not polled again; a
scan that reaches `completed` after the cancel is not imported; the API-blocked import fallback stops too; the
host-by-host result walk stops after one host; `openvas_run` calls `stop_task` and never reads the report — all
against a recording stub, no Nessus, no GMP) and `easm/tests/test_seed_deletion.py` (the seed plus its identities,
BBOT events and queue rows go; the surviving seed's surface is untouched; an unscanned seed deletes cleanly). Two
worker-level tests in `test_scan_pipeline.py`: a deep engine returning `CANCELLED` yields `status='cancelled'` and a
`NULL` cadence stamp, and both engines are handed a real `threading.Event`.

**A campaign form that asked for a credential nothing reads** (`easm/server.py::pentest_*`, `static/app.js`,
`easm/db.py`). FireCompass's Vector Command launches credentialed depth checks, so the replicated Configure & Launch
form carried its **Access Key** field — but Aether's campaign steps read stored scan evidence and send no traffic at
all (§2, `docs/feature-parity.md`). The value was written to `pentest_campaigns.access_key` in plaintext (outside the
Fernet-encrypted settings store, and not on the masked-secret list), returned in full by `GET /api/easm/pentest`, and
never read by anything. The field is gone: the form no longer asks, the insert writes `''`, the list endpoint drops
the column, and start-up blanks any value a previous build stored. The same sweep found the run endpoint indexing
`steps[-1]` and dividing by `len(steps)` on an empty flow (a 500 on a row no create path produces today, but a
hand-edited or legacy one) — it now refuses with a 400 that says what to do.

Tests: `easm/tests/test_pentest_api.py` — the POST cannot persist a credential and the GET cannot echo one, a
key saved by the older build is blanked by `init_db`, a stepless campaign is refused rather than crashing, and a
normal campaign still walks its flow to `completed`.

**A setting no code reads** (`easm/db.py`, `easm/server.py`). Every one of the ~160 keys in `DEFAULT_SETTINGS` was
checked for a reader. `scan_profile` was the only dead one: it survived the move to the unified pipeline, was still
offered as a `fast|standard|thorough` enum on `PUT /api/easm/settings`, still rewrote `targets.profile` on old
databases, and still came back on every settings read — config an operator could set and no engine obeyed. The key,
its migration and its enum are gone, and start-up deletes any row a previous build saved. Five apparent misses in the
same sweep were false positives — `jira_enabled`/`servicenow_enabled` (read through `f"{x}_enabled"`), the notify
channel pairs (read from tuples in `notify.CHANNELS`), and the policy gates (read through `policy.gate`) — so they
stay.

Tests: `test_an_older_database_comes_up_clean` in `easm/tests/test_startup.py` runs the real start-up handler against
a database carrying both leftovers and asserts neither survives. Suite: **365 tests, OK**.

### 6.9 This round: the command ledger, the watchlist, and Settings that match the API

**"Why do you say this port is open?" now has an answer** (`easm/scanner.py`, `easm/db.py`,
`easm/server.py::scan_artifacts`, `static/app.js`, `docs/scanning-delta.md`). Every command the pipeline runs used to
disappear into the parser: the scan reported findings, and the argv, exit status and output that produced them were
gone. `_run_cancellable` now records each invocation — tool, phase, destination IP, exact command, exit code, duration,
timed-out/cancelled flags and a bounded output *tail* (nmap's result table and a failure's real error line are both at
the end) — into the live job, streamed through `/api/easm/scan/status`, and durably into `scan_artifacts` with the
scan id back-filled when the worker opens its `scans` row. Four Settings fields bound it (`artifact_max_kb` per
command, `artifact_max_rows`/`artifact_max_mb` per scan, `artifact_retention_days`), the capture cannot fail a scan,
and the **Scan Artifacts** page reads the same table the Scan Console links point at.

**Asset triage needed a watchlist and two honest filters** (`easm/server.py::hosts`, `static/r7views.js`,
`static/app.js`). `hosts` was re-reading the last 500 Nessus scan rows *per asset* to paint one column, and returned
only a raw finding count. The page now builds that index once, and the query carries `vulns_critical`, `vulns_high`,
`critical_ports`, `new_ports_7d` and `last_change_at` in SQL. On it: a per-row star backed by `hosts.watched`
(index-backed, `PUT /api/easm/hosts/{ip}/watch`, mirrored in the asset drawer), a Watchlist filter, Critical-only and
New-ports-7d — each a real `WHERE` clause, each covered by a test that reads the same numbers the tile shows.

**Settings controls that disagreed with the API** (`easm/static/app.js`, `easm/server.py::_NUM_SETTINGS`). Five numeric
fields offered values `PUT /api/easm/settings` rejects with a 400 — `deep_workers` up to 64 against a server cap of
32, `enrich_workers` 64/16, `max_concurrent_scans` 32/16, `max_scope` a /4 against a /8, `passive_max_ips` 2M/1.05M.
The input maxima now match the validated envelope, so the slider cannot ask for something the backend refuses. The
same sweep removed an unread `tools` aggregate from the artifacts endpoint. The disagreement is now structurally
impossible to re-introduce: `easm/tests/test_settings_bounds.py` parses every `num(...)` and `selRow(...)` control out
of `static/app.js` (a bracket-aware reader, because help text contains parentheses) and asserts each key is a stored
setting — `PUT /api/easm/settings` drops unknown keys silently, so an unwired control would otherwise read as saved —
that each field's `min`/`max` lies inside `_NUM_SETTINGS`, and that every select option passes `_validate_setting`.

**A filled icon variant that rendered nothing** (`static/app.js::ph`). Phosphor's weights are classes *before* the
name (`ph-fill ph-star`), never a suffix, so `ph("star-fill")` emitted `ph ph-star-fill` — a selector that exists in
no stylesheet. The watchlist star was invisible exactly when it was on, the one state it had to show. `ph()` now maps a
`-fill` suffix to the documented form (verified against `src/fill/style.css`; no base icon name ends in `-fill`).

Tests: `test_host_watchlist_and_asset_aggregates`, `test_scan_artifacts_are_recorded_and_filterable` and
`test_a_command_becomes_a_live_and_durable_artifact` (a real `echo` through `_run_cancellable` lands in both the live
job and `scan_artifacts`) in `easm/tests/test_scan_pipeline.py`, and the four settings-contract tests in
`test_settings_bounds.py`. The artifacts endpoint also caps one response at 16 KB of output per command inside an
8 MB budget, flagged as `output_clipped` and labelled in the UI — `test_the_artifact_response_carries_a_bounded_output`.
Suite: **373 tests, OK**.

### 6.10 References (open-source projects)

- BBOT: https://github.com/blacklanternsecurity/bbot ; docs https://www.blacklanternsecurity.com/bbot/ (presets, modules, event types, output modules)
- reNgine: https://github.com/yogeshojha/rengine (YAML scan engines, subscans, projects, roles, GPT reports, PDF reports)
- Osmedeus: https://github.com/j3ssie/osmedeus ; docs https://docs.osmedeus.org (YAML workflows, Redis master-worker, cron/file-watch/event triggers, agentic LLM steps, cloud runners)
- SpiderFoot: https://github.com/smicallef/spiderfoot (200+ modules, YAML correlation engine with 37 rules, GEXF/CSV/JSON export)
- OWASP Amass: https://github.com/owasp-amass/amass ; docs https://owasp-amass.github.io/docs/ (Open Asset Model, asset database); OAM https://github.com/owasp-amass/open-asset-model
- ProjectDiscovery tools: https://docs.projectdiscovery.io/tools/index (subfinder, naabu, httpx, dnsx, tlsx, katana, uncover, alterx, shuffledns, cloudlist, interactsh, cvemap, notify, pdtm, mapcidr, cdncheck, asnmap)
- Nuclei: https://github.com/projectdiscovery/nuclei ; templates https://github.com/projectdiscovery/nuclei-templates
- Faraday: https://github.com/infobyte/faraday ; faraday-cli https://github.com/infobyte/faraday-cli ; agents dispatcher https://github.com/infobyte/faraday_agent_dispatcher
- IVRE: https://github.com/ivre/ivre ; docs https://doc.ivre.rocks/
- Sn1per: https://github.com/1N3/Sn1per
- Axiom (maintenance mode): https://github.com/pry0cc/axiom ; successor Ax Framework: https://github.com/attacksurge/ax

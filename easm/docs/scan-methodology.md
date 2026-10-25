# External Attack-Surface Scan Engine — Methodology Note

*Implementation-oriented. Functional/methodology only; built from public category
knowledge and public documentation (Rapid7 Surface Command / InsightVM external
scanning, general EASM/CTEM practice, ProjectDiscovery / nmap / nuclei docs). No
vendor proprietary UI, code, wording or branding is reproduced.*

---

## 0. TL;DR

Mature EASM is a **pipeline, not two independent scans**. Passive (zero-touch)
runs first and feeds a *scope* into active probing, which runs in widening tiers
(fast discovery → service/version → targeted checks). Authenticated/deep vuln
scanning (Nessus-class) sits **outside** the always-on pipeline as an on-demand,
per-asset action. Everything is stored as a versioned baseline so each re-scan is
a **delta** against the last run.

---

## 1. Passive vs. Active — pipeline, not separate scans

### What mature platforms do

They run a **staged pipeline**, not two disconnected scans. The governing idea
(CTEM: Gartner's Continuous Threat Exposure Management loop — *Scoping →
Discovery → Prioritization → Validation → Mobilization*) is that each stage
narrows and enriches the input to the next.

```
Passive / OSINT (zero-touch)        ->  WHAT EXISTS (scope)
   │  discovers assets, resolves, enriches
   ▼
Active discovery (light-touch)      ->  WHAT IS OPEN (reachability)
   │  confirms live hosts + open ports
   ▼
Active service/version + scripts    ->  WHAT IT IS (identity)
   │  fingerprints services, grabs metadata
   ▼
Targeted checks (nuclei, web, TLS)  ->  WHAT IS WRONG (exposure)
   │  safe signatures only
   ▼
(On-demand) Authenticated vuln scan ->  HOW BAD (depth, per asset)
```

### Recommended safe ordering and *why*

1. **Passive first, always.** Passive sources (certificate transparency, DNS,
   RDAP/whois, BGP/ASN, Shodan/Censys-style datasets, passive DNS) touch **no
   target infrastructure** — zero packets to the customer's hosts. This is the
   enterprise-safe way to establish *scope and ownership before you send a single
   probe*. It also catches shadow IT / forgotten assets that an active sweep of a
   known range would miss.

2. **Scope/authorization gate between passive and active.** Active probing must
   only run against assets you can demonstrate the customer owns or authorized
   (confirmed by RDAP org, ASN ownership, cert SAN, or explicit allow-list). The
   passive stage produces the ownership evidence that justifies active probing —
   this is the audit trail an enterprise/MSP needs. Nothing moves from passive to
   active without passing this gate.

3. **Active in widening tiers, cheapest/least-intrusive first.** Fast TCP SYN/
   connect discovery → then `-sV` + safe NSE only on *open* ports → then
   application-layer checks (nuclei, httpx) only on *confirmed* services. Each
   tier runs against a smaller, more specific target set, which keeps packet
   volume and noise down and avoids wasting probes on dead space.

4. **Deep/authenticated scanning is out-of-band.** It is noisy, credentialed, and
   can be disruptive, so it is never part of the always-on loop.

**Why a pipeline beats two separate scans:** (a) you never actively probe an
asset you can't prove is in scope; (b) active effort is spent only where passive
found something, so it is faster and quieter; (c) each stage's output is the next
stage's input, so enrichment accumulates (an open 443 from discovery becomes a
TLS cert + HTTP title + nuclei exposure, all tied to one asset record).

---

## 2. Default discovery approach

### Port strategy — curated high-value list first, then optional top-N

Mature engines do **not** blast all 65,535 ports by default on the first pass.
They prioritize a **curated high-value list** (the ports that actually carry
exposed services) and offer "top-N" (nmap `--top-ports`, e.g. top 100/1000 ranked
by real-world frequency) as a deliberate escalation. Full 1-65535 is a scheduled,
opt-in deep sweep, not the default — it is slow and noisy.

Rationale: >95% of internet-exposed services live on a few dozen ports. A curated
list gets near-complete coverage at a fraction of the packet cost, which is what
keeps the scan "polite".

### Rate-limiting / non-intrusiveness

- **Rate caps**, not line-speed. masscan/naabu are explicitly rate-limited
  (packets/sec ceiling) so you never resemble a flood/DoS. nmap timing held at
  `-T3`/`-T4`, not `-T5`.
- **SYN (half-open) or connect scans only** — no exotic/evasion scan types
  (`-sX`, `-sF`, `-sN`) that look hostile or trip IDS.
- **Host discovery before port scan** where possible, to skip dead space.
- **Retries low, timeouts sane** — avoid hammering a host that drops packets.
- **Source identification** — a stable, attributable source IP / reverse DNS so a
  blue team can recognize the scanner as authorized rather than an attacker.
- **No version-intensity max** on the broad pass (`--version-intensity` kept
  moderate); heavy probing reserved for the targeted tier.

### Telecom surface — signalling / core / OAM ports that matter

A telecom external surface has service classes a generic list misses. Capture
these (TCP and the relevant UDP):

| Function | Protocol | Port(s) | Notes |
|---|---|---|---|
| GTP control / user (GPRS/LTE/5G) | GTP-C / GTP-U | **2123/udp, 2152/udp** (GTP' 3386/udp) | Core mobility; should rarely be internet-exposed |
| SIP (VoLTE/IMS/VoIP) | SIP | **5060/udp+tcp, 5061/tcp (TLS)** | Signalling; registrar/proxy exposure |
| Diameter (LTE/IMS AAA) | Diameter | **3868/tcp (+tls)** | Replaces RADIUS in LTE core |
| SIGTRAN / SS7-over-IP | SCTP (M3UA/SUA) | **2905, 2904, 2944, 14001/sctp** | SS7 signalling over IP — SCTP, needs `-sY` |
| PFCP (5G/CUPS Sx/N4) | PFCP | **8805/udp** | Control-user plane separation |
| SMPP (SMS gateways) | SMPP | **2775/tcp (2776 TLS)** | SMS aggregator interfaces |
| RADIUS (AAA) | RADIUS | **1812/udp, 1813/udp (1645/1646 legacy)** | Subscriber auth/accounting |
| TR-069 / CWMP (CPE mgmt / ACS) | HTTP(S) | **7547/tcp (and 7548)** | ACS auto-config — classic mass-exposure risk |
| NETCONF (device mgmt) | SSH/TLS | **830/tcp (NETCONF-over-TLS 6513)** | OAM config plane |
| BGP (peering/edge) | BGP | **179/tcp** | Edge routing — exposure = serious |
| SNMP (OAM/monitoring) | SNMP | **161/udp, 162/udp** | Community-string exposure |
| GRX/IPX & roaming DNS | DNS | **53/udp+tcp** | Roaming infra leakage |
| Legacy mgmt | Telnet / SSH | **23/tcp, 22/tcp** | Telnet on network kit = finding |
| LDAP/RADIUS backends, Kafka, etc. | various | 389/636, 9092… | Supporting infra |

> **Implementation note:** SCTP-based signalling (SIGTRAN/SS7, Diameter-over-SCTP,
> PFCP associations) requires an **SCTP INIT scan (`nmap -sY`)** — plain TCP/UDP
> sweeps miss them. Add an SCTP tier to the telco profile.

---

## 3. Extra host/service info worth capturing

### From nmap — safe, non-intrusive NSE scripts

Run `nmap -sV` (version detection) plus a **safe** script set. Use only scripts in
the `safe` / `default` / `discovery` categories; **never** `intrusive`, `exploit`,
`dos`, `brute`, or `vuln` (the last pulls brute/intrusive members). A practical
safe list and what each yields:

| NSE script | Yields |
|---|---|
| `ssl-cert` | X.509 cert: subject, **SANs** (pivot to more hostnames), issuer, validity, key size — expiry + weak-key + ownership evidence |
| `ssl-enum-ciphers` | Supported TLS versions + cipher suites + an A–F grade — flags SSLv3/TLS1.0, weak ciphers (safe, enumerates only) |
| `http-title` | HTML `<title>` — fast app/device identification |
| `http-headers` | Response headers — `Server`, `X-Powered-By`, missing security headers (HSTS/CSP) |
| `http-methods` | Allowed verbs — exposes PUT/DELETE/TRACE |
| `http-server-header` | Server banner isolated |
| `http-robots.txt` | Disallowed paths — hidden admin/app hints |
| `http-security-headers` | Explicit security-header posture |
| `banner` | Generic service banner grab (non-HTTP) |
| `ssh-hostkey` | SSH host key fingerprint + type/size |
| `ssh2-enum-algos` | SSH KEX/cipher/MAC algorithms — flags weak/deprecated crypto |
| `smb-os-discovery` | OS, computer/domain/NetBIOS name, FQDN (safe info only) |
| `smb-security-mode` / `smb2-security-mode` | SMB signing posture |
| `dns-nsid` | DNS server id/version (bind.version) |
| `dns-recursion` | Open-resolver indicator |
| `ntp-info` | NTP server details (safe variant) |
| `snmp-info` | SNMP sysDescr/sysName when a community is readable |
| `rdp-ntlm-info` | RDP target host/domain/OS via NTLM |
| `ftp-anon` | Anonymous-FTP allowed (read-only check) |
| `smtp-commands` | SMTP EHLO capabilities / relay hints |

> Keep `--script-args` conservative; do not enable brute/guess args. Timing
> `-T3`/`-T4`. This whole set is read-only metadata collection.

### From nuclei — template categories and tags

Run nuclei with **passive/safe signature categories only**:

**Include (template categories / `-tags`):**
- `exposures` — exposed config files, `.git`, env files, backups, dashboards, API
  docs, dumps.
- `misconfiguration` — open directory listings, debug endpoints, CORS, default
  pages, verbose errors.
- `default-logins` *(detection of default-credential pages/panels; not brute)* —
  exposed admin panels / known default-cred products.
- `cve` — version/response-based CVE detection (pin to non-intrusive templates).
- `tech` / `tech-detect` (`-tags tech`) — technology fingerprinting (CMS,
  frameworks, servers, devices).
- `exposed-panels` — login/admin panels surfaced to the internet.
- `ssl` / `tls` — certificate and TLS issues.
- `takeovers` — dangling-DNS subdomain-takeover fingerprints (safe to detect).

**Exclude for safety (`-exclude-tags` / `-exclude-severity`):**
- `dos` — denial-of-service templates.
- `intrusive` — anything that changes state or is heavy.
- `fuzz` / `fuzzing` — fuzzing templates.
- `brute` / `bruteforce` — credential/path brute-forcing.
- `sqli`/`rce`/`xss` templates that are **active-exploitation** rather than
  detection — exclude the intrusive ones; keep response-signature detections.

Operational flags: honor a global **rate-limit** (`-rl`) and concurrency caps
(`-c`, `-bulk-size`), set `-timeout`/`-retries` low, and keep the template store
**updated** (`nuclei -update-templates`) on a schedule so new safe signatures land.

---

## 4. Scheduling model

Three cadences, each with a distinct job (Aether ships this as **two named policies** — `ondemand` for a
hand-started scan and `weekly` for the recurring one, each naming its tools step by step; see
`scanning.md` §"Scan policies" and `gap-analysis.md` §6.6):

| Scan | Typical cadence | What it does |
|---|---|---|
| **Initial / onboarding scan** | Once, at onboarding (then whenever scope changes) | Full baseline: passive discovery of the entire known + inferred surface, active discovery across the curated (and optionally top-1000) ports, full service ID + safe scripts + nuclei. Establishes the **stored baseline**. Can be the slowest run. |
| **Daily delta / change-detection scan** | **Daily** (some run every 6–12h for high-value scope) | Light, fast pass focused on *change*: re-resolve DNS, re-check known-open ports + a quick discovery sweep for *new* open ports/services, re-run passive feeds for *new* assets (new certs, new subdomains, new BGP announcements). Diffs against baseline and **alerts on what changed** (new host, newly open port, new/expired cert, new exposure). Cheap and quiet. |
| **Periodic full scan** | **Weekly to monthly** (commonly weekly for full port breadth, monthly for exhaustive) | Comprehensive re-baseline: wider/`--top-ports` or full port range, full nuclei run with refreshed templates, re-fingerprint everything. Catches drift the delta pass is tuned to skip and refreshes the baseline the delta diffs against. |

Pattern: **cheap-and-frequent** (daily delta) for timely change alerts,
**expensive-and-periodic** (weekly/monthly full) for completeness, anchored by a
one-time **initial** baseline.

---

## 5. Where Nessus / authenticated vuln scanning fits

**Separate, on-demand, per-asset — not in the always-on pipeline.**

- EASM's job is the **external, unauthenticated** view (what an attacker sees from
  the outside). Nessus-class authenticated scanning is **deep and credentialed**
  (local checks, patch levels, config audit) and belongs to the **validation /
  prioritization** stage of CTEM, triggered *after* the surface view flags
  something worth investigating.
- It is **noisy and potentially disruptive** (thousands of plugins, some
  intrusive), needs **credentials and explicit authorization windows**, and is
  typically **internal/agent or scheduled maintenance-window** work — all reasons
  to keep it out of the lightweight daily loop.
- Right model: an EASM finding (open high-value port, exposed panel, suspected
  CVE) → analyst clicks **"deep scan this asset"** → an on-demand Nessus job runs
  against that one asset → results attach back to the asset record. It *consumes*
  the pipeline's output; it is not a pipeline stage.

So: pipeline = continuous, broad, safe, unauthenticated. Nessus = discrete,
targeted, authenticated, authorized, on request.

---

## 6. Recommended pipeline design (implementable)

### Phases, tools, parallelism, storage

| # | Phase | Primary tools | Parallelism | Stored |
|---|---|---|---|---|
| 0 | **Scope & authorization** | RDAP/whois, ASN/BGP ownership, allow-list | n/a | Scope record + ownership evidence per asset |
| 1 | **Passive discovery (zero-touch)** | Cert transparency, passive DNS, Shodan/InternetDB-class, RDAP, RIPEstat BGP | Per-source concurrent; per-source API rate-limit | Assets, hostnames, IPs, ASN, cert SANs, passive-observed ports/tech |
| 2 | **Auth gate** | ownership match (RDAP org / ASN / cert SAN / allow-list) | n/a | Pass/fail + reason; only "owned/authorized" assets proceed |
| 3 | **Fast active discovery** | naabu / masscan (rate-limited) → nmap for confirmation | Many hosts in parallel, global pps cap | Live hosts, open ports (curated list; optional top-N) |
| 4 | **Service / version + safe scripts** | `nmap -sV` + safe NSE (§3); `-sY` for SCTP telco | Per-host workers, bounded pool | Service, product, version, cert, banners, TLS grade, OS hints |
| 5 | **App-layer checks** | httpx, tlsx/sslscan, nuclei (safe tags §3), optional nikto | Per-service workers, nuclei `-rl`/`-c` caps | Web metadata, TLS findings, nuclei exposures/misconfig/CVE/tech |
| 6 | **Normalize + score + baseline** | internal | n/a | Unified asset+finding records, severity, **baseline snapshot (versioned)** |
| 7 | **(On-demand) deep/authenticated** | Nessus per-asset | single asset | Deep vuln results attached to asset |

- **Parallelism rule of thumb:** parallelize *across assets* within a phase under a
  **global rate budget** (total pps / total req-per-sec), not unbounded per-tool.
  Phases are sequential per asset (you need open ports before `-sV`, services
  before nuclei) but the whole fleet flows through concurrently with worker pools.

### What's stored (baseline shape)

Per asset: identity (IP/host/ASN/owner), reachability (open ports + first/last
seen), service identity (product/version/banner/cert/TLS), findings (nuclei/web/TLS
with severity), and a **run id + timestamp**. Keep each finding's `first_seen`,
`last_seen`, and `status`.

Two columns carry provenance, because a record's meaning depends on who produced it:

- `source` on ports/web/vulns — the `+`-joined set of engines that observed that exact
  row, merged (not appended) on every write so a port swept ten times still names ten
  engines once. It classifies as **Active** (an engine that sent packets to the target:
  nmap, naabu, masscan, httpx, nuclei, Nessus …), **Passive** (third-party intelligence
  about the asset, gathered without touching it: InternetDB, crt.sh, OTX …) or **no
  engine**. Active is truth; passive is an unverified delta and is never presented as a
  measurement.
- `os_guess` + `os_source` — `nmap` when `-O` matched (it needs at least one responsive
  closed port; a default-deny host can yield no match at any cost), `banner` when a
  service banner named its own OS (`OpenSSH … Ubuntu …`, `Apache httpd 2.4.7 (Ubuntu)`).
  A banner is the vendor's claim, so the UI marks it *inferred*; `''` renders as `—`.

### How a re-scan computes delta vs. baseline

On each run, produce a fresh snapshot, then diff against the stored baseline keyed
by stable identity (asset id, then `(asset, port, proto)`, then `finding
fingerprint = hash(template-id/script + asset + port + salient match)`):

- **NEW** — key in new run, not in baseline → *new asset / newly-open port / new
  finding* → **alert**.
- **RESOLVED/GONE** — key in baseline, absent now → closed port / remediated
  finding → mark resolved, update `last_seen`. Only a scan that actually looked for
  it may declare it gone: a `fast` scan runs no vulnerability engine, so it cannot
  fix a finding an active scan raised; a UDP port closes only if this scan sent UDP
  probes (`udp_enabled` on, active phase run); a host is marked offline only by a
  full-scope scan, never by an asset-level or cancelled one.
- **CHANGED** — same key, changed value (cert renewed/expired, version bumped,
  title/header changed, severity changed) → **alert** on material changes.
- **UNCHANGED** — refresh `last_seen` only.

Daily run = delta diff + alerts. Periodic full run = recompute snapshot across
wider ports/templates and **replace/refresh the baseline** so subsequent deltas
diff against current truth.

---

## 7. Gap check against our current engine

**Current:** passive (Shodan InternetDB + RDAP whois + RIPEstat BGP) → fast
discovery (naabu/masscan/nmap, 59-port telco+common list) → active (`nmap -sV` +
safe scripts, nuclei non-intrusive, httpx/tlsx/sslscan, optional nikto, optional
Nessus) → baseline diff + alerts.

**Verdict: the architecture already matches enterprise practice** — correct
passive→discovery→active→baseline ordering, safe-only active checks, Nessus kept
optional/on-demand. Good. Gaps to close:

1. **Add an explicit scope/authorization gate (Phase 2).** You have the ownership
   signals (RDAP org, BGP/ASN, cert SANs) but should make "owned/authorized"
   an explicit, logged pass/fail *before* active probing, for the audit trail an
   enterprise/MSP needs.
2. **Add an SCTP tier (`nmap -sY`) to the telco profile.** A 59-port TCP/UDP list
   **misses SIGTRAN/SS7-over-IP, Diameter-over-SCTP, and PFCP associations**
   unless you SCTP-INIT scan. This is the single biggest telco coverage gap.
3. **Verify telco port coverage** against §2 — ensure GTP-C/U (2123/2152u), SIP
   (5060/5061), Diameter (3868), PFCP (8805u), SMPP (2775), RADIUS (1812/1813u),
   TR-069 (7547), NETCONF (830), BGP (179), SNMP (161/162u) are all present.
   Consider offering an optional `--top-ports 1000` escalation beyond the curated
   59 for the periodic full scan.
4. **Split scheduling into three explicit cadences.** You have baseline diff; make
   the **initial / daily-delta / weekly-or-monthly-full** distinction a
   first-class scheduler concept (delta = fast, known-ports + new-asset sweep;
   full = wide ports + refreshed nuclei templates + re-baseline). *(Shipped, as two
   operator-named policies rather than three derived tiers: `ondemand` is the light
   pass and `weekly` the re-baseline, each listing its tools.)*
5. **Pin nuclei tag policy + auto-update templates.** Make include/exclude explicit
   (`-tags exposures,misconfiguration,default-logins,cve,tech,exposed-panels,ssl,takeovers`;
   `-exclude-tags dos,intrusive,fuzz,brute`) and schedule `-update-templates` so
   full scans use fresh safe signatures. Enforce global `-rl`/`-c` rate caps.
6. **Make Nessus strictly on-demand per-asset** (if not already) — triggered from a
   finding, authenticated + authorization-window gated, results attached to the
   asset. Keep it out of the daily loop.
7. **Global rate budget across the fleet.** Ensure discovery (masscan/naabu pps)
   and nuclei (req/s) honor a *shared* ceiling so concurrent scans across many
   assets stay polite and non-DoS-like. Use a stable, attributable source IP.
8. **Baseline enrichment:** store `first_seen`/`last_seen`/`status` per finding and
   per `(asset,port)` so delta can emit NEW / CHANGED / RESOLVED, not just present/
   absent.

Reorder: insert the **auth gate between passive and discovery**; everything else
stays in its current order.

---

## External-facing scan tool chain (2026 research) — IMPLEMENTED

Canonical outside-in order for an external attack surface, confirmed against
ProjectDiscovery's own methodology and community recon pipelines:

1. **asnmap** — org/ASN → CIDR seeds (scope expansion).
2. **Passive intel** — InternetDB/Shodan, RDAP/whois, RIPEstat, crt.sh (Certificate
   Transparency). No packets to the target.
3. **subfinder** (+ amass passive, crt.sh) — sub-domain enumeration for domain seeds.
4. **dnsx** — resolve A/AAAA/CNAME/MX/NS/TXT; drop dead names; flag CNAMEs.
5. **Subdomain-takeover check** — on the resolved CNAMEs (see below). NEW phase.
6. **naabu + masscan** (nmap -Pn fallback) — fast port discovery (telco + common ports).
7. **tlsx** — certificate SANs → feed new hostnames back to dnsx/httpx.
8. **nmap -sV + safe NSE** — service/version detection on discovered ports.
9. **httpx** — web fingerprint: status, title, server, tech, CDN, security headers.
10. **katana** — crawl live web for endpoints (optional).
11. **nuclei** — templates, `-exclude-tags dos,fuzz,intrusive` (takeover templates included).
12. **Nessus** — authenticated / deep vuln scan on-demand per asset (Tenable REST API:
    editor.template_list → policies.create → scans.create(text_targets) → scans.launch).
13. **Baseline diff + change-driven alerts** — new port / new vuln / new sub-domain /
    cert-expiry / takeover.

### Subdomain-takeover detection (implemented in `easm/takeover.py`)

Follows the community reference **can-i-take-over-xyz**. A sub-domain is a takeover
candidate when its CNAME points at a third-party service (matched by CNAME suffix) AND
the resource is unclaimed, proven by either:
 - the CNAME target no longer resolving (NXDOMAIN) — for NXDOMAIN-signal providers
   (Elastic Beanstalk, Azure *.azurewebsites.net/*.cloudapp.*, Discourse, …), or
 - the provider's "unclaimed" HTTP fingerprint appearing in the page body
   (S3 "The specified bucket does not exist", GitHub Pages "There isn't a GitHub Pages
   site here.", Heroku "No such app", Shopify, Fastly, …).

Grading: vulnerable→high, edge-case→medium, unproven-but-points-at-provider→low.
Confirmed candidates raise a change + alert into the unified Events feed. Runs on
already-collected DNS data — no raw sockets, no root.

---

## IMPLEMENTED scan model (concurrency + cadence + full tool chain)

Pipeline order, one scan:
1. **Seed expansion** — an ASN (AS9498) / IP / org seed expands to announced CIDRs. Keyless via **RIPEstat
   announced-prefixes**; asnmap `-org` used only when a free PDCP key is set (`pdcp_key`). Capped at 256 CIDRs/seed.
2. **Passive** (parallel) — InternetDB, crt.sh, RDAP/whois, RIPEstat; keyed: AlienVault OTX, VirusTotal,
   AbuseIPDB, LeakIX, URLhaus. CVEs are scored by **CISA KEV** + **FIRST EPSS**, then a **budgeted** NIST NVD
   CVSS lookup (`nvd_max_lookups`, KEV/EPSS-first, answers cached 24 h so the next scan finishes the remainder).
3. **Sub-domain OSINT** (parallel, keyless) — subfinder + amass + crt.sh **plus** hackertarget, Wayback CDX,
   Cert Spotter, Anubis(jldc), RapidDNS, AlienVault OTX, urlscan; optional free keys: SecurityTrails, Chaos, OTX,
   urlscan. **gau** (`--providers otx,urlscan`, 60 s cap) adds hostnames from the URL archives.
   Plus **theHarvester** (opt-in). → dnsx resolution → takeover check.
4. **Stateless mass discovery** — masscan/naabu across the whole range at once (rate-based, NOT thread-per-IP).
   A seed larger than `discovery_shard_ips` is split into CIDR shards by **mapcidr** (`-sbh`, `-silent`, `-duc`)
   and the shards are swept in parallel lanes with the offered rate divided across them.
5. **Deep scan (bounded concurrency)** — a worker pool of size `deep_workers` (default 10) runs, over the
   discovered open hosts: **katana** crawl → **nuclei** (concurrent; crawled URLs fed in). nmap `-sV`+NSE stays
   one batched invocation per target (nmap parallelises hosts internally). DB writes happen only on the main
   thread (workers return results); cancellation kills subprocesses at once.
6. **Web/TLS enrich** — httpx, tlsx, sslscan, testssl, nikto; + **wafw00f / whatweb / cdncheck** when installed.
7. **Deep vuln scan cadence** — Nessus or **OpenVAS** (free, GMP) runs automatically on a target's **first scan**
   and then **every 14 days** (`first_scan_deep`, `deep_scan_biweekly`, `deep_scan_engine`). On-demand per asset too.
8. **Baseline diff + change-driven alerts** (new port / vuln / sub-domain / cert-expiry / takeover).

Why this is fast: discovery is rate-based stateless (a /24 ≈ a single IP for a port set); the slow deep work is
bounded-concurrent over only the open host:port pairs, not serial over every address.

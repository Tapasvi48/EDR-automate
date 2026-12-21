# External ASM — attack-surface monitor

> Production deployment (console + remote scanners from Docker images): [docs/deployment.md](docs/deployment.md).
> Behind Zscaler, or want the console on plain `https://your-domain` (443): [docs/zscaler-and-https.md](docs/zscaler-and-https.md).
> Only want this folder? See "Get only the code you need" in the [repository README](../README.md).

A **standalone website** (its own backend, SQLite database and port — default **8770**) that scans the external IP space you
add, keeps a baseline of it, and raises alerts when the surface drifts: a **new open port**, a **new vulnerability**, or a
**certificate nearing expiry**. It is deliberately separate from the main EDR console but can read that console's database
read-only to label each discovered IP with its LOB / MSP / EDR state.

## What it does

- **Scope you control.** Add a CIDR (`203.0.113.0/24`), a range (`198.51.100.10-20`), a single IP, a host or an ASN.
  Nothing is touched until you add it — the scanner only ever sends packets to the address space in your seed list.
  Each target has an owner, a scan profile and an optional per-target schedule.
- **Discovery / VA + automated assessment only.** Open ports, service + version, **web tech fingerprinting** (server,
  framework, CMS, libraries — whatweb/httpx style), **security-header checks** (HSTS, CSP, X-Frame-Options), **TLS grading**
  (protocols, ciphers, cert), exposed-file/misconfig checks, and **CVE lookups tagged with KEV (known-exploited) and EPSS
  (exploit probability)**. No exploitation, no password attempts, no denial-of-service, no internal pivoting. Intrusive nmap
  script categories (exploit, dos, brute) are never enabled; nuclei runs with `-exclude-tags dos,fuzz,intrusive`.
- **Findings & report.** Every finding is categorised (Outdated software, Weak cryptography, Security headers, Information
  disclosure, Misconfiguration, Exposed service/interface), ranked by severity, KEV and EPSS, with a remediation line. The
  Findings view is a ready assessment report: KEV-first fix list, per-category breakdown, exposed services and prioritised
  remediation. A per-host drill-down shows its ports, web stack and findings.
- **Baseline + drift.** The first scan captures the baseline. Every later scan is diffed against it and writes a **change**
  feed (new / closed port, service-version change, new host, new vuln, cert expiry) and raises **alerts** for the ones that
  matter. Re-baseline any time from the dashboard once you've reviewed the current state.
- **Continuous scanning.** Give a target a schedule (e.g. every 60 min) and turn on background auto-scan in Settings.
- **Alerts out.** Each raised alert fans out to every channel you enable: a Slack-compatible / generic **webhook**, a
  **Microsoft Teams** incoming webhook (rendered as a colour-coded card), and **Splunk** via the HTTP Event Collector
  (`Authorization: Splunk <token>`, one event per alert). Each has a Test button on the Settings page.
- **Screenshots & certificates.** Each web service is fingerprinted (httpx), screenshotted (httpx + local Chrome) and its
  TLS certificate graded A–F (tlsx + sslscan). The host drawer shows the page image, the full certificate and every finding;
  click any finding for a detail drawer (CVSS, EPSS, KEV, evidence, linked CVEs/NVD, remediation, triage).
- **Lakhs of IPs.** Large ranges (up to `max_scope`, default 16,777,216 = a /8) are never expanded in memory: discovery
  runs with masscan / naabu straight on the CIDR, a seed bigger than `discovery_shard_ips` is split into CIDR shards by
  mapcidr and swept in parallel lanes, per-IP passive is skipped above `passive_max_ips`, screenshots are capped per
  scan, and every nmap carries `--host-timeout` so a filtered host can't stall the run. SQLite runs in WAL with a large
  page cache.
- **Export.** Download findings, hosts, ports or web services as CSV or JSON (Settings → Export, or `/api/easm/export/<kind>`).
- **Passive intelligence.** whois/RDAP + BGP routing + Shodan InternetDB for any IP or host, contactless (Targets → Passive
  lookup, and the Intelligence block in each host drawer).
- **Asset context.** Point `console_db` at the main console's SQLite file (read-only) and each IP shows its LOB, MSP and EDR
  status next to the finding.
- **Responsive.** Full desktop layout, an icon rail on narrow screens, and an off-canvas drawer on phones.

## Scanning engine

Uses whatever is installed, automatically:

| Tool | Used for |
|------|----------|
| **nmap** | port scan, `-sV` service/version, safe default scripts (`-sC`), `ssl-cert`, `-sU` UDP, `-O` OS |
| **nuclei** | non-intrusive templates against discovered services (needs `nuclei -update-templates`; the pipeline says out loud when templates are absent) |
| httpx / naabu / masscan | faster web + port probing when present |

The simulator that produces fake discovery results runs **only** when `EASM_DEMO` is set explicitly (for exploring
the UI on sample data). In a normal deployment a missing engine is reported as skipped — the scan log and the
connector tests say so, and no findings are invented to fill the gap.

## Run

```bash
./easm/run.sh            # real scanning (needs nmap on PATH); http://127.0.0.1:8770
./easm/run.sh --demo     # simulated results + asset context from data/demo.db
```

Environment: `EASM_PORT` (default 8770), `EASM_DB_PATH` (default `easm/data/easm.db`), `EASM_DEMO=1` forces the simulator,
`EASM_CONSOLE_DB` sets the read-only console database for asset context.

## Interface

The console follows the layout of the Open-ASM web console (github.com/oasm-platform/open-asm): a grouped sidebar with a scope card,
a ⌘K command palette (pages, hosts, findings), KPI cards with sparklines and scan-to-scan deltas, a health ring, vulnerability
counters, TLS certificate statistics, and a vulnerabilities page with severity counters above a filter bar (status, engine,
category, known-exploited). Typography, colour and state rules follow the `redesign-skill` audit from Leonxlnx/taste-skill:
Geist + Geist Mono with tabular numerals, one cool-tinted neutral family and a single desaturated accent, sentence-case labels,
Phosphor icons only, skeleton loaders, empty states with a next action, press feedback, visible focus rings and reduced-motion support.
The sidebar collapses to an icon rail (state is remembered).

## Engines

Detected automatically (Homebrew and Go install dirs are searched first, so a same-named Python script on PATH is never mistaken for
the real tool). One card per engine — with a live **Test** button — on the **Connectors** page.

| Engine | Used for | Runs in |
|---|---|---|
| nmap | ports, service versions, safe scripts (`-sC`), `-sU` UDP, `-O` OS fingerprint | active phase |
| naabu, masscan | fast port discovery over large ranges | fast phase |
| mapcidr | splits a range seed larger than `discovery_shard_ips` into CIDR shards swept in parallel lanes | fast phase |
| nuclei | non-intrusive templates (web **and** bare `ip:port` services) | active phase |
| httpx | web probe: status, title, server, technologies, CDN, security headers + Chromium screenshots | after the active phase |
| tlsx, sslscan, testssl.sh | certificate expiry and self-signed, TLS versions, weak ciphers, Heartbleed → TLS grade A–F | after the active phase |
| nikto | web-server misconfiguration (DoS, injection and command-execution classes excluded) | thorough profile only |
| whatweb, wafw00f, cdncheck | tech stack, WAF, CDN/origin truth | after the active phase |
| katana | crawler; its URLs extend the nuclei target list and the page screenshots | active phase |
| subfinder, OWASP Amass, dnsx | passive sub-domain discovery (subfinder + `amass enum -passive`) and resolution for domain targets (intelligence only, never scanned automatically) | passive phase |
| gau, RapidDNS, HackerTarget, Wayback CDX, CertSpotter, Anubis, crt.sh | keyless sub-domain / archived-URL breadth for domain targets | passive phase |

**Passive intelligence (whois / routing).** Every IP or host has a passive profile — reachable from the Targets → **Passive lookup**
box and from the Intelligence section of each host drawer. It sends **no packets to the target**: RDAP (the owning RIR) gives the
net range, organisation, country, abuse contact and dates; RIPEstat gives the announced BGP prefix and its origin AS; Shodan
InternetDB adds any ports/CVEs already recorded. Because it is contactless it works on any address, whether or not you scan it.

Installed and wired but **not** called as direct HTTP sources: **SonarSearch**, **Riddler**, **ThreatCrowd** and
**DNSDumpster** — measured from the scan container they are dead, DNS-blocked or CSRF-stripped, and subfinder v2.16
already ships ThreatCrowd, RapidDNS, Sitedossier and DNSDumpster among its own 52 sources. See
[docs/scan-tool-audit.md](docs/scan-tool-audit.md) for the measurement behind each engine decision.

**Not installed on purpose.** *Nessus* is commercial and needs your own Tenable licence and server URL (Settings → Nessus).
*OpenVAS/Greenbone* is a separate server (see `docs/scanning.md`). *Sn1per* targets Linux, its installer needs root, and its
licence forbids building a product on its code.

**ASN lookup.** Targets → "Find ranges by ASN" lists the prefixes an AS announces (RIPEstat, no key). It only proposes ranges.

## Scan profiles

- **fast** — top 100 ports, no scripts.
- **standard** — top 1000 ports + service versions + safe default scripts (default).
- **thorough** — all 65535 ports + TLS/HTTP detail.

## Safety

Only add address space you own or are explicitly permitted to test — the scanner sends packets to nothing outside your
seed list. The tool performs external discovery and vulnerability assessment only: no exploitation, no credential
guessing, no denial-of-service, no internal pivoting (nmap exploit/dos/brute script categories are never enabled;
nuclei runs `-exclude-tags dos,fuzz,intrusive`; nikto runs `-Tuning 123bde`). Before a first run, tell your SOC the
scanner's source IP so the traffic is expected.

## Documentation

- [`docs/deployment.md`](docs/deployment.md) — **start here for production**: run the console and scanners from the
  registry images (`aether-console`, `aether-scanner`), first scan, health checks, troubleshooting.
- [`docs/remote-scanners.md`](docs/remote-scanners.md) — deploying remote scanner workers: env file, TLS, token rotation, failure handling.
- [`docs/scan-pipeline.md`](docs/scan-pipeline.md) — every tool's exact command and real output, and how results are verified, merged and compared.
- [`docs/scanning.md`](docs/scanning.md) — the pipeline stage by stage, every source toggle, the tuning settings (set through the settings API),
  OpenVAS/Nessus setup, troubleshooting.
- [`docs/scan-tool-audit.md`](docs/scan-tool-audit.md) — measured from live instrumented scans: the exact command each tool
  runs, what it returned, how long it took, what each could do better and what the scan misses.
- [`docs/scan-methodology.md`](docs/scan-methodology.md) — why each phase exists and how the coverage model is built.
- [`docs/scanning-delta.md`](docs/scanning-delta.md) — policy modes, evidence classes, scan artifacts, 1M-address
  scaling limits and the optional DMZ/sandboxed scanner.

## API (served under `/api/easm/`)

`overview`, `targets` (GET/POST/PUT/DELETE), `scan` + `scan/status`, `baseline/accept`, `ports`, `vulns` (+ PUT status),
`hosts` + `host/{ip}` + `hosts/{ip}/watch`, `changes`, `alerts` (+ PUT status, `ack-all`), `scan/artifacts`,
`settings` (GET/PUT).

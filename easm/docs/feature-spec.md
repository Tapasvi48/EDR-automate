# Aether EASM — feature spec (CTEM-style attack surface)

Our own design and implementation. We adopt the **information architecture and feature set** common to modern
continuous-threat-exposure-management (CTEM) / external-ASM tools — these categories are industry-standard, not
proprietary. We do **not** copy any vendor's visual design, trade dress, logo or branding.

## Attack Surface inventory (tabbed)
A single Attack Surface page with sub-tabs, each a filterable/exportable inventory:

| Tab | Source we have | Status |
|-----|----------------|--------|
| Domains | host-type targets; cert expiry (web/ports TLS); subdomain counts | build from targets |
| Sub Domains | `subdomains` table (subfinder + amass + dnsx) | have |
| Active IPs | `hosts` (with ASN / owner / country) | have |
| Net Blocks | hosts grouped into /24 with ASN + owner | new (derived) |
| Open Ports | `ports` (service, version, risk, TLS) | have |
| Applications | `web` (httpx tech, headers, TLS grade, screenshot) | have |
| DNS Records | dnsx A/AAAA/CNAME/MX/TXT/NS per domain | needs collector |
| Leaked Credentials | breach-data source (HaveIBeenPwned / DeHashed key) | needs key |
| APIs | endpoints that look like APIs (swagger/graphql/`/api`) | partial (from web) |

## Risk Center
Findings table (we already have `vulns`): risk name, asset, location (ip:port/url), severity, insights, state
(open / in-progress / fixed), created/updated. Filters: severity, free-text, **engine** (one choice per scanner,
served by `GET /api/easm/vulns` → `sources`), category, triage state including **All states** (so closed findings
stay reachable), and KEV-only — applied as selects, with the active filter set shown as removable chips and a
**Clear all**. Per row, one **Active / Passive / No engine** verdict plus the engines behind it on click; the raw
`source` string is never printed. The per-row state dropdown is triage, not a filter. Plus per-finding
**Evidence**: request/response, screenshots, terminal/tool output, remediation, linked CVEs + POC/NVD. (Evidence
capture is a later phase; today we store httpx/tlsx/nmap/nuclei/nikto output as structured `info`.)

## Engine coverage (from the open-source references we fold in)
Sn1per (GPL) documents a phased recon→scan→exploit workflow we already mirror with our own engines:
- Recon / discovery: subdomain enum (subfinder, amass), live-host + port discovery (naabu, masscan, nmap), tech
  fingerprinting (httpx), CIDR sweeps — **have**.
- Scan modes: normal / stealth / fast — we have fast / standard / thorough profiles + passive/fast/full modes.
- OSINT integrations: Shodan, Censys (passive sources) — **have** (keyless InternetDB + optional keys).
- Vuln scanning: nuclei, nikto, optional Nessus — **have**; OpenVAS/GVM — possible add.
- Workspaces, scheduled scans, continuous rescans with diff vs previous — **have** (baseline + drift + scheduler).
- Reporting/export: CSV/JSON — **have**; PDF — possible add.
- Notifications: Slack / Teams / Splunk — **have**.

## Not cloned
Vendor-specific visual design, color system, iconography, logo and product branding. Aether keeps its own design
system (Geist type, single cool accent, off-black surfaces, Phosphor icons).

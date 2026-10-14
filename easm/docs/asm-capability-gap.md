# ASM / CAASM Capability + Information-Architecture Gap Analysis

Scope: **functional** capability and information-architecture analysis for a continuous
attack-surface / CAASM product. Derived from public category knowledge (Gartner CAASM /
EASM definitions) and public product documentation patterns (Rapid7 Surface Command,
Exposure Command, InsightVM external surface; general EASM vendors). This documents *what
views exist, what each lists, typical columns, typical filters/facets, and cross-cutting
UX patterns* only. It does **not** describe or reproduce any vendor's proprietary visual
design, layout, color, logos, or branding.

Current app routes referenced throughout: `overview, dashboards, assets, identities,
qservices, certificates, domains, qips, vector, workspace, savedqueries, referencelists,
workflows, connectors, importfeeds, attacksurface (tabbed), dashboard (scan console),
targets, vulns, events, alerts, settings, ai, surface, anomaly`.
Collectors: nmap/naabu/masscan/nuclei/httpx/tlsx/sslscan/nikto/subfinder/amass/dnsx/RDAP/
RIPEstat/Shodan InternetDB/optional Nessus. Notify: webhook/Teams/Splunk. Export: CSV/JSON.

---

## 1. Ideal Top-Level Navigation Sections

A mature CAASM/EASM product organizes around a small number of durable sections. Deep
asset types live as filtered views of one inventory, not as separate top-level routes.

### A. Home / Overview
- **Overview** — single landing page: exposure posture score, trend sparklines,
  top risks, newly discovered assets, scan freshness, coverage/connector health.
- **Dashboards** — library of saved/custom dashboards (built from saved queries +
  widgets). Overview is the default pinned dashboard.

### B. Inventory (unified asset graph)
One inventory with faceted views. Facets switch the *entity lens*, not the page:
- **Assets** (all / hosts) — the canonical device/host inventory.
- **IP addresses** (current `qips`) — a facet/lens of inventory.
- **Domains & Subdomains** — a facet.
- **Services / Open Ports** (current `qservices`) — a facet.
- **Web Applications / Sites** (httpx/nikto-derived) — a facet.
- **Certificates** (current `certificates`) — a facet.
- **Cloud Resources** — a facet (gap, see §4).
- **Identities / Accounts** (current `identities`) — people/service accounts facet.
- **Software / Technologies (SBOM-lite)** — tech stack inventory (gap).

### C. Exposures / Risk
- **Findings / Vulnerabilities** (current `vulns`) — all exposures with severity, KEV,
  CVSS, EPSS. Should also absorb misconfigurations, weak TLS, expiring certs, exposed
  services, leaked credentials as *finding types*.
- **Risk Center / Remediation** — prioritized, owner-assigned, SLA-tracked remediation
  queue (gap — `ai` scoring exists but no remediation workflow surface).
- **Attack Paths / Vectors** (current `vector`) — toxic combinations, chains, exploitable
  paths between exposures and crown-jewel assets.

### D. Discovery / Scanning
- **Scan Console** (current `dashboard`) — live/concurrent scan runs, status, queue.
- **Scopes / Targets** (current `targets`) — seeds, in-scope / out-of-scope definitions,
  schedules.
- **Discovery Review** — newly discovered / unconfirmed assets awaiting confirm/reject
  (gap — triage queue for attribution).

### E. Investigate / Query
- **Query Builder / Workspace** (current `workspace`) — ad-hoc query across the graph.
- **Saved Queries** (current `savedqueries`).
- **Reference Lists** (current `referencelists`).

### F. Automation
- **Workflows / Playbooks** (current `workflows`).
- **Alerts** (current `alerts`) — rule-based, triggered notifications.
- **Events / Activity Log** (current `events`) — audit + change feed.
- **Anomaly Detection** (current `anomaly`) — ML-surfaced deltas.

### G. Integrations
- **Connectors** (current `connectors`) — tool/cloud/SIEM integrations + health.
- **Import Feeds** (current `importfeeds`) — bulk data import.

### H. Admin
- **Settings** (current `settings`) — org, users/RBAC, notifications, API keys, scan
  policy, data retention, tags/ownership taxonomy.
- **AI / ML Scoring config** (current `ai`) — should be a settings sub-section + feed
  the Risk Center, not a standalone nav item.

---

## 2. Per-View: Entity + Typical Columns + Typical Filters

### Overview (dashboard entity = KPI/widget)
- Columns/widgets: exposure score, asset count by type, new/changed assets (7/30d),
  open critical findings, KEV count, expiring certs, scan coverage %, connector health.
- Filters: time range, business unit / tag, environment, scope.

### Assets (entity = asset/host)
- Columns: asset name/hostname, primary IP, asset type, OS, environment (prod/stage/dev),
  owner/team, tags, first seen, last seen, source/collector, exposure/risk score,
  open findings count, criticality, cloud provider/account, status (active/stale).
- Filters/facets: type, OS, environment, owner, tag, source, risk score range,
  first/last seen date, has-open-criticals, internet-facing (yes/no), cloud provider,
  confirmed/unconfirmed.

### IP addresses (entity = IP) — current `qips`
- Columns: IP, version (v4/v6), netblock/CIDR, ASN, org (RDAP/RIPEstat), geo/country,
  reverse DNS (PTR), associated hostnames, open ports count, first/last seen, public/private,
  NAT/VIP flag, cloud provider, risk score.
- Filters: version, ASN, netblock, country, public/private, has-open-ports, cloud provider,
  date seen.

### Domains & Subdomains — current `domains`
- Columns: domain/FQDN, registrar, registrant org (RDAP), creation/expiry date, name
  servers, resolves-to IP(s), subdomain count, DNS record types, status (active/parked/
  dangling), discovery source (subfinder/amass/dnsx), first/last seen, cert status.
- Filters: registrar, expiry window, resolves (yes/no), dangling/takeover-risk, source,
  apex vs subdomain, has-mx, has-spf/dmarc.

### Services / Open Ports — current `qservices`
- Columns: host/IP, port, protocol (tcp/udp), service name, product + version (banner),
  state (open/filtered), transport (nmap/naabu/masscan source), TLS (yes/no), HTTP title,
  first/last seen, risk (default-cred/exposed-admin), CVE count on product.
- Filters: port, protocol, service, product, version, state, TLS, internet-facing,
  has-vulns, source.

### Web Applications / Sites (httpx/nikto)
- Columns: URL, host, status code, title, server header, technologies, WAF detected,
  TLS grade, redirect chain, response size, screenshot (if captured), auth required,
  first/last seen.
- Filters: status code, technology, server, has-login, WAF, TLS grade, exposed-admin-panel.

### Certificates — current `certificates`
- Columns: common name (CN), SANs, issuer, serial, not-before, not-after (expiry),
  key algo + size, signature algo, self-signed flag, chain-valid, associated hosts/ports,
  TLS versions supported, weak-cipher flag, days-to-expiry.
- Filters: expiry window (expired / <30d / <90d), issuer, self-signed, weak-key, wildcard,
  deprecated protocol (TLS1.0/1.1), revoked.

### Findings / Vulnerabilities — current `vulns`
- Columns: finding title, CVE id(s), affected asset/service, severity, CVSS (v3/v4),
  EPSS score, KEV (yes/no), exploit maturity, first detected, age, status (open/accepted/
  fixed/false-positive), owner, SLA due, remediation, source (nuclei/nessus), tags.
- Filters: severity, CVSS range, EPSS range, KEV, exploit available, status, age/SLA,
  asset tag/owner, source, CVE, has-patch, internet-facing.

### Attack Paths / Vectors — current `vector`
- Columns: path name, entry point (exposure), target (crown-jewel asset), hop count,
  techniques (MITRE ATT&CK), feasibility, blast radius/impact, exploitability, status.
- Filters: target criticality, technique, feasibility, length, involves-KEV.

### Identities — current `identities`
- Columns: identity/account name, type (user/service/machine), source IdP, email/domain,
  privilege level, MFA status, last active, exposed credentials (leaked-creds match),
  associated assets, status (active/disabled/orphaned).
- Filters: type, source, privileged (yes/no), MFA, leaked-cred match, stale, orphaned.

### Scan Console — current `dashboard`
- Columns: scan id/name, scope/target, collectors run, status (queued/running/done/failed),
  progress %, start/end time, duration, assets found, findings found, errors.
- Filters: status, collector, scope, date, triggered-by (manual/scheduled).

### Scopes / Targets — current `targets`
- Columns: scope name, seed type (domain/CIDR/ASN), seeds, in/out-of-scope, schedule,
  collectors enabled, last run, next run, owner, asset count.
- Filters: seed type, schedule, enabled, owner.

### Events / Activity — current `events`
- Columns: timestamp, event type (discovery/change/scan/user-action), actor, entity,
  before→after, source, severity.
- Filters: event type, actor, entity type, date range, severity.

### Alerts — current `alerts`
- Columns: alert name, trigger rule, severity, matched entity, status (new/ack/resolved),
  channel (webhook/Teams/Splunk), created, acknowledged-by.
- Filters: severity, status, rule, channel, date.

### Anomaly — current `anomaly`
- Columns: anomaly type (new port, new subdomain, cert change, geo shift, volume spike),
  entity, baseline vs observed, confidence, detected, status.
- Filters: anomaly type, confidence, entity type, status, date.

### Connectors / Import Feeds
- Connectors columns: name, type (EDR/cloud/SIEM/scanner), status, last sync, records
  ingested, errors, schedule. Filters: type, status, health.
- Import Feeds columns: feed name, format (CSV/JSON), size, last import, rows, mapping,
  errors. Filters: format, status, date.

---

## 3. Cross-Cutting UX Patterns (expected across every inventory/list view)

1. **Faceted filtering** — left-rail facets with live counts per value; multi-select;
   AND/OR logic; facets reflect the current result set.
2. **Saved views / saved queries** — any filter+column state saveable, nameable,
   shareable, pinnable; power a dashboard widget. (Have `savedqueries` — ensure it binds
   to every list view, not just `workspace`.)
3. **Query bar** — free-text + structured query language (field:value) consistent across
   all views; the Workspace query should be launchable from any list.
4. **Column chooser** — per-view show/hide/reorder columns; persisted per user; density
   toggle; resizable; sortable multi-column.
5. **Bulk actions** — multi-select rows → tag, assign owner, change status, add to
   reference list, suppress/accept-risk, export, re-scan, create ticket.
6. **Export** — current result set (respecting filters + columns) to CSV/JSON; also
   scheduled export / API. (Have CSV/JSON.)
7. **Asset / entity detail drawer or page** — consistent sections: summary header
   (name, type, risk, owner, tags), attributes, relationships graph (connected IPs/
   domains/certs/services), open findings, timeline/history, raw collector evidence,
   related events, actions.
8. **Tagging & ownership** — free + governed tags, business-unit/team ownership, bulk
   assign, tag-based RBAC and filtering; ownership drives SLA + routing.
9. **Risk scoring** — per-asset and per-finding score with transparent contributing
   factors (severity × exposure × asset criticality × exploitability/EPSS/KEV); sortable,
   filterable, explainable. (Have `ai` scoring — surface the factors.)
10. **First-seen / last-seen + change tracking** — every entity carries discovery
    lineage; "new since" and "changed since" filters; diff view.
11. **Drill-down linking** — clickable cross-entity navigation (IP → its services →
    their findings → affected software) without losing filter context (breadcrumbs).
12. **Empty/loading/error states + scan freshness badges** — show data age and coverage
    gaps so users trust the inventory.
13. **Scheduling & concurrency** — scans, exports, reports all schedulable; concurrent
    scan visibility. (Partially present in scan console.)
14. **RBAC + multi-tenant / business-unit scoping** — views respect user scope; MSP
    tenant switching (repo history shows MSP work).

---

## 4. Ranked Gap List (missing or commonly-expected capabilities)

Ranked by impact for a CAASM/EASM buyer.

1. **Remediation / Risk Center workflow** — no owner-assigned, SLA-tracked remediation
   queue with status lifecycle (open→in-progress→accepted-risk→fixed→verified). Scoring
   (`ai`) exists but there is no *action* surface. Highest-value gap.
2. **Ticketing / ITSM integration** (Jira, ServiceNow) — push findings/assets to tickets,
   bidirectional status sync. Expected alongside Teams/webhook/Splunk notify.
3. **Reporting & scheduled reports** — executive/compliance PDF reports, scheduled
   delivery, trend-over-time reports, per-business-unit scorecards. Only CSV/JSON export
   today.
4. **Cloud asset inventory & attribution** — no cloud-resource facet (AWS/Az/GCP accounts,
   S3/storage, serverless, cloud-hosted IP attribution). Collectors are network-centric;
   CAASM is expected to unify cloud + on-prem + external.
5. **Discovery / attribution triage queue** — newly discovered assets need a
   confirm/reject/attribute workflow (is this ours?) with confidence; otherwise the
   inventory drifts. No dedicated review surface.
6. **Technology / software inventory (SBOM-lite)** — aggregate detected products/versions
   across assets as a first-class view (pivot: "everywhere nginx 1.18 runs"); feeds CVE
   matching. httpx/banner data exists but is not aggregated into a software view.
7. **Asset relationship / topology graph** — visual graph of IP↔domain↔cert↔service↔
   host↔identity relationships on the detail page; core CAASM differentiator. `vector`
   is attack-path only, not general topology.
8. **Subdomain-takeover / dangling-DNS detection** — explicit dangling-CNAME /
   takeover-risk finding type and filter (data from subfinder/amass/dnsx + cloud is
   there; the analytic/finding is the gap).
9. **Coverage & data-quality dashboard** — which assets have stale/no scans, collector
   coverage gaps, duplicate/merge confidence, attribution confidence. Trust metric.
10. **Trend / historical posture analytics** — exposure score over time, MTTR, net-new
    vs remediated, SLA compliance trends. Current views are point-in-time; `events`/
    `anomaly` capture deltas but no posture trendline.

Honorable mentions (11+): finding **suppression / accept-risk with expiry + justification**;
**compliance framework mapping** (PCI/CIS/NIST exposure checks); **crown-jewel / asset
criticality tiering** to weight risk; **API-based external access** for all data (parity
with export); **deduplication/merge** of assets seen by multiple collectors; **notification
routing rules** by tag/owner/severity; **screenshots** for web apps.

---

## 5. Duplicate / Overlapping Routes — Consolidation Recommendation

The current list has **three overlapping "surface" concepts** plus **four standalone
asset-type routes** that are really facets of one inventory.

### Identified overlaps

| Overlap | Current routes | Problem |
|---|---|---|
| Attack-surface vs surface | `attacksurface` (tabbed: domains/subdomains/active-IPs/netblocks/open-ports/apps/DNS/leaked-creds/APIs), `surface` | Two routes named "surface"; `attacksurface` already tabs the asset types. `surface` is redundant/ambiguous. |
| Asset-type routes vs attacksurface tabs | `domains`, `qips`, `qservices`, `certificates` as top-level AND as `attacksurface` tabs | Same entities reachable two ways with likely different columns/filters — inconsistent UX, double maintenance. |
| Scan console naming | `dashboard` (scan console) vs `dashboards` (dashboard library) | Near-identical names, different meaning — guaranteed confusion. |
| Overview vs dashboards | `overview`, `dashboards` | Fine conceptually, but Overview should be the default pinned dashboard, not a separate codebase. |
| AI scoring placement | `ai` top-level | Scoring config belongs under Settings + feeds Risk Center; not a peer nav item. |

### Recommended consolidation

- **Merge `surface` into `attacksurface`** — one external-surface section. If `surface`
  was a summary, make it the overview tab of `attacksurface`.
- **Collapse `domains`, `qips`, `qservices`, `certificates` into a single unified
  `inventory`** with facet/lens tabs (Assets · IPs · Domains · Services/Ports · Certs ·
  Web Apps · Identities). Keep deep-link URLs (`/inventory?lens=ips`) so existing links
  survive. `attacksurface` tabs become the **internet-facing filter** applied to the same
  inventory, not a parallel data path. One column-chooser/filter/export engine for all.
- **Rename the scan console** from `dashboard` → `scans` (or `scan-console`) to end the
  `dashboard`/`dashboards` collision.
- **Fold `ai`** into `settings/scoring` (config) and surface its output in a new
  **Risk Center** view (see gap #1).
- **Keep distinct** (no merge): `vulns` (findings), `vector` (attack paths), `identities`,
  `workspace`/`savedqueries`/`referencelists` (investigate), `workflows`/`alerts`/`events`/
  `anomaly` (automation), `connectors`/`importfeeds` (integrations), `targets` (scopes),
  `settings`.

### Net effect
~26 flat routes → ~8 nav sections with faceted sub-views. Single inventory data path,
one list-view UX engine, no duplicate "surface" or "dashboard" naming.

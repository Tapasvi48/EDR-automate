# Rapid7 Surface Command — Complete Page Inventory

> **Purpose**: exhaustive navigation map + per-page anatomy for *every* page of Rapid7 **Surface Command** (Attack Surface Management / EASM), including the pages the 15 reference screenshots never covered. Companion to [`rapid7-ui-spec.md`](./rapid7-ui-spec.md), which remains the **single source of truth for visual tokens, chrome geometry, and the 12 screenshot-derived screens**. This file does **not** repeat those specs — it references them ("spec §N") and extends coverage to the rest of the product.
>
> Scope: documentation only. No code was modified to produce this file.

## Evidence tags

| Tag | Meaning |
|---|---|
| `[SCREEN]` | String observed directly in a Rapid7 capture (`.research/r7/r7_*.png`, `.research/ui/desktop_*.png`). Highest confidence — replicate exactly. |
| `[DOC]` | String taken verbatim from Rapid7 public documentation (URL cited per page). |
| `[CODE]` | Field identifier / display title / default-column list read from Rapid7's **public** connector source `github.com/rapid7/r7-surcom-connectors` (type YAML, `x-samos-*`) or the public ASM API reference. Authoritative for the **data model**, not for pixel layout. |
| `[INFERRED]` | Public sources do not describe the UI at this granularity. Reconstructed from the conventions in `rapid7-ui-spec.md` (Shell B chrome, indigo links, funnel+sort header icons, table card with Search/Refresh/Export). Directional only — verify against a new capture. |

Every page below lists: **route / how reached → page title → layout anatomy top-to-bottom → record fields → verbatim vocabulary → source**.

---

## 1. Navigation map

### 1.1 Shell B — Surface Command standalone (`Attack Surface` / `Surface Command`)

Reached from Command Platform → Solutions → `Surface Command`, or directly at `https://us.surface.insight.rapid7.com/<ORG_ID>/ui/<route>` `[SCREEN]` (observed org id `CD860F95FA86FE98863F` in the address-bar tooltips of `desktop_1/2/9/10.png`). API host for the same org: `https://us.api.insight.rapid7.com/surface/…` `[DOC]`.

Sidebar header (top-to-bottom): `‹ Back to Command Platform` → product block `Attack Surface` / *`Surface Command`* (italic) → nav sections:

```
Overview
Dashboards
Internal Attack Surface
├── Assets
└── Identities
External Attack Surface
├── Network Services
├── Certificates
├── Domains
├── IP Addresses
└── Vector Command
Queries
├── Workspace
├── Saved Queries
└── Reference Lists
Workflows
Configurations
├── Connectors
└── Import Feeds
```

`[SCREEN]` — this exact tree, in this exact order and capitalisation, is legible in `desktop_1.png`, `desktop_4.png`, `desktop_5.png`, `desktop_9.png`, `desktop_10.png`.

### 1.2 Shell A — Command Platform (legacy "Attack Surface" group)

```
Attack Surface ▸ Overview | Assets | Identities | External Attack Surface | Workspace
Risk          ▸ Executive Risk View | Remediation Hub | Cloud Posture
Compliance    ▸ Agent-Based Compliance | Cloud Compliance
Threat        ▸ D&R Dashboard
Intelligence Hub · Automation · Reports · Administration
Solutions     ▸ Surface Command · InsightVM · InsightCloudSec · InsightAppSec ·
               InsightIDR · Threat Command · InsightConnect · InsightOps
```
`[SCREEN]` (spec §"Shell A") + `[DOC]` labels from the navigation-mapping table.

### 1.3 Shell A — Command Platform (current flat navigation)

Rapid7 replaced the grouped shell with a **flat, 2-click navigation** whose top-level sections are `[DOC]`:

```
Command Home            (tabs: Attack Surface · Detection & Response · Exposure Management)
Assets & Identities     Findings            Alerts          Logs
Intelligence            Controls & Compliance               Data Connectors
Automation              Response & Remediation              Reports & Dashboards
Administration
```

Navigation affordances `[DOC]`: **Search to navigate** — "Enter any page name to locate it. You can also search quickly at any time with the **Ctrl/Cmd+K** keyboard shortcut"; "expand and collapse all sections with a single click, or **minimize the navigation**"; "Even though some page names have changed, you can still search by either the old or new name". Legacy-shell toggle: **Feature Preview** icon (top right) → `Enable`/`Disable` → `Refresh`.

### 1.4 Old → new page mapping (verbatim)

`[DOC]` https://docs.rapid7.com/insight/navigation-mapping/ — "If you have multiple Rapid7 products, Surface Command pages can be found in each section under **Attack Surface Management**."

| Previous Location | New Location |
|---|---|
| `Overview` | `Reports & Dashboards > Attack Surface Overview` |
| `Dashboards` | `Reports & Dashboards > Attack Surface Reports` |
| `Internal Attack Surface > Assets` | `Assets & Identities > Assets (Internal)` |
| `Internal Attack Surface > Identities` | `Assets & Identities > Identities` |
| `External Attack Surface > Network Services` | `Assets & Identities > Network Services (External)` |
| `External Attack Surface > Certificates` | `Assets & Identities > Certificates (External)` |
| `External Attack Surface > Domains` | `Assets & Identities > Domains (External)` |
| `External Attack Surface > IP Addresses` | `Assets & Identities > IP Addresses (External)` |
| `External Attack Surface > Discovery Seeds` | `Assets & Identities > Discovery Seeds` |
| `External Attack Surface > Red Team Findings (Vector Command)` | `Findings > Red Team Findings` |
| `Queries > Workspace` | `Assets & Identities > Workspace` |
| `Queries > Saved Queries` | `Assets & Identities > Queries` |
| `Queries > Reference Lists` | `Assets & Identities > Reference Lists` |
| `Workflows` | `Automation > Workflows` |
| `Configurations > Connectors` | `Data Connectors > Connectors` |
| `Configurations > Import Feeds` | `Data Connectors > Import Feeds` |

Command Platform shell rows relevant to Surface Command `[DOC]`:

| Previous Location | New Location |
|---|---|
| `Attack Surface > Overview` | `Reports & Dashboards > Attack Surface Overview` |
| `Attack Surface > External Attack Surface` | "For Seeds, IPs & Domains, and Network Services & Certificates: **Assets & Identities** — For Vector Command: **Findings > Red Team Findings**" |
| `Attack Surface > Workspace` | `Assets & Identities > Workspace` |
| `Home > Surface Command Overview` | `Command Home > Attack Surface (tab)` |
| `Risk > Executive Risk View` | `Reports & Dashboards > Executive Risk View` |
| `Risk > Remediation Hub` | `Response & Remediation > Remediation Hub` |
| `Administration > Settings` | `Administration > Company Settings` |
| `Administration > Data Collection > Orchestrators` | `Data Connectors > Orchestrators` |

### 1.5 Observed routes (Shell B)

| Page | Route | Evidence |
|---|---|---|
| Dashboards | `/ui/dashboard` | `[SCREEN]` address tooltip in `desktop_1/2` |
| Import Feeds | `/ui/connectors/import-feeds` | `[SCREEN]` `desktop_10.png` |
| IP Addresses list | `/ui/queries/list-query?query=sys.ipaddress-list-query` | `[SCREEN]` `desktop_9.png` |
| Network Services / Certificates / Domains list | `/ui/queries/list-query?query=sys.networkservice-list-query` · `sys.certificate-list-query` · `sys.domain-list-query` | `[INFERRED]` from the observed `sys.<unifiedtype>-list-query` pattern (note casing: the unified type is `IpAddress` `[CODE]`) |
| Assets / Identities / Workspace / Saved Queries / Reference Lists / Workflows / Connectors / Overview | same `/ui/…` prefix; paths mirror the sidebar labels | `[INFERRED]` |

> **Architectural note worth replicating**: every "attack surface" list page is *the same* page component — a **saved list-query renderer** (`queries/list-query?query=sys.<type>-list-query`). A type's default table columns are whatever its definition marks `x-samos-table`, and its detail-panel fields are `x-samos-detail` `[DOC]` asm-type-system, `[CODE]` connector YAML. This is why Network Services, Certificates, Domains and IP Addresses share chrome but differ in columns.

---

## 2. Pages in Shell B sidebar order

### 2.1 Overview

- **Reached**: sidebar `Overview` (first item). Command Platform twin: `Reports & Dashboards > Attack Surface Overview`.
- **Title**: `Overview` `[INFERRED]` (the nav label; the twin is titled `Attack Surface` — spec §1).
- **Anatomy** `[INFERRED]`, `[DOC]`-constrained: grid of **default, non-editable count widgets** — "The default widgets on the Attack Surface Management home page provide **asset counts by unified type** and are **not editable**."; **pinned dashboards** below — "you can also **pin dashboards** to add them to the … home page"; card anatomy = spec §8 widget cards.
- **Verbatim counts on the Command Platform twin** `[SCREEN]` (spec §1): `Total Assets` · `Total Identities` · `Admin Identities` · `Assets without Endpoint Security` · `Assets without a Vulnerability Scanner` · `Admin Identities without MFA Enabled` · `Domains` · `IP Addresses` · `Certificates` · `Services`.
- **Source**: https://docs.rapid7.com/surface-command-offering/quick-start-guide/ · https://docs.rapid7.com/surface-command/dashboards-widgets/ · https://docs.rapid7.com/surface-command/explore-attack-surface/

### 2.2 Dashboards

- **Reached**: sidebar `Dashboards`. Route `/ui/dashboard` `[SCREEN]`. **Title** = the dashboard name inside a **switcher**: `External Attack Surface Insights` + `⌄` `[SCREEN]`.
- **Anatomy**: fully specced in **spec §8** (tile groups `EASM Summary`, `EASM Vulnerability Insights`, `EASM Application Insights`, `EASM Risky Service Insights`). Doc-confirmed controls to add `[DOC]`: edit mode `Edit` (pencil) → `+ Section` / `+ Widgets` / `Delete` → confirm `Yes, delete`; widget hover actions `Move left` · `Move right` · `Customize widget formatting` · `Remove from dashboard` · `Insert section` · `Add widget`; override labels `Edit Original` · `Revert to original`; side panel `Add widgets` (open via `+ Widgets`, close by clicking the canvas); output = **generate PDFs from dashboards** and **pin** to the home page.
- Widget types `[DOC]`: `Number` · `Pie` · `Trend Bar` · `Table`. Widget settings labels `[DOC]`: `Widget name` · `Widget description` · `Type` · `Measures` · `Dimensions` · `Time dimensions` · `Order by` · `Filter results` · `Legend` · `Color palette`.
- **Default (shipped) dashboards** `[DOC]`: `Data Overview` — "Displays asset counts and correlation summaries"; `External Attack Surface Overview` — "Tracks trends and counts for network services, risky exposures, and TLS certificates"; `Controls Overview` — "Highlights gaps in EDR coverage, vulnerability scanning, and MFA configurations". ⚠️ "Any edits to default dashboards are overwritten with Attack Surface Management (Surface Command) Dashboards connector updates."
- **Source**: https://docs.rapid7.com/surface-command/dashboards-widgets/ · https://docs.rapid7.com/surface-command/

### 2.3 Internal Attack Surface › Assets

- **Reached**: sidebar `Internal Attack Surface › Assets`; Command Platform `Assets & Identities > Assets (Internal)`.
- **Title**: `Assets` `[INFERRED]` (standalone) / `Assets (Internal)` `[DOC]` (Command Platform).
- **Card header** `[INFERRED]`, patterned on the confirmed `All IP Addresses` header `[SCREEN]`: ☰ `Filter views` + view name (`All Assets`) + right `Today 9:58` ⟳, second row pill `+ Filter`.
- **Default columns — verbatim, from the shipped Asset export header** `[DOC]` (query-attack-surface-with-api, CSV example): `Name` · `Sources` · `Hostnames` · `IP Address(es)` · `Make` · `Model` · `Operating System` · `OS Family` · `Class` · `Asset Type` · `Endpoint Last Seen` · `Tags`.
- Underlying identifiers `[DOC]` (same page, JSONL example): `name` · `hostnames[]` · `ips[]` · `mac_addresses[]` · `operating_system` · `os_family` · `asset_class` · `asset_type` · `id` · `cloud` · `last_seen` · `endpoint_first_seen` · `endpoint_last_seen` · `endpoint_last_scanned`. Observed values: `OS Family` = `Linux` / `Other`; `Class` = `Server` / `Network`; `Asset Type` = `GUEST` / `Network device`.
- **Controls** `[DOC]`: `Manage table columns` ("the **last column header** in the table") · `Edit in Workspace` · `Menu` › `View graph` · `Filter views` · `+ Filter` · `Save View` · `Save as…` · `Widgets` › `New Widget` / `View Widgets` · `Menu` › `Run workflow` · `Menu` › `View remediations`.
- **Sources filter sub-menu (verbatim)** `[DOC]`: `Coverage gap by source` · `Filter by source`.
- **Row click** → properties side panel: `General` tab + one tab per connector; `+ Tag`; `Additional properties`; `System properties`; `Correlation information`; **AI Summary** with `Copy` + thumbs up/down `[DOC]`.
- **Pre-made filter names (ship with the product, lock icon)** `[DOC]`: `Assets without vulnerability scanning` · `Assets that have vulnerabilities with a CVSS score of 9 or higher` · `Active Windows servers without endpoint protection`.
- **Source**: https://docs.rapid7.com/surface-command/assets/ · https://docs.rapid7.com/surface-command/query-attack-surface-with-api/

### 2.4 Internal Attack Surface › Identities

- **Reached**: sidebar `Identities`; Command Platform `Assets & Identities > Identities`. **Title**: `Identities` `[DOC]`.
- **Anatomy**: "All views for these components **function similarly** (except for the Discovery Seeds page)" `[DOC]` — identical table card and controls as §2.3.
- **Distinguishing fields**: unified type `User`, property `user.name`; boolean identifiers used by the shipped built-in queries `has_mfa` and `is_administrator` — `"cypher": "MATCH (m:User) where not m.has_mfa and m.is_administrator return count(m) as mcount"` `[DOC]` API page, i.e. the UI shows **Admin** and **MFA** state. KPI strings `[SCREEN]`: `Admin Identities`, `Admin Identities without MFA Enabled`. Concept `[DOC]`: "A user-based entity like a username, service account, or shared mailbox. Identities can be human or non-human." Relationships to assets `[CODE]`: `core.owned-entity.organization`; titles `Business Owner(s)` / `Technical Owners`.
- **`[INFERRED]` columns**: `Name` · `Type` · `Sources` · `Admin?` · `MFA Enabled?` · `Department` · `Last Seen` · `Assets`.
- **Source**: https://docs.rapid7.com/surface-command/assets/ · https://docs.rapid7.com/surface-command/query-attack-surface-with-api/

### 2.5 External Attack Surface › Network Services

- **Reached**: sidebar `Network Services`; Command Platform `Assets & Identities > Network Services (External)`. **Title**: `Network Services` `[SCREEN]` (`desktop_4.png`, 28px semibold).
- **Definition** `[DOC]`: "Displays **open network ports** indicating a service responding at the given address."
- **Layout top-to-bottom** `[SCREEN]`: ① page title `Network Services` ② table card header: ☰ (Filter views) + `All Network Services` (18px semibold), second row pill `+ Filter` ③ **columns, verbatim and in order**: `IP Address` · `Port Number` (carries the sort `↑` glyph) · `Hostname` · `Service Name` · `Application Protocol` · *(one column clipped at the right edge)* · `|Ô|` slide-over toggle in the header + `⋮` row kebab per row ④ footer `1 – 25 of 7,806` + `?` help circle … `of 313 pages` + `‹ › >|` pager.
- **Observed cell values** `[SCREEN]`: IP `84.42.203.21`; port `21`; hostnames `hackazon.kaminolab.cloud`, `petclinic.kaminolab.cloud`, `log4j.kaminolab.cloud`, `graphql.kaminolab.cloud`, `crapi.kaminolab.cloud`, `juiceshop.kaminolab.cloud`, `hr.kaminolab.cloud`, `mail.kaminolab.cloud`, `dev.kaminolab.cloud`, `portal.kaminolab.cloud`, `extranet.kaminolab.cloud`, `docs.kaminolab.cloud`, `vpn.kaminolab.cloud`, `finance.kaminolab.cloud`, `support.kaminolab.cloud`.
- **Row kebab** `[SCREEN]`: `View graph` → section label `NETWORKSERVICE WORKFLOWS` → `[EXAMPLE] Create ServiceNow Incident` · `Send Email` · `Send User Request` · `Tag Object` · `Tag Object` · `Write to Google Sheet` · `Create a Service Ticket` · `Manage Orphan / Shadow IT`, each with dotted-circle play `◌` + workflow-jump `⎘` glyphs.
- **Record fields**: §6.2. **Source**: https://docs.rapid7.com/surface-command/manage-external-assets/ (+ `.research/ui/desktop_4.png`)

### 2.6 External Attack Surface › Certificates

- **Reached**: sidebar `Certificates`; Command Platform `Assets & Identities > Certificates (External)`. **Title**: `Certificates` `[SCREEN]` (sidebar) / `Certificates (External)` `[DOC]`.
- **Definition** `[DOC]`: "Displays **SSL certificates** associated with a web service." Overview-card string `[SCREEN]`: `SSL Certificates on external hosts`.
- **Layout** `[INFERRED]`: identical shell to §2.5 — title `Certificates`; card header ☰ + `All Certificates` + `Today 9:58` ⟳; `+ Filter` pill; footer `1 – 25 of N` + `?` … `of P pages`; `|Ô|` slide-over toggle + `⋮` kebab; row click → §6.3 panel.
- **Field set — `[CODE]`-verified** (unified type `Certificate`, read from the `x-samos-fulfills` targets inside Rapid7's own CyCognito + Microsoft ADCS connector type definitions): `subject` · `issuer` · `serial_number` · `hashes` · `public_key_algorithm` · `not_valid_before` · `not_valid_after` · `is_wildcard` · `is_self_signed` · `is_revoked`, plus inherited `core.named-object.name`, `core.component.id` / `active` / `first_seen` / `last_seen` / `mitigations`, `core.owned-entity.organization`. Correlation key: `Certificate.serial_number`.
- **Rapid7's own display titles for those fields** `[CODE]`: `Common Name` (name) · `Subject Common Name` / `Subject` · `Issuer Common Name` / `Issuer` · `Serial Number` · `Signature` · `Public Key Type` / `Key Algorithm` · `Expiration` / `Not Valid After` ("Date and time when the certificate expires") · `Created` / `Not Valid Before` · `Wildcard?` · `Revoked?` · `Active?` · `First Seen` · `Last Seen` · `Key Length` · `Signature Algorithm`.
- **Default column list `[INFERRED]`** (the built-in type YAML is not public; ordering follows the two published `x-samos-table` lists): `Name` · `Common Name` · `Issuer` · `Expires` · `Days Until Expiration` · `Key Size` · `Signature Algorithm` · `Protocol` · `Testing Status` · `Severity ⓘ` · `First Discovered` · `Last Discovered`. Confidence anchors: default columns come from `x-samos-table` `[DOC]`; Rapid7 tracks **expired** certs as a first-class KPI — `Certificates`, `Expired Certificates` `[SCREEN]` spec §4.1; `Testing Status` appears on every external list `[SCREEN]` `desktop_9.png`.
- **Aggregate strings that must exist somewhere in the UI** `[SCREEN]`: `1174 / Certificates`, `202 / Expired Certificates`, `495 / Total Certs`, `SSL Certificates on external hosts`.
- **Record fields**: §6.3. **Source**: https://docs.rapid7.com/surface-command/manage-external-assets/ · https://github.com/rapid7/r7-surcom-connectors/blob/main/connectors/rapid7/cycognito/types/CyCognitoCertificate.yaml · https://github.com/rapid7/r7-surcom-connectors/blob/main/connectors/rapid7/microsoft_adcs/types/MicrosoftAdcsCertificate.yaml

### 2.7 External Attack Surface › Domains

- **Reached**: sidebar `Domains`; Command Platform `Assets & Identities > Domains (External)`. **Title**: `Domains` `[SCREEN]` / `Domains (External)` `[DOC]`.
- **Definition** `[DOC]`: "Displays **top-level domains or subdomains** that are accessible using the **Domain Name System (DNS)**." Overview-card string `[SCREEN]`: `Externally accessible domains and subdomains`.
- **Layout** `[INFERRED]`: same shell as §2.5/§2.6 — `All Domains` view header, `+ Filter`, kebab + slide-over toggle, `1 – 25 of N` footer.
- **Field set `[CODE]`** (unified type `Domain`): `Domain.value` (title `Domain Name` / `Hostname`; **correlation key** `Domain.value`, priority 4) · `Domain.resolves_to_refs` (title `IP Addresses`) · `Domain.registrar` (title `Registrar`) · `Domain.registered` · inherited `core.named-object.name`, `core.component.public` (title `Public?`), `core.component.active` (`Active?`), `core.component.first_seen` / `last_seen` / `mitigations`. External-facing domain/IP types set `x-samos-global-zone: true` `[CODE]`.
- **Default column list `[INFERRED]`**: `Name` · `Type` (values `Top-Level Domain` / `Subdomain`) · `Registrar` · `Organization` · `IP Addresses` · `Testing Status` · `Severity ⓘ` · `Status ⓘ` · `First Discovered` · `Last Discovered`. Anchors: the Shell A discoveries spine `Name` · `Type` · `Severity` · `Status` · `First Discovered` · `Last Discovered` `[SCREEN]` spec §3.3; `Registrar` / `IP Addresses` titles `[CODE]`; the seed→domain relationship is documented — seeds "drive a discovery process that uncovers the **operational subdomains**, network services, and TLS certificates" `[DOC]`.
- **Record fields**: §6.4. **Source**: https://docs.rapid7.com/surface-command/manage-external-assets/ · https://github.com/rapid7/r7-surcom-connectors/blob/main/connectors/rapid7/cycognito/types/CyCognitoDomain.yaml · https://github.com/rapid7/r7-surcom-connectors/blob/main/connectors/rapid7/upguard/types/UpGuardDomain.yaml

### 2.8 External Attack Surface › IP Addresses

- **Reached**: sidebar `IP Addresses`; Command Platform `Assets & Identities > IP Addresses (External)`. **Route**: `/ui/queries/list-query?query=sys.ipaddress-list-query` `[SCREEN]`. **Title**: `IP Addresses` `[SCREEN]`.
- **Definition** `[DOC]`: "Displays **independent IPv4 or IPv6 addresses** referring to a discovered method of reaching an asset (note that the same asset may be listed by multiple addresses if it is accessible via multiple addresses)."
- **Layout** `[SCREEN]` (`desktop_9.png`, `r7_7.png`; detail in spec §6.1): title `IP Addresses` → card ☰ `All IP Addresses` + `Today 9:58` ⟳ → `+ Filter` → table → footer `1 – 25 of 4,528` `?`.
- **Columns, verbatim and in order** `[SCREEN]`: `IP Address` · `IP Version` · `Network` · `Public?` · `Cloud Provider` · `Cloud Account` · `Testing Status` · *(clipped)* · `|Ô|` · `⋮`.
- **Observed cell values** `[SCREEN]`: `V4`; `True`; networks `monke`, `100.24.0.0/13`, `aks-vnet-81411487`, `oj-1`, `103.11.152.0 - 103.11.155.254 (WEBWERKS1-AP2)`, `103.224.182.0 - 103.224.183.255 (TRELLIAN-AU)`; provider `AWS`; account `None` (or blank); Testing Status `Not Reviewed` (amber pill) / `Unknown` (gray pill).
- **Field identifiers `[CODE]`**: the unified type is **`IpAddress`** (not `IPAddress`); `IpAddress.value` carries the display title `IP Address`; keys `id` + `ip`; fulfils `core.component.id` / `active` / `public` / `first_seen` / `last_seen`; sets `x-samos-global-zone: true`. CyCognito's own default table for the same unified type is `IP Address` · hosting type · organizations `[CODE]`.
- **Source**: https://docs.rapid7.com/surface-command/manage-external-assets/ · https://github.com/rapid7/r7-surcom-connectors/blob/main/connectors/rapid7/cycognito/types/CyCognitoIpAddress.yaml

### 2.9 External Attack Surface › Vector Command

- **Reached**: sidebar `Vector Command`; Command Platform `Findings > Red Team Findings` (legacy `External Attack Surface > Red Team Findings (Vector Command)`).
- **Titles** `[DOC]`: sidebar/tab label `Vector Command`; Command Platform page label `Red Team Findings`; service name **Continuous Red Teaming (Vector Command)**, with **Vector Command Advanced** for internal/segmentation testing.
- **Definition + gating** `[DOC]`: "**Red Team Findings**: Links to your assessment reports. This section is only available if you have a Continuous Red Teaming (Vector Command) license." Read access shows the data; "you need the Attack Surface Management (Surface Command) **Admin** role to change **Vector Command testing status** (Red Team Findings only) or manage seeds."
- **Layout**: spec §9 (dashboard) + §10 (target detail) + §11 (campaign detail, tabs `Report Summary` · `Campaign Details` · `Attack Flow` · `Attack Chain` · `Attack Path Table`) — all `[RECONSTRUCTED]`.
- **Verbatim capability copy** `[DOC]` (Sept 2025 release notes, Vector Command Advanced): "Conduct a goal-based internal penetration test and segmentation test each year." · "Generate compliance-ready evidence for frameworks like PCI, ISO, and NIST." · "Receive persistent reconnaissance of your external attack surface to discover internet-facing assets." · "Review expert-vetted findings to drive prioritization and incorporate expert remediation guidance."
- **Status vocabulary** = §5.2 (`Approved` / `Rejected` / `Not Reviewed` / `Not Approved` / `SaaS`, plus read-only `Unknown`).
- **Source**: https://docs.rapid7.com/surface-command/manage-external-assets/ · https://docs.rapid7.com/insight/releasenotes-2025sep/


### 2.10 Queries › Workspace

- **Reached**: sidebar `Queries › Workspace`; Command Platform `Assets & Identities > Workspace`. **Title**: `Workspace` `[DOC]`.
- **Anatomy top-to-bottom** `[DOC]`:
  1. Recently-used queries: "Go to Assets & Identities > Workspace. **Any recently-used queries are displayed**."
  2. Primary button `+ Query` → opens the **Query Builder** inline ("the Query Builder is selected by default").
  3. Toggle `Show all types` ("to see all asset types (including source-specific types)"); the same capability is labelled `Show source types` on table pages — keep both strings where each is documented.
  4. Builder canvas: **types on the left**, **returned properties on the right**. Left-side actions: `Add relationship` · `Filter result` · `Edit return properties` · `+` (add another property condition). Right-side: `Distinct` toggle · `Edit` (pencil) to alias fields · `Set order` / `Set sort order` · `Sort` control.
  5. Run/save bar: `Execute query` (play icon) · `Save query` · `Manage table columns` · `Edit in workspace` (inbound from a filtered table page).
  6. Secondary editor: `Advanced query` — openCypher ("Cypher") text editor with code completion; v1.0.906 improvement `[DOC]`: "Cypher query code completion now shows the source type after the property name when Unified and Source properties share the same name".
  7. `Unified asset model` button → **Unified Model Explorer** side panel: "The list of standard unified properties for that type" + "The source types that can fulfill those properties".
  8. Utility menu `Settings > Manage unified properties` (reachable from "any Attack Surface Management page (for example, Assets, Workspace, Connectors, or Import Feeds)").
- **Verbatim filter vocabulary** `[DOC]`: logic `All` (default, AND) · `Any` (OR) · `Advanced` ("arbitrary Boolean logic … using the numbers that correspond to the added filters, parentheses, and Boolean operators (AND, OR, and NOT)"); relationship match `any` or a named relationship property; relationship condition `exists` (default) / `optional`; filter source choice = **Unified model** properties vs **a specific Connector**; condition examples `is equal to`, `is true`, `is empty`, `greater than or equal to`, `Active? is true`, `Id is empty`, `CVSS Score greater than or equal to 9`, `Timeframe` → `Last 90 days`, `Only` (next to a value).
- **Cypher functions** `[DOC]`: `top()` (best value only) · `every()` (all fulfilling values) · `IS NULL` / `= FALSE` for missing booleans.
- **Source**: https://docs.rapid7.com/surface-command/workspace-queries/ · https://docs.rapid7.com/surface-command/explore-unified-properties/ · https://docs.rapid7.com/surface-command/

### 2.11 Queries › Saved Queries

- **Reached**: sidebar `Queries › Saved Queries`; Command Platform `Assets & Identities > Queries`. **Titles**: sidebar `Saved Queries` `[SCREEN]`; Command Platform page `Queries` `[DOC]` ("Any queries that have been saved are viewable from **Saved Queries** in the … navigation menu").
- **Anatomy** `[DOC]` + `[INFERRED]` chrome: table card (☰ view header, `+ Filter`, search pill, `⟳ Refresh`, `Export ⌄`) `[INFERRED]`. Per-row affordances verbatim `Edit` — "From this page, you can **edit the query, execute the query with or without actions (Workflows), copy the query, or delete the query**." Query detail page tabs `[DOC]`: query builder view + `Widgets`.
- `Widgets` tab `[DOC]`: toggle `Use query for dashboard widgets` · `+ Create a widget` (docs also show `Create a widget`) · widget form fields `Widget name` / `Widget description` / `Type` (`Number` `Pie` `Trend Bar` `Table`) / `Measures` / `Dimensions` / `Time dimensions` / `Order by` / `Filter results` / `Legend` / `Color palette` · `Save`.
- Actions (Workflows) association `[DOC]`: "You can only add Workflows that already exist. You can also **schedule the workflow to run at a specified frequency**." Save dialog fields `[DOC]`: name · description · tags · `Create widgets` toggle.
- **Editable things (verbatim list)** `[DOC]`: "The query itself using the Query Builder or the Advanced Query editor" · "Saved query details, for example, its name and description" · "Actions (Workflows) associated with the query" · "Widgets".
- **System (shipped) queries** are visible here too and follow the `sys.<type>-list-query` naming `[CODE]`/`[SCREEN]`; "Many Attack Surface Management (Surface Command) connectors offer built-in queries you can find under Saved Queries." `[DOC]`
- **Source**: https://docs.rapid7.com/surface-command/workspace-queries/ · https://docs.rapid7.com/surface-command/dashboards-widgets/ · https://docs.rapid7.com/surface-command/query-attack-surface-with-api/

### 2.12 Queries › Reference Lists

- **Reached**: sidebar `Queries › Reference Lists`; Command Platform `Assets & Identities > Reference Lists`. **Title**: `Reference Lists` `[SCREEN]`.
- **Definition** `[DOC]`: "A reference list is data loaded from a **Microsoft Excel (.xlsx)** or **.csv** file instead of a Connector and used as **lookup data in queries**." Use case `[DOC]`: "Use reference lists to enrich queries (for example, to correlate network zones with business units)."
- **Page capabilities (verbatim list)** `[DOC]`: `Upload a new reference list` · `View the contents of a reference list` · `Edit the reference list configuration (tags and a description)` · `Upload new data to an existing reference list` · `Delete a reference list`.
- **Anatomy** `[INFERRED]` chrome + `[DOC]` form: card header `All Reference Lists` + `+ List` primary button + search/`⟳ Refresh`/`Export ⌄`; `[INFERRED]` columns `Name` · `Type` · `Description` · `Tags` · `Rows` · `Created By` · `Creation Date` · `⋮`. `+ List` form, verbatim order `[DOC]`: **name** · **type** ("The type is used in queries and **cannot be changed once the reference list is created**") · description · tags · toggle `Use first row as column header` · **field separator** · file upload · `Submit`.
- **Source**: https://docs.rapid7.com/surface-command/workspace-queries/

### 2.13 Workflows

- **Reached**: sidebar `Workflows` (unsectioned); Command Platform `Automation > Workflows` (docs write it `Automation > (Attack Surface Management) Workflows`). **Title**: `Workflows` `[SCREEN]`.
- **List columns (verbatim)** `[DOC]`: "The table displays the following information for each workflow: **Active Instances** - Number of instances of the workflow that are currently running · **Types** - Type of data the workflow can receive as input · **Tags** - Any assigned tags." Plus the workflow name (row target) and the `+ Workflow` primary button. `[INFERRED]` full order: `Name` · `Active Instances` · `Types` · `Tags` · `⋮`.
- **Detail panel — two tabs** `[DOC]`: `Details` and `History`. `Details` shows active instances · type · `Tags` (with `+ Add tag`; "click the X in any tag to remove it"; "You can use tags to **sort** workflows in the Workflows page") · `Installed by Connector` (link to the Connector) · `Referenced By The Following Queries` (links to each query). `History` shows "a log of each time the workflow was run and its status. If there was an error, you can open the log entry to see the **error message**."
- **Builder** `[DOC]`: `+ Workflow` → name · description · `input type` drop-down ("shows all unified asset types and information source system types"; `Any type` option) · `Add parameter` (name · data type · `Required` checkbox · description) → graph canvas, `+` to add a step → `Save` ("Any invalid steps found in the workflow are indicated by an **error icon**. You cannot run the workflow until the errors are resolved. You can still save a workflow with errors.")
- **Step palette (verbatim component names)** `[DOC]`: `Input type` · `Parameter` · `Function` · `Conditional` · `Parallel gateway` · `Fan out` · `Workflow` · `Go To` · `Join` · `End Branch` · `Wait for response` · `Path`. Extra verbatim rules: exclusive gateway — "if the conditions of multiple paths evaluate to true, only the first path evaluated as true is executed"; "The **default branch** has a **star** next to the label in the workflow"; Fan Out `Item Reference`, array `query_results.items`, expression `items_entry.sources`; `End Branch` "Removes the line after the step … just a cosmetic action".
- **Invocation strings** `[SCREEN]`: kebab section header `<TYPE> WORKFLOWS` (e.g. `NETWORKSERVICE WORKFLOWS`, `IPADDRESS WORKFLOWS`) — note **no space** in the type token.
- **Source**: https://docs.rapid7.com/surface-command/workflows/

### 2.14 Configurations › Connectors

- **Reached**: sidebar `Configurations › Connectors`; Command Platform `Data Connectors > Connectors`. **Title**: `Connectors` `[SCREEN]`.
- **Layout** `[DOC]`: "The Connectors page loads a **list of cards**. Click any card to expand a **side panel** containing connector details organized into tabs." Primary control `+ Connector` → opens the **Extension Library** (search, `Categories` filter, filter by `Attack Surface Management`, `Documentation` tab, version selector, `Install`).
- **Side-panel tabs (verbatim, in order)** `[DOC]`:

  | Tab | Description (verbatim) |
  |---|---|
  | `Summary` | "Displays summary information for the connector, including **version number**, **description**, and **connector dependencies** (other connectors required for this connector to be turned on)." |
  | `Settings` | "Displays the connector settings per profile." |
  | `Releases` | "Displays a summary of recent releases for the connector." |
  | `Types` | "Displays extensive details about the asset types provided by connector." |
  | `Queries` | "Displays any queries or dynamic seed queries installed with the connector." |
  | `Workflows` | "Displays the import feeds and workflows installed with the connector." |
  | `Functions` | "Displays the functions installed with the connector." |

- **`Settings` tab controls** `[DOC]`: `+ Profile` · `Edit` (next to a profile) · `Test Connection` ("A message reports any errors found") · `Save`.
- **`Types` tab data labels (verbatim)** `[DOC]`: two kinds of properties — **Fulfilling properties** and **Correlating properties**; `completeness score (0 to 100%)` computed from `% populated` and `# distinct values`; `correlation score (0.0 to 1.0, with numbers closer to 1.0 being more correlated to similar types)` computed from `% populated` and `% unique`; "each type shows the **current number of assets ingested** by the connector".
- **Connector anatomy** `[DOC]`: "A connector can include the following components: **Profiles** · **Import feeds** · **Types** · **Workflows and functions**".
- **Pre-installed, on-by-default connectors (verbatim)** `[DOC]`: `CISA KEV Catalog` · `First EPSS` · `MITRE ATT&CK` · `NIST NVD` · `Rapid7 Command Platform` · `Rapid7 Vulnerability Enrichment` · `Surface Command Built-ins` · `Surface Command Dashboards` · `Surface Command Machine Learning` — "These provide essential platform functionality and don't require management." Recommended first install: `MITRE CWE`.
- **Card behaviour** `[DOC]`: "Connector cards in the Connectors section now show update availability even when the linked import feed fails."
- **Related page reachable here**: `Data Connectors > Orchestrators` (card per orchestrator) `[DOC]` — outside the standalone sidebar.
- **Source**: https://docs.rapid7.com/surface-command/connectors/ · https://docs.rapid7.com/surface-command/

### 2.15 Configurations › Import Feeds

- **Reached**: sidebar `Configurations › Import Feeds`; Command Platform `Data Connectors > Import Feeds`. **Route**: `/ui/connectors/import-feeds` `[SCREEN]`.
- **Full anatomy already specced** — see **spec §5**: title `Import Feeds`; filter row `Search…` prefilled `Command` + ✕, `Last run ⌄`, `Tags ⌄`; sections `Active` and `Never run`; row = icon · name + `<Connector> Profile` subtitle · `Daily, 8:00` · pills `Running` / `Not scheduled` · `Started 19 May 2025, 8:38` / `Never run` · ✏️ pencil · `Stop` / `Run now`.
- **Doc-confirmed rules to add** `[DOC]`: "This page **only shows import feeds from connectors that are turned on in at least one profile**." · "Click an import feed to view details, including **what connector the import feed is associated with** and a **historical log**." (detail tab label `History` → "Expand a completed job date. The log loads.") · "You can only schedule import feeds for connectors that are **turned on**." / "You can schedule the import feeds for a connector **differently in each profile**." · "If there is an **active instance** of the import feed running, you have the option to **stop** it. If there are **no active instances** … you have the option to **run it now**." · Failure affordance: "A **caution symbol** next to the last run date indicates that the run was not successful." · Edit-schedule flow: search → `Edit` (pencil icon) → "Set a **time and frequency** … Alternatively, you can **pause** or **remove** an existing schedule from this window" → `Save`. · Concept `[DOC]`: "Import feeds are treated as **workflows**, but they are **not available from the Workflows page** nor are they accessible as an action from Assets or Queries."
- **Source**: https://docs.rapid7.com/surface-command/connectors/ · https://docs.rapid7.com/surface-command/

### 2.16 Discovery Seeds (external, sidebar-adjacent)

Not present in the standalone sidebar captured in the screenshots, but it **is** a first-class Surface Command page with two tabs — replicate it.

- **Reached**: Command Platform `Assets & Identities > Discovery Seeds`; legacy `External Attack Surface > Discovery Seeds`.
- **Tabs** `[DOC]`: `Seeds` and `Dynamic Seed Queries` ("go to Discovery Seeds > Seeds", "go to Discovery Seeds > Dynamic Seed Queries").
- **`Seeds` tab**: full table spec in **spec §2** — header `26 Seeds`, controls `Search...` · `⟳ Refresh` · `Export ⌄`; columns `Name` · `Type` · `Severity` · `Created By` · `Creation Date` (+ leading checkbox).
- **`Seeds` tab additions** `[DOC]`: primary button `Add Seeds` → modal "A window containing a **free text field** opens" → "Enter seeds (**separated by spaces, commas, or line breaks**)" → `Add Seeds`. Per-row `Status` is **inline-editable**: "Hover on the Status value, click the **Edit icon (pencil)**" → options `Allowed` / `Blocked` (each requires "Enter a reason…"). Row `Menu (…)` → `Delete Seed` or `Delete Manual Source` ("You cannot delete a dynamic seed").
- **`Dynamic Seed Queries` tab** `[INFERRED]` columns from the doc's named fields: `Name` · `Connector` · `Status` · `Results` · `Tags`. Verbatim behaviours `[DOC]`: "the queries are added automatically to the Dynamic Seed Queries page but are **inactive by default**"; "Hover on the **Results** value and click the **Expand** icon"; status options `Active` ("Results of the query are included as seeds for external asset scans") / `Inactive` ("Results of the query are no longer included as seeds…"); connectors shipping dynamic seed queries `Markmonitor`, `NetBox`, `Rapid7 Command Platform (using Application Security (InsightAppSec))`; "Initial support includes **12 connectors**".
- **Source**: https://docs.rapid7.com/surface-command/manage-external-assets/ · https://docs.rapid7.com/insight/release-notes-2026-april/

### 2.17 Utility / overlay pages (shared)

| Page | Reached from | Spec / section |
|---|---|---|
| Asset properties **slide-over panel** | row click on any list page | spec §6.2–6.3, §6.5 `[SCREEN]` |
| Panel **actions menu** | `⋯` / row kebab | spec §6.4 `[SCREEN]` |
| **Relationship graph** | `Menu > View graph` (query results, widgets, properties) | spec §12 `[SCREEN]`; full-bleed page with only `Types` + `Hidden nodes` pills and a `+ − ⛶ 🧹` rail; a `+ 20 ›` expander appears at the right edge `[SCREEN]` `desktop_5.png` |
| **Unified Model Explorer** | Workspace › `Unified asset model` | §2.10 |
| **Manage unified properties** | `Settings > Manage unified properties` | §2.10, §5.3 |
| **External Discoveries review** (Shell A) | `External Attack Surface > IPs & Domains` | spec §3 `[SCREEN]` |
| **Extension Library** (modal/page) | `+ Connector` | §2.14 |
| **Remediation Hub** | `Menu > View remediations` / `Response & Remediation > Remediation Hub` | §3.4 |

---

## 3. Command Platform shell-side pages (Surface Command surfaces)

These live in the Shell A chrome (spec §"Shell A"). The standalone Shell B pages above are the same components with a different sidebar, so **one implementation serves both** — only the nav chrome and the tab bar (spec §2) differ.

- **3.1 Attack Surface › Overview** — spec §1 `[SCREEN]`; now `Reports & Dashboards > Attack Surface Overview` `[DOC]`. Docs confirm the three-band anatomy verbatim `[DOC]`: "**Assets and Identities** … Click any of the asset or identity counts to begin exploring the relevant data" · "**Priority Actions** … correlate to the actions Rapid7 suggests you prioritize to improve Your Security Program the most. Click any of the cards in this section to begin exploring **pre-made filters**" · "**External Attack Surface** … Data related to external assets comes directly from the External Attack Surface page."
- **3.2 Attack Surface › External Attack Surface (tabbed)** — spec §2–§4 `[SCREEN]`. Tab bar verbatim: `Seeds` · `IPs & Domains` · `Network Services & Certificates` · `Vector Command`. Split in the new nav: Seeds / IPs & Domains / Network Services & Certificates → `Assets & Identities`; Vector Command → `Findings > Red Team Findings` `[DOC]`. Stat-strip strings that must exist verbatim `[SCREEN]`: `Not Reviewed` · `Critical Severity` · `High Severity` · `Domains` · `IP Addresses` · `Discovered within 30 days` · `Certificates` · `Expired Certificates` · `Services` · `Discovered within 30 days`. Discovery banner strings `[SCREEN]`: `Show Me How` · `Review Discoveries` · "Review the external discoveries found in your environment. Accept an external discovery to include it in your attack surface, and reject any external discoveries that you want to omit." · "Only approved discoveries are added to your attack plan with the Rapid7 **Penetration Testing Service** team."
- **3.3 Risk › Executive Risk View** — `Reports & Dashboards > Executive Risk View`; requires Surface Command / Exposure Command / Incident Command / Vulnerability Management `[DOC]`. Anatomy `[INFERRED]`: reuse the §2.2 dashboard card grid.
- **3.4 Risk › Remediation Hub** — `Response & Remediation > Remediation Hub` `[DOC]`; "In Attack Surface Management (Surface Command) and Exposure Command, Remediation Hub is now available to all Vulnerability Management (InsightVM) [customers]". Reached from a row `Menu > View remediations` after filtering `Sources` by `Rapid7 Cloud Security (InsightCloudSec) Instance` and `Rapid7 Vulnerability Management (InsightVM) Asset` `[DOC]`. Verbatim value props `[DOC]`: "Accelerate risk reduction by targeting remediations that eliminate large volumes of vulnerabilities in bulk" · "Minimize rework with intelligent **supersedence logic**" · "Powered by the threat-aware **Active Risk Score**"; now includes asset-level "how assets are **protected** and **patched**" visibility "in remediation details, filters, and exports".
- **3.5 Reports & Dashboards** — verbatim page names `[DOC]`: `Attack Surface Overview` · `Attack Surface Reports` (= old `Dashboards`) · `Attack Surface Analytics` (= the ASM dashboard workspace: "Select **Data Overview** from the **dashboard name drop-down menu**"). Also `Reports & Dashboards > Program Overview`, `Reports and Dashboards`, `Executive Risk View`, `Cloud Security Dashboard`, `IOC Summary`.
- **3.6 Administration** — verbatim `[DOC]`: `Administration > Company Settings` · `Administration > User Management` (sub-pages `Overview` · `Users` · `User Groups` · `User Roles` · `User Conflicts` · `Access Requests`) · `Administration > API Key Management` (`User API Keys` · `Organization API Keys`) · `Administration > Credential Management` · `Administration > Subscription Management` · `Administration > Customers` · `Administration > Tenant Management` (`Tenant Access` · `Tenant Groups`). Roles/permissions named in ASM docs `[DOC]`: `Command Platform account with the Attack Surface Management (Surface Command) Admin role`, `Platform Administrator role`, `Attack Surface Admin role`, `Attack Surface Management Content View Only or Administer permission`, `Attack Surface Management Property Fulfillment Administrator permission`.
- **3.7 Command Home** — `Command Home` with product tabs `Attack Surface` · `Detection & Response` · `Exposure Management` `[DOC]`; global `Feature Preview` icon top-right `[DOC]`.

---

## 4. Shared conventions (additive to spec §"Interaction conventions")

Rules established by the docs that the screenshots alone did not prove:

1. **Every attack-surface list page is the same component.** "All views for these components function similarly (**except for the Discovery Seeds page**), so the instructions in this section apply generally." `[DOC]`
2. **Table card header** = ☰ `Filter views` + `<View name>` (`All IP Addresses`, `All Network Services` …) + right-aligned `Today 9:58` freshness string and a ⟳ refresh glyph; second row = pill `+ Filter`. `[SCREEN]`
3. **`Manage table columns` is the LAST column header**, not a button: "Click Manage table columns (**the last column header in the table**) to add or remove properties." `+` adds a column, `-` removes it; toggle `Show source types` reveals third-party types. `[DOC]`
4. **Saved views**: `Save View` (updates; "not available for pre-made filters") · `Save as…` · `Filter views` menu (top-left) · **lock icon = pre-made filter created by the Attack Surface Management (Surface Command) team**. `[DOC]`
5. **Widgets panel on every list page**: `Widgets` › `New Widget` / `View Widgets` ("If the View Widgets button is inactive, there are no widgets for the current filter view"); widget hover menu = edit · duplicate · "see how many dashboards the widget is on" · delete. `[DOC]`
6. **`Edit in Workspace`** converts the current filtered view into a Workspace query. `[DOC]`
7. **Row kebab `Menu (…)`** contents: `View graph` · `Run workflow` · `View remediations` · `<TYPE> WORKFLOWS` list · seed-only `Delete Seed` / `Delete Manual Source`. `[DOC]`+`[SCREEN]`
8. **Inline-editable cells**: "Hover on the **Status** value, click the **Edit icon (pencil)**" — applies to Seed `Status`, Dynamic Seed Query `Status`, and external `Testing Status` (`Edit EASM Status`). `[DOC]`
9. **Bulk status change** — button `Change Status`, scope radio options verbatim: `This page` ("limited to 25 assets") · `All results` · `Filtered results` ("available if a filter is currently applied"); then a status picker; then "A summary of the changed statuses is displayed" → `Close` / `Refresh`. `[DOC]`
10. **Pagination footer**: `1 – 25 of 4,528` + `?` help circle on the left; page bubbles + `of 313 pages` + `‹ › >|` on the right `[SCREEN]`. (Shell A tables instead use `1 to 26 of 26 entries.` and a `Rows Per Page:` spinner defaulting to `50` — spec §2/§3.3.)
11. **Properties panel** = `General` tab + one tab per connector holding data for that asset; "Hover over the **info icon** next to a property to see its **source details**"; "Expand the **Correlation Information** section at the bottom of each tab"; overflow connector tabs collapse into `+ 5 ›`. `[DOC]`+`[SCREEN]`
12. **Panel capabilities** `[DOC]`: "Access the Relationships graph · View remediations · Add tags · Execute workflows · Manage correlation". Tag flow: `+ Tag` → type-ahead → existing tag (multi-select) or "provide a **name and color**" → `Done`.
13. **Correlation exclude rules** (from `Correlation information`): `Exclude` → `Value` ("Leave the field empty to exclude all values"; "Use line breaks to separate multiple values") → connector-type drop-down ("Leave the field empty to exclude all types") → `Rule Name` → description → `Save Rule`. `[DOC]`
14. **Filtering `Severity` / `Status` columns carries an ⓘ info icon**; all filterable headers carry the funnel; sortable ones carry the arrow (`↑` observed on `Port Number`, `IP Address`). `[SCREEN]`
15. **`Sources` is a special property**: "you can filter by **coverage gap** (assets that do not have the selected sources) or by **source** (assets that do have the selected sources)". `[DOC]`
16. **AI Summary** on asset panels: generated on first open, cached, "regenerated as needed, such as when new data is ingested"; sections "Asset overview and classification · Associated users · Configured mitigations · Detected vulnerabilities"; actions `Copy`, thumbs up/down feedback. `[DOC]`
17. **Timeframe filter**: `Today` / `Yesterday` / `Last 90 days` labels `[DOC]` (release notes fix: "Timeframe filter for Today and Yesterday now displays correct results in workspace and asset tables"). Widget filter pills were simplified to "show only filter values. Removed technical property names and redundant terms" `[DOC]`.
18. **Scrollbars were enlarged** app-wide and the **search dropdown** restyled in v1.0.905/906 `[DOC]` — treat current captures as the reference geometry.

---

## 5. Terminology and status vocabulary (use verbatim)

### 5.1 Page/section labels
`Overview` · `Dashboards` · `Internal Attack Surface` · `External Attack Surface` · `Assets` · `Identities` · `Network Services` · `Certificates` · `Domains` · `IP Addresses` · `Vector Command` · `Queries` · `Workspace` · `Saved Queries` · `Reference Lists` · `Workflows` · `Configurations` · `Connectors` · `Import Feeds` · `Discovery Seeds` · `Red Team Findings` `[SCREEN]`+`[DOC]`

### 5.2 Testing Status (external assets) — verbatim definitions `[DOC]`
| Value | Rapid7 definition |
|---|---|
| `Approved` | "Indicates the asset has been reviewed and determined to be **owned by your organization and part of your attack surface**." |
| `Rejected` | "Indicates the asset has been reviewed and determined **not to be owned by or relevant to your organization**. This asset is not part of your attack surface." |
| `Not Reviewed` | "Indicates the asset has **not been reviewed or confirmed yet**." |
| `Not Approved` | "Indicates the asset has been reviewed and determined to be **owned by your organization but should not be considered part of your attack surface**." |
| `SaaS` | "Indicates the asset is related to a **Software as a Service (SaaS) product** your organization uses and **does not own but should be part of your attack surface**." |
| `Unknown` | "Unknown statuses are rare but can occur if other data sources are providing IP addresses or Domains that Rapid7 has not discovered yet. **You cannot change an Unknown status.**" |

Edit control label: `Edit EASM Status` (pencil). Pill styling: `Not Reviewed` = amber (`#F9EDCB`/`#7A5A00`), `Unknown` = gray (`#E8EBF0`/`#3C4048`) `[SCREEN]`; the *separate* Shell A discovery `Status` pill `Not Reviewed` is blue-gray (`#DCE3F0`/`#1F2A44`) — keep both.

### 5.3 Other enumerated vocabularies
- **Discovery `Status` (Shell A)**: `Not Reviewed` (+ accept/reject wording "Accept an external discovery" / "reject") `[SCREEN]`
- **Seed `Status`**: `Allowed` · `Blocked` `[DOC]` — **Seed `Type`**: `Domain` · `IP Address` `[SCREEN]`
- **Dynamic Seed Query `Status`**: `Active` · `Inactive` `[DOC]`
- **Discovery `Type`**: `IP Address` · `Domain` · `Service` `[SCREEN]`
- **`Severity`**: `Unspecified` (default cell, ⊙ gray) · `Critical Severity` · `High Severity` `[SCREEN]`
- **Import feed status**: `Running` · `Not scheduled` · `Never run` · `Stop` · `Run now` · `Data ingest is queued` `[SCREEN]`+`[DOC]`
- **IP version**: `V4` · `V6`; `Public?`: `True` · `False`; `Cloud Account`: `None` (+"`(reference currently not resolved)`") `[SCREEN]`
- **Certificate booleans `[CODE]`**: `Wildcard?` · `Revoked?` · `Active?`; ADCS `Disposition` values (source-data vocabulary) `Issued` · `Revoked` · `Pending` · `Denied`
- **Asset identifiers / enum values `[DOC]`**: `asset_class` = `Server` · `Network`; `asset_type` = `GUEST` · `Network device`; `os_family` = `Linux` · `Other`; User booleans `is_administrator`, `has_mfa`; Asset booleans `cloud`, `endpoint_protection_active`
- **Widget types**: `Number` · `Pie` · `Trend Bar` · `Table` `[DOC]`
- **Property-fulfillment strategies (verbatim, `Best source` menu)** `[DOC]`: `Top priority` · `Most recently updated value` · `Any true value` · `Any false value` · `Maximum value` · `Minimum value` · `Latest date value` · `Earliest date value`.
- **Best-rule algorithms (verbatim `x-samos-best-rule-type`)** `[DOC]`+`[CODE]`: `priority` · `max-value` · `min-value` · `most-recent` · `prefer-true` · `prefer-false`.
- **Subtype priority ladder (verbatim descriptions)** `[DOC]`: 7 "Data that represents a user override (not from an API connector)" · 6 "Definitive values provided by the system that manages this object (for example, cloud infrastructure)" · 5 "Physical data discovered locally (for example, by an endpoint agent)" · 4 "Physical data discovered remotely (for example, by a network scanner)" · 3 "Normative catalog data" · 2 "Non-normative catalog data" · 1 "Other". Observed in shipped connectors `[CODE]`: CyCognito = 2, UpGuard Domain = 3, Microsoft ADCS Certificate = 5.
- **Other type-system flags `[CODE]`**: `x-samos-extends-types` + `subtype-priority` · `x-samos-global-zone: true` (externally facing types: Domain, IpAddress) · `x-samos-detail-prefer-type-title: true` · `x-samos-hidden` (queryable but not displayed) · `x-samos-exclude` (not indexed) · `x-samos-immutable` · `x-samos-keys` · `x-samos-correlation` (`correlation-key`, `correlation-type`, `priority`) · `x-samos-ref-types` · `x-samos-derived-properties` (syntaxes `jsonpath` / `jmespath` / `expression`).
- **Concept definitions to reuse in tooltips** `[DOC]`: *Asset* "Any network-connected device, such as a server, workstation, mobile device, or printer." · *Identity* "A user-based entity like a username, service account, or shared mailbox. Identities can be human or non-human." · *Seed* "Registered domains and public IP networks that help describe your external footprint on the Internet…" · *Connector* · *Orchestrator* · *Profile* "A configuration that contains credentials and import feeds for a specific connector." · *Import Feed* "A scheduled task that runs a specific data ingestion job." · *Type* · *Reference list* · *Widget* · *Workflow* "A repeatable software process that executes steps based on query results." · *Function* "A reusable unit of code that interacts with remote systems…" · *Filter Table* "An interactive data table that lets you refine and analyze discovered assets."
- **Attribution string that must appear on IP/DNS data** `[DOC]`: "AS data associated with discovered IP addresses is sourced from **IPLocate.io**. This includes the **AS Number (ASN)** and the **network operator** for a given IP address."

---

## 6. Data-model field tables per record type

Legend: **[S]** = observed as a table column / panel field in a screenshot (verbatim, in situ) · **[D]** = named verbatim in Rapid7 docs · **[C]** = read from Rapid7's public connector type YAML (`x-samos-*`) · **[I]** = inferred label for an undocumented field.

Unified-type identifiers referenced below: `core.named-object.name` · `core.component.id` / `active` / `public` / `is_external` / `first_seen` / `last_seen` / `mitigations` · `core.owned-entity.organization` · `Machine` · `Asset` · `User` · `IpAddress` · `Domain` · `Certificate` · `NetworkService` · `Vulnerability` · `Group` `[C]`+`[D]`.

### 6.1 Seed [S][D]
`Name` · `Type` (`Domain` | `IP Address`) · `Severity` · `Status` (`Allowed` | `Blocked`, + reason text) · `Created By` (email) · `Creation Date` (`Apr 4, 2025`) · *(clipped `C…` column)* · `Source` (manual | dynamic seed query) [I].
Dynamic Seed Query record: `Name` [I] · `Connector` [I] · `Status` (`Active`/`Inactive`) [D] · `Results` (count + Expand) [D] · `Tags` [I].

### 6.2 Network Service (External) [S][C]
Default table columns, verbatim and ordered: **`IP Address` · `Port Number` · `Hostname` · `Service Name` · `Application Protocol`** (+ clipped column, + `⋮`).
Additional fields: `Name` in the composite form `<ip>-<proto>-<port>` (e.g. `192.157.56.139-tcp-8444`, `69.162.95.4-udp-53`) [S] · `Type` = `Service` [S] · `Severity` [S] · `Testing Status` [D] · `First Discovered` / `Last Discovered` [S] · `Banner` [I] · `Service Version` [I] · `CVEs` / `Maximum CVSS Score` [S] (dashboard) · `CISA KEV` [S] · `Exploited` (`is_exploited`, best rule `prefer-true`) [D] · `Risky Service?` [I] · `Port Group` (e.g. `RDP Services`, `Risky Database Services`) [S].
Unified-correlation note [D]: a correlated network-service unified property can be produced by two correlating properties, "Network Service Hostname:Port and Network Service IP:Port".

### 6.3 Certificate (External) — column *order* [I], every field [C]
Unified `Certificate` properties (verbatim identifiers, from the `x-samos-fulfills` targets of published connector types): `subject` · `issuer` · `serial_number` · `hashes` · `public_key_algorithm` · `not_valid_before` · `not_valid_after` · `is_wildcard` · `is_self_signed` · `is_revoked` · `core.named-object.name` · `core.component.id` / `active` / `first_seen` / `last_seen` / `mitigations` · `core.owned-entity.organization`. Correlation key `Certificate.serial_number`; type key on source types `serial_number` or `id`.
Rapid7 display titles for them [C]: `Common Name` · `Subject` / `Subject Common Name` · `Issuer` / `Issuer Common Name` · `Serial Number` · `Signature` · `Public Key Type` / `Key Algorithm` · `Expiration` / `Not Valid After` · `Created` / `Not Valid Before` · `Wildcard?` · `Revoked?` · `Active?` · `First Seen` · `Last Seen` · `Key Length` · `Signature Algorithm` · `Certificate Template` · `Request ID` · `Disposition`.
Published `x-samos-table` examples for this unified type [C] — the best available proxy for the page's column set:
* CyCognito Certificate: `Subject Common Name` · `Issuer Organization` · `Public Key Type` · `Security Grade` · `Expiration`
* Microsoft ADCS Certificate: `Common Name` · `Issuer` · `Disposition` · `Active?` · `Not Valid Before` · `Not Valid After`
Proposed Shell B table [I]: `Name` · `Common Name` · `Issuer` · `Expires` · `Days Until Expiration` · `Key Size` · `Signature Algorithm` · `Protocol` · `Testing Status` · `Severity` · `First Discovered` · `Last Discovered`.
Supporting vocabulary: `Certificates` / `Expired Certificates` / `Total Certs` [S] · "SSL certificates associated with a web service" [D] · "TLS certificates used by your organization" [D] · relationship to a network service (a cert is "associated with a web service") [D].

### 6.4 Domain (External) — column *order* [I], every field [C]
Unified `Domain` properties: `value` (title `Domain Name` / `Hostname`; correlation key `Domain.value`) · `resolves_to_refs` (title `IP Addresses`) · `registrar` (title `Registrar`) · `registered` · `core.named-object.name` · `core.component.public` (`Public?`) / `active` (`Active?`) / `first_seen` / `last_seen` / `mitigations` / `is_external` · `core.owned-entity.organization`.
Published `x-samos-table` example [C] — UpGuard Domain: `Hostname` · `Automated Score` · `Active?` · `Primary Domain?` · `Last Scanned`; its detail adds `Labels` · `Vendor` · `Scanned At`.
Proposed Shell B table [I]: `Name` · `Type` (`Top-Level Domain` | `Subdomain`) · `Registrar` · `Organization` · `IP Addresses` · `Testing Status` · `Severity` · `Status` · `First Discovered` · `Last Discovered`.
Supporting vocabulary: `Domains` / `Total Domains & Subdomains` [S] · "top-level domains or subdomains that are accessible using the Domain Name System (DNS)" [D] · panel tab `DNS and Whois (RDA…)` [S] implies the DNS/RDAP property group (`Registry`, `Country`, `ASN`, `CIDR`, `Info`, `Global?`, `CIDR Range (optional)`, `Cloud Provider (optional)`) [S]. Shipped connector that supplies it: `DNS and RDAP` [D] (release notes: "Fix RDAP lookups failing on newer whoisit versions", "Improve timeout reliability and optimize domain lookups").

### 6.5 IP Address (External) [S] — table fully confirmed
Table: **`IP Address` · `IP Version` · `Network` · `Public?` · `Cloud Provider` · `Cloud Account` · `Testing Status`**.
Panel `General` tab, verbatim order [S]: `IP Address` · `Description` · `IP Version` · `Network` · `Public?` · `Cloud Provider` · `Cloud Account` → `Additional properties` → `System properties` → `Correlation information`.
Panel `DNS and Whois (RDA…)` tab, verbatim order [S]: `IP Address` · `IP Version` · `Global?` · `CIDR` · `ASN` · `Registry` · `Country` · `Info` → nested source table (`Property` | `Value`) rows `CIDR Range` · `Cloud Provider` · `IP Version`, each sub-labelled `<Name> (optional)`.
Value shapes [S]: `NET-100-24-0-0-1 (AMAZON-IAD)`, `AS14618 (AMAZON-AES)`, `arin`, `AMAZON-AES, US`, `100.24.0.0/13`, `None (reference currently not resolved)`.
Identifiers [C]: unified type `IpAddress`, property `value` titled `IP Address`, keys `id` + `ip`, `x-samos-global-zone: true`; CyCognito default table for the type = `IP Address` · hosting type · organizations.

### 6.6 Asset (Internal) [D][C]
Table columns (shipped export header) [D]: `Name` · `Sources` · `Hostnames` · `IP Address(es)` · `Make` · `Model` · `Operating System` · `OS Family` · `Class` · `Asset Type` · `Endpoint Last Seen` · `Tags`.
Other documented labels [D]: `Active?` · `Mitigations` · `Vulnerabilities` · `Id` · `CVSS Score` · `Business Owner` / `Business Owner(s)` · `Technical Owners` · `Description` · `Country`.
Identifiers [D]: unified type `Machine` with `hostnames`, `active` (`machine.active`), unified property `endpoint_last_seen`; `Vulnerability.is_exploited` (title `Exploited`) and `Vulnerability.cves` (title `CVEs`); types `Server`, `Group` (self-relating, marked `*`); source properties `computerDnsName`, `lastActiveDate`, `asset_class`, `asset_type`, `os_family`, `mac_addresses`, `cloud`, `last_seen`, `endpoint_first_seen`, `endpoint_last_scanned`, `endpoint_protection_active`; correlation keys `Machine.x500-dn`, `Machine.unqualified-hostname`, `MacAddr.value`.
Coverage-gap strings [S]: `Assets without Endpoint Security` · `Assets without a Vulnerability Scanner` · `Admin Identities without MFA Enabled`.

### 6.7 Identity [D][C]
Unified type `User`, property `user.name`; booleans `is_administrator`, `has_mfa`; `Admin Identities`; human vs non-human ("username, service account, or shared mailbox"); relationships to `Asset` as `Business Owner(s)` / `Technical Owners` / "last logged in user"; `core.owned-entity.organization` for the owning org. Table columns [I]: `Name` · `Type` · `Sources` · `Admin?` · `MFA Enabled?` · `Department` · `Last Seen` · `Assets`.

### 6.8 Workflow [D]
List: `Name` [I] · **`Active Instances`** · **`Types`** · **`Tags`**.
Detail: `Tags` (`+ Add tag`) · `Installed by Connector` · `Referenced By The Following Queries` · tabs `Details` / `History` (run log + status + error message).
Builder: `name` · `description` · `input type` (`Any type`) · `Add parameter` (name · type · `Required` · description) · step components (§2.13) · `Save`.

### 6.9 Connector [D]
Card: connector name · version · installed/on state · update availability.
Panel tabs: `Summary` (`version number`, `description`, `connector dependencies`) · `Settings` (profiles, `+ Profile`, `Edit`, `Test Connection`) · `Releases` · `Types` (asset count per type, `% populated`, `# distinct values`, completeness score, correlation score, `% unique`) · `Queries` (+ `dynamic seed queries`) · `Workflows` (+ import feeds) · `Functions`.
Connector anatomy: `connector.spec.yaml` + `types/*.yaml` + `functions/` + `docs/INSTRUCTIONS.md` + `icon.svg` [C] (repo layout); location options `SaaS` (default) vs an `Orchestrator` [D].

### 6.10 Import Feed [S][D]
`Name` (e.g. `Rapid7 Command Platform Data`) · `Profile` subtitle (`Rapid7 Command Platform Profile`, `Surface Command Sandpit Profile`) · `Schedule` (`Daily, 8:00`) · `Status` (`Running` | `Not scheduled`) · `Last run` / `Started 19 May 2025, 8:38` / `Never run` · `Tags` · `Connector` association · `History` (job list, expandable, log) · actions `Run now` / `Stop` / `Edit` (pencil → time and frequency, pause, remove).

### 6.11 Saved Query [D]
`Name` · `Description` · `Tags` · `Create widgets` / `Use query for dashboard widgets` toggle · `Widgets` (tab, `+ Create a widget`) · `Actions (Workflows)` + schedule frequency · `Execute query` / `Execute with actions` / `Copy` / `Delete` / `Edit` · builder mode (`Query Builder` | `Advanced query` / Cypher) · `Return` section (types + properties + aliases) · `Distinct` · `Set order` / `Sort` · system query names `sys.<type>-list-query` [S].
API surface [D]: `POST <your-asm-URL>/graph-api/objects/table` (e.g. `https://us.api.insight.rapid7.com/surface/graph-api/objects/table?format=csv&length=2`), body params `columns` (`{ "alias": "m", "property_name": "name" }`) · `cypher` · `query_id`; headers `X-Api-Key` · `Content-Type: application/json` · `R7-Correlation-Id`; query params `format` (`csv`/`json`/`jsonl`) · `start` · `length`. Response JSON carries `items[].info[]` (`alias`, `type`, `id`) and `items[].data[]`.

### 6.12 Reference List [D]
`Name` · `Type` (immutable, "used in queries") · `Description` · `Tags` · `Use first row as column header` · `Field separator` · `File` (`.xlsx` / `.csv`) · `Submit` · actions: view contents · edit configuration (tags + description) · upload new data · delete.

---

## 7. Sources

| # | URL | Used for |
|---|---|---|
| 1 | https://docs.rapid7.com/insight/navigation-mapping/ | §1.2–§1.4, §3 — verbatim old→new page mapping |
| 2 | https://docs.rapid7.com/surface-command/ | §2.1–§2.15, §5.3 concepts, default connectors, filters, Query Builder, widgets |
| 3 | https://docs.rapid7.com/surface-command/manage-external-assets/ | §2.5–§2.9, §2.16, §5.2 statuses, bulk `Change Status`, seeds, correlation, ASN attribution |
| 4 | https://docs.rapid7.com/surface-command/assets/ | §2.3–§2.4, `Sources` coverage filters, panel capabilities, remediations, tags |
| 5 | https://docs.rapid7.com/surface-command/workspace-queries/ | §2.10–§2.12, filter logic, Cypher behaviour, reference lists |
| 6 | https://docs.rapid7.com/surface-command/workflows/ | §2.13 list columns, panel tabs, component table |
| 7 | https://docs.rapid7.com/surface-command/connectors/ | §2.14–§2.15 panel tabs, type statistics, import-feed rules |
| 8 | https://docs.rapid7.com/surface-command/dashboards-widgets/ | §2.2, §2.11 widget/dashboard management verbs |
| 9 | https://docs.rapid7.com/surface-command/explore-unified-properties/ | §2.10, §5.3 fulfillment strategies, ML normalization |
| 10 | https://docs.rapid7.com/surface-command/asm-type-system/ | §1.5 note, §5.3 best-rules + subtype priority, property model |
| 11 | https://docs.rapid7.com/surface-command/explore-attack-surface/ | §3.1 Overview band definitions |
| 12 | https://docs.rapid7.com/surface-command/query-attack-surface-with-api/ | §2.3–§2.4 Asset/Identity column lists + identifiers, §6.11 API contract |
| 13 | https://docs.rapid7.com/surface-command-offering/quick-start-guide/ | §2.1 home widgets, Filter Table concept, module list |
| 14 | https://docs.rapid7.com/surface-command-offering/ | §3 product module names (Active Risk, Exposure Management Dashboard, Remediation Hub) |
| 15 | https://docs.rapid7.com/insight/releasenotes-2025sep/ | §2.9 Vector Command Advanced / Red Team Findings copy |
| 16 | https://docs.rapid7.com/insight/release-notes-2026-april/ | §2.16 dynamic seed queries, ASM 1.0.904–906 UI fixes, connector churn |
| 17 | https://github.com/rapid7/r7-surcom-connectors | `[CODE]` evidence — public connector type YAML (`x-samos-table` / `x-samos-detail` / `x-samos-fulfills`) for Certificate, Domain, IpAddress |
| 18 | `.research/ui/desktop_1…10.png`, `.research/r7/r7_1…15.png` | all `[SCREEN]` strings and routes |

---

## 8. Open gaps to close with new captures

1. **Certificates and Domains column *order*** (§2.6/§2.7) — the field set is now `[CODE]`-verified, but the built-in `Surface Command Built-ins` type YAML (which defines the shipped `x-samos-table`) is not published; only third-party connector lists are. Capture the live page to freeze ordering.
2. The **clipped right-hand column** on `Network Services` and `IP Addresses` (both tables run past the viewport in every capture).
3. Whether the **standalone** `Overview` page equals the Command Platform `Attack Surface` overview or is a widget grid only (§2.1).
4. Exact **Saved Queries** and **Reference Lists** table columns and row-action icons (§2.11/§2.12).
5. **Vector Command / Red Team Findings** real UI — spec §9–§11 are `[RECONSTRUCTED]`; only the license gate, the `Findings > Red Team Findings` path and the status vocabulary are `[DOC]`.
6. `Orchestrators` page (documented under `Data Connectors`, absent from the standalone sidebar).
7. Whether the standalone sidebar also exposes `Discovery Seeds` as a nav item in the current build (absent in all five captures that show the full sidebar).
8. The exact **Shell B routes** for Assets, Identities, Workspace, Saved Queries, Reference Lists, Workflows, Connectors and Overview (§1.5) — only three routes were ever visible in an address-bar tooltip.

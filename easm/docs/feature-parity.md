# FireCompass + Rapid7 Surface Command — feature replication list

Sources: `~/Downloads/image-179…500.png` (FireCompass console), latest 10 Desktop screenshots
(Screenshot 2026-10-10 7:18–7:20 PM — Rapid7 "How to Master External Attack Surface Management").

## Branding / chrome (fixes)
- Navbar must match the app light theme (currently dark navy bar) — white topbar, hairline border.
- No FireCompass logo, wordmark, stroke-through-"o", or `© 2019-2024. FireCompass` footer.
- Product name: **Aether** (already used in app.js comments / localStorage keys).

## FireCompass feature list
| Feature | UI reference | Where it lands |
|---|---|---|
| Sidebar rail: Dashboard, Attack Surface, Internal Attack Surface, Playbooks (Launch New / Logs / Campaigns / Configure Smart Playbook), Risk Center, Search, Reports, Events, Manage, Beta, My Settings, Configuration, Old Portal | fc_image-500/400 | NAV (already mapped; add Dashboards, AI Pentest, Asset Graph) |
| Attack Surface > Domains with tabs: Domains · Sub Domains · Active IPs · Net Blocks · Open Ports · Applications · DNS Records · Leaked Credentials · APIs; "Filter by newly added"; Obs/Ins counters; cert expiry red/green notes; tag chips (CLOUDFLARE, TRANSIENT, +N) | fc_image-300 | `attacksurface` view — add section header + filter-by-newly-added |
| Risk Center: "N RISKS DISCOVERED", Risk Distribution by Severity stacked bar + legend %, search bar + Search/Filter/Download/Group-by, removable State/Severity chips, AI Assistant badge per row, state dropdown per row, insights icons | fc_image-179, fc_image-500 | `vulns` view |
| Events: Events Severity counters (Critical…Info coloured badges), Severity Timeline chart with Delta/Cumulative + Unique/Non-Unique toggles, events table (checkbox, star, Title, Event Type, Target, Severity, Updated At, Triaged) + Create/Upload Event, Search/Create Filter, Download | fc_image-400/200 | new `events` view (from /alerts + /changes) |
| Playbooks / Campaigns (AI-ML autonomous pentest): Attack Flow DAG (Start → steps → End, with branch-back edges), zoom controls, Configure & Launch form (Campaign name, Target Region, Execution Mode Fully Automated, Timeout — FireCompass's Access Key field is deliberately not replicated: Aether's campaign steps read stored scan evidence only, so nothing would ever use the credential and it would sit in a plaintext column) | fc_image-189 | new `pentest` view + `/api/easm/pentest` endpoints |

## Rapid7 Surface Command feature list
| Feature | UI reference | Where it lands |
|---|---|---|
| EASM Summary: Total External IPs / Total Network Services / Total Certs / Total Domains & Subdomains KPI tiles + Network Services Trend line chart | desktop_3 | new `dashboards` view |
| EASM Vulnerability Insights: Services with Critical CVEs table (Name, Id, Max CVSS), Total CVEs on Network Services (blue tile), Services with CISA KEV (blue tile), CVEs on Services Trend, Non 80/443 Vulnerabilities (blue tile) | desktop_2 | `dashboards` |
| EASM Risky Service Insights: Total Risky Services (red tile), Total non-SSH Risky (dark tile), Risky Services by Port pie, Risky Database Services, RDP Services, Risky Services Trend | desktop_1 | `dashboards` |
| EASM Application Insights: Nginx / Apache / IIS Versions; provider pie | desktop_2 | `dashboards` |
| Network Services table: IP Address, Port Number, Hostname, Service Name, Application Protocol + row workflows menu (Create ServiceNow Incident, Send Email, Tag Object, Write to Google Sheet, Create Service Ticket, Manage Orphan/Shadow IT) | desktop_4 | `hosts`/ports section |
| IP Addresses table (IP, Version, Network, Public?, Cloud) + right detail panel (General / DNS tabs, CIDR, ASN, Registry, Country, Cloud Provider) | desktop_6 | asset page / IP detail |
| Asset relationship graph: typed nodes (IP, netblock, AS, host) with Types / Hidden nodes pills, zoom/fit/clean controls | desktop_5 | new `assetgraph` view |
| Left nav: Overview, Dashboards, Internal Attack Surface (Assets, Identities), External Attack Surface (Network Services, Certificates, Domains, IP Addresses, Vector Command), Queries, Workflows, Configurations | desktop_1-6 | NAV ordering |

## Implementation notes
- Backend: `GET /api/easm/dashboards` (all Rapid7 tiles computed from existing tables),
  `GET /api/easm/events` (alerts+changes unified, severity counts + weekly timeline),
  `pentest_campaigns` table + `GET/POST /api/easm/pentest`, `POST /api/easm/pentest/{id}/run|stop`, `DELETE`.
- Frontend stays vanilla JS + Tailwind + Chart.js; new views: `dashboards`, `events`, `pentest`, `assetgraph`.
- Theme: white navbar, no vendor logos; keep existing token names (bg/surface/accent…).

# Workspace coverage and preview boundaries

The Page directory is a searchable map of the configured application, not a new authorization layer. Router aliases and existing routes remain in place. The service still enforces roles and edition switches.

| Area | Existing surfaces to preserve in the installed app |
| --- | --- |
| Overview and operations | Overview, Dashboards, Scan History, Scan Console, Scan Artifacts, Scan Policies |
| Inventory | Assets, IP Addresses, Network Services, Telecom, Domains, Attribution Review, Recon intelligence, Certificates, Screenshots, Technologies, Identities |
| Risk | Vulnerabilities, Takeover Risk, Events |
| Query and administration | Query Builder, Saved Queries, Reference Lists, Workflows, Import Feeds, Connectors, Scanners, Settings |
| Labs and administrator pages | AI Center, Vector Command, Anomaly, SSO, Users, Audit |
| Existing detail links and legacy aliases | Hosts, Ports, Web, Findings, Changes, Alerts, Relationship Graph, Surface/Targets, map and retained aliases |

The private demo uses only synthetic records. Review screens, search, filtering, paging, sorting, report views and read-only detail panels are appropriate for the demo. Pages that start jobs or require operational configuration, live credentials, uploads, attack-path generation or write access remain app-only. The demo API never forwards a request, and rejects all mutations. Role and edition differences limit what the installed app shows.

## Operator acceptance checks

- A page can be found by task language or by its name; an unavailable demo page is labeled, not a dead link.
- Mobile navigation opens and closes with focus visible. A modal keeps Tab within itself; Escape closes only the top overlay. After dismissal, focus returns to its trigger when that trigger is still present.
- Dashboard counts and first drill-down rows apply the same evidence criteria. Saved filters must not silently hide records when a dashboard card is opened.
- Telecom keeps recorded reachability separate from current approval, ownership and freshness. A 30-day age cue is a review policy, not proof of closure or a network compliance finding. A service observation is not proof of its telecom function.
- Importing a scanner report refreshes evidence but cannot silently undo accepted risk, in-progress work or a fixed disposition.

Design references: [Microsoft Defender EASM inventory filters](https://learn.microsoft.com/en-us/azure/external-attack-surface-management/inventory-filters), [Rapid7 Workspace and Queries](https://docs.rapid7.com/surface-command/workspace-queries/), [WCAG 2.2](https://www.w3.org/TR/WCAG22/).

Scan History displays recent recorded terminal outcomes and reported counters. Recorded failure statuses may change after a retry. A successful run, a responsive-address count, or no diagnostics does not prove complete coverage. The report does not expose command arguments, raw output, retry controls, or trigger work.

## Release verification matrix

| Area | Verified against synthetic data | Still required before installed acceptance |
| --- | --- | --- |
| Navigation and reporting | The current sample route contract exposes 30 routes: 29 linked pages plus the Page directory itself; 9 other directory entries are labeled App only. Registration does not prove every interaction works. | Desktop and Android with real viewer and operator roles. |
| Inventory, findings and telecom | Evidence totals, owner/scope separation, declarations, and disposition retention tested. | Representative inventory latency and owner approval workflow. |
| Events and dashboard history | Demo source/status filters use the fixed snapshot. History sorts by actual UTC instants and excludes future completions. | Operator-visible event counts and filters against deployed data. |
| Screenshots | Recorded gallery renders in the demo; failing API requests use the shared retry state. | Installed retry and true empty state under real permissions. |
| Connectors, administration and operational changes | Intentionally not exercised by the read-only preview. | Installed access, permission, audit trail and approved staging validation. |

Preview loading checks do not establish that every control works or that an installed release is ready. No active acquisition changes were made.

### Saved findings links and viewer controls

Cookie-auth tests exercise the actual EASM API against disposable SQLite: unsigned requests are denied, viewer and admin see the same reporting data, admin-only Users and Audit reads remain restricted, and viewer logout does not invalidate the admin session. No app startup or live services are required.

For browser regression, open a fresh tab with `#remediation?kev=1&status=open&evidence=all`. Verify it becomes `#vulns?kev=1&status=open&evidence=all` and keeps the KEV filter after reload. As a Viewer, apply a column filter and use **Clear filters**; both are view-only controls. A reload after clearing must not restore the bookmark's former filters. Test directory SSO separately against a configured staging identity provider; the synthetic check does not validate that round trip.

### External ownership queue

Overview → **External-scope assets without an owner** opens IP Addresses filtered to external scope and unassigned ownership. The number uses the same current-inventory relation as the drill-down; an inherited scope owner satisfies the filter, and down, internal and unknown-scope rows are excluded. This is a handoff queue, not a finding of public reachability. The separate **All assets without an owner** view still includes missing owners in every scope.

Overview's passive-only host count excludes a host with any recorded open active evidence, even if a different service on that host has a passive claim. A closed active record does not exclude a host. Service-level counts are unaffected.

### Telecom owner declaration renewal

In **Telecom → Operator work queues**, **Overdue owner declarations** lists observations with a matched declaration whose UTC review date has passed. The due date itself is not overdue. Future or missing declarations and invalid configuration do not appear in the renewal queue. Open it directly with `#telecom?queue=renew-declaration`; **Prepare handoff** includes the renewal action without sending anything. A renewal flag is not a boundary discrepancy, public-exposure finding, or change in recorded reachability.

**Owner declarations due soon** covers exact-matched current declarations whose review date falls between today and 30 days ahead, inclusive, in UTC. It is separate from the overdue queue, but an observation may also need a boundary review. The tile counts matching observations, so multiple observations of one asset can share a declaration. Open it directly with `#telecom?queue=upcoming-declarations`. Opening the queue, or preparing its local handoff text, does not renew a declaration or send a message.

### Telecom evidence scope mismatches

When a Telecom hint and its only linked service record have different recorded scope IDs, **Evidence scope mismatches** flags the observation for review. Its original scope and owner are retained, but the other scope's state, transport and observation time are not attributed to it. It is excluded from observed reachability counts and remains in **Evidence to verify**. The queue can be opened via `#telecom?queue=review-evidence-scope` and included in a local handoff draft. Different runs in the same scope are not a scope mismatch; missing run provenance and ambiguous transports are not used to infer one. This check is not proof of current access or authorization.

### Asset observation age

Overview classifies stored, timezone-aware observation dates for assets marked current in inventory. Exactly 30 days old counts as recent; older is stale. Missing, malformed, timezone-free and future dates are unknown. The latest value is the latest valid instant, reported in UTC. These dates do not establish current reachability. The frequently polled status endpoint does not do this calculation.

### Telecom handoff workload

A Telecom handoff draft starts with observation and distinct-IP counts by recorded owner and ownership source. Direct and inherited labels remain separate; an IP can appear in several groups. Unassigned observations are listed separately, and all matching observation details remain in the draft. Owner labels are not recipient identities. Check what each recipient is permitted to see before sharing a mixed-owner draft. The existing 50-observation limit applies; nothing is sent automatically.

Run the synthetic renderer check with `node --test easm/tests/js/telecom_handoff.test.cjs`.

When the observation lacks a recorded scan scope, the displayed inventory scope remains a fallback, not proof of origin. Known conflicting service scope still blocks a reachability claim for that display. Multiple transports with mixed scope cannot establish closure.

### Overview review workflow

Use the top metrics to identify what needs attention, then open a review queue or an evidence category. The evidence bar describes the distribution of recorded service rows, not a trend, risk score, or assertion of live reachability. The text legend is authoritative and opens the existing evidence filters; observation age is informational. The TLS and change-history links intentionally open the corresponding broader reports.

The layout draws on [Rapid7's dashboard sections](https://docs.rapid7.com/surface-command/dashboards-widgets/) and [Defender EASM's inventory drill-downs](https://learn.microsoft.com/en-us/azure/external-attack-surface-management/understanding-dashboards), while retaining Aether's design and routes.

### Surface workspace and Telecom properties

The desktop toolbar and compact navigation group existing pages without changing access. Overview shows four exposure indicators and ranked inventory-scope bars built from recorded counts; its evidence rows open the corresponding filtered service lists. IP Addresses shows the active saved-link filters beside the search and keeps the IP identity visible while scrolling across columns.

In Telecom, **View evidence** opens a searchable read-only properties drawer. Observation details, linked evidence, and ownership are separate. Missing, ambiguous and cross-scope evidence cannot supply a corroborating date or transport. Press Escape to return to the matching row without changing the queue.

Visual and interaction references: [Rapid7 external attack surface dashboard](https://docs.rapid7.com/surface-command/explore-attack-surface/) and [external asset properties](https://docs.rapid7.com/surface-command/manage-external-assets/#view-properties).

### Overview comparison and sample-only views

Overview follows the [published Rapid7 dashboard reference](https://docs.rapid7.com/images/surface-command/ext-attack-surface-dash.png) more closely in its palette, stacked metrics, and chart-and-table layout. It uses recorded service counts; when optional analytics are unavailable, the inventory and triage links still render. The elevated-risk comparison and high-risk queue have different documented thresholds.

The hosted sample can display restricted versions of Scan Artifacts, Attribution Review, Saved Queries, Reference Lists, Connectors, Scan Policies, and Scanners. These pages show sample records or catalog details only. They do not expose raw scan artifacts, credentials, target lookup, or operational controls. The installed EASM views remain independently role-gated. Preview viewers can run a query over the bundled inventory without saving it or contacting a target.

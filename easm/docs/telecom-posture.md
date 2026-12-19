# Telecom exposure triage

Open **Telecom exposure triage** from the Attack Surface overview. This view reads existing inventory; it does not launch a scan or add targets.

- **Observed in external scope** means the inventory reports reachability and the observation is linked to an external scope. It is not proof that the service is reachable from the public internet, that the scope is approved, or that a vulnerability exists. Check the scanner's vantage point and the approved network design.
- **Needs evidence** includes passive-only claims, unverified records, missing or closed service records, and observations where more than one transport is recorded and the underlying match cannot be attributed to one of them.
- **Possible network role** is a classification hint, not an asset identity. Review it with the scope owner. For example, routing and voice edge services can be intentionally reachable within approved peering or interconnect arrangements. For core and management observations, compare the service with your segmentation and management-access design.
- **No observations** means no relevant observation was recorded, not that the network is clear of exposures.

The existing CrowdStrike console link remains optional and read-only. Configure `EASM_CONSOLE_DB` or the existing `console_db` setting to use it. Spotlight counts are available independently of the detections table when Spotlight data is present and detection enrichment is enabled. Missing inventory is distinct from 0% coverage. No new credentials or scopes are needed for this change.

Dashboard trends show first-seen records accumulated within the last 30 days that still match the named category. They are not historical counts of all services that were open on each date. Open CVE records on non-web port numbers count once even if both TCP and UDP appear in the service inventory.

Design references: [Microsoft Defender EASM inventory states](https://learn.microsoft.com/en-gb/azure/external-attack-surface-management/understanding-inventory-assets), [Microsoft Defender EASM dashboards](https://learn.microsoft.com/en-us/azure/external-attack-surface-management/understanding-dashboards), and [GSMA FS.40 5G Security Guide](https://www.gsma.com/solutions-and-impact/technologies/security/gsma_resources/5g-security-guide-version-3-0/).

## Verification

Use synthetic inventory via the API tests; no live targets or Falcon tenant are required:

```sh
python -m pip install -r easm/requirements.txt httpx
python -m unittest -v easm.tests.test_posture_reporting
node --check easm/static/app.js
```

## Overview and ownership

The Posture overview uses one summary request. The navigation's live counters use a separate, smaller endpoint and no longer recalculate reports or download inventory on each poll.

Business ownership is separate from the organization reported by network registration sources. An explicit asset owner takes precedence over the assigned scope owner, and a missing scope stays unknown. Filter the asset inventory by scope or ownership from the overview. A scope is a source of context, not proof of public reachability or permission to scan.

The Telecom panel combines evidence, network-role and scope filters with name, IP, service and owner search. It renders up to 25 matching rows at a time; counts reflect the full fetched inventory.

## Shared workspace refresh

The app-wide workspace now uses the same panel, table-header, button, sidebar and page-title styles across EASM routes. Telecom is a first-class inventory page. On phones the drawer can be closed with Escape, and a hidden drawer is no longer focusable. The current destination is exposed to assistive technology and the fixed footer no longer covers table controls.

## Owner declarations (optional, read-only)

A declaration records the asset owner's stated role, intended boundary, and optional asset audience. It is never derived from a service hint, port, hostname, ASN or registered organization. It does not change who owns a scope, its approval, scanner inputs, severity, or findings. It annotates existing Telecom rows; it does not add assets.

A deployment operator can set `EASM_TELECOM_ATTESTATIONS` in the **EASM server process environment** from a change-reviewed inventory record approved by the asset owner. This release has no UI or HTTP write path and does not authenticate the owner or digitally verify their approval. Keep approval records and operator change history in your existing inventory system. Use the same value on all server replicas, load it on restart, and do not put operational inventory in Git, screenshots or demo fixtures. Example with documentation-only values:

```json
[
  {
    "ip": "192.0.2.42",
    "first_seen": "2026-12-01T09:00:00+00:00",
    "scope_id": 7,
    "scope_value": "example.net",
    "role": "interconnect",
    "boundary": "partner",
    "asset_audience": "partner-managed",
    "attested_on": "2026-12-10",
    "review_by": "2027-01-10"
  }
]
```

- Copy the canonical address and exact timestamp stored on the **current inventory host** (including timezone), and the ID and value of that host's current scope. A finding tied to a different scope does not inherit the declaration. Review or remove declarations when assignments change or several functions share a host; this is a single asset-level declaration, not a service-level identity.
- Allowed roles: `core`, `interconnect`, `management`, `subscriber`, `voice`, `messaging`, `transport`. Allowed boundaries: `private`, `partner`, `public` (public-facing *intended*). Dates are UTC; review is due by the end of the recorded UTC day. Only current declarations can create a comparison cue.
- A current, exact-matched declaration has `attestation.renewal_due_soon=true` when its review date is today or up to 30 UTC calendar days ahead, inclusive. An overdue, future, invalid, or unmatched declaration has no flag. It does not change evidence cues or scanner scope. The Telecom queue counts matching observations, not distinct assets or declarations.
- Optional `asset_audience` values: `operator-infrastructure`, `customer-premises`, or `partner-managed`. Omit it if the asset owner has not declared one or the classification is ambiguous. It is not inferred from observations or used for scope approval or review-queue decisions. The observation must be linked to a recorded run in the asset's current scope and have a valid last-seen timestamp within the current inventory record's lifetime. If the inventory declaration exists but the observation lacks that provenance, its attestation status is `unbound`: the observation, evidence drawer and handoff do not inherit role, intended boundary, review date, audience, or a renewal/boundary action. This says nothing about other observations on the current asset. Expired, future, and unmatched declarations do not provide an audience.
- The review queue requires a recent, singly attributable active observation and linked service record from the same recorded run on the current external-labeled scope, with evidence recorded after the UTC day of the declaration. This asks the operator to compare evidence with intended private or partner access; it does **not** prove where the measurement was taken, public access, a policy violation, or compliance. An absent cue is not a clearance. Current scope labels are not historical snapshots.
- Unset the variable to turn it off. Malformed configurations, duplicate JSON fields or identity keys, and oversized input (more than 500 records or 65,536 characters) are rejected as a whole. The UI does not show the raw config, but existing authorized inventory viewers can read matched role, boundary, dates, and any declared asset audience. Keep contacts, customer identifiers, partner details and credentials out.


### Inventory declaration renewals

The authenticated Telecom report also includes `declaration_renewals`, a read-only inventory
worklist separate from the observation queues. A row means **one exact current host declaration**
is due today or within 30 calendar days in UTC. The asset can have zero matching observations;
the last recorded up/down state is not a retirement decision. `matching_observations` counts only
open Telecom observations bound to the same inventory generation and scope. Multiple observations
do not duplicate a declaration. Rows are ordered by review date and then address. This report does
not find assets, confirm ownership at observation time, grant access, renew declarations or send
notifications. Disabled or malformed configuration returns a null count; a valid configuration
with no eligible inventory records returns zero.

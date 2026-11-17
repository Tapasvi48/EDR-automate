# SOC operations, detection use cases & SOAR

This note covers the SOC-operations work added on top of the Splunk sync: what it does, how the SOAR
integration is used, which numbers are real vs. simulated, and the pending next steps.

## What was added

### 1. Inventory ↔ EDR columns (data cleanliness)
The per-LOB **Inventory** table and its Excel export now show the uploaded sheet's own values for EDR feasibility,
not the console's computed verdict:

- **EDR status** – from CrowdStrike (unchanged).
- **OS** and **EDR feasible** – the values from the uploaded sheet (`inventory_current.os`, `edr_feasible`).
- **Match by** – the one derived column: how the node was matched to a Falcon agent (connection IP, hostname, NAT…).
- The computed columns (`feasible`, `feasibility reason`, `OS (resolved)`, `OS source`, `verification`) are hidden by
  default; they can still be toggled on with the **Columns** menu, and remain in the Coverage report.

> Coverage % still uses *decided* feasibility (the engine is unchanged); only the Inventory table/export display changed.

### 2. SOC operations tab (`/splunk/?tab=socops`)
Headline lifecycle and workload metrics over a selectable window:

| Metric | Source | Notes |
|---|---|---|
| **MTTR** | `closed_at − created_at` over closed notables | Measured. |
| **MTTD** | detection latency per notable | **Not exposed by the ES `notable` macro** → "–" in real mode, simulated in sample data. |
| **Use cases** | `splunk_use_cases` | enabled / disabled / scheduled. |
| **Detections** | `splunk_notables` | open, closed, crit/high, unassigned. |
| **Analyst workload** | notables grouped by owner | the queue SOAR balances against. |

Plus a detections-per-day trend and MTTR-by-urgency breakdown.

### 3. Detection use cases (`/splunk/?tab=usecases`)
The ES correlation-search catalogue, synced into `splunk_use_cases`, with a **change feed**
(`splunk_use_case_changes`) that records detections added / removed / enabled / disabled / edited between syncs.

### 4. Analyst roster + status
`splunk_analysts`: name, email, shift, **status** (`available` / `busy` / `break` / `offline`), `max_load`,
`splunk_owner` (how they appear as a notable owner). Managed inline on the SOC operations tab.

### 5. Editable sync queries
Every sync step's SPL is viewable **and editable** under **Sync → Queries this sync runs**. Overrides are stored in
`splunk_query_overrides`, applied at the single point both the plan and the runner read (`splunk_sync.queries`), so they
can never diverge. The computed time range is preserved; only the search body changes. Writing/side-effecting commands
(`outputlookup`, `collect`, `delete`, `sendemail`, `script`, …) are rejected (`validate_spl`). Reset restores the
built-in search.

## SOAR integration

Authenticated with a generated key (settings `soar_api_key`, shown/rotated on the SOC operations tab) in the
`X-SOAR-Key` header. `/api/soar/*` is exempt from the console's optional Basic auth.

- `GET /api/soar/analysts` → roster with status, current open load and spare capacity.
- `POST /api/soar/allocate` body `{ "incident": "INC-123", "urgency": "high" }`
  → assigns the incident to the **least-loaded available analyst with spare capacity**, atomically (a process lock
  serialises the load-read + slot-write so two incidents can't be handed the same analyst), and returns the chosen
  analyst. Returns `{"allocated": false}` when no available analyst has capacity.

Example:
```bash
curl -s -X POST http://<console>/api/soar/allocate \
  -H "X-SOAR-Key: $SOAR_KEY" -H 'Content-Type: application/json' \
  -d '{"incident":"INC-5521","urgency":"high"}'
```

## Database migration

Additive and idempotent, applied by `splunk_sync.ensure()` (new tables + `ALTER` guarded by `PRAGMA table_info`):
`splunk_use_cases`, `splunk_use_case_changes`, `splunk_analysts`, `splunk_allocations`, `splunk_query_overrides`, and
columns `first_fetch_at` / `closed_at` / `detect_latency_s` on `splunk_notables`. New read endpoints are server-side
paged and the new tables are indexed. Back up `data/edr_assets.db` before first run (a timestamped copy was made).

## Pending next steps

1. **Real MTTD.** Pull the ES incident-review history (`notable` → first `_time` vs. review timestamps) in a dedicated
   step so MTTD is measured, not blank. The `detect_latency_s` column is already in place to receive it.
2. **Verify the ES SPL against a live instance.** The use-case search and notable field names are ES-version-specific
   and shipped as editable defaults. Confirm `action.correlationsearch.*`, `security_domain`, `severity`, and the
   `notable` macro fields on the target ES, then adjust the defaults.
3. **Analyst identity / login.** Status is set by whoever opens the console (no per-user auth yet). Tie `splunk_analysts`
   to an SSO identity so each analyst sets only their own status, and audit who changed it.
4. **Shift & capacity model.** `max_load` is a flat number; add shift windows so "available" respects on-call rosters,
   and let allocation prefer same-shift analysts.
5. **Allocation feedback loop.** Write the allocation back to ES (owner assignment) rather than only recording it
   locally, and reconcile when ES later changes the owner.
6. **Scale to Postgres.** The allocation lock is in-process (single uvicorn worker). For multiple workers, move the
   critical section to a DB transaction (`SELECT … FOR UPDATE`) and migrate SQLite → Postgres.
7. **Use-case → notable linkage.** Join notables to their originating use case (by `rule`/search name) to show
   per-use-case volume, MTTR and false-positive rate.

## Known logical fixes made

- **Sync settings form could clobber the schedule.** Opening `?tab=sync` directly mounted the form before the server
  state loaded, seeding it with defaults (60 min / 24 h); saving then overwrote the stored schedule. The form now waits
  for the server values before it is editable.
- **`set_settings` silently dropped unregistered keys.** `soar_api_key` is now registered in `DEFAULT_SETTINGS` so it
  persists (the same mechanism every setting relies on).

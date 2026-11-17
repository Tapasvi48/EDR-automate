# Pending work — EDR Asset Console (`app/`)

Non-AI pending items for the CrowdStrike automation console, plus the bugs fixed in this pass. Grounded in a sweep of
the running app (189 GET routes smoke-tested), `pyflakes app/*.py`, the test layout and the CI config.

## Asset 360 (`/ip-search/`) — this pass

**Implemented**
- **Timeline tab** — a chronological activity feed per asset (detections, NDR alerts, Spotlight vulns, VA scans, agent
  lifecycle events), grouped by day, with a 30/90/365-day range. The backend (`/api/fabric/timeline`) already existed
  but was never surfaced in Asset 360 (the `History` icon was imported and unused). (`frontend/src/views/ip-search.tsx`)
- **Readable agent events** — the timeline showed raw JSON (`new {"hostname":…}`); now "Agent first seen · HOST",
  "Went offline", etc. (`app/fabric.py: _agent_event_text`)

**Bug fixed**
- **Asset 360 crashed on the Timeline tab** — `Segmented` options were passed as `{value,label}` objects, but the
  component destructures each as a `[value,label]` tuple (`object is not iterable`). Fixed to tuples.

**Asset 360 — features added (second pass)**
- **Analyst notes** — add / list / delete free-text notes per asset (`asset_notes`). Shown on the Overview.
- **Tags** — free-form labels per asset with add/remove and a tag cloud (`asset_tags`).
- **Watchlist** — a Watch toggle per asset and a watchlist on the search landing, joined to the registry for live
  EDR / exposure / crit-high status (`asset_watch`). Replaces the old plain empty state.
- **Timeline kind filter** — click a kind chip to filter the activity feed; "clear filter" to reset.
- Backend in `app/asset_meta.py`; demo data seeded by `demo.seed_asset_meta`; tests in `tests/test_meta_assets.py`.

**Asset 360 — still worth adding**
1. **Timeline export** — include the activity timeline in the Evidence pack / a CSV, and add inventory-version-change
   events to it.
2. **Compare two assets** side by side.
3. **Embed the fabric graph** in the Related-assets tab (currently a table).
4. *(Not doing: live Falcon actions / network containment / RTR — no RTR in this environment.)*

## EDR lookup — telco Hostname + O&M IP matcher (this pass)

The **EDR lookup** upload (Upload page → "EDR lookup (match a list)") now uses a stateful, order-independent matcher
when **both** a hostname and an IP/O&M-IP column are mapped, built for telco inventories where the same hostname and the
same private IP both repeat (multi-NIC O&M / signalling planes, IP reuse across VRFs). `app/edrlookup.py`:

1. **Exact duplicates** (same Hostname *and* O&M IP) are removed first and listed on a "Removed duplicates" sheet.
2. **Connection IP + hostname** — the strongest match.
3. **Hostname + a secondary NIC IP** of the same agent (connection/local/earlier-connection history, excluding
   `external_ip` and `dup_ip_exclude`); if that agent was already matched, the row is flagged as an extra NIC of the
   same host (so it doesn't inflate the installed count).
4. **Hostname only** (O&M IP on no agent) — or, if an agent of that name was already matched, flagged a duplicate /
   different node; the remark distinguishes "IP not on any NIC" from "no NIC list fetched for that agent".
5. **IP only, hostname differs** — or, if that IP was already matched, flagged an **IP duplicate** (not re-matched).
6. **Not found.**

Every row gets a single derived **"Match by"** column explaining the verdict, and the export carries a summary that
counts **distinct agents** (not rows). Pure function `match_inventory(rows, idx)`; decision-table + shuffle tests in
`tests/test_telco_match.py` (37 tests total pass). Demo multi-NIC data seeded via `demo.seed_multi_nic`.

Still worth adding: possible-match review for near-miss hostnames (`abc` vs `abc1`) in this tool, and surfacing the
`match_count` / multiple-agents-at-one-IP ambiguity as its own column.

## Bugs fixed in this pass
- **`/api/edr-lookup/export` returned HTTP 500** when called without an uploaded-file token (`KeyError` on
  `data["token"]`). Now returns a clean `400` with a message. (`app/edrlookup.py`)
- **Sync settings form could overwrite the stored schedule.** Opening `/splunk/?tab=sync` directly seeded the form with
  defaults (60 min / 24 h) before the server state loaded; saving then clobbered the real schedule. The form now waits
  for the server values. (`frontend/src/views/splunk.tsx`)
- **`set_settings` silently dropped unregistered keys**, so the new `soar_api_key` never persisted. Registered it in
  `DEFAULT_SETTINGS`. (`app/config.py`)

## Pending — not started

### 1. Input hardening (robustness) — medium
~20 endpoints convert query params with a bare `int(p["x"])` (e.g. `app/registry.py`, `app/vulns.py`, `app/posture.py`,
`app/niam.py`, `app/commatrix.py`, `app/passive.py`, `app/main.py`). A crafted request like `?min_sev=abc` returns a
raw **500** instead of a **400**. Not reachable from the UI (values come from selects), but should be hardened with a
shared `int_param()` helper or guards. The SOC-ops endpoints added this pass already guard their inputs.

### 2. Testing & CI — high
- Only **2 test files for 56 backend modules** (`tests/test_feasibility.py`, `tests/test_splunk_ops.py`). Add coverage
  for the highest-value, highest-risk logic: inventory ↔ EDR matching (`inventory.refresh_matches`), the registry join,
  the Splunk sync steps, vulnerability import, and the communication-matrix parser.
- **No CI for this backend.** `.github/workflows/` only runs the separate **EASM** project. Add a workflow that runs
  `python -m unittest discover -s tests -t .` and `pyflakes app/*.py` on push / PR touching `app/**`.

### 3. Auth & multi-user identity — high
The console has only **optional HTTP Basic auth with one shared credential** (`APP_USERNAME`/`APP_PASSWORD`). There is
no per-user identity, roles, or audit trail. Needed so analyst status is set per person, edits (feasibility decisions,
inventory PATCH, query overrides) are attributable, and viewer vs. admin can be separated. Tie into SSO.

### 4. Scale & deployment — medium
- **Single worker assumed.** The SOAR allocation lock is in-process (`threading.Lock`). For multiple uvicorn workers or
  HA, move the critical section to a DB transaction (`SELECT … FOR UPDATE`).
- **SQLite → Postgres.** SQLite (WAL) is fine for one node; large tenants (lakhs of assets, concurrent writers) will
  want Postgres. The data layer is centralised in `app/db.py`, which eases the move.
- **No documented DB backup/restore routine** for `data/edr_assets.db` (a timestamped copy is made before migrations,
  but there is no scheduled backup).

### 5. SOC operations follow-ups (non-AI) — medium
From [docs/soc-operations.md](docs/soc-operations.md):
- Real **MTTD** from ES incident-review history (the `detect_latency_s` column is ready to receive it).
- **Verify the ES SPL** (correlation-search + notable field names) against a live Enterprise Security instance; they
  ship as editable, unverified defaults.
- **Write allocations back to ES** (set the notable owner) instead of only recording them locally; reconcile on change.
- **Shift / capacity model** so "available" respects on-call rosters and allocation prefers same-shift analysts.
- **Link notables to their originating use case** (by rule / search name) for per-use-case volume, MTTR and FP rate.

### 6. Operational / DX — low
- The in-app preview launcher (`.claude/launch.json → edr-dashboard`) fails under the macOS sandbox
  (`getcwd: Operation not permitted`); `./run.sh` from the repo root works. Worth a launch-config note.
- A few cosmetic `pyflakes` findings (unused locals in `db.py`, `threats.py`, `whois.py`; a stray `f` prefix in
  `vulns.py:505`) — harmless, clean up opportunistically.

## Explicitly out of scope here
AI / MCP features (Ask AI SOC, Falcon MCP, Splunk MCP, chat, hunt) — excluded per request.

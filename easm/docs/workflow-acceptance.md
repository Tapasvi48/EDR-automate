# EASM workflow acceptance

Use these criteria to check the desktop workspace. Verify with synthetic records; no live acquisition is needed to test these flows. See [workspace coverage](workspace-coverage.md) for route and edition details and [telecom posture](telecom-posture.md) for the declaration contract.

## Telecom: customer, operator, and partner assets

The business owner may declare the **asset audience** as **Customer premises**, **Operator infrastructure**, or **Partner-managed**. This is inventory context, separate from who owns the review, the asset's intended boundary, and the service or telecom-plane hints recorded by EASM. For example, provider-managed equipment deployed at a customer site may be declared Customer premises; it does not become Operator infrastructure just because the provider maintains it.

Treat the audience as current only when the declaration is in force on the current UTC day and binds to the exact inventory identity. For a Telecom observation, require a stored run from the same scope and a usable timezone-aware observation date from this inventory incarnation, no later than now. A category is never inferred from a port, IP address, ASN, domain, name, or scope label. Missing, expired, future, invalid, or mismatched declarations give **Unknown / needs review**; a historical observation does not prove an asset's function, public reachability, or current state. EASM augments inventory and owner review; it is not the source of truth for ownership, compliance or permission to scan.

The installed Viewer role has workspace-level access. An audience or owner filter is a review aid, **not tenant isolation**. Do not expose a mixed-customer workspace as a customer portal or forward mixed-owner drafts without checking the recipients' access.

## Release check matrix

| Priority and flow | Acceptance criteria |
| --- | --- |
| P0 · Page Directory → page | Each advertised route opens the expected view for that role and edition, or says **Installed app only** rather than linking to a dead page. Refresh and Back preserve supported hashes. Viewer cannot reach administrator screens or modify workspace records. |
| P0 · Overview → results | A link presented as a filtered queue opens the exact cohort represented in its count, including the same filters after reload. TLS expiry and seven-day change counts are indicators; links are explicitly labeled as opening the broader certificate and change-history reports. Missing data does not render as zero. |
| P0 · Telecom → declared audience | With matching synthetic current declarations, each of the three categories selects only its own records. Expired, future, missing, malformed and scope-mismatched examples stay Unknown, even if port and network data resemble a known category. Audience and owner choices compose with review filters but are not placed in shared links. |
| P1 · Telecom → View evidence → Back | Separate the recorded observation, linked evidence, and ownership/declaration. Do not fill in dates or transport from an ambiguous or cross-scope record. Escape closes the drawer and returns focus to its trigger without losing the review cohort. |
| P1 · Telecom → handoff draft | Select the same eligible observation IDs across pagination; summarize by exact owner and owner source; keep the 50-observation limit. Prepare a local draft only, without sending or changing any record. |

## What the checks prove

The hosted preview is an owner-only sample, with synthetic records and no credentials. The seven sample-only catalog views do not demonstrate installed operations; remaining installed-only and admin pages need a separate role/edition check. A loaded preview route does not certify production availability, live integrations, credentials, writes, tenant isolation or scanner behavior. Record browser checks against the preview build separately from local API and installed-role checks.

```sh
# Run from the repository root with the generated sample preview directory.
EASM_PREVIEW_DIR=/path/to/preview/dist node --test easm/tests/js/*.test.cjs
# Run in a Python environment with easm/requirements.txt and httpx installed.
python -m unittest -q easm.tests.test_auth easm.tests.test_installed_read_contract
```

### Saved inventory views

Saved Views on inventory tables are browser-local to the signed-in account. Viewers may apply existing presets; only administrators may create or delete them. A token sign-in or missing account identity cannot open local presets. Older origin-wide presets have no known owner: they remain untouched and are not listed or migrated. The synthetic preview has a read-only sample and never consults account presets. These controls separate accounts in the UI; they do not encrypt browser storage.

### IP inventory CSV

Export uses the visible data columns from the loaded page or checked rows, not the whole inventory. It includes recorded attribution, tags, and owner source without copying control labels or unselected options. Refresh after editing a row to load any newly stored values before exporting. Blank cells mean a value was not loaded; scope and global-address classification can explicitly be unknown.

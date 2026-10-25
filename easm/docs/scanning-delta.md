# Scanning — how Aether EASM measures, ages and reports change

## What a scan is
A scan is a discovery + assessment pass over the address space you added as a target (IP, CIDR, hostname, ASN or
domain). It never widens scope on its own. The phases are:

1. **Passive recon** — Shodan InternetDB, crt.sh, OTX, URLScan, SecurityTrails, HIBP and the other enabled sources.
   No packet is sent to the target. Results are labelled *claimed*, never open.
2. **Discovery** — naabu / masscan / nmap `-Pn` on the warm top-port set, sharded for large ranges.
3. **Active** — nmap `-sV` and safe scripts on ports discovery found.
4. **Enrichment** — HTTP(S) banners, TLS certificates, technology and headers (httpx, tlsx, sslscan, testssl.sh,
   nikto). A tool that is not installed is skipped, not silently counted.
5. **Deep** — nuclei templates, katana crawl and takeover checks when the policy and Settings allow them.

Every engine records a `source` token (`nmap`, `masscan`, `internetdb`, …). That token is what separates a measured
fact from a database claim throughout the UI.

## Policy modes
| Policy | Runs when | Sweep |
| --- | --- | --- |
| **On-demand** (`Scan now`) | operator action | policy's `ports` setting |
| **Weekly** | every enabled seed, 7 days after its last scan | `auto` by default |

`ports` has four values:

- `off` — known and warm ports only; never a full sweep.
- `top` — the warm top-port set every scan.
- `auto` — top ports every scan, full 1–65535 sweep only when `last_full_sweep_at` is older than
  `full_sweep_days` (30 by default). This is the mode a million-address seed must use.
- `full` — 1–65535 on every scan.

A stored weekly policy from an older build keeps its saved value. Change it in Policies if it was saved as `full`.

## Delta observation
Findings are diffed against the stored baseline per asset:

- New open port or new/again-seen finding → alert.
- A port or web fingerprint that an authoritative scan did not re-observe is aged out after `port_close_misses`
  consecutive scans; a passive/claimed row never proves a port closed.
- Certificate nearing expiry → alert.
- Asset IPs are recorded per scan (`asset_ips`) so a scoped scan's history is inspectable.
- Every alert and change is a triage item with an owner remark; closing requires a closure reason.

## Evidence classes
- **measured (active)** — our scanner observed it (`nmap`, `nuclei`, `httpx`, …).
- **passive** — a third-party database claims it (InternetDB, CT logs, OTX, …).
- **unverified** — discovery-only data where no service probe confirmed what the port is.

Claimed and unverified ports are shown with their state but are never counted as open ports, confirmed hosts or
measured findings. The dashboard totals and the asset/service tables use the same classification.

## Scan artifacts
Every tool invocation is kept as an artifact: tool, phase, command, exit status, duration, output tail and the
asset/IP it concerned. Artifacts are:

- streamed live in scan status (last 20 commands, 8 KB of output each), and
- stored durably for after-the-fact review (`GET /api/easm/scan/artifacts?job_id=…` or `?scan_id=…`).

Durable limits are operator-controlled, on Settings: `artifact_max_kb` per command, `artifact_max_rows` and
`artifact_max_mb` per scan, and `artifact_retention_days` (30 by default; old rows are pruned as later scans record
theirs). Output is tail-preserved so a crash or failure keeps the end of the tool's message rather than the first few
lines. The API cap is separate and fixed: one response carries at most 16 KB of output per command inside an 8 MB
budget, and a row shortened that way is labelled *shortened for this response* — command, exit code, duration and
stored byte count are always returned in full.

The **Scan Artifacts** page exposes run selection, per-tool filters, text search and expandable command output.
Only a running scan is offered as a live job — once it finishes, its commands carry the scan id and the run is the
same ledger. Dashboard running scans and completed runs link straight to the relevant artifacts.

## Performance and scale
- Discovery shards large ranges (`discovery_shard_ips`, default 65,536) and divides the rate across lanes.
- `full_sweep_live_only=1` finds live addresses with a cheap top-port/ping pass first; a /24 with 20 live hosts
  costs ~1.6M probes instead of ~16.8M for a blind full sweep.
- `passive_max_ips` (8,192) and `max_scope` (16,777,216) bound a single scan's work. A seed larger than the passive
  limit is still actively scannable, but passive lookups are skipped rather than issued per address.
- Scheduled scans are capped by `max_concurrent_scans` (3 by default).
- Asset and network-service tables page, search and sort in SQLite; they no longer fetch a fixed 5,000/10,000 rows
  and hide the rest.
- Asset lists aggregate findings, critical ports and last-change time in SQL, and batch the Nessus status lookup for
  the page instead of re-reading scan rows per asset.
- The dashboard is cached for 4 seconds while no scan is running.
- The watchlist flag, critical-only filter, new-port-in-7-days filter and tag filter are index-backed.

Known remaining limits: free-text search uses `LIKE '%…%'`; the unified event feed still materialises its filtered
set to build the severity/type/timeline aggregates; and very large exports are held in memory. These are the next
scale targets, not hidden behaviour.

## Optional DMZ / isolated scanner
Set `EASM_SANDBOX_IMAGE` to a scanner image that contains nmap, masscan/naabu, nuclei and the other tools. Every
active command is then run as:

```
docker run --rm --network=host --cap-add=NET_RAW --cap-add=NET_ADMIN \
  -v <host temp dir>:<host temp dir> ... <image> <original command>
```

Host directories that command arguments point into are mounted read-write at the same path, so nuclei URL lists,
nmap `-oX` output and masscan result files work unchanged. `EASM_SANDBOX_USER` optionally sets the container user
(default root, needed by some raw-socket tools).

This isolates the scanner process and its capabilities; it is **not** a remote scan agent. The EASM process, SQLite
database and result collection still run where the app runs. For a DMZ deployment:

1. Run the EASM app on a management host with no inbound internet access.
2. Point the Docker socket / sandbox image at the scan host, or run the app itself on the DMZ scan host and restrict
   its egress to the approved target ranges.
3. Keep the API/UI behind the organisation's reverse proxy and SSO; do not expose the database or Docker socket.

`GET /api/easm/integrations` reports whether sandboxing is enabled, the image name and Docker availability.

## Safety
Scanning is active reconnaissance only: service identification, safe templates and certificate/header review. There
is no exploitation, password guessing, denial of service or internal pivoting. Only add address space you are
authorised to test; the app refuses option-like and shell-like scope values and keeps every target inside the seed's
declared range.

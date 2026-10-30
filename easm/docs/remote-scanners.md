# Remote scanners

A remote scanner is a machine you control (a cloud probe, a branch host, a dedicated scan box) that runs the same
`easm/scanner.py` pipeline locally and uploads what it measured. The console keeps ownership of everything else:

- the inventory;
- the baseline diff (new and closed ports, findings, hosts);
- the Events feed;
- **alert delivery**.

The worker clears its own alert destinations before every job, so a remote scan can never page anyone twice.

```
console (8770)                                   scanner host
  Scan Console → "Run on: <scanner>"  ──queue──►  python -m easm.agent  (polls /next every 5 s)
  /nodes/<id>/next  ◄── heartbeat + claim ───────  runs scanner.run_scan() against a throw-away local DB
  /jobs/<id>/progress ◄── phase / counts / live rows every 10 s
  /jobs/<id>/result  ◄── hosts, ports, findings, web, sub-domains, artifacts (once)
  ingest → _apply_host() → changes / alerts exactly like a local scan
```

## Deploying a scanner

1. **Scanners → Add scanner.** Give it a name. The console shows the token once and generates two files for that
   scanner:
   - **`aether-scanner-<id>.env`** holding `EASM_CENTRAL_URL`, `EASM_NODE_ID`, `EASM_NODE_TOKEN` and `EASM_DB_PATH`.
     The URL is the one this console is reached at (`EASM_PUBLIC_URL` when set). A console on `localhost` is written
     as `host.docker.internal`, because a container's own `127.0.0.1` is the container.
   - **`docker-compose.yml`** with the image (`EASM_SCANNER_IMAGE`), raw-socket capabilities, a persistent volume and
     a healthcheck.

   Download both into one folder on the scanner host. A `docker run` command and a from-source command are under
   "Other ways to run it". The token is never on a command line, so it stays out of shell history, `ps` and
   `docker inspect` args.
2. Start it:
   ```
   chmod 600 aether-scanner-3.env
   docker compose pull
   docker compose up -d
   docker compose ps                                        # STATUS: healthy
   docker compose exec scanner python -m easm.agent --check
   ```
   `--check` calls `/api/easm/nodes/<id>/ping`, which authenticates the token and records a heartbeat without
   claiming a scan, and prints the console, the scanner name, the queue and the tools found:
   ```
   console : https://aether.example.com
   scanner : #3
   OK      : connected as "London probe"; 0 scan(s) queued
   tools   : nmap, masscan, nuclei, httpx, …
   ```
   A rejected token prints `FAILED : console answered HTTP 401 - token rejected`.
3. The deploy dialog turns green ("Connected from <hostname>") as soon as the worker first reaches the console, and
   the scanner shows **Online** on the Scanners page with its hostname, version and tools. A warning appears when
   nmap or nuclei is missing.

The healthcheck (`python -m easm.agent --health`) is healthy while the console has answered within the last two
minutes; the worker writes `/data/heartbeat` on every poll and progress report.

The worker needs outbound access to the targets and to the console's HTTPS URL. It needs no inbound port.

### Publishing the images

`easm/scripts/push-images.sh <registry>/<namespace> [tag]` builds and pushes two images, each for **linux/amd64 and
linux/arm64** (`PLATFORMS=` narrows it):

| Image | Dockerfile target | Contains |
|---|---|---|
| `aether-console` | `production` | The console only: API, web UI, database. **No scan tools.** Remote-only (`EASM_SCAN_MODE=remote`) and the experimental modules off (`EASM_EDITION=production`). |
| `aether-scanner` | `scanner` | Every scan tool (nmap, masscan, nuclei + templates, httpx, katana, subfinder, dnsx, nikto, testssl.sh, Chromium, …) and only the worker modules. No console code, no data. |

```
docker login <registry>
easm/scripts/push-images.sh <registry>/<namespace> [tag]
# console host: image <registry>/<namespace>/aether-console:<tag>
#               EASM_SCANNER_IMAGE=<registry>/<namespace>/aether-scanner:<tag>
```

Before pushing, the script builds both for this machine and refuses if the console image holds local data or scan
tools, or the scanner image holds console files. A reference `deploy/scanner/docker-compose.yml` and
`scanner.env.example` are in the repository.

### A remote-only console

With `EASM_SCAN_MODE=remote` (set in the `aether-console` image) the console never scans by itself. **Scan now**, a new
seed's first scan and the weekly scan are all queued on a scanner:

- the **default scanner** (star on the Scanners page; setting `default_scanner_id`) when one is chosen;
- otherwise the online scanner with the shortest queue;
- otherwise any registered scanner, and the job waits for it to come online.

With no scanner registered, a scan is refused with "No remote scanner is registered". The Connectors page shows the
tools the registered scanners report rather than this container's. The local development console (`console`
target, used by `easm/docker-compose.yml`) keeps the tools and scans by itself as before.

### TLS

Use an **HTTPS** console URL whenever the scanner is on another machine. The token, the scan settings (including
passive-source API keys) and every result cross that link. When the console URL is plain HTTP and not localhost, the
deploy dialog warns you.

Set `EASM_PUBLIC_URL=https://…` on the console so the generated commands use it. `EASM_NODE_INSECURE=1` skips
certificate verification for a self-signed console. Use it for testing only.

### Token handling

- Only a SHA-256 hash of the token is stored on the console.
- **Rotate token** (key icon on the Scanners page) issues a new token and stops the old one at once. Replace the env
  file on the scanner host and restart the worker. The scanner keeps its id, name and history.
- **Delete** a scanner to revoke it for good. A scanner with a queued or running scan cannot be deleted; cancel the
  scan first. Its dispatch history goes with it, but the hosts, ports and findings it measured stay.

### Registration is admin-initiated

A scanner exists only after an admin creates it on the console. There is no self-registration. This is deliberate:
anyone who can reach the console could otherwise enrol a machine and receive scan jobs, including the API keys in
the scan settings.

## Which scanner scans a seed

- **Pinned:** a seed can be pinned to one scanner when it is added (Add seeds → *Scan with*) or later on Scan Console
  (*Scanner* column). Every scan of it — the first one, Scan now and the weekly scan — then runs there.
- **Not pinned:** on a console with tools it scans locally; on a remote-only console it goes to the default scanner
  (star on the Scanners page), else the least-busy online one.
- **Scan Console → Run on** overrides both for one manual scan.
- **Deleting a seed** stops its scans first: a local scan is cancelled at its next checkpoint, a queued remote job
  is cancelled, a running one is asked to stop, and a result uploaded later for the deleted seed is discarded.

## Behaviour

- **One seed at a time per scanner.** Jobs for a scanner run in queue order. A seed that is already queued or running
  (on any scanner, or locally) cannot be queued again.
- **Policy:** the console sends the policy's effective settings with the job, so the scanner runs exactly the tools
  the On-demand policy names.
- **Cancel:** a queued job is cancelled at once. A running job is asked to stop and the worker stops at its next
  checkpoint; the partial results are stored but never alert.
- **Offline hosts:** the worker starts from an empty database, so the console decides "host went offline". A host
  missing from `port_close_misses` consecutive authoritative remote runs is marked offline.

## Failure handling

| Situation | What happens |
|---|---|
| Nobody claims a queued job | It closes as failed after `EASM_NODE_QUEUE_TTL` (24 h): "No scanner picked this scan up". |
| A running scanner stops heartbeating | After `EASM_NODE_STALE_SECONDS` (15 min) the job closes as failed. |
| …and that scanner later finishes and uploads | The late result is accepted and ingested ("Late result accepted after a heartbeat gap"). It is not dropped. |
| The upload fails (network, 5xx) | The worker retries with backoff (15 s doubling to 5 min), up to `EASM_NODE_UPLOAD_RETRIES` attempts (40). |
| The upload is rejected (401 / 403: token rotated or scanner deleted) | No retry. |
| Retries run out, or the token was rejected | The results are saved to `unsent-job-<id>.json` beside the worker database. The worker log prints the `curl` command that re-uploads them. |
| A retried upload after a dropped response | Ingested once; the repeat is answered as a duplicate. |
| Very large results | All hosts, ports and findings are stored. Command artifacts are capped at 3,000 per job and 8 KB of output each. |

The console keeps the last `EASM_NODE_KEEP_FINISHED` (500) finished dispatch records per scanner. The scans and
everything they measured are kept.

## Environment variables

| Where | Variable | Default | Meaning |
|---|---|---|---|
| scanner | `EASM_CENTRAL_URL` | — | Console base URL (`https://…`) |
| scanner | `EASM_NODE_ID` / `EASM_NODE_TOKEN` | — | From the deploy dialog |
| scanner | `EASM_DB_PATH` | `easm/data/agent.db` | The worker's own throw-away database |
| scanner | `EASM_NODE_POLL` | 5 | Seconds between polls when idle |
| scanner | `EASM_NODE_HEARTBEAT` | 10 | Seconds between progress heartbeats |
| scanner | `EASM_NODE_UPLOAD_RETRIES` | 40 | Upload attempts before saving the results to a file |
| scanner | `EASM_NODE_INSECURE` | 0 | 1 = do not verify the console's TLS certificate (testing only) |
| console | `EASM_PUBLIC_URL` | request URL | URL the generated commands point the scanner at |
| console | `EASM_SCANNER_IMAGE` | `aether-scanner:latest` | Image in the generated compose file and Docker command |
| console | `EASM_NODE_STALE_SECONDS` | 900 | Heartbeat silence before a running job is closed |
| console | `EASM_NODE_QUEUE_TTL` | 86400 | Seconds a job may wait in the queue |
| console | `EASM_NODE_KEEP_FINISHED` | 500 | Finished dispatch records kept per scanner |
| console | `EASM_SCAN_MODE` | (local) | `remote`: never scan here; queue every scan on a scanner (set in the `aether-console` image) |
| console | `EASM_EDITION` | (full) | `production`: hide Queries & Automation and Labs Vector Command / Anomaly |
| console | `EASM_HIDE_MODULES` | — | Extra route ids to hide, comma-separated |

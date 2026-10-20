# Aether EASM — platform guide

Aether EASM discovers and verifies an organisation's external (and internal) attack surface: the hosts, the open
services, the web applications, the certificates, the identities and the findings on them. It is built to be
non-intrusive: it reads what is exposed, it does not exploit anything, and it never tries a credential.

Companion guides: [scanning.md](scanning.md) (what each scan stage runs), [ownership.md](ownership.md) (owner and LOB
rules), [scan-methodology.md](scan-methodology.md), [feature-spec.md](feature-spec.md).

## 1. Running it

```bash
docker compose -f easm/docker-compose.yml up -d --build
open http://127.0.0.1:8770
```

- The container binds to `127.0.0.1` only. Put a reverse proxy with TLS and authentication in front before you expose it.
- Data lives in the `easm-data` volume: `easm.db` (SQLite), `intel_cache.db` (external lookup cache),
  `screenshots/`, `snapshots/` (page HTML copies, gzipped).
- The container runs with `NET_RAW` / `NET_ADMIN` for nmap SYN scans and masscan, and `shm_size: 1gb` for headless Chrome.
- Give Docker Desktop no more than about half the host's RAM (see troubleshooting in [scanning.md](scanning.md)).

### Environment variables
| Variable | Purpose |
|---|---|
| `EASM_PORT` | HTTP port (default 8770). |
| `EASM_DB_PATH` | Database file (default `easm/data/easm.db`; `/data/easm.db` in the container). |
| `EASM_API_TOKEN` | Optional. When set, every `/api/` call must send `Authorization: Bearer <token>`. Off by default. |
| `TZ` | Timezone for timestamps. |

## 2. The pages

| Page | What it is for |
|---|---|
| **Overview** | Headline numbers: assets, identities, the confirmed/passive split of services and findings, priority actions. |
| **Dashboards** | Summary charts for leadership-level review. |
| **Scan Console** | Every scan task: running, queued, scheduled, recurring, failed and completed. Live progress. Include deep scan switch. |
| **Assets** | The unified asset list, plus **Seeds** (external and internal, with add / scan / edit owner & LOB / delete). |
| **IP Addresses** | Every IP the scans know, with owner, LOB, attribution and Run workflow. |
| **Network Services** | Every open service and its verdict (Active or Passive). |
| **Domains** | Domains and sub-domains found from seeds and OSINT. |
| **Certificates** | TLS certificates read from HTTPS services. |
| **Screenshots** | Every captured page, stacked per IP. Click a screenshot for the full view. |
| **Identities** | E-mail addresses and accounts, each with where it came from. Claimed, not verified. |
| **Vulnerabilities** | Findings, filterable by Active or Passive source and by severity. |
| **Takeover Risk** | Dangling DNS records that point at claimable services. |
| **Events** | Alerts and deviations in one stream. |
| **Query Builder, Saved Queries, Reference Lists, Workflows** | Query and automation surfaces. |
| **Import Feeds, Connectors, Settings** | Data imports, the scanner and data-source switches, credentials and tuning. |
| **Labs** (AI Center, Vector Command, Anomaly) | Experimental. AI Pentest is an evidence review; see section 6. |

## 3. How a finding is classified

Every port, service and finding records which engine saw it. The table and the detail views show one of two verdicts:

- **Active** — one of our engines sent packets to the asset and measured the answer. Counted as *confirmed*.
- **Passive** — a third-party database claims it (for example Shodan InternetDB or OTX). Shown, labelled, and *not*
  counted as confirmed.

Counts on the overview, the vulnerability page, the risky-services figure and the scan summaries all use the
confirmed definition, so the numbers agree everywhere. A discovery-only port (seen by masscan or naabu and not
confirmed by nmap) is stored as *unverified* and is not counted as open.

## 4. The scan pipeline

One full scan runs every stage on every seed: passive intelligence, port discovery (all 65,535 TCP ports), nmap
verification, UDP, crawl, vulnerability templates, web and TLS, page snapshots, screenshots, identity and ownership.
[scanning.md](scanning.md) lists each stage, its tool and its command.

**Sweep schedule.** A seed's first scan, and any scan after `full_sweep_days` (default 30), sweeps all 65,535 TCP
ports. Other scans sweep the top ports (`warm_top_ports`, default 1,000) plus the major and telecom ports. A host that
answers a top-port sweep and has never had a full sweep gets one at once.

**Recurring scans.** Each seed has a repeat (new seeds default to weekly). The background scheduler (`auto_scan_minutes`,
on by default) runs a seed when its repeat is due, so a weekly seed gets a top-port sweep each week and a full sweep
each month.

**Deep scans** (Nessus, OpenVAS) never start on their own. They run only when a user asks: the Include deep scan switch,
or the Nessus / OpenVAS actions on an asset.

## 5. Snapshots, screenshots and identities

- **Screenshots** are captured by headless Chrome during a full scan, for the landing page of each web service and for
  the pages the crawler reaches on it.
- **Page snapshots** store, for each web service's landing page: a hash of its visible text (so a change between scans
  is recorded as *web-page-changed*), a gzipped copy of the HTML (viewable as plain text from the Screenshots page), the
  favicon hash (Shodan-compatible), whether the page presents a login form (recorded as an informational exposure; no
  credential is ever tried), and any e-mail addresses printed on the page that belong to the seed's domains.
- **Identities** come from OSINT e-mail harvesting on domain seeds, from e-mail addresses on web pages, and from breach
  data you import under Import Feeds. They are *claimed*, not verified.

## 6. What the platform does not do

- It never submits forms, logs in, or tries a password, default credential, or exploit. A login form is a finding,
  nothing more.
- The AI Pentest feature is an **evidence review**: each step reads what the scans already proved. It sends no traffic.
  Steps with no evidence behind them show "no evidence".
- It does not test internal networks unless a seed points at them and you are authorised to scan them.

## 7. Owner, line of business and attribution

See [ownership.md](ownership.md). In short: an asset's own owner and LOB win; the seed's values are the fallback.
Attribution (Unverified, Owned, Third-party, Out of scope) is separate from ownership.

## 8. Security

- **Authentication.** The app has no login of its own. Bind it to localhost (the default) or put it behind a
  reverse proxy that authenticates users. Optionally set `EASM_API_TOKEN` so every API call needs a bearer token.
- **Secrets.** API keys and credentials are stored in the SQLite settings table. The settings endpoint returns them
  masked; they are never sent back to the browser. Protect the data volume accordingly (disk encryption, file
  permissions). Encrypting the settings table at rest is a planned improvement.
- **Input.** Seeds are validated (IP, CIDR, range, host name or ASN) before they reach any tool. Scanner tools receive
  arguments as lists, never through a shell. Sort and filter parameters are mapped to fixed column names.
- **Output.** Page content is escaped before it is rendered. Captured HTML is served as `text/plain` and never rendered.
- **Headers.** Every response sends `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY` and
  `Referrer-Policy: no-referrer`. A Content-Security-Policy is recommended as a next step; the UI uses inline styles and
  scripts, so it needs a deliberate policy.
- **Outbound requests.** Page snapshots and the web probes follow redirects and ignore certificate errors on purpose,
  because a scanner must see misconfigured sites. That means a scanned site can redirect the probe to another address.
  Only scan what you are authorised to scan.
- **Deep scanners.** Nessus and OpenVAS credentials are sent to those servers only. Use a dedicated service account with
  the minimum rights.

## 9. Main API endpoints

All under `/api/easm/`.

| Area | Endpoints |
|---|---|
| Overview | `GET overview`, `GET dashboards`, `GET scan/status` |
| Seeds | `GET/POST targets`, `PUT/DELETE targets/{id}` |
| Scans | `POST scan` (`target_id` or `ips`, `mode`, `deep`), `POST scan/{job}/cancel` |
| Inventory | `GET hosts`, `GET host/{ip}`, `PUT host/{ip}/owner`, `PUT host/{ip}/tags`, `POST attribution` |
| Services | `GET ports`, `GET web`, `GET page-shots`, `GET web/snapshot?ip=&port=`, `GET /shots/{file}` |
| Findings | `GET vulns`, `POST vulns/bulk`, `PUT vulns/{id}`, `GET findings` |
| Identities | `GET identities`, `GET leaked`, `POST leaked/import` |
| Change | `GET changes`, `GET alerts`, `POST alerts/ack-all` |
| Deep scan | `POST nessus/import-results`, `POST import/nessus` |
| Settings | `GET/PUT settings`, `POST connectors/test/{name}` |
| Export | `GET export/{kind}?fmt=csv` |

## 10. Troubleshooting

- **Scans stop or Docker Desktop dies:** lower Docker's memory to about half the host RAM, and check
  [scanning.md](scanning.md).
- **A screenshot is blank:** the container needs `shm_size: 1gb`, and the site needs a hostname for TLS.
- **A recurring seed never runs:** check the Scan Console for its repeat, and that `auto_scan_minutes` is `1`.
- **Nessus deep scan fails:** Essentials blocks some API calls. Use the Import results button after running the scan
  in the Nessus UI.

## 11. Known limits

- Discovery time grows with addresses × 65,535 ports. A /26 at 3,000 pps takes about 23 minutes for the sweep. See
  scanning.md for the trade-off.
- Multi-host ranges have been reviewed in code but not tested end to end against a live range.
- Identities from web pages are only as complete as the pages the scan reaches.

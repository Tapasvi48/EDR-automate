# Aether EASM — platform guide

Aether EASM discovers and verifies an organisation's external (and internal) attack surface: the hosts, the open
services, the web applications, the certificates, the identities and the findings on them. It is built to be
non-intrusive: it reads what is exposed, it does not exploit anything, and it never tries a credential.

Companion guides: [scanning.md](scanning.md) (what each scan stage runs), [sso-entra.md](sso-entra.md) (corporate
directory sign-in), [ownership.md](ownership.md) (owner and LOB rules), [scan-methodology.md](scan-methodology.md),
[feature-spec.md](feature-spec.md).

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
| `EASM_API_TOKEN_ROLE` | Role the bearer token gets when `EASM_API_TOKEN` is set (default `admin`). |
| `EASM_SECRET_KEY` | Fernet key that encrypts the connector credentials in the settings table. When unset, an owner-only `secret.key` file is created beside the database. |
| `EASM_ADMIN_USER` / `EASM_ADMIN_PASSWORD` | First-run admin. With no password set, a random one is printed once to the container log. |
| `EASM_SESSION_HOURS` / `EASM_SESSION_IDLE_MINUTES` | Session lifetime (8 h) and idle timeout (60 min). |
| `EASM_LOGIN_MAX_FAILS` / `EASM_LOGIN_MAX_FAILS_PER_IP` / `EASM_LOGIN_WINDOW_SECONDS` | Password sign-in rate limits: 5 per user name, 20 per address, in a 15-minute window. |
| `EASM_COOKIE_SECURE` | `auto` (default) sets `Secure` on the session cookie when the request arrived over HTTPS; `1`/`0` force it. |
| `EASM_TRUST_PROXY` | `1` reads `X-Forwarded-For` / `X-Forwarded-Proto` / `X-Forwarded-Host` — set only when a reverse proxy that overwrites them is in front, or a client can spoof its own address into the audit log. |
| `EASM_PUBLIC_URL` | The address users actually open (e.g. `https://easm.example.com`). It decides the single sign-on redirect URI the identity provider must accept. |
| `EASM_AUDIT_KEEP_DAYS` | How long audit rows are kept (see [sso-entra.md](sso-entra.md) for what gets recorded). |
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

- **Authentication.** Every `/api/` call needs a session cookie or, for automation, a bearer token
  (`EASM_API_TOKEN`), and each one is checked against the caller's role: viewer (read-only) or admin
  (everything: scans, triage, settings, users). Writes additionally require the CSRF token the login response hands back and a
  matching `Origin`. On first run an `admin` is created from `EASM_ADMIN_USER` / `EASM_ADMIN_PASSWORD`, or with a
  random password printed once to the container log and a forced change at first sign-in; nothing is hard-coded.
  Sign-in attempts are rate-limited per user name and per address. Bind the app to localhost (the default) unless
  you terminate TLS in front of it.
- **A second door: the corporate directory.** Single sign-on (OpenID Connect authorization code + PKCE, Entra ID or
  any OIDC issuer) is an additional door beside those local passwords, configured on the Connectors page. Tokens are
  verified against the issuer's own signing keys (asymmetric algorithms only — `none` and HMAC are refused), every
  attempt is one-time and time-boxed, and the domain / group gates are applied server-side before any session exists.
  A directory-provisioned account carries no usable password until an admin hands it one. Setup, gates and the
  troubleshooting table: [sso-entra.md](sso-entra.md).
- **Secrets.** API keys and credentials are stored in the SQLite settings table **encrypted at rest** with a Fernet
  key (`EASM_SECRET_KEY`, or a `secret.key` file created owner-only beside the database). The settings endpoint
  returns them masked. Losing that key means re-entering the credentials — the backups in the data volume must be
  kept together.
- **Audit.** Every write is recorded in `audit_log` with who, what, the target, the outcome, the role, the source IP
  and the time — including the ones a role check refused. Read it at `GET /api/easm/audit` or the Audit log page.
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

All under `/api/easm/`. Public: `GET health` (the container health check), `POST auth/login`, and the three single
sign-on steps `GET auth/sso/status` (should the sign-in page show the directory button), `GET auth/sso/start` and
`GET auth/sso/callback`. Everything else requires a signed-in caller.

| Area | Endpoints |
|---|---|
| Auth | `POST auth/login`, `POST auth/logout`, `GET auth/me`, `POST auth/password`, `GET/POST auth/users`, `PUT/DELETE auth/users/{id}`, `GET audit` |
| Single sign-on | `GET auth/sso/status`, `GET auth/sso/start`, `GET auth/sso/callback`, `POST auth/sso/test` (admin), `POST auth/sso/link` (admin), `POST connectors/test/sso` (admin) |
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
- **The container stays unhealthy and exits at startup:** run `docker logs` — a FastAPI route function can share the
  name of a module it imports and silently rebind it (`def integrations()` shadowed the `integrations` module, so
  `integrations.ensure()` raised `'function' object has no attribute 'ensure'`). Unit tests never noticed because they
  do not run the startup handler, which is why `easm/tests/test_startup.py` runs it.
- **Locked out of the admin account:** wait out the sign-in lockout (15 minutes by default) or restart the container,
  then set a known password with
  `docker exec -w /app <name> python -c "from easm import auth, db; c=db.get_conn(); c.execute('UPDATE users SET password_hash=?,must_change=0 WHERE username=\'admin\'',(auth.hash_password(\'<new>\'),)); c.commit()"`.
  No credential is recoverable — passwords are scrypt hashes.

## Running the tests

Standard library only, so they run anywhere the app runs:

```bash
python -m unittest discover -s easm/tests -t .     # repo root, or inside the container
python -m pyflakes easm/*.py easm/tests/*.py       # what CI lints first
```

CI (`.github/workflows/easm-tests.yml`) runs both on every push that touches `easm/`. The tests use a throw-away
SQLite file and mock every scanner tool, so they scan nothing and need no keys.

## 11. Known limits

- Discovery time grows with addresses × 65,535 ports. A /26 at 3,000 pps takes about 23 minutes for the sweep. See
  scanning.md for the trade-off.
- Multi-host ranges have been reviewed in code but not tested end to end against a live range.
- Identities from web pages are only as complete as the pages the scan reaches.

## 12. Alert delivery

Every raised alert (`scanner._raise_alert`) is fanned out by `notify.dispatch()` and recorded per channel, so the app
can always say where an alert went and where it did not.

| Channel | Configured by | Switch | Payload |
| --- | --- | --- | --- |
| Generic webhook | `webhook_url` | none — a URL is what "on" means | Slack-compatible JSON (`text` + the structured fields) |
| Microsoft Teams | `teams_webhook_url` | `notify_teams` | Office 365 MessageCard, colour-coded by severity |
| Splunk HEC | `splunk_hec_url` + `splunk_hec_token` | `notify_splunk` | one `/services/collector/event` per alert, `Authorization: Splunk <token>` |

A channel is used only when it is **configured and switched on** — `notify.channel_state()` answers `ready`, `off` or
`not_configured`, and it is the only answer the send path, the `alert_delivery` ledger and the scheduled summary report
(`integrations.send_report`) work from. Before that, the two switches on the Connectors page were read by nothing: any
configured URL received every alert while the card next to it said "off".

`alert_delivery` keeps one row per alert per channel — `sent`, `failed` (with the endpoint's own error), `off`
(`Switched off on the Connectors page`) or `not_configured` (`Not configured`) — and the three surfaces that show it (the
event drawer, the alerts list and the events table) render the same four states. The distinction matters when an alert
does not arrive: `not_configured` means fill in a URL, `off` means the URL is already there and the switch is not.

Delivery is fail-soft — a bad or unreachable endpoint costs a scan nothing beyond its own 10 s timeout, and never blocks
the scan that raised the alert. The **Test** button (`notify.test`) deliberately ignores the switches: it posts a sample
to the named channel so an operator can prove the wiring before turning it on, and a "Working" tick next to a switched-off
card means exactly that — reachable, and not being used.

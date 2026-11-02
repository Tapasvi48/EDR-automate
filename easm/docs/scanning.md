# Aether ASM — scanning guide

How a scan runs, which tool fires at each stage, how to turn individual sources on and off, how to make scans
faster, and how the deep-vulnerability (OpenVAS / Nessus) stage works.

---

## The pipeline, stage by stage

A scan runs these stages in order. Every engine is "use if enabled and installed" — a stage skips any tool that
is switched off (Connectors / Settings) or not present on the host. Seed targets within one scan are processed
**in parallel** (see *Speed*).

| # | Stage | Tools | Scope | Toggle |
|---|-------|-------|-------|--------|
| 1 | **Passive intel** (no packets to the target) | Shodan **InternetDB**, **crt.sh**; with keys: **AlienVault OTX**, **VirusTotal**, **AbuseIPDB**, **LeakIX**, **URLhaus**. CVEs are enriched with **CISA KEV**, **FIRST EPSS** and a **budgeted** **NIST NVD** CVSS lookup (`nvd_max_lookups`, results cached 24 h) | Every seed IP | `passive_enabled`; each source in `passive_sources` |
| 2 | **Recon** (domain seeds) | **subfinder** + **amass** + **crt.sh** in parallel, then keyless OSINT (**HackerTarget, Wayback, CertSpotter, Anubis, RapidDNS**; **gau** for archived URLs; **urlscan/SecurityTrails/Chaos** with keys). **dnsx** resolves; a **subdomain-takeover** check runs | Domain seeds only; names are recorded, not auto-scanned | `subfinder_enabled`, `amass_enabled`, `dnsx_enabled`, `takeover_enabled`, `gau_enabled`, `osint_*` |
| 3 | **Fast TCP discovery** | **masscan** and/or **naabu** (configurable); nmap quick-pass only as fallback. A range seed larger than `discovery_shard_ips` is split into shards by **mapcidr** and swept in parallel lanes | Whole seed range | `fast_enabled`, `tcp_discovery_engine`, `discovery_shard_ips` |
| 4 | **Service + OS** | **nmap** `-sV -sC -O` on the discovered-open hosts/ports, plus the major TCP ports | Proven-live hosts only | `active_enabled`, `os_detect_enabled`, `verify_major_ports` |
| 4b | **UDP** | **nmap** `-sU -sV` on the major + telecom UDP ports (GTP, SIP, PFCP, RADIUS, SNMP, DNS …) — runs **concurrently** with stages 5–7 | Proven-live hosts | `udp_enabled`, `udp_ports` |
| 5 | **Crawl** | **katana** | Live web services | `katana_enabled` |
| 6 | **Vulnerability checks** | **nuclei** (non-intrusive templates; needs its template content — see Troubleshooting) | Live hosts: web URLs **and** bare `ip:port` services, plus every URL katana crawled | `nuclei_enabled` |
| 7 | **Web & TLS** | **httpx**, landing-page **screenshot** (Chromium), **tlsx** + **sslscan** + **testssl**, **nikto**, **wafw00f**, **whatweb**, **cdncheck** | Hosts with web/TLS ports | `enrich_enabled` + each tool's `*_enabled` |
| 8 | **Page screenshots** | Chromium via httpx — up to N crawled pages per host | Live web hosts | `screenshot_enabled`, `page_shots_per_host` |
| 9 | **Deep vulnerability scan** | **OpenVAS/Greenbone** (default) or **Nessus** | First scan + every 14 days, or on-demand | `deep_scan_engine`, `openvas_enabled`, `nessus_enabled` |
| 10 | **Baseline diff** | built-in | Raises new-port / new-vuln / host-unreachable events (never for a cancelled scan) | alert toggles |
| 11 | **Identity** | **RDAP/whois** + **RIPEstat** | ASN, owner, net range per host | always on |

naabu is **TCP-only**; UDP always uses `nmap -sU`.

---

## How an operating system gets named

Stage 4 runs `nmap -sV -sC -O --osscan-guess` (`os_detect_enabled`). `--osscan-limit` is deliberately **not**
used: it makes nmap skip OS detection unless the host offers both an open and a closed port, so a host behind a
stateful filter that answers only on 22/80 returns no OS at all. When nmap gives several candidate matches the
first is not the best under `--osscan-guess`, so the pipeline takes the highest-confidence one.

An address can legitimately have no fingerprint — a filtered, load-balanced or cloud-NAT address often exposes
nothing nmap can match. Rather than leaving the field blank when the *services* do name their OS, the scanner
also reads the banners (`easm/osmap.py`): nmap's `version`/`extrainfo` columns and the web `server`/`tech`
fields. A result from that path is stored with `hosts.os_source='banner'` and the UI labels it
**inferred** with the tooltip "Inferred from a service banner — not a fingerprint", because a banner is a vendor
claim about what it *thinks* it runs, not something we measured.

| `os_source` | Meaning | UI |
|---|---|---|
| `nmap` | nmap's own `-O` fingerprint match | plain name, tooltip "Nmap OS fingerprint" |
| `banner` | an OS named by a service/web banner on this host | name + `inferred` badge |
| `''` | no OS identified | `—`, never a guess |

`db.backfill_os()` re-derives `banner` matches from the rows already stored, so hosts discovered before this
logic existed gain an OS **without a rescan**. It runs at container startup and after every scan; it only ever
fills an empty `os_guess`, so a real fingerprint is never overwritten by an inference.

---

## Evidence: what we measured vs what third parties claim

Every port, finding and web row stores the engines that observed it in a `source` column (`+`-joined, e.g.
`internetdb+masscan+naabu+nessus`). `easm/evidence.py` turns that string into one of three classes, and the UI
only ever shows that class — the raw string is never printed:

- **Active** — at least one engine that sent packets to the target and answered for itself (nmap, masscan, naabu,
  httpx, tlsx, sslscan, testssl, nuclei, nikto, whatweb, wafw00f, cdncheck, Nessus, OpenVAS …). This is truth.
- **Passive** — third-party intelligence about the asset, gathered without touching it (Shodan InternetDB,
  crt.sh, OTX, VirusTotal, URLhaus, Wayback, RapidDNS …). This is an unverified delta, not a measurement.
- **No engine** — a row with no recorded engine. Shown honestly as unverified; the demo/simulated generators
  that used to produce rows fall here.

Rules the implementation holds to:

- **One name per engine.** `nmap-udp` is the same scanner as `nmap` (the transport suffix is folded away by both
  `classify()` and the SQL filters), and a repeat is never a second source. Writes go through `evidence.merge()`
  so a port swept by five scans does not accumulate `internetdb+internetdb+masscan+naabu+…`; rows stored before
  that guard existed are collapsed once at startup.
- **One verdict per row.** Each table cell shows a single Active/Passive pill. The engines behind the verdict are
  revealed on click ("4 engines" → tiles with names); a row seen by exactly one engine shows that engine directly,
  because clicking to learn what was already visible is not information.
- **Filters agree with the pill.** `#ports`/`#web` offer the Source segment (All / Active / Passive);
  `#vulns` filters by **engine** (from `GET /api/easm/vulns` → `sources`, one token per engine), category, triage
  state (Open / In progress / Fixed / **All states**) and KEV-only. Selecting `nmap` also finds rows stored as
  `nmap-udp`, so the filter can never hide a result the pill called active.
- **A finding is only "fixed" by the engines that reported it.** The final apply of a scan closes what it did not
  re-see, which is honest only for the engines that actually ran: the scan records its own engine set
  (`nmap`, `nuclei`, `httpx`, the enabled passive providers, plus a deep engine that completed) and a finding is
  marked fixed only when *every* engine in its `source` is in that set. A Nessus finding therefore survives an
  indefinite number of full scans that never reached Nessus — silence from an engine that was not run is not
  evidence of remediation. Same rule for UDP: a port is only closed if this scan probed UDP.

## Turning individual sources on and off

Every source maps to a setting the pipeline actually reads. Two places to control them:

- **Connectors page** — one card per engine/source/channel with an on/off switch, a **Test** button (live check),
  and a key field where one is needed. Free vs paid is labelled. "Test all" checks everything at once.
- **Settings → Scan pipeline** — the per-stage phase switches, the **TCP discovery engine** selector
  (`masscan` / `naabu` / `both`), the **UDP** toggle, and **Verify major ports**.

| Stage | How to choose sources |
|-------|-----------------------|
| Passive | Toggle each source (InternetDB, crt.sh, OTX, VirusTotal, AbuseIPDB, LeakIX, URLhaus) on its Connectors card. Stored as the `passive_sources` list. |
| Sub-domain OSINT | One switch per keyless source (`osint_hackertarget`, `osint_wayback`, `osint_certspotter`, `osint_anubis`, `osint_rapiddns`) plus `gau_enabled` for the URL archives. Keyed sources appear only when their key is set. |
| TCP discovery | `tcp_discovery_engine` = `masscan`, `naabu`, or `both`. |
| UDP | `udp_enabled` on/off; extra ports via `udp_ports`. |
| Web & TLS | Switch each of httpx, tlsx, sslscan, testssl, whatweb, wafw00f, cdncheck, katana, nikto on its Connectors card. |
| Deep scan | `deep_scan_engine` = `openvas`, `nessus`, `nessus,openvas` (both) or `off`. |

---

## Making scans faster

These tuning settings are not on the Settings page (it keeps only the switches an operator changes day to day).
Change them through the settings API as an admin, e.g.
`curl -X PUT -H 'Content-Type: application/json' -d '{"scan_target_workers":"6"}' https://<console>/api/easm/settings`
(with your session cookie or `Authorization: Bearer $EASM_API_TOKEN`):

- **Seeds in parallel** (`scan_target_workers`, default 4) — targets discovered and assessed concurrently.
- **Passive lookup workers** (`passive_workers`, default 8).
- **Deep-scan workers** (`deep_workers`) — nuclei / katana / active per host; split across concurrent seeds.
- **Enrichment workers** (`enrich_workers`) — parallel web/TLS/screenshot hosts.
- **Discovery rate** (`fast_rate`) and **nmap packet rate** (`rate_limit`).
- **Host timeout** (`host_timeout`) — stop waiting on a filtered host.
- **Discovery shard size** (`discovery_shard_ips`) — a range seed bigger than this is split by **mapcidr** into
  shards of that many addresses and swept in parallel lanes, so a /8 becomes 256 /16 sweeps instead of one long
  run. The offered rate is divided across the lanes, so sharding buys parallelism, not extra loudness. Set 0 to
  disable.
- **Passive per-IP limit** (`passive_max_ips`) — above this scope size the per-IP passive lookups are skipped;
  they cannot keep up with very large ranges.
- **NVD CVE enrichment budget** (`nvd_max_lookups`) — NIST NVD allows 5 requests / 30 s without a key (about a
  minute for the default 10) and 50 / 30 s with a free key. CVEs are served KEV-first, then by EPSS, answers are
  cached for a day, and the next scan picks up whatever the budget did not reach. Set 0 to skip NVD entirely.
- **Deep re-check interval** (`deep_recheck_hours`, default 12) — how long a host's last deep measurement stays
  valid. See the incremental deep pass below. Set 0 to run the slow engines on every scan.
- **BBOT time budget** (`bbot_timeout`, default 180 s per seed) — BBOT is recursive, so it has no natural end;
  this is the wall clock. BBOT writes each event as it finds it, so a run stopped at the budget keeps everything
  it had already answered, and the scan says so as a note rather than a failure.

Built-in speed behaviour:

- **Only live hosts are version-scanned.** Discovery (masscan/naabu) finds open ports across the whole range;
  nmap `-sV`/`-O` then runs *only* on hosts with open ports — a sparse /24 is seconds-to-minutes, not hours.
- **UDP overlaps** stages 5–7, so a host's time is `max(deep, udp)`, not `deep + udp`.
- **Passive lookups are bounded** — capped retries/back-off so a slow or rate-limited source can't stall the phase.
- **External answers are cached** (Redis when `EASM_REDIS_URL` is set, otherwise a SQLite cache) for a day per
  source, so repeated scans of the same scope cost requests only for what is new. Failures are never cached.
- **Recon and BBOT run side by side.** The passive phase used to wait for subfinder, then amass, then BBOT. BBOT
  now starts in its own worker while the keyless recon sources are still answering, because they share no state
  and BBOT's own events are stored the same way the recon sources are.
- **BBOT only runs sources nobody else in the pipeline covers** — see §6.3 of `gap-analysis.md`. The certificate
  mirrors (`crt_db`, `myssl`) are dropped when crt.sh or subfinder is on, the certificate and takeover modules when
  tlsx / sslscan / testssl and the takeover check are. Address seeds are skipped outright: BBOT's modules are keyed
  by domain name, so on an IP it can only reverse-DNS the address and re-probe the ports nmap already measured.
- **The deep pass is incremental.** Before the slow engines run, the host's TCP service set (port, protocol,
  service, product, version) is hashed into a fingerprint. An identical fingerprint recorded within
  `deep_recheck_hours` means nuclei, katana and the web/TLS chain are skipped for that host, and the scan message
  says `N host(s) unchanged since the last deep pass · slow engines skipped`. Because the skipped engines did not
  answer, their previous findings stay open rather than being closed on silence (the same
  ran-engines-only closure rule as every other source). A fingerprint is only recorded when the slow engines
  actually ran and answered: a host whose nuclei timed out or errored is never baselined, so it is re-measured next
  time, and a pass with all three engines switched off records nothing.
- **A nuclei run that finished but dropped targets still baselines — and closes nothing on those ports.** nuclei
  exits 0 while printing `Skipped 45.33.32.156:22 from target list as found unresponsive permanently` for the
  targets a loaded host stopped answering (measured on scanme: `:22` and some crawled URLs, `:80` answered with 7
  findings). That is a *partial* run, not a failed one: the ports it dropped are read back with
  `skipped_port_set()`, recorded per host, and any finding whose source includes nuclei on exactly those ports is
  left open — the same "silence proves nothing" rule as an engine that did not run. Everything else it measured may
  close normally, and the host gets its deep fingerprint, so the next scan skips the slow pass. Before this,
  treating `partial` as a failure denied the baseline forever: the host re-ran nuclei + crawl + web/TLS on *every*
  scan and *every* scan said `DEGRADED … nuclei` for skips that recur identically. The scan now reports
  `nuclei gave up on N target(s) across M host(s) (unresponsive under load) · findings on those ports stay open` as
  a note, and reserves `DEGRADED:` for the runs that truly timed out or errored.

Measured, 2026-10-20, on the `easm-verify` container:

| run | before | after | what moved |
|---|---|---|---|
| `airtel.com`, passive | 1053 s | **195 s** | BBOT 900 s → 180 s budget, extra-only modules, recon ∥ BBOT |
| `45.33.32.156`, full scan of an unchanged host, cold cache | 400 s | **220 s** | deep pass skipped on an identical fingerprint (`nuclei · 0 hosts`), BBOT not run on an address seed |
| the same host again, same day | — | **105 s** | the skipped deep pass plus the day's cached external answers; the host's 154 open findings stayed open and were re-seen |
| the same host, deep baseline cleared, nuclei `partial` on `:22` (2026-10-20) | every scan re-ran the slow engines and said DEGRADED | **301 s then 47 s** | scan 41 finished the partial nuclei pass and recorded the fingerprint; scan 42 skipped the deep pass, `0 change(s)`, all 159 open findings (7 of them nuclei's) stayed open, nothing called fixed |

To trim a scan: turn off UDP for pure-web targets, lower `page_shots_per_host`, lower `bbot_timeout`, raise
`deep_recheck_hours`, or raise `scan_target_workers` on a strong host.

---

## Deep scan with OpenVAS / Greenbone

The image ships the **python-gvm client**, but OpenVAS is a **separate server**. Run it with the overlay:

```bash
docker compose -f easm/docker-compose.yml -f easm/docker-compose.openvas.yml up -d
# first start syncs the vuln feed (30–60 min): docker logs -f aether-openvas
```

Then Settings / Connectors → set `deep_scan_engine=openvas`, `openvas_enabled=1`, `openvas_host=openvas`,
`openvas_port=9390`, and the admin credentials. The **Test** button on the OpenVAS connector confirms the GMP
handshake. Until a reachable Greenbone server is configured, the deep-scan stage is skipped (the rest of the
scan is unaffected). Nessus is the paid alternative (`nessus_enabled=1` + URL + API keys). Once an engine *is*
configured, the cadence switches in **Deep-Scan Policy** make it run without anyone clicking Include deep scan —
see "The deep pass the operator never asked for" below.

### Nessus results, imported or run

Nessus reaches the platform two ways, and both write the same rows: an authenticated **run** from the scanner
(`nessus_run`), an **import of a Nessus CSV export** (`POST /api/easm/import/nessus`), and a **pull of results
already sitting in a connected Nessus** (Connectors → *Import results*, `nessus_import_all` — the working path on
Nessus Essentials, where the API blocks scan creation and every export format but leaves the JSON result
endpoints readable). Either way a finding lands in `vulns` with
`source='nessus'` — so it is labelled **Active** (an authenticated scanner really queried the host) and appears:

- on the asset page and the IP drawer, under the **Vulnerabilities** tab, selectable with the *Tenable Nessus*
  engine chip;
- on `#vulns`, via the engine filter;
- as `nessus_status: "imported"` with the finding count on `GET /api/easm/host/{ip}` and in the asset list's
  Nessus column.

The status is derived from the stored findings, not only from a `scans` row: an import never creates a Nessus
scan row, so a host whose findings came from an uploaded result used to read as "no Nessus scan". That is now
reported as `imported · 6 finding(s) imported from a Nessus scan result` rather than a false "unknown".

---


## Troubleshooting

- **Docker Desktop keeps dying mid-scan** — almost always the Docker VM is allocated too much of the host's RAM
  (e.g. 7.75 GB on an 8 GB Mac), starving macOS so it kills the VM (`exit 137`, `OOMKilled=false`). Set Docker
  Desktop → Settings → Resources → Memory to roughly half the host RAM (~4 GB on an 8 GB machine) and restart.
- **Screenshots blank / missing** — headless Chrome needs more than Docker's default 64 MB `/dev/shm`. Run the
  container with `--shm-size=1g` (the compose file sets `shm_size: "1gb"`). Also note screenshots use the host's
  real DNS name when known, so TLS/vhost sites render instead of an IP cert error.
- **Scan feels heavy on a small machine** — lower `scan_target_workers`, `deep_workers`, `enrich_workers` and
  `fast_rate` through the settings API (see *Making scans faster*), and leave `amass` off (it is the heaviest sub-domain tool).
- **nuclei reports 0 findings on an obvious web host** — the nuclei *binary* ships without its template content;
  with no templates it exits rc=1 having sent nothing. The pipeline says so in the live phase log
  (`nuclei skipped · no templates on this scanner`) and the nuclei connector Test reports the template count.
  Fix: `nuclei -update-templates` on the scanner (the Dockerfile does this at build time), or point
  `NUCLEI_TEMPLATES_DIR` at an existing checkout.
- **nikto finds nothing** — same class of problem: it needs the Perl modules `libxml-writer-perl` and
  `libjson-perl` (the Dockerfile installs them). The nikto connector Test runs `nikto -v` and reports a missing
  module instead of claiming the engine works.

## Notes / known constraints

- Raw-socket tools (nmap `-sS`/`-O`, masscan) and the containers run with `NET_RAW`/`NET_ADMIN`.
- Heavy scans are demanding on Docker Desktop's Linux VM; if the daemon becomes unresponsive during a large
  scan, raise Docker Desktop's CPU/memory allocation (Settings → Resources).
- `theHarvester` is optional and off by default (`theharvester_enabled`, an opt-in build arg).
- Every measured engine command, its output volume and its wall time — plus what each tool could still do better
  and what the scan misses — is in [docs/scan-tool-audit.md](scan-tool-audit.md).

## Scan policies: what a scan runs, step by step

Settings decides which tools exist and which are allowed. A **scan policy** decides, for one kind of scan, which of
those steps actually run — and it can only switch steps **off**: a tool Settings has off (or that is not installed)
stays off whatever the policy says. `policy.effective_settings()` narrows the settings dict handed to the pipeline, so
the pipeline's own rules — which engines ran and may therefore close their findings, the sweep stamps, the deep-pass
fingerprints — follow the policy without a second copy of that logic. `scans.policy` records what a scan ran.

There are two policies (`#policies`):

| Policy | Runs on | Default |
|--------|---------|---------|
| **On-demand** | every scan started with *Scan now* (a seed, all seeds, the Scan Console, an asset subset) and a newly added seed | fast and useful: passive recon (InternetDB, crt.sh, subfinder, dnsx, takeover), a top-port sweep with masscan, nmap verification, nuclei, httpx + tlsx, identity. No UDP, no crawl, no mirror, no full sweep, no deep scan, no BBOT. |
| **Weekly** | the recurring scan, when **Weekly scan** is switched on | thorough: every passive source including the OSINT feeds, a full 65,535-port sweep, UDP, katana, nuclei, the whole web / TLS set, site mirror and screenshots, identity, and the deep pass when it is due. |

Each step is editable, including the tool-level ones: the passive sources, the discovery engine (masscan, naabu or
both — masscan alone is the fastest raw SYN sweep), and the web / TLS tools. Validation refuses a policy that could
not work: a port sweep with no engine, verification with no sweep, or the crawl / nuclei / web / mirror steps without
verification (they work on what nmap verified).

**When the Weekly policy runs.** `weekly_scan_enabled` (the switch on the Policies page) makes every enabled seed
re-scan **7 days** after its last scan. A seed with its own repeat interval keeps that interval — the weekly default
only fills the gap for seeds that never asked for a schedule. `auto_scan_minutes` is the global scheduler tick; with
both switches off nothing is ever scanned on its own.

**A full sweep is only for hosts that are there.** On a multi-address scope, the full sweep is two-stage: a top-port
sweep plus an nmap ping sweep (`nmap -sn` with ICMP echo/timestamp and SYN/ACK probes to the common service ports)
finds the live addresses, and only those get all 65,535 ports. A /24 with 20 live hosts is ~1.6 M probes instead of
~16.8 M. `full_sweep_live_only = 0` restores the sweep-everything behaviour; a single address always gets the full
sweep directly. The scan note says `full sweep: N live host(s) of M address(es) (top ports + ping)`.

**nuclei's templates are refreshed.** The detection content is baked into the image at build and goes stale within a
week. The scheduler runs `nuclei -update-templates` once at start-up (delayed so it never competes with the boot) and
then every `nuclei_template_days` (default 7), never while a scan is running, unless `nuclei_template_update = 0`. An
offline scanner keeps the templates it has.

Every scan still keeps the seed's own sweep stamp (`targets.last_full_sweep_at`, `full_sweep_days`) and the known-open
port re-verification described under *Making scans faster*; the policy chooses the depth, the stamps record what ran.

## Closure, honesty and scope rules (scan-pipeline hardening)

**When something is closed / fixed / offline**
- A port is closed, a finding fixed and a live host marked offline only after `port_close_misses` (default 2)
  *consecutive authoritative* scans failed to re-observe it. A single lost probe no longer flaps a port closed → open
  → "new port" alert. The counters are `ports.miss_count`, `vulns.miss_count`, `hosts.miss_count`.
- A web fingerprint is a measurement of a live HTTP service, not history, and it ages the same way
  (`web.miss_count`): two consecutive scans in which httpx answered for the host and got no page for a port it
  measured open delete the row, and a page that answers again resets the counter. The table used to be upsert-only,
  so a site that went away kept its title in the Web view and in the exposed-web count forever. When a port closes
  its fingerprint goes with it, and a row is never *created* without a response code — BBOT reporting a URL with
  `status: null` refreshes an existing fingerprint (an engine did look) but does not mint a service.
- A miss only counts when the scan really measured that thing: nmap verification that crashed, timed out
  (`--host-timeout`, truncated XML) or failed marks the host *unreliable* and nothing on it closes; a fast-only scan
  whose discovery lane failed (after one retry) closes nothing and marks no host offline; a UDP pass that failed
  closes no UDP port; a finding is fixed only by the engines that reported it, when they ran and did not fail for
  that host (passive source error, nuclei timeout, tool not installed, no passive lookup for that address) — and
  not on a port that particular engine gave up on (a nuclei target skipped as unresponsive keeps its findings open).
- Only active evidence keeps a host up: an InternetDB record no longer revives a host our scans found offline.
- User triage wins: `accepted` and `in-progress` findings are never reopened or auto-fixed by a scan; a `fixed`
  finding that is seen again is reopened and logged as a `vuln_reopened` change. (Start-up no longer rewrites
  `accepted` to `in-progress`.)
- First-scan baseline is per seed: a new seed's first scan stores its baseline silently even on a populated DB.
- Scan messages lead with `DEGRADED: …` when an engine failed, so a partial measurement never reads as clean.
  Notes about engines that did not run (the deep-pass skip, a BBOT budget cut) are put at the front of the note
  list for the same reason — the summary keeps only the first few, and "this host was not re-measured" must not be
  pushed off the message by an informational note.
- An engine's own failure is not a finding on the asset. Nikto reports its connection errors in the *same* JSON
  array as its vulnerabilities: `{"id": "FAIL", "msg": "Unable to connect to 45.33.32.156:80."}` was once stored,
  alerted on and shown as a low-severity "web server misconfiguration". `enrich.nikto_items` drops those entries
  (and the `Suggested security header missing` noise, which is an advice string about a header the site chose not
  to send, not a misconfiguration the engine measured) before anything is stored.
- testssl.sh grades with its own vocabulary and writes its own death in the same array: against a filtered 443 it
  emits one row, `{"id": "scanProblem", "severity": "FATAL", "finding": "Can't connect to …"}` (measured
  2026-10-20). `enrich.testssl_items` drops FATAL/ERROR/OK/N-A rows and anything phrased as a negative
  ("not vulnerable / not offered / not present"), keeps the tool's own grade for low/medium/high/critical, and
  stores FPR/WARN as `info` — those two grades mean "worth looking at, possibly nothing".
- A web/TLS engine that dies for one host is now recorded as having died. `enrich._run` puts the engine's token in a
  per-host sink (`enrich_host` returns it under `failed`, and the sink is re-bound inside every pooled probe so a
  timeout in a worker thread is credited to the right host), and the scanner adds those tokens to `failed_by_ip`.
  Before this, six engines returning data while nikto timed out made the host look fully measured, and last scan's
  nikto / TLS finding on it took an authoritative "miss" and was auto-fixed. The scan message carries one aggregated
  note (`web/TLS · nikto no answer on 2 host(s) · their findings stay open`), not one per host.
- A discovery lane that exits non-zero has failed, even with output. masscan and naabu exit 0 on a sweep that ran to
  completion whether or not anything was open (measured in the scan image, both with and without an open port), so
  `scanner._check_rc` no longer accepts a non-zero code just because some ports printed: a sweep cut off half way is
  silent about the ports it never reached, and that silence would close last scan's open ports.

**What a third-party claim may say (severity and wording)**
- A passive source never sent a packet to the asset, so its row is a claim, not a measurement. The alert says so:
  `New high passive intel claim on 203.0.113.9` / `New high vulnerability on 45.33.32.156` for a nuclei finding —
  the same three-way classification (active / passive / unverified) every table uses. "New high vulnerability"
  raised by a VirusTotal vendor count previously sent someone to patch a port that was never open.
- Passive sources do not get to rate the asset. InternetDB CVEs are stored `unknown`/cvss 0 with the vendor's numbers
  in `info`; BBOT's `shodan_idb` "possible vulnerabilities" banner list now does the same when the emitting module is
  passive (`evidence.bbot_token` → `bbot`), keeping the database's own severity/cvss as `info.database_severity`.
  An active BBOT module (nuclei, badsecrets, …) still keeps its measured grade.
- LeakIX: a `Leaks` row with no `leak.type` is dropped rather than renamed "exposure" and graded medium, and a
  severity word we do not model becomes `unknown` instead of being rounded up to medium (`sources._leakix_leaks`).
- AbuseIPDB, LeakIX and URLhaus are in `evidence.PASSIVE`. Missing from that set, their rows classified
  `unverified`, which dropped them out of the UI's Passive filter and made a source we never touched the target with
  read like an engine we lost track of.
- Nessus informational plugins ("Nessus Scan Information", service detection, TCP timestamps, OS detection) are not
  findings: both import paths (the CSV upload and the API pull in `sources._nessus_read_scan`) keep the ports those
  plugins reported but store no row. As open findings they inflated every host's risk count and the vulnerabilities
  tile. (The old `.nessus` XML parser is gone — Essentials Free licence-blocks every export format, so the server's
  own JSON result endpoints are the only Nessus results path that answers.)

**Scope guard (what active engines may touch)**
- Every enabled seed is active-scanned. (Seeds used to carry an `authorized` column as well; the console never had a
  control for it, so a seed left at 0 by any path silently dropped to passive lookups with no way to fix it in the UI.)
- `scan_exclusions` (IPs, CIDRs, a-b ranges) plus hosts attributed `out-of-scope` / `third-party` are never sent
  packets: passed to masscan `--exclude`, naabu `-eh`, nmap `--exclude`, and filtered out of every later phase.
- Crawled URLs (katana) are kept only when they point at the scanned host; page snapshots / site mirror follow
  redirects only on the same host name (no off-host / metadata-service fetches); a host name is used for SNI /
  virtual-host fetches only when it resolves to the scanned address.
- CDN / shared-edge addresses (cdncheck, run before the sweep) get the top-port sweep only, never a full
  65,535-port sweep, and are stored in `hosts.cdn`.
- nuclei never runs `dos, fuzz, intrusive, default-login, brute` templates, writes results to a file (findings
  survive the 300 s timeout) and reports `timeout` distinctly from "0 findings".

**Concurrency**
- Starting a scan is atomic: one seed is never scanned by two jobs at once (an all-seeds job covers every seed),
  and `max_concurrent_scans` cannot be exceeded by racing requests.
- `max_tool_procs` (default 12) caps concurrently running nmap/masscan/naabu/nuclei processes across all scans.
- The scheduler backs off on the last *attempt* (a failing seed is retried once per its interval, not every minute),
  skips busy seeds without stopping the pass, and starts only once per process.

**The deep pass the operator never asked for**

Settings → Deep-Scan Policy has two cadence switches, and the worker now reads them:

- `first_scan_deep` — a seed's **first scan** (no completed scan of that seed before this one; a cancelled run
  proves nothing) reaches the engine by itself.
- `deep_scan_biweekly` — **no deep pass recorded for the seed in 14 days** (`targets.last_deep_scan_at`, the column
  that used to be written and never read).
- The stamp moves with the *completed pass*, not with its findings. It used to sit inside `if res:`, so a deep scan
  that found nothing — the good news — recorded nothing and the seed stayed "due" forever, re-running Nessus on
  every subsequent scan.
- Nothing is automatic when no engine can actually run: `deep_scan_engine: off`, or an engine that is disabled,
  has no URL/host or **cannot authenticate** (Nessus needs a user/password or an access/secret key pair; OpenVAS needs
  its host plus username and password). Credentials are part of "configured" — the shipped defaults leave `openvas_enabled=1`
  with no Greenbone password, so a fresh install runs no automatic pass at all and never logs a doomed attempt.
  An explicit on-demand request is never overridden by any of this.
- `scanner.deep_engine_blockers()` is the single answer to "can this engine run?". Three places read it: the automatic
  cadence rule, the scan's `Deep scan: Nessus has no credentials … — skipped` note, and the API. It used to be three
  different checks, so `POST /api/easm/scan {mode:"nessus"}` accepted a scan whose deep phase then did nothing (the
  gate looked only at the switch and the URL, not the keys), and Connectors → *Import results* refused with a message
  about the URL while the real problem was missing credentials. Now the refusal quotes the same reason the scan would.
- The pass runs on the seeds this scan measured, exclusion-filtered, and the scan message leads with
  `Automatic deep scan (first scan of this seed)` so an unrequested licence-spending pass is never invisible.
  `last_deep_scan_at` is shown on the seed drawer ("Last deep scan") so the next due pass is checkable.
- **Cancel reaches the engine, not just the reader.** `nessus_run` and `openvas_run` get the scan's `cancel_event`
  and, on a cancel, stop their own task (`POST /scans/<id>/stop`, `gmp.stop_task`) and return `sources.CANCELLED`,
  which the worker raises as `ScanCancelled`. The distinction matters: `({}, "")` reads as a completed clean pass,
  which would stamp `last_deep_scan_at` and mark a scan nobody finished as having assessed the seed for a fortnight.
- What it costs: `sources.nessus_run()` carries a 1800 s budget per engine, so the first automatic pass can add up
  to half an hour to that scan. Measured 2026-10-21 on `easm-verify`, whose Nessus answers: seed `103.178.50.245`
  had `last_deep_scan_at = NULL`, so scan 43 launched Nessus by itself — **21 m 44 s** end to end (the same seed
  without the deep pass is ~5 m), it imported one Nessus finding, stamped `last_deep_scan_at`, and the next scan
  skips it. Every seed that has never been deep-scanned is therefore due at once — turn the cadence switches off,
  or set `deep_scan_engine: off`, to keep scheduled scans short and run the deep pass only on request.

**Not implemented yet (recommended)**
- Per-target packet-rate budgets across concurrent scans (today: per-scan rate split across lanes + the global
  process cap); a token-bucket per seed would bound the offered load exactly.
- katana / httpx / enrichment subprocesses are not cancellable mid-run (they finish within their own timeouts
  after Cancel); `requests` timeouts are per-socket-operation, not a total deadline.
- Nothing bounds a scan's **total** wall-clock: each stage carries its own timeout, so a scan over a wide seed can
  still run for hours while Cancel works at every stage boundary.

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

Settings → **Speed & scale**:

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

Built-in speed behaviour:

- **Only live hosts are version-scanned.** Discovery (masscan/naabu) finds open ports across the whole range;
  nmap `-sV`/`-O` then runs *only* on hosts with open ports — a sparse /24 is seconds-to-minutes, not hours.
- **UDP overlaps** stages 5–7, so a host's time is `max(deep, udp)`, not `deep + udp`.
- **Passive lookups are bounded** — capped retries/back-off so a slow or rate-limited source can't stall the phase.
- **External answers are cached** (Redis when `EASM_REDIS_URL` is set, otherwise a SQLite cache) for a day per
  source, so repeated scans of the same scope cost requests only for what is new. Failures are never cached.

To trim a scan: turn off UDP for pure-web targets, lower `page_shots_per_host`, or raise `scan_target_workers`
on a strong host.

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
scan is unaffected). Nessus is the paid alternative (`nessus_enabled=1` + URL + API keys).

---


## Troubleshooting

- **Docker Desktop keeps dying mid-scan** — almost always the Docker VM is allocated too much of the host's RAM
  (e.g. 7.75 GB on an 8 GB Mac), starving macOS so it kills the VM (`exit 137`, `OOMKilled=false`). Set Docker
  Desktop → Settings → Resources → Memory to roughly half the host RAM (~4 GB on an 8 GB machine) and restart.
- **Screenshots blank / missing** — headless Chrome needs more than Docker's default 64 MB `/dev/shm`. Run the
  container with `--shm-size=1g` (the compose file sets `shm_size: "1gb"`). Also note screenshots use the host's
  real DNS name when known, so TLS/vhost sites render instead of an IP cert error.
- **Scan feels heavy on a small machine** — lower `scan_target_workers`, `deep_workers`, `enrich_workers` and
  `fast_rate` in Settings → Speed & scale, and leave `amass` off (it is the heaviest sub-domain tool).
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

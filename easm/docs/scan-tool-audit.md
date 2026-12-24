# Scan tool audit — what each engine actually ran, returned and cost

Measured on 2026-10-19/20 inside the scan sandbox image (`aether-easm:latest`), using an instrumented copy of the
pipeline that wrapped `subprocess` and `requests.Session` and logged every command line, exit status, byte count and
wall time (`easm/docs/scan-tool-audit.md` § How to reproduce). Nothing here is estimated: every number below is a
captured call.

**Scope used for the measurement.** Two seeds, both belonging to the publicly documented scan test host:
`scanme.nmap.org` (host seed, exercises the domain path) and `45.33.32.156` (IP seed, exercises the address path).
Profile `standard`, mode `full`, `max_concurrent_scans` 2. Real state found by the engines: 1 live host, ports
22 (OpenSSH 6.6.1p1), 80 (Apache/2.4.7), 9929 (nping-echo), 123/udp (NTPv4), plus 31337 and 123/tcp recorded
passively, one web service, 138 CVEs from Shodan InternetDB.

## Headline result

Three engines were **silently doing nothing** before this session, and all three were invisible because "no output"
and "nothing found" look identical in the product:

| Engine | Before | After |
|---|---|---|
| nmap active service/OS pass | died in **13 ms**, `rc=255`, `unrecognized option '--max-rt-timeout'` | `rc=0` in **13–26 s**, wrote OpenSSH 6.6.1p1 / Apache 2.4.7 / nping-echo |
| nuclei | `rc=1` in 200 ms, `no templates provided for scan` — the image never had template content | `rc=0`, **7 findings** (Terrapin CVE-2023-48795, SSH weak KEX/CBC/logjam/MAC, mod_negotiation) |
| nikto | `rc=1` in 57–68 ms, `Required module not found: XML::Writer` | `rc=0` in **42.6 s**, real findings stored (`nikto` source rows) |

And two cost centres were fixed by measuring instead of guessing:

| Item | Before | After |
|---|---|---|
| NIST NVD CVE enrichment | **276 calls, 240 s of wall clock, 251 of them HTTP 429** | 20 calls, **19.7 s**, 12×200 — budgeted and cached for a day |
| gau URL-archive walk | **240 s, zero hostnames** (wayback + commoncrawl providers) | **12.9 s, 8.8 KB** of OTX/urlscan URLs |

## Phase 1 — passive (no packets to the target)

Third-party claim only. Everything here is an HTTPS GET to an intel provider; the target is never contacted.

| Source | Call | Time | Returned | Note |
|---|---|---|---|---|
| Shodan InternetDB | `GET internetdb.shodan.io/45.33.32.156` | 85 ms | 2.5 KB → 6 ports, **138 CVEs** | keyless; the single biggest passive contributor |
| RDAP | `GET rdap.org/ip/45.33.32.156` | 1.5 s | 7.4 KB | owner/net range/dates |
| RIPEstat BGP | `GET stat.ripe.net/data/prefix-overview` | 0.6 s | 0.9 KB | announced prefix + AS63949 |
| AlienVault OTX | `GET otx.alienvault.com/…/passive_dns` | 0.5 s | 2.6 KB | anonymous here; keyed path is separate |
| CISA KEV | `GET …/known_exploited_vulnerabilities.json` | 0.5 s | 1.75 MB, 1,748 entries | cached in-process |
| FIRST EPSS | `GET api.first.org/data/v1/epss?cve=…` | 44–50 ms each (276 = 138 CVEs × 2 jobs) | score per CVE | now cached 24 h per CVE |
| NIST NVD | `GET services.nvd.nist.gov/rest/json/cves/2.0?cveId=…` | 19.7 s for 20 | 12×200, 8×429 | budget `nvd_max_lookups` (10/job keyless), spaced 6 s = NVD's real 5-per-30 s allowance |
| RapidDNS | `GET rapiddns.io/subdomain/scanme.nmap.org` | 1.3 s | 30.2 KB, 89 names | new this session, keyless |
| HackerTarget | `GET api.hackertarget.com/hostsearch/?q=…` | 0.8 s | 51 names | keyless |
| CertSpotter | `GET api.certspotter.com/v1/issuances?domain=…` | 1.2 s | 108 names | keyless |
| Anubis | `GET anubisdb.com/anubis/subdomains/…` | 0.1 s | 743 names | keyless, fastest |
| crt.sh | `GET crt.sh/?q=%25.scanme.nmap.org&output=json` | 0.8 s | **HTTP 502** in 2 of 3 runs | free service, retried; not load-bearing |
| Wayback CDX | `GET web.archive.org/cdx/search/cdx?url=*.domain/*` | 24–40 s, **timed out on both jobs** | 6 names when it answers | the slowest passive item; timeout cut 40 s → 25 s |
| gau | `/usr/local/bin/gau --subs --threads 4 --timeout 10 --providers otx,urlscan` (domain on stdin) | 6.4 s avg | 8.8 KB of archived URLs | wayback/commoncrawl providers dropped: 70 s+ and 49 s for nothing |
| subfinder | `/usr/local/bin/subfinder -d scanme.nmap.org -silent -timeout 20 -max-time 2` | 3.7–43 s | **0 names** | correct: the seed is a *host*, and we never silently widen scope to `nmap.org`. Seed the bare domain to get its sub-domains |
| dnsx | `/usr/local/bin/dnsx -silent -json -a -resp -retry 1` (names on stdin) | 1.7–2.5 s | A/AAAA/CNAME/MX/NS/TXT | turns names into resolved DNS records |
| amass | `/usr/local/bin/amass enum -passive -silent -nocolor -timeout 3 -d <domain>` | ~14 s | 0 extra names here | passive-only; overlaps subfinder |

Not wired on purpose: **SonarSearch, Riddler, ThreatCrowd, DNSDumpster** as direct HTTP sources. Measured from this
network they are dead, DNS/CDN-blocked, or CSRF-stripped, while subfinder v2.16 already ships threatcrowd, rapiddns,
sitedossier and dnsdumpster among its own 52 sources — so a broken hand-rolled client would add noise, not breadth.

**Result of the phase:** 22 sub-domains stored, 2 DNS record sets, source provenance kept per name
(`hackertarget`, `certspotter`, `wayback`, `gau`).

## Phase 2 — fast port discovery

| Engine | Command actually run | Time | Returned | Note |
|---|---|---|---|---|
| naabu | `/usr/local/bin/naabu -silent -c 100 -rate 1000 -warm-up-time 1 -top-ports 1000 -host 45.33.32.156` (or `-list <file>`) | 4.6–7.7 s | **22, 80, 9929** | primary TCP discovery engine |
| masscan | `masscan 45.33.32.156 -p 1-1000 --rate 1000 --wait 0 -oL -` | 3.0–4.5 s | 0 ports | returned `rc=1` in 10 ms whenever the seed was a *name*; it now only gets ip/cidr/range tokens. On a single host naabu is the honest engine; masscan earns its keep on large ranges |
| mapcidr | `/usr/local/bin/mapcidr -cidr 45.33.32.0/16 -sbh 16384 -silent -duc` | 54 ms (616 ms without `-duc`, 5.3 s on a cold cache) | 4 × `/18` shards | pure address arithmetic — no packets. Only engages when a single range seed is more than 2× `discovery_shard_ips`; `-sort` is deliberately not passed because it expands the range to every address first (a /16 printed 65,536 lines) |

Sharding turns one /16 sweep into 4 concurrent lanes and divides `fast_rate` across them, so throughput rises
without the offered packet rate rising.

## Phase 3 — active detail (packets to the seeded target)

| Engine | Command actually run | Time | Returned | Note |
|---|---|---|---|---|
| nmap service + OS | `nmap -sV -Pn -T4 --open -oX - --host-timeout 420s --min-rate 1000 --max-retries 1 --min-parallelism 10 --max-rtt-timeout 3s [-O --osscan-guess] -p <known ∪ TCP_MAJOR> -sC --script ssl-cert <value>` | 13–26 s | OpenSSH 6.6.1p1 Ubuntu 2ubuntu2.13 on 22, Apache httpd 2.4.7 on 80, Nping echo on 9929 | this is the pass that had been dead for the whole life of the image (invalid `--max-rt-timeout`). `os_guess` stayed empty: with `--osscan-limit` nmap refuses to guess unless an open+closed port pair gives it a signal — that flag is now removed, and nmap's `extrainfo` column is stored so a banner that names its own OS is usable evidence |
| nmap UDP | `nmap -sU -sV --version-intensity 0 -Pn -T4 --open -oX - --host-timeout 420s --max-retries 1 --min-rate 1000 --defeat-icmp-ratelimit -p 53,67,68,69,123,…` | 2.7–3.0 s | 123/udp NTP v4 | naabu is TCP-only, so nmap is the UDP engine |
| nuclei | `nuclei -silent -jsonl -severity low,medium,high,critical -duc -ni -exclude-tags dos,fuzz,intrusive -rate-limit 100 -timeout 5 -list <urls>` | 115–270 s (bounded at 300 s) | **7 findings** | two fixes: the image now carries template content, and targets include the non-web open ports as `ip:port` — with URLs only, nuclei returned 1 finding; with the ports it returned the SSH crypto set too. `dos,fuzz,intrusive` tags stay excluded by policy |
| httpx fingerprint | `/usr/local/bin/httpx -silent -json -irh -title -sc -server -td -cdn -fr -timeout 8 -retries 1 -rl 40` | 6.0–9.6 s | server, title "Go ahead and ScanMe!", tech, CDN, headers → 2 security-header findings | also the base for the screenshot pass |
| httpx screenshots | `httpx -silent -json -ss -system-chrome -esb -srd <dir> -st 12 -sid 1 -no-screenshot-full-page …` | 9.2–17.4 s | page images under the data dir | Chromium in the image; degrades to no image when absent |
| katana crawl | `/usr/local/bin/katana -list <file> -silent -jc -d 2 -c 10 -timeout 10 -rl 80` | 11.7–12.3 s | 6 crawled URLs, fed to nuclei as extra targets | `-jc` = JS parsing; depth and rate bounded |
| whatweb | `/usr/bin/whatweb --log-json=- --no-errors -a 1 http://45.33.32.156:80` | 4.7 s | Apache/PHP/reCAPTCHA plugin set | augment-only; merges into the web row |
| wafw00f | `/usr/local/bin/wafw00f -a -o - http://45.33.32.156:80` | 3.0–4.5 s | "no WAF detected" | Python start-up dominates the 47-byte answer |
| cdncheck | `/usr/local/bin/cdncheck -silent -resp -i 45.33.32.156` | 0.7 s | nothing (not a CDN edge) | |
| nikto | `/usr/local/bin/nikto -h http://45.33.32.156:80 -maxtime 40s -Tuning 123bde -nointeractive -ask no -Format json -o <file>` | 42.6 s | 6 checks, 1 stored finding (OPTIONS methods); the 5 security-header ones are filtered as httpx already reports them | `-Tuning 123bde` is deliberate: interesting files, misconfiguration, information disclosure, software id, web-service, admin console. Left out: 4 injection, 6 DoS, 8 command execution, 9 SQLi, 0 file upload, a auth bypass, c remote source inclusion. `-maxtime` raised 25 s → 40 s because at 25 s it hit its own limit and wrote an empty report |
| tlsx / sslscan / testssl.sh | `tlsx -u ip:port -json -silent -tv -cipher -ex -ss -mm …`, `sslscan --no-colour --no-failed --xml=- ip:port`, `testssl --quiet --warnings off --nodns min -p -s -f -S -U --jsonfile <file> ip:port` | not run in this scan | — | **correct behaviour**: this host had no TLS port confirmed by our own engines, so the TLS chain was skipped. testssl.sh runs on the first TLS port per host when `testssl_enabled`; the TLS grade then comes from tlsx + sslscan (+ testssl) |
| Nessus / OpenVAS | REST / GMP session, only when enabled and reachable | not run | scan message: `OpenVAS: OpenVAS username/password not configured` | needs your own scanner server; the app states it instead of faking a deep scan |

## What could still be better

1. **nuclei is the wall-clock ceiling.** 115–270 s per host against the shipped template set. Options: `-severity
   medium,high,critical` in fast profiles, or the low-severity templates as a scheduled deep pass.
2. **Wayback CDX** costs up to 25 s per domain and often answers empty; it is the slowest passive item now that gau
   is fixed. It stays because it is the only source for decommissioned hostnames.
3. **OS detection cannot be forced on a default-deny host.** `-O --osscan-guess` without `--osscan-limit` was
   re-measured on `45.33.32.156` (ports 22, 80, 9929): **25.4 s**, service/version + `extrainfo` written for all
   three, and **no `osmatch` line at all** — every probe nmap uses to compare against a closed-port baseline gets
   no reply, so there is nothing to match. Removing `--osscan-limit` fixed the flag blocking fingerprinting on
   hosts that *do* answer (filtered cloud/NAT hosts), but it cannot invent a fingerprint on a host that says
   nothing. That is why the banner path (`osmap`, `os_source='banner'`) exists: the same run yields
   `OpenSSH 6.6.1p1 Ubuntu 2ubuntu2.13` + `extrainfo="Ubuntu Linux; protocol 2.0"` + `"Apache httpd 2.4.7 (Ubuntu)"`,
   which names Ubuntu — labelled as an inference, never as a fingerprint.
4. **masscan on one host is unreliable here** (0 ports where naabu found 3, and it can't take names). Keep it as the
   large-range engine and naabu as the default for small scopes.
5. **Version banners** (`sources._version_banner`) try `-version`, `--version`, `-V`, `-v` until one prints a version,
   which is ~30 extra process spawns per scan (62 of the 105 logged calls in scan 1 were probes). Harmless, but a
   per-tool flag in `TOOLS` would make detection cheaper and would stop `wafw00f -v` exiting `rc=2`.
6. **EPSS/NVD are per-CVE by API design.** The budget + 24 h cache means a big range still enriches, just across
   several scans. A free NVD key raises both the rate and what the budget buys.
7. **Sub-domain tools return nothing for a host seed** (subfinder, amass). We do not auto-widen to the registrable
   domain because that would scan beyond what you added; the UI should nudge "seed `nmap.org`, not
   `scanme.nmap.org`" when a host seed yields 0 names.

## Bugs this audit's re-runs exposed (all fixed)

Re-running the pipeline against the live DB surfaced eleven defects that no single scan can show on its own:

1. **`scanner.py` never imported `evidence`.** The first scan that called the new source-merge code died with
   `NameError: name 'evidence' is not defined` in `_apply_host`, and the scan still reported `done` — the exception
   was caught per phase, so the run looked healthy while writing nothing. Import added.
2. **`source` grew without bound.** Each scan appended its engine again (`internetdb+internetdb+masscan+naabu+
   internetdb+naabu+…`, 130+ chars on one port), and the SQL `instr` guard compares whole strings so it never
   noticed. Writes now merge token-sets in Python (`evidence.merge`); the same host's ports collapsed to
   `internetdb+masscan+naabu+nmap`.
3. **A row dict was stringified into `web.source`.** `evidence.merge(db.one("SELECT source …"), …)` passed the row,
   not the column, so the value became `{'source': '{"source": …}'+httpx}` and grew one nesting level per scan.
   Call sites now read `.get("source")`, and `evidence.tokens()` rejects anything that is not an engine-token
   shape, so a bad write cannot poison a row forever.
4. **A `fast` scan could not see UDP or vulnerabilities, yet closed both.** The final apply marked every port absent
   from the scan as closed and every finding as fixed. Now a UDP port closes only if this scan probed UDP
   (`udp_probed`), findings only if an active engine ran (`close_vulns`), and a host only goes offline on a full-scope
   scan — an asset-level scan measures a handful of IPs, not the seed.
5. **The Connectors page threw on first paint** (`Cannot read properties of undefined (reading '2')`): an untested
   tile has no result kind, and the style table was indexed with `""`. Verified again in-browser: 48 tiles render,
   Test all → 29 working / 13 need setup / 1 failed (crt.sh 502 upstream).
6. **A `''` os from a later scan erased a stored OS.** The host upsert wrote `os_guess=excluded.os_guess`
   unconditionally, so any pass whose nmap run returned no fingerprint overwrote a real earlier match with a
   blank. `COALESCE`-style guards now keep the first non-empty value, for both `os_guess` and `os_source`.
7. **Imported Nessus findings were invisible.** They were in `vulns` with `source='nessus'` (6 of them on
   `45.33.32.156`), but the asset's Nessus status came only from a `scans` row with `kind='nessus'` — which an
   import never creates — so the UI said "no Nessus scan". `/api/easm/host/{ip}` now counts stored Nessus
   findings and reports `imported · N finding(s)`.
8. **Read paths still showed engine duplication that the write guard cannot reach.** Rows written before
   `evidence.merge` existed, and transport-suffixed tokens (`nmap-udp`), rendered as several "sources" for one
   scanner. Every read now folds through `evidence.tokens()` + `engineList()` (transport stripped, de-duplicated),
   and the startup pass collapses existing rows once.
9. **The evidence SQL and the evidence label disagreed.** `classify()` treats `nmap-udp` as active, while the
   filter's `instr` matched literal tokens, so a UDP port we had measured ourselves appeared in neither the Active
   nor the Passive filter. Both now share one expression that drops the transport suffix first.
10. **A full scan declared imported Nessus findings "fixed".** The final apply closed every open finding whose
    `last_scan_id` was not this scan's — including the six Nessus ones, on a run that never reached Nessus. A
    first end-to-end re-run reproduced it (6 findings flipped to `fixed`, 0 changes reported), so the rule is now
    engine-attributed: a finding is only fixed when every engine named in its `source` ran in this scan. Re-run
    after the fix: the Nessus findings stayed open, `internetdb` ones remained the only ones a silent InternetDB
    could retire.
11. **nmap's `extrainfo` never reached the database.** `_merge_rec()` copied
    `service/product/version/tls/http` when a passive or discovered port was enriched by the detail pass — and
    left `extrainfo` behind, so the string that names the distribution (`Ubuntu Linux; protocol 2.0`,
    `(Ubuntu)`) was parsed, used once in memory, and lost. Ports that arrived fresh (the UDP NTP row) kept it,
    which is why the gap only showed on TCP. Added to the merged field list; the next scan stored both.

Timings for the record, same two seeds, `45.33.32.156`: `fast` 81–89 s, `full` 432–534 s (nuclei is ~55 % of it).

## How to reproduce

The harness is not part of the app. It wraps `subprocess.run`, `subprocess.Popen` and `requests.Session.request`
around the real pipeline, seeds two targets, runs `scanner.run_scan(mode="full")` for both, waits for the jobs to
drain and writes JSONL + an aggregated JSON report. Secrets are redacted before anything is written (any
`key=`/`token=` query value, plus any setting value whose key looks like a credential).

```bash
docker run -d --name easm-verify -p 127.0.0.1:8776:8770 \
  -v "$PWD/easm:/app/easm" -v easm-verify-data:/data --cap-add NET_RAW --cap-add NET_ADMIN \
  aether-easm:latest
docker cp instr_scan.py easm-verify:/tmp/instr_scan.py
docker exec -d -e PYTHONPATH=/app -e INSTR_SEEDS='["scanme.nmap.org","45.33.32.156"]' \
  easm-verify bash -c 'cd /app && python /tmp/instr_scan.py > /tmp/instr_run.log 2>&1'
docker cp easm-verify:/tmp/instr_report.json /tmp/    # per-tool totals, per-host HTTP totals, DB counts
```

Harness caveats worth knowing when reading numbers: a `subprocess.run` call is logged twice (once by the `run`
wrapper, once by the `Popen` wrapper), and engines that write to a file instead of stdout (nikto, testssl.sh) show
0 output bytes in the log — for those, the stored rows are the evidence.

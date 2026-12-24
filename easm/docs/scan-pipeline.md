# How an Aether ASM scan works — every tool, its command and its output

All commands and outputs below are **real**, captured on 27 Oct 2026 from scans of the authorised test host
`scanme.nmap.org` (45.33.32.156). Commands come from the scanner's own builders (`easm/scanner.py`, `easm/enrich.py`);
every command a scan runs is also stored and viewable under **Scan Artifacts**.

```
Seed (IPs / ranges / domains)
  │
  ├─ 1  Passive intel ........ InternetDB · crt.sh · VirusTotal/OTX/AbuseIPDB/LeakIX/URLhaus · subfinder+dnsx · OSINT
  │      (API calls only — no packet reaches the target)  ──► claimed ports, CVEs, names, reputation
  ├─ 2  Port discovery ....... masscan: top ports across a range → all 65,535 ports on the hosts that answered   ──► open TCP ports (unverified)
  ├─ 4  Service verification . nmap -sV + safe NSE on: masscan ports ∪ passive-claimed ports ∪ ports open before ∪ 89 major ports
  │                                                          ──► confirmed services, versions, OS, probe-proven weaknesses
  ├─ 5  UDP .................. nmap -sU on 36 major UDP services (runs alongside steps 6–7)
  ├─ 6  Web & TLS ............ httpx · tlsx · sslscan · testssl · nikto · whatweb · wafw00f · katana (on confirmed web/TLS ports)
  ├─ 7  Vulnerability scan ... nuclei: web pass on web URLs + crawled pages, network pass (-pt tcp,ssl,javascript) on other services
  ├─ 8  Screenshots .......... httpx -ss (headless Chrome)
  ├─ 9  Ownership ............ RDAP + RIPEstat
  └─ 10 Deep scan ............ Nessus / OpenVAS over their APIs (when due)
         │
         └─► merge (one record per finding) ─► store ─► compare with last scan ─► events / alerts
```

The port sweep is **fixed** for both policies (On-demand and Weekly): masscan on all 65,535 ports of the live hosts, then
nmap verification. The weekly scan re-runs the same coverage, plus every port seen open before, so its delta is measured
against the same baseline every week.

---

## 1 · Passive intelligence (no packets to the target)

| Source | Call | What we keep |
|---|---|---|
| Shodan InternetDB | `GET https://internetdb.shodan.io/45.33.32.156` | ports, CVEs, hostnames — stored as **claimed** (never counted open) |
| crt.sh | `GET https://crt.sh/?q=%25.example.com&output=json` | certificate-transparency names (domain seeds) |
| VirusTotal | `GET https://www.virustotal.com/api/v3/ip_addresses/45.33.32.156` | vendor verdicts, reputation, network, owner — stored per IP (`threat_intel`) |
| OTX / AbuseIPDB / LeakIX / URLhaus | API calls with your keys | reputation, leaks, malicious URLs |
| Shodan CVEDB | `GET https://cvedb.shodan.io/cve/CVE-…` | CVSS, EPSS, KEV, summary for **every** CVE we hold |

Real result for 45.33.32.156:

- InternetDB claimed ports **22, 80, 123, 31337** and **138 CVEs** (Apache 2.4.7 / OpenSSH 6.6.1).
- VirusTotal: **1 of 92 vendors** flag it (`ESET: malware`), reputation 1, network `45.33.0.0/17`, owner `Akamai Connected Cloud`.

`subfinder` / `dnsx` (domain seeds):

```
$ subfinder -d nmap.org -silent -timeout 20 -max-time 2
scanme2.nmap.org
issues.nmap.org
svn.nmap.org
chat.nmap.org
mail.nmap.org
…
$ echo scanme.nmap.org | dnsx -silent -json -a -resp -retry 1
{"host":"scanme.nmap.org","ttl":3600,"a":["45.33.32.156"],"status_code":"NOERROR", …}
```

In the pipeline dnsx runs **once** over the domain and every name found (up to 2,000), asking for A / AAAA / CNAME / MX /
NS / TXT together: `dnsx -silent -json -a -aaaa -cname -mx -ns -txt -resp -retry 1`. The same records feed the address
list, the DNS view and the sub-domain takeover check. Sub-domains are recorded as intelligence; they are not scanned
unless you add them as seeds.

## 3 · Port discovery — masscan, all 65,535 ports (51 s)

```
$ masscan 45.33.32.156 -p 1-65535 --rate 3000 --wait 10 -oL -
stdout:
#masscan
open tcp 22 45.33.32.156 1793129514
open tcp 9929 45.33.32.156 1793129534
# end
stderr:
Starting masscan 1.3.2 …
Initiating SYN Stealth Scan
Scanning 1 hosts [65535 ports/host]
rate:  0.00-kpps, 100.00% done, found=2   (95 earlier progress lines folded)
```

A masscan-only port is stored as **unverified** — it is not counted open until nmap confirms it. Note this run: masscan
**missed port 80** (one lost SYN-ACK at 3,000 pps). It was still found, because nmap always checks the major ports and
every port claimed or seen before — that safety net is deliberate.

## 4 · Service verification — nmap -sV + safe NSE scripts (27 s)

```
$ nmap -sS -sV -Pn -T4 --open -oX - --host-timeout 420s --min-rate 1000 --max-retries 1 --max-rtt-timeout 3s
       -O --osscan-guess
       -p 21,22,23,25,53,80,110,111,123,…,9929,…,31337            ← masscan ports + passive ports + known + major
       --script (default and not external),ssl-cert,http-title,http-headers,ssl-heartbleed,smb-protocols,<safe vuln checks>
       45.33.32.156
```

| Port | Confirmed | Product / version |
|---|---|---|
| 22/tcp | open | OpenSSH 6.6.1p1 Ubuntu 2ubuntu2.13 |
| 80/tcp | open | Apache httpd 2.4.7 |
| 9929/tcp | open | Nping echo |
| 31337 | **not confirmed** | stays *claimed* (InternetDB only) |

NSE scripts used (all in nmap's **safe** category, none logs in):

- No `vulners` (Dec 24): a CVE listed for a product version is not a finding, because a version alone does not prove
  the vulnerability exists (distributions back-port fixes). The console's own CPE → CVE matcher is gone too. Rows those
  two engines left are **retired** at start-up (status `retired`, a remark says why, history kept, never counted); see
  `easm/vulnview.py`.
- `ssl-heartbleed` — CVE-2014-0160 on TLS ports. `smb-protocols` — flags SMBv1.

## 5 · UDP — nmap -sU (3 s)

```
$ nmap -sU -sV --version-intensity 0 -Pn -T4 --open -oX - --host-timeout 420s --max-retries 1 --min-rate 1000
       --defeat-icmp-ratelimit -p 53,67,68,69,123,137,138,161,162,500,514,520,623,1434,1812,1813,1900,2123,2152,2427,3386,4500,5060,5353,8805,11211 45.33.32.156
→ 123/udp open  ntp (NTP v4)
```

## 6 · Web & TLS (on the web / TLS ports nmap confirmed)

httpx — fingerprint:

```
$ echo http://45.33.32.156:80 | httpx -silent -json -irh -title -sc -server -td -cdn -fr -timeout 8 -retries 1 -rl 40
{"url":"http://45.33.32.156:80","status_code":200,"title":"Go ahead and ScanMe!",
 "webserver":"Apache/2.4.7 (Ubuntu)","tech":["Apache HTTP Server:2.4.7","Ubuntu"],"cdn":null,"content_length":6974}
```

From the headers we also raise `http-missing-csp` (CVSS 3.5) and `http-clickjacking` (4.0).

whatweb — technologies:

```
$ whatweb --log-json=- --no-errors -a 1 http://45.33.32.156:80
{"target":"http://45.33.32.156:80","http_status":200,"plugins":{"Apache":["2.4.7"],"HTTPServer":["Apache/2.4.7 (Ubuntu)"],
 "Google-Analytics":["Universal"],"HTML5":[],"Title":["Go ahead and ScanMe!"], …}}
```

wafw00f — WAF detection:

```
$ wafw00f -a -o - http://45.33.32.156:80
   http://45.33.32.156:80   None (None)   None          ← no WAF in front
```

nikto — safe web checks (40 s cap, first two web ports per host that answered HTTP, with the scheme that answered;
a run that has to be ended keeps the items it printed):

```
$ nikto -h http://45.33.32.156:80 -nossl -maxtime 40s -timeout 5 -Tuning 123bde -nointeractive -ask no -nocheck -nolookup -Format json -o report.json
1 item
- 999990 / OPTIONS: Allowed HTTP Methods: POST, OPTIONS, GET, HEAD .
```

katana — crawl, so nuclei tests more than the landing page:

```
$ katana -u http://45.33.32.156:80 -silent -jc -d 2 -c 10 -timeout 10 -rl 80
http://45.33.32.156:80
http://45.33.32.156:80/shared/css/nst-foot.css
http://45.33.32.156:80/shared/js/nst.js?v=2
http://45.33.32.156:80/site.css
```

tlsx / sslscan / testssl run on TLS ports only. scanme.nmap.org has **no TLS service**, so they produced no output here:

```
$ tlsx -u 45.33.32.156:443 -json -silent -tv -cipher -ex -ss -mm -timeout 8 -retry 1      → (no answer on 443)
$ sslscan --no-colour --no-failed --xml=- host:443
$ testssl --quiet --warnings off --nodns none --sneaky --connect-timeout 5 --openssl-timeout 5 -p -s -S
          -H -I -T -R -C -B -O -Z -W -F -D -J -A -L -4 --overwrite --jsonfile report.json host:443
```

On a TLS host they give: TLS version and cipher, expired / self-signed / host-mismatch flags (tlsx); every accepted
protocol and cipher (sslscan); and Heartbleed / CCS / SWEET32 / weak-protocol findings (testssl: no ROBOT, no
forward-secrecy enumeration, no client simulation — the slow parts no finding reads; a run cut off at
`testssl_timeout` keeps every check it finished and leaves a scan note naming where it stopped).

## 7 · nuclei — vulnerability templates (≈ 4–5 min)

```
$ nuclei -jsonl -nc -severity low,medium,high,critical -duc -ni
         -exclude-tags dos,fuzz,intrusive,default-login,brute,bruteforce
         -mhe 150 -rate-limit 150 -c 25 -bs 25 -retries 1 -timeout 5 -list targets.txt -o findings.jsonl
apache-mod-negotiation-listing   low     http://45.33.32.156:80/index   CVSS 5.3
CVE-2023-48795 (SSH Terrapin)    medium  45.33.32.156:22                CVSS 5.9
ssh-weak-mac-algo                low     45.33.32.156:22
ssh-weak-algo-supported          medium  45.33.32.156:22
ssh-diffie-hellman-logjam        low     45.33.32.156:22
ssh-cbc-mode-ciphers             low     45.33.32.156:22
ssh-weakkey-exchange-algo        low     45.33.32.156:22
[INF] Scan completed in 4m. 7 matches found.
```

`-ni` means no out-of-band callbacks to a third party. Excluded tags mean no DoS, fuzzing, brute force or log-in attempts.

nuclei runs as **two passes per host**:

- **Web pass:** the web URLs (`https://` for TLS services) plus up to 25 crawled pages, all templates.
- **Network pass:** every other TCP service as `ip:port`, with `-pt tcp,ssl,javascript` (SSH / FTP / SMTP / TLS checks).

Measured on 28 Oct, the network pass found the 5 SSH weaknesses with nothing skipped. Before the split, the SSH port
was handed ~8,000 HTTP templates that cannot match it and was often dropped as "unresponsive".

## 8 · Screenshots — httpx -ss

```
$ httpx -silent -json -ss -system-chrome -esb -srd <dir> -st 12 -sid 1 -no-screenshot-full-page -timeout 12 -retries 0 -rl 10
{"url":"http://scanme.nmap.org/","status_code":200, "screenshot_path":"…png", …}
```

## 9 · Ownership — RDAP / RIPEstat

`GET https://rdap.org/ip/45.33.32.156` → owner `Linode`, `AS63949`, network `LINODE`, country `US` (cached a day).

## 10 · Deep scan — Nessus / OpenVAS (when due)

Driven over the REST API (Nessus Essentials: completed scans are imported). Example imported findings for this host:
`nessus-201408 Canonical Ubuntu Linux SEoL (14.04.x)` (CVSS 10), `CVE-1999-0524 ICMP Timestamp` (2.1).

---

## How results are verified, merged and compared

### Port states

| State | Meaning | Counted open? |
|---|---|---|
| `open` | confirmed by nmap (or another service-level engine), or masscan **and** a passive source agree | yes |
| `unverified` | masscan / naabu saw a SYN-ACK, nmap did not confirm | no |
| `claimed` | only a passive database (InternetDB) reports it | no |
| `closed` | missed in *N* consecutive scans that looked (default 2) | — |

Example: InternetDB claimed 22, 80, 123 and 31337. nmap confirmed 22 and 80, UDP confirmed 123, and 31337 stays *claimed*.

### One record per finding (duplicates)

- **Key:** IP + port + finding id; `cve-2021-x` and `CVE-2021-x` are the same.
- **Different names for the same weakness** (Nessus plugin vs nuclei template) fold into one row through an alias table,
  e.g. `nessus-71049` = `ssh-weak-mac-algo`.
- **Port-less passive CVE:** an InternetDB CVE has no port. When an nmap NSE check, nuclei or Nessus reports it on a port, the
  claim moves onto that port. Every later InternetDB report updates that same row; it never creates a second one.
- **Sources** are merged on the row (`internetdb+nuclei`, `nessus+nuclei`). The row keeps the worse severity and
  the highest CVSS / KEV / EPSS.

### Deltas → events (every scan is compared with the last)

| Event | When |
|---|---|
| New host / Host down / Host back | a host appears, misses *N* scans, or answers again |
| Port deviation (`new_port`) | a port becomes **confirmed** open (a masscan-only or passive sighting raises nothing) |
| Port closed | a confirmed port is missed in *N* consecutive scans |
| Service change | product version changed on a port |
| New finding | a finding not seen before |
| **Confirmed** | a passive claim that one of our engines has now reproduced (InternetDB → nuclei / an NSE check) |
| **Fixed** | the engine that reported a finding ran again and no longer sees it (*N* scans) |
| Reopened | a fixed finding is back |
| Certificate | TLS certificate expired / expiring |

Each event shows whether it was **measured** by our engines or is only a **passive claim**, and you can filter on that.
Silence from an engine that did not run (or failed) never closes anything.

Verified on 27 Oct:

- scan #44 raised 51 new version-matched CVEs and 1 *Confirmed* (version-matched CVEs are no longer findings since Dec 24);
- after the merge fix, scan #45 raised 54 *Confirmed* events;
- scan #46, a repeat on the unchanged host, raised **0 changes**.

### CVE / CVSS coverage

- 141 of 150 findings before scan #44 had a CVE id. The other 9 are configuration / weak-crypto / end-of-life checks,
  which have no CVE (missing CSP, clickjacking, weak SSH MACs, Logjam, directory listing, Ubuntu 14.04 end of life …).
- CVSS, EPSS, KEV and summary come from Shodan CVEDB for every CVE (NVD is only a fallback because of its rate limit).
  Every CVE on 8770 is scored.

---

## Pipeline audit — 28 Oct 2026

Fixed:

| Problem | Effect | Fix |
|---|---|---|
| nmap reports HTTPS as `http` + `tunnel="ssl"`; the tunnel was ignored | HTTPS services were probed as `http://ip:443` by httpx, nikto and nuclei | `ssl/http` → https everywhere |
| nikto had no Perl SSL modules in the image | nikto tested **no HTTPS site at all** | image now ships Net::SSLeay + IO::Socket::SSL |
| nuclei sent web templates to SSH and other non-web ports | thousands of wasted requests; the port was then skipped as unresponsive | separate network pass with `-pt tcp,ssl,javascript` |
| dnsx ran twice; the full-record pass covered only the first 200 names (resolving first) | dangling CNAMEs — the takeover candidates — were often never checked | one dnsx pass, every record type, every name |
| nuclei and web/TLS were two stages with a barrier | every host waited for the slowest host's nuclei | one per-host pipeline (nuclei → web/TLS), hosts in parallel |
| the home page was screenshotted twice (web stage + page screenshots) | an extra headless-Chrome run per web service | the page step reuses the web-stage screenshot |
| a second engine's source was dropped when merging; a port-less InternetDB CVE could duplicate a placed one | confirmed findings looked passive; false "new finding" events | sources always merged; port-less claims update the placed row |
| major-port safety net lacked admin consoles, Docker/Kubernetes/etcd, Kafka/AMQP/Kibana, ICS, VPN/STUN (UDP) | a missed masscan reply on those went unseen | 89 TCP / 36 UDP major ports |

Removed / reduced:

- **whatweb is off by default.** httpx `-td` already identifies the stack from the same response; it stays selectable per policy.

Kept on purpose:

- **nmap runs exactly twice:** once for TCP (`-sS -sV` + safe scripts on the ports masscan found, the ports passive
  sources claim, the ports open before and the major ports) and once for UDP (`-sU`, alongside the slow TCP stages).
  The nmap ping sweep and the second "re-check" pass were removed on 28 Oct:
  - masscan's top-port pass already finds the live hosts of a range;
  - a port closes only after it is missed in 2 consecutive scans, which already absorbs a lost packet.
- **TLS checks overlap but are cheap and feed different things:**
  - nmap `ssl-cert` names the certificate during verification;
  - tlsx gives expiry, self-signed and host-mismatch flags;
  - sslscan gives the protocol/cipher list behind the TLS grade;
  - testssl runs once per host on its first TLS port.
- **Tools run only where they apply:**
  - subfinder / crt.sh / dnsx / takeover only on domain seeds;
  - httpx / nikto / wafw00f / katana only on web ports;
  - tlsx / sslscan / testssl only on TLS ports;
  - nuclei network templates on the remaining services;
  - CDN edges get a top-port sweep only, never 65,535 ports.

## Known limits

- **Hosts on a range with no common port open** (only an unusual high port) are not given the full sweep, because
  only hosts that answered masscan's top-port pass are. Single addresses and asset scans always get the full sweep —
  except one-address seeds swept together in a batch, which are judged as one range (see Scale below;
  `full_sweep_batch_one_stage = 1` gives every seed its own one-stage sweep again).
- **masscan through Docker Desktop on macOS drops packets** at 3,000 pps (port 80 was missed once). On a Linux scanner
  host this is far less likely. Lower `fast_rate` if a sweep looks incomplete. The nmap safety net covers major and
  known ports, but **not** unusual ports a sweep missed.
- **Slow engines are reused when a host is unchanged.** nuclei, nikto, testssl etc. are skipped when the host's
  services are identical to the last deep pass **and** that pass is younger than `deep_recheck_hours` (Settings). That
  keeps a repeat scan at ~1.5 min instead of ~8; any port or version change re-runs them.
- **No CVE is claimed from a version.** A distribution may have back-ported a fix (Ubuntu does), so a version match
  proves nothing; only probes (NSE VULNERABLE checks, nuclei, testssl ...) and scanner reports create findings. InternetDB
  / Shodan CVE lists are kept as passive claims, shown with `evidence=passive|all`, never in an active total.
- **Every count is "active" by default** (`easm/vulnview.py`): open findings measured by our engines or rated confirmed /
  likely. Each endpoint takes `?evidence=active|passive|all` and returns the active and the full total side by side.
- nikto prints a harmless update-check warning (`Failed to check for updates: 400`).
- scanme.nmap.org is a shared public server; under nuclei's web pass it times out on port 80 (nuclei marks it skipped,
  and its findings are kept open rather than closed).

## Scale: 1,000-2,000 addresses a day from one scanner

Measured with `python easm/scripts/bench_scale.py` (every tool faked with a realistic duration; 2,000 addresses, 300
live hosts, first scan; Dec 2026):

| scope | before | after |
|---|---|---|
| 2,000 one-address seeds, one scan | ~32 h (2,000 masscan, 2,000 nmap -sV, 2,000 nmap -sU) | ~2.4 h (22 masscan, 327 nmap -sV, 63 nmap -sU) |
| the same, all due, through the scheduler | ~32 h (2,000 scans, 3 at a time) | ~2.5 h (8 batch scans) |
| one /21 seed | ~4.1 h | ~2.3 h |

What does it:

- **Batch scans.** The scheduler packs small due seeds into one scan (`scan_batch_ips`, `scan_batch_seeds`); inside a
  scan, small seeds are swept together (`discovery_batch_ips` per masscan run). `daily_spread = 1` spreads the day's due
  seeds over the remaining minutes of the day.
- **One pipeline per scan.** A host goes from its sweep straight to nmap -sV, then crawl / nuclei / web & TLS, then
  its page snapshot / mirror / screenshots, on scan-wide pools (`verify_workers`, `deep_workers`, `post_workers`).
  Large ranges are swept in blocks (`discovery_stream_ips`) and 65,535-port sweeps in groups of hosts
  (`discovery_stream_hosts`); each block's / group's hosts go on to nmap at once.
- **Honest rate.** `discovery_parallel` sweeps run at once across all scans, each at `fast_rate / discovery_parallel`.
- **Batched checks.** Seeds that answered nothing get their major-port nmap check `silent_verify_batch` addresses per
  run; UDP runs `udp_batch_hosts` hosts per nmap (`udp_workers` at once).
- **Restarts.** A scan still running at start-up is marked an error with `interrupted_at`; its seeds are due again
  after `resume_interrupted_minutes`, and that run skips the slow engines on hosts the interrupted scan had finished
  (same services, within `resume_window_hours`).
- **SQLite.** WAL, a 30 s busy timeout, the indexes behind every per-scan query, and per-seed lookups that start
  from the seed's hosts (21 ms -> 0.03 ms a seed on 20,000 ports).

The deep pool (`deep_workers`, nuclei / web & TLS per host) is now the main lever: with every engine on, 300 live
hosts keep 6 deep workers busy for most of the scan.

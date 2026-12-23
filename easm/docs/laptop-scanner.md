# Scanning from a laptop, results on the VM console

## Get the code

```
git clone -b easm-laptop-scanner-fast https://github.com/Tapasvi48/EDR-automate.git
cd EDR-automate
```
Every script below runs from this folder (the one that holds `easm/`). A `fatal: not a git repository` error means
the command ran somewhere else.

## VM with no internet (offline install)

The VM needs Docker Engine with the compose plugin already installed. Nothing else is downloaded on it.

1. **Laptop** (internet, Docker Desktop, git), in the cloned folder:
   ```
   powershell -ExecutionPolicy Bypass -File easm\scripts\make-offline-bundle.ps1      (Windows)
   easm/scripts/make-offline-bundle.sh                                               (macOS / Linux)
   ```
   It builds the console image (GUI, every scan tool, the nuclei templates) for `linux/amd64`, adds the `caddy:2`
   HTTPS proxy, and writes the folder `easm-offline` with `easm-images.tar` (several GB) and
   `edr-automate-src.tar.gz` (the committed code). Only committed code goes in.
2. **Copy** the `easm-offline` folder to the VM, e.g. `scp -r easm-offline <user>@<vm ip>:~/`.
3. **VM:**
   ```
   cd ~
   mkdir edr-automate && tar -xzf easm-offline/edr-automate-src.tar.gz -C edr-automate
   cd edr-automate
   easm/scripts/vm.sh --offline ../easm-offline/easm-images.tar
   ```
   It loads the images and starts them with no build and no download (`--pull never`), then prints the address,
   the first-run password and `easm/vm-console-ca.crt`, as below. Add `--http` for plain HTTP on 8770.
   `EASM_OFFLINE=1` is set, so the console never reaches out on its own: no nuclei template refresh and no CVE score
   look-ups. Findings synced from the laptop arrive already scored.

To update the VM later, build a new bundle on the laptop and run the same three VM commands into a new folder (the
data lives in a Docker volume and is kept).

The console's web page loads its styles and icons in your browser from public CDNs, so open it from the laptop
browser (which has internet), not from a browser on the VM.

## Quick start (laptop connects straight to the VM)

1. **VM** (Linux, Docker), from the cloned folder:
   ```
   easm/scripts/vm.sh
   ```
   It starts the central console behind HTTPS on port 443 and prints its address (`https://<vm ip>`), the first-run
   admin password and the file `easm/vm-console-ca.crt`. Allow TCP 443 from the laptop. (`easm/scripts/vm.sh --http`
   instead serves plain `http://<vm ip>:8770`, with no certificate step, for a network you trust.)
2. **VM console in the browser:** sign in, Scanners → Add scanner ("Tapasvi laptop"), note its id and token.
3. **Laptop** (Docker Desktop), from the cloned folder:
   ```
   powershell -ExecutionPolicy Bypass -File easm\scripts\laptop.ps1      (Windows)
   easm/scripts/laptop.sh                                               (macOS / Linux)
   ```
   It starts the laptop console with its scanner at `http://127.0.0.1:8770` and prints its first-run password.
4. **Laptop console:** Administration → Central console sync. VM URL, scanner id, token; upload `vm-console-ca.crt`
   (copied from the VM); switch the sync on; Save; Test connection.
5. Scan on the laptop. Each finished scan appears on the VM within a minute.

Nothing needs to go in `easm/certs` on a direct connection. It is only for the root CA of an inspecting proxy such
as Zscaler.

Two ways to scan from a work laptop and keep every result on the central console (the VM you reach over the VPN).
Both send the same data and the VM treats it the same way: its own baseline diff, Events, alerts, and the usual rules
on what may close a finding.

| | A. Scanner on the laptop | B. Whole console on the laptop, synced |
|---|---|---|
| What runs on the laptop | `python -m easm.agent` (the scanner image) | the full console with its scanner (`easm/scripts/laptop.sh`) |
| Where you start scans | on the VM: Scan Console → Run on → the laptop | on the laptop's own console |
| How results reach the VM | the scanner uploads each job's result | each finished scan is pushed (Administration → Central console sync) |
| Laptop UI | none | full UI, local data kept |
| Choose it when | the VM should decide what is scanned | you want to work on the laptop and only report to the VM |

## What a laptop scan sends to the VM

Hosts, ports (open, unverified and passive claims), findings, web fingerprints, TLS, sub-domains, DNS records,
takeover candidates, e-mail identities, the passive host profile (RDAP owner / routing / InternetDB), reputation verdicts,
whois, CDN, landing-page screenshots and HTML snapshots, mirrored pages, engine failures and every command artifact.
Results are gzip-compressed. Screenshots and page files go up to `EASM_NODE_MEDIA_MB` (40) per scan, smallest first;
a row whose file did not fit keeps its other facts.

If the VPN drops or the VM is restarting, the result is kept on the laptop and sent again automatically:

- scanner (A): retried with backoff, then saved as `unsent-job-<id>.json` beside its database and re-sent once the VM
  answers again;
- synced console (B): the scan stays pending and goes up, in order, on the next round (every `EASM_SYNC_SECONDS`, 60).

## Network: VPN, Zscaler and the VM's certificate

- **Console URL.** Use the address the laptop reaches over the VPN, e.g. `https://10.20.30.40` or
  `https://easm-vm.corp.example`. If the laptop has an `HTTPS_PROXY` set (Zscaler Client Connector usually does not),
  add the VM's address to `NO_PROXY` so the upload goes over the VPN as your other internal traffic does.
- **VM certificate.** An internal or self-signed certificate on the VM: put its CA file in `./certs` and set
  `EASM_CENTRAL_CA=/certs/<file>`. `EASM_NODE_INSECURE=1` skips the check and is for a first test only.
- **Zscaler.** Trust its root CA with `EASM_EXTRA_CA_FILE=/certs/zscaler-root.crt` so the tools do not fail on
  certificate errors. Zscaler can still answer web ports itself and re-sign TLS. The scanner now:
  - checks for interception before each job (`EASM_NETCHECK=warn|strict|off`) and marks the scan;
  - recognises a TLS certificate issued by Zscaler (or Netskope, Palo Alto, Fortinet …) on a target port, keeps no TLS
    finding or grade for it, does not run testssl against it, and leaves earlier real TLS findings open. The scan
    message says "TLS intercepted by Zscaler on N port(s)" and the Scan Artifacts page tags those commands "proxy".
  Results through Zscaler describe Zscaler where it intercepts. A scanner outside the proxy (for example on the VM,
  `deploy/scanner/docker-compose.same-host.yml`) gives the faithful picture.

## No out-of-band callbacks

No scan step uses an out-of-band callback service (interact.sh / OAST): nuclei runs with `-ni` and never loads templates
tagged `oast` or `interactsh`; BBOT (off by default) runs with `interactsh_disable=true` and without the modules built on
it (`generic_ssrf`, `host_header`, `lightfuzz`, `dotnetnuke`, its own `nuclei`). The remaining outside lookups are
the passive sources you choose on Scan Policies (InternetDB, crt.sh, RDAP, reputation feeds …) and nmap's `vulners`
script, which asks vulners.com about a product version, not the target.

## Speed: the Standard profile and the time limits

Scan Policies → **Profile** sets a whole policy in one click. Both policies now start on **Standard**:

| | Standard (default) | Complete (the old default) |
|---|---|---|
| Ports | top 1,000 + major + every port seen open before; all 65,535 for a host seen for the first time and every `full_sweep_days` | all 65,535 on every scan |
| Web / TLS | httpx, tlsx, sslscan | + testssl, nikto, wafw00f |
| Screenshots | home page of each web service | + site mirror and up to 8 crawled-page screenshots per host |
| Passive | every source except the Wayback / gau URL archives | every source |
| Deep scan | off | when due |

A policy saved untouched from the old default moves to Standard by itself; a policy you changed stays as it was.

Every step has a time limit. When it runs out the tool **and every helper it started** is ended (testssl's openssl
processes, httpx's Chromium used to live on as orphans and slow the rest of the scan), what it found so far is kept,
the engine is recorded as "no answer" so it closes nothing, and the scan goes on.

| Setting | Default | Was |
|---|---|---|
| `nuclei_web_timeout` | 300 s per host | 480 s |
| `nuclei_net_timeout` | 120 s per host | 480 s |
| `nuclei_parallel` | 4 nuclei runs at once | one per deep worker (6-10) |
| `nuclei_crawled_urls` | 0: base URL of each web service | base URL + up to 25 crawled pages |
| `testssl_timeout` | 90 s, plus 5 s per connect / openssl call | 45 s with no per-call limit (hung on an intercepted port) |
| `katana_timeout` | 90 s (katana stops itself and keeps its URLs) | 180 s (killed, URLs lost) |
| `udp_host_timeout` | 180 s | 420 s |

The nuclei pass that ran about 8 minutes and then timed out had one main cause: every page katana crawled (up to 25
per host) was handed to nuclei as a target of its own, so one host's web pass ran every template up to 26 times and
always reached its limit. Nearly every template requests its own path from the site root, so a crawled page repeated
the same requests rather than adding checks. nuclei now tests each web service's base URL only
(`nuclei_crawled_urls` = 1 brings the crawled pages back). Measured here with nuclei 3.11.1 and a 2,700-template set against a local test web server, same flags otherwise: the
old pass over one base URL plus 25 crawled pages ran into its 480 s limit (the 8 minutes you saw); the new pass over the
base URL took 29 s (the old one over the base URL alone: 30 s). It also loads only what can match: the web pass loads HTTP
and TLS templates, the network pass TCP, TLS and JavaScript ones, and DNS goes to the laptop's own resolvers
(`nuclei_system_resolvers`, on) rather than public ones a corporate network may block. A pass that still reaches its
limit keeps the findings it already printed, and the scan says which hosts it was.

## A. Scanner on the laptop

1. On the VM console: **Scanners → Add scanner** ("Tapasvi laptop"). Download its env file and `docker-compose.yml`
   into one folder on the laptop.
2. In the env file set `EASM_CENTRAL_URL` to the VM address over the VPN, and if needed `EASM_CENTRAL_CA` and
   `EASM_EXTRA_CA_FILE` (put the files in `./certs` and uncomment the `/certs` mount in the compose file).
3. Build or pull the scanner image from this branch, then:
   ```
   docker compose up -d
   docker compose exec scanner python -m easm.agent --check
   ```
4. On the VM: Scan Console → **Run on** → the laptop. Results appear on the VM when the job finishes.

## B. Whole console on the laptop, synced to the VM

The console image already holds every scan tool, so one container is both the GUI and the scanner.

1. **Start it** (from the repository root, on the `easm-laptop-scanner-fast` branch):
   ```
   easm/scripts/laptop.sh                                          # macOS / Linux / WSL
   powershell -ExecutionPolicy Bypass -File easm\scripts\laptop.ps1   # Windows, Docker Desktop
   ```
   It builds the image the first time, starts the container and prints `http://127.0.0.1:8770` and, on the first run,
   the one-time admin password. Behind Zscaler, put its root CA in `easm/certs` first (any `.crt`, `.cer` or `.pem`
   there is trusted by the console and every scan tool). Same thing by hand:
   `docker compose -f easm/docker-compose.yml up -d --build`.
2. **On the VM console:** Scanners → Add scanner (for example "Tapasvi laptop"). Note its id and token
   (`EASM_NODE_ID`, `EASM_NODE_TOKEN` in the env file it shows).
3. **On the laptop console:** Administration → **Central console sync**. Fill in the VM URL (as the laptop reaches it
   over the VPN), the scanner id and the token; upload the CA of the VM's certificate if it is internal or self-signed;
   switch on "Send finished scans to the central console"; **Save**, then **Test connection**.
4. Scan on the laptop as usual. Each scan that finishes from now on goes to the VM within a minute. The page shows
   what is waiting, what was sent (with its scan number on the VM) and the last problem. **Sync now** sends at once;
   **Send earlier scans too** also sends the scans from before the sync was switched on, oldest first.

The same settings can come from the environment instead (`EASM_SYNC_URL`, `EASM_SYNC_NODE_ID`, `EASM_SYNC_TOKEN`,
`EASM_CENTRAL_CA` in `easm/.env`); when all three are set they win and the page shows them read-only. From a shell:
`docker exec aether-easm python -m easm.sync --check` (or `--status`, `--all`).

Rules the VM applies to a pushed scan:

- it is ingested once (a retried push is answered as a duplicate) and in order; a scan older than one already applied
  for the same seed is refused, so it cannot undo newer results;
- the seed is matched by its value; a seed the VM does not have is created, pinned to the laptop's scanner entry and
  with no schedule of its own, so the VM never starts scans of it by itself;
- nothing on the VM is overwritten wholesale and nothing travels back to the laptop. It is not a database copy.

# Deploying Aether ASM: console + scanners

Aether ships as two images, each built for `linux/amd64` and `linux/arm64`:

| Image | What it is | Where it runs |
|---|---|---|
| `tapasvi1/aether-console` | The console: web UI, API, database. **No scan tools** — it never scans by itself. | One server your team can reach (behind HTTPS) |
| `tapasvi1/aether-scanner` | A scan worker: nmap, masscan, nuclei, httpx, katana, subfinder, nikto, testssl.sh, Chromium … | One or more machines that can reach your targets |

```
 browser ──https──► console (8770) ◄──https── scanner(s)
                      UI, inventory,          poll for jobs, run the scan,
                      events, alerts          upload results — no inbound port
```

The scanner only makes **outbound** HTTPS calls to the console; nothing connects to the scanner. Results, the
baseline diff, events and alerts all live on the console.

If the repositories are private, run `docker login` on every host before pulling.

---

## 1. Console

On the console host (Docker + Compose installed):

```bash
mkdir aether-console && cd aether-console
# from the repository: easm/deploy/console/docker-compose.yml and console.env.example
cp console.env.example console.env
```

Edit `console.env`:

| Variable | Set it to |
|---|---|
| `EASM_PUBLIC_URL` | The HTTPS URL people and scanners use, e.g. `https://aether.example.com` |
| `EASM_SCANNER_IMAGE` | `tapasvi1/aether-scanner:latest` (or a dated tag) — the image the generated scanner files pull |
| `EASM_ADMIN_USER` | The first admin's user name |
| `EASM_ADMIN_PASSWORD` | Optional. Leave it out to get a one-time password in the log, changed at first sign-in |
| `EASM_TRUST_PROXY` | `1` behind a TLS proxy, so sign-in cookies are marked Secure from its `X-Forwarded-Proto`. Leave `EASM_COOKIE_SECURE` unset: forced to `1` on a plain `http://` URL, every sign-in loops back to the login page |

Start it:

```bash
docker compose pull
docker compose up -d
docker compose ps                                   # STATUS: healthy
docker compose logs console | grep -i password      # first run only: the admin's one-time password
```

The container listens on `127.0.0.1:8770`. Put a TLS reverse proxy (nginx, Caddy, Traefik, a cloud load balancer)
in front of it and point `EASM_PUBLIC_URL` at the proxy. A ready Caddy setup (Let's Encrypt, your own certificate or an
internal CA) and an nginx server block are in `easm/deploy/proxy/`; steps and firewall checks are in
[zscaler-and-https.md](zscaler-and-https.md). Scanners on other machines must use `https://` — the
scanner token, the scan settings (including API keys) and every result cross that link.

Sign in, change the password, then add your seeds (domains, IPs, ranges) under **Scan Console → Add seeds** (`#attacksurface?tab=seeds`). Nothing is scanned
until a scanner is connected.

**Data:** everything is in the `aether-console-data` volume (`/data`): the SQLite database, a daily backup, page
snapshots, and `secret.key`, which encrypts stored API keys. Back up the whole volume; losing `secret.key` means
re-entering every API key.

**Upgrade:** `docker compose pull && docker compose up -d`. The database migrates itself on start.

---

## 2. Scanner

1. On the console: **Scanners → Add scanner**, give it a name. The dialog shows the token **once** and offers two
   downloads, already filled in for this console:
   - `aether-scanner-<id>.env` — console URL, scanner id and token;
   - `docker-compose.yml` — the scanner image, raw-socket capabilities, a volume and a healthcheck.
2. Copy both files into one folder on the scanner host and start it:

   ```bash
   chmod 600 aether-scanner-<id>.env
   docker compose pull
   docker compose up -d
   docker compose ps                                          # STATUS: healthy
   docker compose exec scanner python -m easm.agent --check   # console reachable, token accepted, tools found
   ```

3. The dialog turns green ("Connected from …") and the scanner shows **Online** on the Scanners page.

The scanner needs outbound access to the targets and to the console's URL, and the `NET_RAW` / `NET_ADMIN`
capabilities (in the generated compose file) for masscan and nmap SYN scans.

A console on the **same machine** as the scanner is written as `http://host.docker.internal:8770` in the env file;
the compose file maps that name to the host.

### More than one scanner

Add one scanner per location. With several, mark one as the **default** (star on the Scanners page) or leave it
unset: scans then go to the online scanner with the shortest queue. **Scan Console → Run on** picks a scanner for
one scan.

### Token

Lost it, or a host was compromised: **Rotate token** (key icon) issues a new one and the old one stops at once.
Replace the env file on the scanner host and `docker compose up -d` again.

---

## 3. First scan

**Scan Console → Scan now** (or add a seed with "scan now" on). The scan is queued on the scanner, which picks it up
within seconds; progress streams back to the console. When it finishes, results appear under Assets, Network
Services, Vulnerabilities, and changes under Events.

The **weekly** re-scan (Scan Policies → Weekly → Scheduled) is queued on a scanner the same way.

---

## 4. Optional: Nessus / OpenVAS deep scan

Neither is bundled (Nessus is commercial; OpenVAS is a large separate service). Run one where the **scanner** can
reach it — the scanner, not the console, talks to it during a deep scan:

```bash
docker run -d --name nessus -p 8834:8834 \
  -e ACTIVATION_CODE=<code> -e USERNAME=admin -e PASSWORD=<password> tenable/nessus:latest-ubuntu
```

Then on the console, **Connectors → Nessus**: URL as the scanner container sees it
(`https://host.docker.internal:8834` for Nessus on the scanner's host — not `127.0.0.1`) and API keys from Nessus
→ My Account → API Keys. Nessus **Essentials** refuses API-created scans; with it, run the scan in Nessus and Aether
imports the finished result. See [scanning.md](scanning.md) for OpenVAS.

---

## Checking it is healthy

| Where | Command / place | Healthy looks like |
|---|---|---|
| Console | `docker compose ps` | `healthy` |
| Console | `curl -s https://aether.example.com/api/easm/health` | `{"ok":true}` |
| Scanner | `docker compose ps` | `healthy` (the console answered in the last 2 minutes) |
| Scanner | `docker compose exec scanner python -m easm.agent --check` | `OK : connected as "<name>"` |
| Scanner | `docker compose logs -f scanner` | `scanner <id> -> <url>`, then job lines when a scan runs |
| Console UI | Scanners page | Online, last seen "Now", tools listed |

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `--check`: `HTTP 401 - token rejected` | The token was rotated or the scanner deleted. Download a new env file (Rotate token). |
| `--check`: `cannot reach the console` | Wrong `EASM_CENTRAL_URL`, firewall, or DNS. `curl` the URL from the scanner host. A same-host console must be `host.docker.internal`, not `127.0.0.1`. |
| `--check`: certificate error | The console's certificate is not trusted. Use a real certificate; `EASM_NODE_INSECURE=1` in the env file is for testing only. |
| Scan stays "Queued" | No scanner is online. Check the scanner's `docker compose ps` and logs. |
| "No remote scanner is registered" | Add a scanner (section 2). |
| Sign-in succeeds but you land back on the login page | The session cookie is marked Secure but the page is plain `http://`. Remove `EASM_COOKIE_SECURE=1` from `console.env` (or use HTTPS) and `docker compose up -d` |
| Scanner `unhealthy` | It has not reached the console for 2 minutes — see its logs. |
| Ports found but no web findings | nuclei templates missing on the scanner: `docker compose exec scanner nuclei -update-templates`. |

## Reference

- [remote-scanners.md](remote-scanners.md) — scanner behaviour, failure handling, every environment variable, how the
  images are built and published (`easm/scripts/push-images.sh`).
- [docker.md](docker.md) — the all-in-one local development image (`console` target), which keeps the tools and
  scans by itself.
- [sso-entra.md](sso-entra.md) — single sign-on.
- Roles: **Admin** (everything) and **Viewer** (read-only), on the Users page.

# Zscaler, scanning external IPs, and the console on HTTPS (443)

Two separate problems come up when the console runs on a VM and people use it from laptops that run Zscaler:

1. **Scans started from a scanner on the laptop break or give wrong results.**
2. **The console opens only as `domain.com:8080` (or `:8770`), not as `https://domain.com`.**

---

## 1. Scanning external IPs when your laptop is behind Zscaler

### Why it breaks

Zscaler Client Connector sends the laptop's internet traffic through Zscaler's cloud. For a scanner that means:

- **TLS is re-signed by Zscaler.** Tools that check certificates fail ("certificate verify failed"), and the ones that
  don't fail grade *Zscaler's* certificate instead of the target's (TLS grade, expiry, web fingerprint, screenshots).
- **Port results are not the target's.** Zscaler's firewall may drop scan traffic, or answer TCP handshakes itself so
  closed ports look open. Raw SYN scans (masscan, nmap `-sS`) from inside Docker on a laptop are often dropped.
- **The target sees a Zscaler IP**, not yours, so allow-lists on the target side don't match.

Trusting Zscaler's root CA removes the certificate errors, but it does **not** make the results true. The reliable fix
is to run the scanner somewhere Zscaler is not in the path.

### Recommended: run the scanner on the console's VM

The VM usually reaches the internet directly. You keep using the console from the laptop (through Zscaler, which is
fine for a web page) and the scans run on the VM.

On the VM, next to `easm/deploy/scanner/docker-compose.same-host.yml`:

```bash
# 1) Console -> Scanners -> Add scanner -> download the .env file, save it as aether-scanner.env
# 2) point it at the console's local port (8770 by default; 8080 if you changed it):
sed -i 's#^EASM_CENTRAL_URL=.*#EASM_CENTRAL_URL=http://127.0.0.1:8770#' aether-scanner.env
chmod 600 aether-scanner.env
docker compose -f docker-compose.same-host.yml pull
docker compose -f docker-compose.same-host.yml up -d
docker compose -f docker-compose.same-host.yml exec scanner python -m easm.agent --check
```

`--check` now also tests the network path:

```
network : direct (TLS to example.com is publicly signed; unused test ports stay closed)
```

If it prints `a proxy ... sits between this scanner and the internet`, the VM itself is behind Zscaler or another
proxy too: ask your network team for a scan host with direct internet access, or for a Zscaler bypass for that host.

Then in the console pick this scanner (Settings: default scanner, or "Run on" when you start a scan) and stop the
scanner on the laptop: `docker compose down` there.

Check from the VM that it really leaves directly (the issuer must be a public CA, not Zscaler):

```bash
curl -sv https://example.com -o /dev/null 2>&1 | grep -i 'issuer'
curl -s https://ipinfo.io/ip; echo        # the public IP targets will see
```

### If you must scan from the laptop

1. Export Zscaler's root CA on the laptop (PowerShell):

   ```powershell
   $c = Get-ChildItem Cert:\LocalMachine\Root, Cert:\CurrentUser\Root | Where-Object Subject -like '*Zscaler Root CA*' | Select-Object -First 1
   New-Item -ItemType Directory -Force certs | Out-Null
   "-----BEGIN CERTIFICATE-----`n" + [Convert]::ToBase64String($c.RawData, 'InsertLineBreaks') + "`n-----END CERTIFICATE-----`n" |
     Set-Content -Encoding ascii certs\zscaler-root.crt
   ```

   A `.cer` exported from certmgr (DER or Base-64) works too. The scanner also cleans up files that were
   base64-encoded twice by `certutil -encode` or have trailing junk.

2. In the scanner's compose file uncomment `- ./certs:/certs:ro` (or set `EASM_EXTRA_CA_FILE=/certs/zscaler-root.crt`
   in the env file) and restart: `docker compose up -d`.
   The log then shows `trusting 1 extra CA(s) ... CN=Zscaler Root CA`. Every tool the scanner starts (nuclei, httpx,
   katana, subfinder, Python requests) uses the combined bundle via `SSL_CERT_FILE` / `REQUESTS_CA_BUNDLE`.

3. Before each scan the scanner checks for interception. With `EASM_NETCHECK=warn` (default) it scans and adds a
   warning to the scan's message; `strict` refuses the scan; `off` skips the check.

4. To get correct results from a laptop, the Zscaler admin would have to exclude the scanner's traffic from SSL
   inspection and allow it through the cloud firewall. That is their decision; the VM route above avoids it.

---

## 2. Opening the console at `https://domain.com` (port 443)

The console listens on its own port (8770 in the provided compose files, 8080 in your setup if you changed it).
Put a reverse proxy in front of it on 443. The console keeps working on its own port.

### Find the console's port on the VM

```bash
sudo ss -tlnp | grep -E ':(8080|8770)\b'
docker ps --format '{{.Names}}\t{{.Ports}}'
curl -s http://127.0.0.1:8770/api/easm/health; echo     # try :8080 if 8770 does not answer
```

### Option A: Caddy (Docker, gets the certificate for you)

Copy `easm/deploy/proxy/` to the VM, then:

```bash
cd proxy
cp proxy.env.example proxy.env
#   EASM_DOMAIN=asm.yourcompany.com
#   EASM_UPSTREAM=127.0.0.1:8080        (the port found above)
#   EASM_TLS=acme | internal | files
docker compose up -d
docker compose logs -f caddy
```

- `acme`: free Let's Encrypt certificate. Only when the domain is public and ports 80 and 443 reach the VM from the
  internet.
- `files`: your company's certificate. Put `cert.pem` (with the chain) and `key.pem` in `proxy/certs/`.
- `internal`: Caddy's own CA, for an internal name without a company certificate. Browsers warn until the laptop
  trusts Caddy's root: `docker compose cp caddy:/data/caddy/pki/authorities/local/root.crt .` and import it.

Caddy listens on 80 and 443 on the VM and redirects 80 to 443.

### Option B: nginx already on the VM

`easm/deploy/proxy/nginx-easm.conf` is a ready server block (80 -> 443, 200 MB uploads for scanner results, long
timeouts). Edit `server_name`, the certificate paths and the `proxy_pass` port, then `sudo nginx -t && sudo systemctl
reload nginx`. Certificate: `sudo certbot --nginx -d asm.yourcompany.com` for a public name, or your company's, or a
self-signed one for testing:

```bash
sudo mkdir -p /etc/ssl/easm
sudo openssl req -x509 -newkey rsa:2048 -nodes -days 825 -keyout /etc/ssl/easm/key.pem -out /etc/ssl/easm/cert.pem \
  -subj "/CN=asm.yourcompany.com" -addext "subjectAltName=DNS:asm.yourcompany.com"
```

### Then tell the console its new address

In `console.env` (or the compose environment):

```
EASM_PUBLIC_URL=https://asm.yourcompany.com
EASM_TRUST_PROXY=1
```

and restart it (`docker compose up -d`). Scanner files you generate after this point use the https URL.

### Open the firewall on the VM

```bash
# Ubuntu (ufw)
sudo ufw status verbose
sudo ufw allow 80/tcp && sudo ufw allow 443/tcp
# RHEL / Rocky / CentOS (firewalld)
sudo firewall-cmd --list-all
sudo firewall-cmd --permanent --add-service=http --add-service=https && sudo firewall-cmd --reload
# plain iptables
sudo iptables -S INPUT | head -30
```

In a cloud VM, also add inbound TCP 443 (and 80) to its security group / network security group / VPC firewall.

---

## 3. Is 443 blocked by Zscaler or by the VM? How to tell

**On the VM:**

```bash
sudo ss -tlnp | grep -E ':(80|443)\b'          # is anything listening on 443?
curl -kI https://127.0.0.1                      # does the proxy answer locally?
curl -kI https://asm.yourcompany.com            # by name, from the VM itself
# watch for the laptop's connection attempts while you test from the laptop:
sudo tcpdump -ni any 'tcp[tcpflags] & tcp-syn != 0 and (port 443 or port 8080)'
```

**On the laptop (PowerShell):**

```powershell
Resolve-DnsName asm.yourcompany.com
Test-NetConnection asm.yourcompany.com -Port 8080
Test-NetConnection asm.yourcompany.com -Port 443
curl.exe -vkI https://asm.yourcompany.com
```

**Reading the results:**

| What you see | Meaning | Fix |
|---|---|---|
| `ss` shows nothing on 443 | No proxy running on the VM | Start Caddy / nginx (section 2) |
| `curl -kI https://127.0.0.1` works on the VM, laptop fails, **tcpdump shows the laptop's SYN to 443** | The VM's firewall drops it | ufw / firewalld / cloud security group (above) |
| Laptop fails and **tcpdump shows nothing for 443** but does show 8080 | Blocked before the VM: Zscaler or a network firewall | See the next two rows |
| `Resolve-DnsName` returns an address in **100.64.0.0 – 100.127.255.255** | The VM is reached through **Zscaler Private Access (ZPA)**. ZPA only lets through the ports listed in the app segment, which today has 8080 | Ask the Zscaler admin to add TCP 443 (and 80) for this domain to the app segment |
| Real address, 8080 works, 443 does not reach the VM | Company/cloud firewall in front of the VM, or Zscaler Internet Access firewall policy | Network team: allow 443 to the VM |
| `Test-NetConnection` 443 succeeds but the browser shows a Zscaler page or certificate warning | Zscaler web policy or SSL inspection for this site | Ask the Zscaler admin to allow the domain / skip inspection for it |

A remote scanner talks to the console the same way a browser does, so these checks also explain a scanner that
cannot reach `https://domain.com`.

---

## Settings reference

| Variable | Where | Effect |
|---|---|---|
| `EASM_EXTRA_CA_FILE` | scanner, console | File(s) or folder with extra root CAs (`,`-separated). PEM, DER, `certutil` output |
| `/certs` (mounted folder) | scanner, console | Used when `EASM_EXTRA_CA_FILE` is not set (`EASM_EXTRA_CA_DIR` changes the folder) |
| `EASM_NETCHECK` | scanner | `warn` (default), `strict` (refuse to scan behind a proxy), `off` |
| `EASM_NETCHECK_TLS_HOST` | scanner | Host used for the TLS test (default `example.com`) |
| `EASM_NETCHECK_TCP` | scanner | `ip:port` pairs that must be closed (default `1.1.1.1:47123,8.8.8.8:47123`) |
| `EASM_PUBLIC_URL` | console | The https address people and scanners use |
| `EASM_TRUST_PROXY` | console | `1` behind Caddy / nginx, so cookies stay Secure and client IPs are right |

Scanning from a laptop and sending results to the VM console (scanner or a whole synced console), the time
limits and the Standard profile: see [laptop-scanner.md](laptop-scanner.md).

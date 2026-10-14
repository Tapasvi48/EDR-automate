# Running Aether EASM in Docker (with a sandboxed scan engine)

The app and its full external-scan tool chain are bundled into one image, so **scans execute inside the
container, isolated from the host** — the container *is* the scan sandbox. Nothing needs to be installed on
the host except Docker.

## Build & run

```bash
# from the repo root
docker compose -f easm/docker-compose.yml up -d --build
# UI + API on http://127.0.0.1:8770
```

The first build installs the Python wheels (from PyPI) and the scanner binaries, then copies the app. Build
with host networking so the build's DNS uses your host resolver (avoids Docker Desktop's internal DNS flaking):

```bash
docker build --network=host -f easm/Dockerfile -t aether-easm:latest .
docker compose -f easm/docker-compose.yml up -d        # then start with the prebuilt image
```

### Where the scanners come from (and why)

The ProjectDiscovery chain is installed in a first build stage **from the Kali Linux APT mirror**
(`kalilinux/kali-rolling`), then the binaries are copied into the slim Python runtime. Kali ships these tools
as prebuilt `.deb`s served at several MB/s, whereas GitHub's release CDN is throttled to ~40 KB/s on some
networks; Kali is Debian-based (glibc), so the binaries run unmodified in the `python:3.12-slim` runtime.

Bundled: `nmap`, `masscan` (apt), the ProjectDiscovery chain `nuclei, subfinder, httpx, dnsx, naabu, katana`
(Kali), `wafw00f` + `python-gvm` (pip). `httpx` is ProjectDiscovery's prober — the Kali package names the
binary `httpx-toolkit`; the build installs it as `httpx` **after** pip so it wins over the python-httpx CLI.

`tlsx` and `asnmap` are not packaged by Kali. They are optional (asnmap has a keyless RIPEstat fallback
in-app). To add them, fetch the release zips on the host and rebuild — the helper resumes and retries so a
slow/flaky link still completes:

```bash
./easm/scripts/vendor-pd-tools.sh        # downloads easm/vendor/tools/{tlsx,asnmap}_<arch>.zip (resumable)
```

`whatweb` and `amass` are intentionally not bundled (ruby bloat / not needed — httpx covers web-tech
fingerprinting, and subfinder + the keyless OSINT sources in `osint.py` cover sub-domains).

- **Data** (SQLite DB + captured screenshots) persists in the `easm-data` volume at `/data`.
- **Raw-socket caps** (`NET_RAW`, `NET_ADMIN`) are granted so nmap SYN scans and masscan work.
- The port is bound to `127.0.0.1` by default — front it with a reverse proxy (and auth) for remote access.

## Two sandbox models

1. **Bundled container (default, recommended).** Run the whole app from `easm/Dockerfile`. Every scan tool runs
   inside that container — isolated from the host, no host tool installs.

2. **Per-scan ephemeral containers.** If you run the app directly on a host that has Docker, set
   `EASM_SANDBOX_IMAGE` to a scanner image and each active-scan tool invocation is wrapped as
   `docker run --rm --network=host --cap-add=NET_RAW --cap-add=NET_ADMIN <image> <tool> ...`:

   ```bash
   docker build -f easm/Dockerfile -t aether-easm:latest .
   EASM_SANDBOX_IMAGE=aether-easm:latest ./easm/run.sh
   ```

   The host app then shells out to a fresh container for each nmap/masscan/naabu/nuclei run. Requires Docker on
   the host and the image available locally.

## OpenVAS / Greenbone (optional deep scanner)

The image bundles the `python-gvm` **client**, but OpenVAS itself is always a separate **server**. Bring one up
with the provided overlay (runs an all-in-one Greenbone exposing GMP/TLS on 9390):

```bash
docker compose -f easm/docker-compose.yml -f easm/docker-compose.openvas.yml up -d
# first start downloads the vuln feed (30–60 min): docker logs -f aether-openvas
```

Then in the app → Settings set `deep_scan_engine=openvas`, `openvas_enabled=1`, `openvas_host=openvas`
(the compose service name), `openvas_port=9390`, `openvas_user=admin`, `openvas_pass=<OPENVAS_PASSWORD>`. The
deep phase then runs on each target's first scan and every two weeks. See `easm/docker-compose.openvas.yml`.

## Notes

- First `nuclei` run downloads its templates into the container; the `easm-data` volume keeps them warm only if
  you also mount a templates path (optional).
- The `.dockerignore` at the repo root excludes `.venv`, `data`, `.env` and caches from the build context.

# Running Aether EASM in Docker (with a sandboxed scan engine)

> This page is the **all-in-one local/development** image (the console scans by itself). For production — a slim
> console plus separate scanners from the registry — see [deployment.md](deployment.md).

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

The ProjectDiscovery tools (`nuclei`, `httpx`, `tlsx`, `dnsx`, `subfinder`, `katana`, pinned versions) are compiled in
the `golang` build stage from the Go module proxy and copied into the slim Python runtime; the build fails if one does
not compile. None of them can call back: see "Tools" in `laptop-scanner.md` (nuclei `-ni -duc`, callback templates
deleted, `-duc` everywhere, the DNS filter). No naabu (masscan + nmap are the port engines), no interactsh client.

Bundled: `nmap`, `masscan`, `whatweb`, `testssl.sh`, `sslscan`, `nikto` (+ the Perl modules `libxml-writer-perl`
and `libjson-perl` — without them Nikto starts and then dies on every scan), `ca-certificates`, `git`, `perl` (apt),
the ProjectDiscovery tools above, `assetfinder`, `hakrawler`, `gospider`, `gau` (Go stage), `wafw00f` (pip).

**OWASP ZAP (best-effort layer).** `openjdk-21-jre-headless` (17 as a fallback) and ZAP's cross-platform release
tarball (`ZAP_<v>_Linux.tar.gz` from GitHub, versions tried in order from the `ZAP_VERSIONS` build arg: 2.17.1,
the newest stable release, then 2.16.1) go to
`/opt/zap`, linked as `/usr/local/bin/zap.sh`. A failed download prints `WARN` and the build goes on; scans then skip
the `zap` web tool. The install deletes the OAST add-on (interactsh / BOAST callbacks) and the active-scan rule
add-ons. The call-home add-on is kept: ZAP 2.16 and 2.17 will not start without it ("The mandatory add-on was not found:
callhome"); its calls are switched off instead (`-silent`, `-notel`, `-config callhome.tel.enabled=false`, the
`start.checkForUpdates` / add-on update options false, `ZAP_SILENT=1`) and the DNS filter blocks `zaproxy.org`. The
build starts ZAP once (`-cmd -version`) and fails if it does not start or prints another version than the one it
installed (written to `/opt/zap/VERSION`; the CI smoke test warns when that is the fallback). Scans run it as `java
-Xmx512m -jar zap-<v>.jar -cmd -silent -notel -autorun <plan>` with a spider + passive-scan plan only (Complete profile,
`zap_timeout` per web port, at least 120 s: JVM start, a one-minute spider, a report, at most a minute of passive wait,
the final report; a run cut in the passive wait keeps the spider-phase report's alerts).

**nuclei template content is fetched at build time, pinned.** The `templates` stage downloads one release
(`NUCLEI_TEMPLATES_VERSION`, default v10.5.0) from the Go module proxy (GitHub's archive as the fallback), deletes
every template that calls out (`python -m easm.egress strip-templates`) and fails the build if one is left
(`check-templates`). Scans never update templates (`-duc`); `nuclei_template_update` = 1 re-enables a weekly refresh,
which is stripped again at once. At runtime `sources.nuclei_templates()` locates the tree (`NUCLEI_TEMPLATES_DIR`),
the scanner passes it with `-t`, and the nuclei connector Test reports the template count and how many were deleted.

On a **host** install (no image), `go install` the same pinned versions (see the Go stage of `easm/Dockerfile`), or,
for tlsx,
(Homebrew / a bare venv), fetch the release zips and rebuild — the helper resumes and retries so a slow/flaky link
still completes:

```bash
./easm/scripts/vendor-pd-tools.sh        # downloads easm/vendor/tools/{tlsx,asnmap}_<arch>.zip (resumable)
```

Nothing is bundled "installed but never called": each engine in the image is wired to a pipeline phase and a Settings
switch, and `easm/docs/scan-tool-audit.md` records the exact command, output and timing each one produced in a live scan.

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

- **nuclei templates are baked into the image** (fetched at build time), so the first scan of a fresh container already
  has them; `NUCLEI_TEMPLATES_DIR` points elsewhere if you keep your own checkout.
- The `.dockerignore` at the repo root excludes `.venv`, `data`, `.env` and caches from the build context.

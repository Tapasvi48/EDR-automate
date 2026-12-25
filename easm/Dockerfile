# syntax=docker/dockerfile:1
# Aether EASM — FastAPI app + the full external-scan tool chain bundled into one image.
# Scans execute inside this container, isolated from the host (the "scan sandbox").

# The ProjectDiscovery fast stack is back (the user's rule, Dec 24): nuclei, httpx, tlsx, dnsx, subfinder, katana. What
# must never happen is a callback, so every way to one is closed (easm/egress.py):
#   * no interactsh client / server, BBOT, amass, theHarvester or notify in the image; refused at run time if present
#   * nuclei always -ni (no interactsh) and -duc; never -iserver / -itoken / -ut / cloud upload (refused by the runner)
#   * the nuclei templates are a PINNED set fetched here, at build time only; every template that names interactsh,
#     an OAST host or another blocked domain, and every self-contained template (requests to fixed third-party hosts),
#     is deleted, and the build FAILS if one is left (python -m easm.egress check-templates)
#   * every ProjectDiscovery tool runs with -duc; PDCP keys are stripped from its environment, cloud upload off
#   * dnsmasq in the container answers 0.0.0.0 for every blocked domain (OAST, webhook, paste, the tools' update and
#     telemetry hosts: pdtm.sh, projectdiscovery.io, zaproxy.org)
# Fallbacks when a ProjectDiscovery tool is missing: curl + whatweb (httpx), openssl (tlsx), dig (dnsx), assetfinder
# (subfinder), hakrawler (katana). Port engines: masscan + nmap (no naabu, no RustScan).
# Optional (best effort): findomain (passive sub-domains), gospider (crawler), xnLinkFinder (endpoints).
# OWASP ZAP (passive baseline only): its OAST add-on and active-scan rules deleted; the call-home add-on is mandatory in
# ZAP 2.16 and 2.17 (deleting it stops ZAP from starting), so it stays with every call off (-silent, -notel, telemetry and update
# checks configured off, its hosts blocked by the DNS filter).

# ---- 1. Go build stage: the ProjectDiscovery tools (pinned), assetfinder, hakrawler + gospider and gau ----
# Compiled from the Go module proxy (proxy.golang.org, a fast CDN) rather than GitHub's throttled release CDN.
# go-installed binaries are statically linked, so they run unmodified in the slim runtime. Each install is
# best-effort (|| true) so one tool failing to compile never fails the whole image build. -s -w drops the debug
# symbol tables (about a third of each binary); the tools run the same.
# The stage runs on the BUILD machine's architecture and cross-compiles for the target (GOOS/GOARCH), so an amd64
# image built on an arm64 Mac (or the reverse) compiles at native speed instead of under emulation; CGO is off,
# which keeps every binary static. Cross-compiled `go install` output lands in bin/<os>_<arch>/, hence the find.
FROM --platform=$BUILDPLATFORM golang:1.24-bookworm AS gotools
ARG TARGETOS=linux TARGETARCH
ENV GOTOOLCHAIN=auto CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH
RUN mkdir -p /gotools
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    for mod in \
      github.com/tomnomnom/assetfinder@v0.1.1 \
      github.com/hakluke/hakrawler@v0.0.0-20260805040537-52a16fe61bd1 \
      github.com/lc/gau/v2/cmd/gau@v2.2.4 \
      github.com/jaeles-project/gospider@v1.1.6 ; do \
      echo ">> go install $mod"; go install -ldflags="-s -w" "$mod" || echo "WARN: failed $mod"; \
    done; \
    find "$(go env GOPATH)/bin" -type f -exec cp {} /gotools/ \; ; \
    ls -l /gotools
# The ProjectDiscovery tools, pinned. Required: the build fails when one does not compile (the scan's fast path).
# GOTOOLCHAIN=auto fetches the Go version each module asks for (go 1.26 / 1.27) from the same module proxy.
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    set -e; for mod in \
      github.com/projectdiscovery/nuclei/v3/cmd/nuclei@v3.11.1 \
      github.com/projectdiscovery/httpx/cmd/httpx@v1.13.1 \
      github.com/projectdiscovery/tlsx/cmd/tlsx@v1.5.4 \
      github.com/projectdiscovery/dnsx/cmd/dnsx@v1.3.1 \
      github.com/projectdiscovery/subfinder/v2/cmd/subfinder@v2.17.0 \
      github.com/projectdiscovery/katana/cmd/katana@v1.9.0 ; do \
      echo ">> go install $mod"; go install -ldflags="-s -w" "$mod"; \
    done; \
    find "$(go env GOPATH)/bin" -type f -exec cp {} /gotools/ \; ; \
    for b in nuclei httpx tlsx dnsx subfinder katana; do [ -x "/gotools/$b" ] || { echo "MISSING $b"; exit 1; }; done; \
    ls -l /gotools

# ---- 1a. nuclei templates: a pinned release, fetched once at build time (never at scan time), callback templates deleted ----
# From the Go module proxy (the templates repo is a Go module: github.com/projectdiscovery/nuclei-templates), GitHub's
# archive as the fallback. Every template that names interactsh / an OAST host / another blocked domain, and every
# self-contained template, is deleted by easm/egress.py; the build fails when one is left.
FROM python:3.12-slim AS templates
ARG NUCLEI_TEMPLATES_VERSION=v10.5.0
WORKDIR /build
COPY easm/__init__.py easm/egress.py easm/
RUN python - <<'PY'
import io, json, os, shutil, sys, tarfile, time, urllib.request, zipfile
v = os.environ.get("NUCLEI_TEMPLATES_VERSION") or "v10.5.0"
dest = "/tpl/root/nuclei-templates"
srcs = [("zip", f"https://proxy.golang.org/github.com/projectdiscovery/nuclei-templates/@v/{v}+incompatible.zip"),
        ("tgz", f"https://codeload.github.com/projectdiscovery/nuclei-templates/tar.gz/refs/tags/{v}")]
for kind, url in srcs:
    for attempt in range(4):
        try:
            data = urllib.request.urlopen(url, timeout=300).read()
            tmp = "/tmp/tpl-x"
            shutil.rmtree(tmp, ignore_errors=True)
            if kind == "zip":
                zipfile.ZipFile(io.BytesIO(data)).extractall(tmp)
            else:
                tarfile.open(fileobj=io.BytesIO(data), mode="r:gz").extractall(tmp)
            root = tmp
            while len(os.listdir(root)) == 1 and os.path.isdir(os.path.join(root, os.listdir(root)[0])) \
                    and not os.path.isdir(os.path.join(root, "http")):
                root = os.path.join(root, os.listdir(root)[0])
            assert os.path.isdir(os.path.join(root, "http")), "no http/ in the template archive"
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            shutil.move(root, dest)
            print(f"nuclei templates {v} from {url}")
            break
        except Exception as e:
            print(f"WARN {url}: {e} (try {attempt + 1})")
            time.sleep(10)
    if os.path.isdir(dest):
        break
if not os.path.isdir(dest):
    sys.exit("nuclei templates could not be downloaded")
cfg = "/tpl/root/.config/nuclei"
os.makedirs(cfg, exist_ok=True)
json.dump({"nuclei-templates-directory": "/root/nuclei-templates", "nuclei-templates-version": v},
          open(os.path.join(cfg, ".templates-config.json"), "w"))
PY
RUN python -m easm.egress strip-templates /tpl/root/nuclei-templates \
 && python -m easm.egress check-templates /tpl/root/nuclei-templates \
 && echo "nuclei templates that call out, deleted: $(wc -l < /tpl/root/nuclei-templates/.easm-stripped.txt)"

# ---- 2. pybase: Python and the packages EASM imports (easm/requirements.txt), shared by every target ----
FROM python:3.12-slim AS pybase
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    EASM_DB_PATH=/data/easm.db \
    EASM_PORT=8770 \
    PATH="/usr/local/bin:${PATH}"
WORKDIR /app
COPY easm/requirements.txt requirements.txt
# Retry loop + long per-request timeout so a transient DNS/network blip on this link does not fail the build.
RUN for i in 1 2 3 4 5 6; do \
      pip install --no-cache-dir --timeout 120 --retries 10 -r requirements.txt && break || { echo "pip retry $i"; sleep 15; }; \
    done \
 # the Python httpx library (a dependency) ships an "httpx" command; drop it so nothing named httpx is on PATH
 && rm -f /usr/local/bin/httpx

# ---- 2b. toolbase: pybase + every scan tool except Chromium ----
FROM pybase AS toolbase
# No ProjectDiscovery cloud: nuclei's result upload off (read by nuclei's runner; the process runner also drops any
# PDCP_* key from every tool's environment, egress.tool_env); ZAP silent. The nuclei template tree is the pinned,
# stripped one from the templates stage (the scanner passes it with -t).
ENV DISABLE_CLOUD_UPLOAD=true \
    DISABLE_CLOUD_UPLOAD_WRN=true \
    ZAP_SILENT=1 \
    NUCLEI_TEMPLATES_DIR=/root/nuclei-templates
# System scanners + web/TLS tools that the app uses "if installed":
#   nmap + masscan (ports, OS -O; need libpcap), whatweb (web tech), testssl.sh + sslscan (TLS audit),
#   whois + bind9-dnsutils (RDAP/whois + DNS records), openssl + ca-certificates (TLS). whatweb pulls the ruby
#   stack — accepted here so the full pipeline (stage 7 WhatWeb, stage 9 testssl.sh) is complete. The
#   ProjectDiscovery tools, assetfinder / hakrawler / gau come from the Go stage above; curl and dig are the fallbacks
#   for httpx and dnsx.
# APT::Acquire::Retries + a long socket timeout: this link drops large .debs mid-transfer, and plain apt
# treats that as fatal.
RUN apt-get update && apt-get install -y --no-install-recommends \
      -o APT::Acquire::Retries=10 -o Acquire::Retries-Sleep=10 -o Acquire::http::Timeout=600 \
      nmap libpcap0.8 ca-certificates git perl libxml-writer-perl libjson-perl \
      whatweb testssl.sh sslscan whois bind9-dnsutils openssl curl dnsmasq-base \
    && rm -rf /var/lib/apt/lists/*
# masscan gets its own best-effort layer: some company proxies refuse its .deb (403), and port discovery falls back
# to nmap alone without it (the scan says so), so a missing masscan must not fail the whole build.
RUN apt-get update && { apt-get install -y --no-install-recommends \
      -o APT::Acquire::Retries=3 -o Acquire::Retries-Sleep=5 -o Acquire::http::Timeout=120 \
      masscan || true; }; \
    command -v masscan >/dev/null 2>&1 && echo "masscan OK" \
      || echo "WARN: masscan install failed (port discovery will use nmap alone)"; \
    rm -rf /var/lib/apt/lists/*
# nikto's HTTPS support: without Net::SSLeay / IO::Socket::SSL it prints "uninitialized value $LW2::_SSL_LIBRARY"
# and silently tests no https:// site at all (measured 2026-10-28). Its own layer, so the layers above stay cached.
RUN apt-get update && apt-get install -y --no-install-recommends \
      -o APT::Acquire::Retries=10 -o Acquire::Retries-Sleep=10 -o Acquire::http::Timeout=600 \
      libnet-ssleay-perl libio-socket-ssl-perl \
    && perl -MNet::SSLeay -MIO::Socket::SSL -e 1 \
    && rm -rf /var/lib/apt/lists/*
# wafw00f (WAF fingerprinting) is a pip package.
RUN for i in 1 2 3 4 5 6; do \
      pip install --no-cache-dir --timeout 120 --retries 10 wafw00f && break || { echo "pip retry $i"; sleep 15; }; \
    done
# xnLinkFinder (endpoints from crawled HTML / JS; the scanner fetches the pages, it only reads files) is a pip package.
# Best effort: the crawl step runs without it and says so.
RUN for i in 1 2 3; do \
      pip install --no-cache-dir --timeout 120 --retries 5 xnLinkFinder && break || { echo "pip retry $i"; sleep 10; }; \
    done; \
    command -v xnLinkFinder >/dev/null 2>&1 && echo "xnLinkFinder OK" \
      || echo "WARN: xnLinkFinder install failed (the crawl runs without it)"; \
    rm -f /usr/local/bin/httpx
# findomain (passive sub-domains, Rust): the release binary from GitHub. Best effort, like masscan: some networks
# refuse GitHub's release CDN, and the OSINT step runs without it. Unzipped with Python (no unzip package needed).
ARG TARGETARCH
RUN case "${TARGETARCH:-amd64}" in \
      amd64) asset=findomain-linux.zip ;; \
      arm64) asset=findomain-aarch64.zip ;; \
      *) asset="" ;; \
    esac; \
    if [ -n "$asset" ] && curl -fsSL --retry 3 --connect-timeout 20 --max-time 300 -o /tmp/findomain.zip \
         "https://github.com/Findomain/Findomain/releases/latest/download/$asset" \
       && python -c "import zipfile,os; z=zipfile.ZipFile('/tmp/findomain.zip'); m=[n for n in z.namelist() if os.path.basename(n).startswith('findomain') and not n.endswith('/')][0]; open('/usr/local/bin/findomain','wb').write(z.read(m))" \
       && chmod +x /usr/local/bin/findomain && /usr/local/bin/findomain --version; then \
      echo "findomain OK"; \
    else \
      rm -f /usr/local/bin/findomain; echo "WARN: findomain install failed (OSINT sources run without it)"; \
    fi; \
    rm -f /tmp/findomain.zip
# nikto: clone from GitHub (sullo/nikto) and symlink the Perl entry point so `nikto` is on PATH
RUN git clone --depth 1 https://github.com/sullo/nikto.git /opt/nikto \
    && ln -s /opt/nikto/program/nikto.pl /usr/local/bin/nikto \
    && chmod +x /opt/nikto/program/nikto.pl \
    && echo "nikto installed" || echo "WARN: nikto install failed (optional tool)"
# OWASP ZAP (the `zap` web tool, Complete profile only): passive baseline = a one-minute same-site spider + ZAP's
# passive rules, run with -cmd -silent -notel -autorun (easm/enrich.py zap_probe). Needs a Java 17+ runtime and ZAP's
# cross-platform release tarball from GitHub. Best-effort download: when the JRE or the download fails the build goes on
# and the scan skips ZAP. After the install the OAST add-on (interactsh / BOAST callbacks) and the active-scan rule
# add-ons (attack payloads; the plan never runs an active scan, this makes sure) are deleted. The call-home add-on is
# KEPT: ZAP 2.16 and 2.17 refuse to start without it ("The mandatory add-on was not found: callhome"); its calls are
# off instead (-silent, -notel, callhome.tel.enabled=false, start.checkForUpdates=false ..., ZAP_SILENT=1, and
# zaproxy.org blocked by the DNS filter). ZAP must then start (-cmd -version), or the build fails. The mkdir works
# around the JRE's postinst on slim images.
# Versions are tried in order: 2.17.1 is the newest stable release (zaproxy.org/download, checked 2026-12-25; a ZAP
# over a year past its release date prints "installation is over a year old"), 2.16.1 the fallback. The installed
# version is written to /opt/zap/VERSION for the CI smoke test.
ARG ZAP_VERSIONS="2.17.1 2.16.1"
RUN mkdir -p /usr/share/man/man1 \
    && apt-get update \
    && { apt-get install -y --no-install-recommends \
           -o APT::Acquire::Retries=3 -o Acquire::Retries-Sleep=5 -o Acquire::http::Timeout=300 openjdk-21-jre-headless \
         || apt-get install -y --no-install-recommends \
           -o APT::Acquire::Retries=3 -o Acquire::Retries-Sleep=5 -o Acquire::http::Timeout=300 openjdk-17-jre-headless \
         || echo "WARN: Java runtime install failed (ZAP disabled)"; } ; \
    rm -rf /var/lib/apt/lists/*; \
    if command -v java >/dev/null 2>&1; then \
      for v in $ZAP_VERSIONS; do \
        rm -rf /opt/zap && mkdir -p /opt/zap \
        && curl -fsSL --retry 5 --retry-delay 5 --connect-timeout 30 -o /tmp/zap.tgz \
             "https://github.com/zaproxy/zaproxy/releases/download/v${v}/ZAP_${v}_Linux.tar.gz" \
        && tar -xzf /tmp/zap.tgz -C /opt/zap --strip-components=1 \
        && [ -f /opt/zap/zap.sh ] && echo "$v" > /opt/zap/VERSION && break \
        || echo "WARN: ZAP ${v} download or unpack failed"; \
      done; \
      rm -f /tmp/zap.tgz; \
    fi; \
    if [ -f /opt/zap/zap.sh ] && ls /opt/zap/zap-*.jar >/dev/null 2>&1; then \
      rm -fv /opt/zap/plugin/oast-*.zap \
             /opt/zap/plugin/ascanrules-*.zap /opt/zap/plugin/ascanrulesBeta-*.zap /opt/zap/plugin/ascanrulesAlpha-*.zap; \
      ls /opt/zap/plugin/callhome-*.zap >/dev/null 2>&1 || { echo "ZAP callhome add-on missing: ZAP cannot start"; exit 1; }; \
      chmod +x /opt/zap/zap.sh && ln -sf /opt/zap/zap.sh /usr/local/bin/zap.sh \
      && ZAP_SILENT=1 java -Xmx512m -jar "$(ls /opt/zap/zap-*.jar | tail -1)" -installdir /opt/zap -dir /tmp/zap-check \
           -cmd -silent -notel -config callhome.tel.enabled=false -config start.checkForUpdates=false -version \
           | tee /tmp/zap-version.txt \
      && grep -qx "$(cat /opt/zap/VERSION)" /tmp/zap-version.txt \
      && rm -rf /tmp/zap-check /tmp/zap-version.txt \
      && echo "ZAP installed and starts: $(ls /opt/zap/zap-*.jar)" \
      || { echo "ZAP is installed but does not start"; exit 1; }; \
    else \
      rm -rf /opt/zap; echo "WARN: ZAP install failed (optional tool: the zap web step is skipped)"; \
    fi
COPY --from=gotools /gotools/ /usr/local/bin/
COPY --from=templates /tpl/ /
# the image must never carry the interactsh client, and the pinned template tree must be the stripped one
RUN ! command -v interactsh-client >/dev/null 2>&1 && ! command -v interactsh-server >/dev/null 2>&1 \
 && test -s /root/nuclei-templates/.easm-stripped.txt \
 && nuclei -version -duc 2>&1 | grep -i "engine version" && httpx -version -duc 2>&1 | grep -i "current version"
# The container's DNS filter (extra layer, easm/egress.py): the entrypoint starts dnsmasq on 127.0.0.1, answers 0.0.0.0
# for every webhook / OAST / paste domain and their sub-domains, and points the container's resolver at it.
# EASM_EGRESS_FILTER=0 turns it off.
COPY easm/egress-entrypoint.sh /usr/local/bin/easm-egress-entrypoint
# strip Windows line endings: a CRLF checkout turns "#!/bin/sh" into "#!/bin/sh\r" and the container fails
# with "exec ... no such file or directory"
RUN sed -i 's/\r$//' /usr/local/bin/easm-egress-entrypoint && chmod +x /usr/local/bin/easm-egress-entrypoint && mkdir -p /data
ENTRYPOINT ["/usr/local/bin/easm-egress-entrypoint"]

# ---- 2c. toolchain: toolbase + Chromium (screenshots and the site mirror) ----
FROM toolbase AS toolchain
# Chromium is only used by the screenshot stage, and the app degrades gracefully without it (server.py
# reports "Chromium not installed" instead of failing). Its ~80 MB .deb is the single largest download in
# this image and this link throttles/drops it, so it gets its own retried, best-effort layer: a failed
# screenshot browser must never block the whole build.
RUN for i in 1 2 3 4 5 6; do \
      apt-get update && apt-get install -y --no-install-recommends \
        -o APT::Acquire::Retries=10 -o Acquire::Retries-Sleep=10 -o Acquire::http::Timeout=900 \
        chromium && break || { echo "chromium retry $i"; sleep 20; }; \
    done; \
    command -v chromium >/dev/null 2>&1 && echo "chromium OK" \
      || echo "WARN: chromium install failed (screenshot stage disabled)"; \
    rm -rf /var/lib/apt/lists/*

# ---- 3a. remote scanner without Chromium (`--target scanner-lite`): every scan except screenshots / site mirror ----
# Shares every layer with `scanner` but Chromium's (~700 MB unpacked); scans skip the screenshot stage and say so.
FROM toolbase AS scanner-lite
COPY easm/__init__.py easm/agent.py easm/bbot_engine.py easm/cache.py easm/db.py easm/enrich.py easm/evidence.py \
     easm/intel.py easm/jobctx.py easm/notify.py easm/osint.py easm/osmap.py easm/policy.py easm/scanner.py \
     easm/sources.py easm/takeover.py easm/nettrust.py easm/procutil.py easm/egress.py easm/cdnranges.py \
     easm/tlsrelax.py easm/cvematch.py easm/browsershot.py easm/
COPY easm/ranges/ easm/ranges/
# The CDN / cloud-edge range lists (easm/cdnranges.py): refreshed from each provider's published list now, keeping the
# shipped seed when the build has no internet (or a re-signing proxy: certificates are checked here).
RUN EASM_OUTSIDE_TLS_INSECURE=0 EASM_DB_PATH=/tmp/build.db timeout 180 python -m easm.cdnranges refresh \
      --out easm/ranges/cdn_ranges.json \
    || echo "WARN: CDN range lists not refreshed (the shipped seed is used; scanners refresh it weekly when online)"
ENV EASM_DB_PATH=/data/agent.db
VOLUME ["/data"]
HEALTHCHECK --interval=30s --timeout=10s --start-period=30s CMD python -m easm.agent --health
CMD ["python", "-m", "easm.agent"]

# ---- 3. remote scanner (`--target scanner`): the toolchain plus only the modules the worker runs ----
# No console code: no server, web UI, login/SSO, integrations or alert routing, and no data. Built and pushed with
# easm/scripts/push-images.sh; scanner hosts pull it through the compose file the console generates.
FROM toolchain AS scanner
COPY easm/__init__.py easm/agent.py easm/bbot_engine.py easm/cache.py easm/db.py easm/enrich.py easm/evidence.py \
     easm/intel.py easm/jobctx.py easm/notify.py easm/osint.py easm/osmap.py easm/policy.py easm/scanner.py \
     easm/sources.py easm/takeover.py easm/nettrust.py easm/procutil.py easm/egress.py easm/cdnranges.py \
     easm/tlsrelax.py easm/cvematch.py easm/browsershot.py easm/
COPY easm/ranges/ easm/ranges/
# The CDN / cloud-edge range lists (easm/cdnranges.py): refreshed from each provider's published list now, keeping the
# shipped seed when the build has no internet (or a re-signing proxy: certificates are checked here).
RUN EASM_OUTSIDE_TLS_INSECURE=0 EASM_DB_PATH=/tmp/build.db timeout 180 python -m easm.cdnranges refresh \
      --out easm/ranges/cdn_ranges.json \
    || echo "WARN: CDN range lists not refreshed (the shipped seed is used; scanners refresh it weekly when online)"
ENV EASM_DB_PATH=/data/agent.db
VOLUME ["/data"]
HEALTHCHECK --interval=30s --timeout=10s --start-period=30s CMD python -m easm.agent --health
CMD ["python", "-m", "easm.agent"]

# ---- 4. console (the default target): the full app ----
FROM toolchain AS console
COPY easm/ easm/
# the shipped template tree, checked again with the shipped ban list: the build fails if any template calls out
RUN python -m easm.egress check-templates /root/nuclei-templates
# The CDN / cloud-edge range lists (easm/cdnranges.py): refreshed from each provider's published list now, keeping the
# shipped seed when the build has no internet (or a re-signing proxy: certificates are checked here).
RUN EASM_OUTSIDE_TLS_INSECURE=0 EASM_DB_PATH=/tmp/build.db timeout 180 python -m easm.cdnranges refresh \
      --out easm/ranges/cdn_ranges.json \
    || echo "WARN: CDN range lists not refreshed (the shipped seed is used; scanners refresh it weekly when online)"
EXPOSE 8770
VOLUME ["/data"]
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s \
  CMD python -c "import urllib.request,os; urllib.request.urlopen(f'http://127.0.0.1:{os.environ.get(\"EASM_PORT\",\"8770\")}/api/easm/health', timeout=4)" || exit 1
# Runs as root so nmap SYN / masscan can open raw sockets inside the sandbox.
CMD ["sh", "-c", "exec uvicorn easm.server:app --host 0.0.0.0 --port ${EASM_PORT}"]

# ---- 5. production console (`--target production`): the console only, no scan tools (~a sixth of the size) ----
# Remote-only (EASM_SCAN_MODE=remote): every scan, the weekly ones included, is queued on a remote scanner
# (aether-scanner); this container never starts nmap / nuclei / chromium itself. The experimental modules —
# Queries & Automation and the Labs pages Vector Command and Anomaly — are turned off (EASM_EDITION=production);
# their code stays. Built and pushed with easm/scripts/push-images.sh.
FROM pybase AS production
COPY easm/ easm/
ENV EASM_EDITION=production \
    EASM_SCAN_MODE=remote
RUN mkdir -p /data
EXPOSE 8770
VOLUME ["/data"]
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s \
  CMD python -c "import urllib.request,os; urllib.request.urlopen(f'http://127.0.0.1:{os.environ.get(\"EASM_PORT\",\"8770\")}/api/easm/health', timeout=4)" || exit 1
CMD ["sh", "-c", "exec uvicorn easm.server:app --host 0.0.0.0 --port ${EASM_PORT}"]

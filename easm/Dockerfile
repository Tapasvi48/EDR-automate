# syntax=docker/dockerfile:1
# Aether EASM — FastAPI app + the full external-scan tool chain bundled into one image.
# Scans execute inside this container, isolated from the host (the "scan sandbox").

# No ProjectDiscovery tool, and no tool that can call an OAST / interactsh, webhook or paste service (easm/egress.py):
#   nuclei, BBOT, amass, theHarvester, cdncheck, asnmap, mapcidr  removed
#   naabu → masscan + nmap · httpx → curl + whatweb (+ Chromium screenshots) · tlsx → openssl + sslscan
#   dnsx → dig · subfinder → assetfinder · katana → hakrawler · cdncheck → easm/cdnranges.py (published IP range lists)
# Added Dec 2026, all optional (best effort): findomain (passive sub-domains), gospider (crawler), xnLinkFinder (endpoints)
# OWASP ZAP (passive baseline only) is added with its OAST and call-home add-ons deleted.

# ---- 1. Go build stage: assetfinder (sub-domains), hakrawler + gospider (crawlers) and gau (known-URL archives) ----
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
# System scanners + web/TLS tools that the app uses "if installed":
#   nmap + masscan (ports, OS -O; need libpcap), whatweb (web tech), testssl.sh + sslscan (TLS audit),
#   whois + bind9-dnsutils (RDAP/whois + DNS records), openssl + ca-certificates (TLS). whatweb pulls the ruby
#   stack — accepted here so the full pipeline (stage 7 WhatWeb, stage 9 testssl.sh) is complete. The
#   assetfinder / hakrawler / gau come from the Go stage above; curl and dig stand in for httpx and dnsx.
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
# passive rules, run with -cmd -silent -autorun (easm/enrich.py zap_probe). Needs a Java 17+ runtime and ZAP's
# cross-platform release tarball from GitHub. Best-effort: when the JRE or the download fails the build goes on and the
# scan skips ZAP. Everything in ZAP that can call out is deleted after the install: the OAST add-on (interactsh / BOAST
# callbacks), the call-home add-on (update checks, news, telemetry), and the active-scan rule add-ons (attack payloads;
# the plan never runs an active scan, this makes sure). The mkdir works around the JRE's postinst on slim images.
ARG ZAP_VERSIONS="2.16.1 2.16.0"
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
        && [ -f /opt/zap/zap.sh ] && break \
        || echo "WARN: ZAP ${v} download or unpack failed"; \
      done; \
      rm -f /tmp/zap.tgz; \
    fi; \
    if [ -f /opt/zap/zap.sh ] && ls /opt/zap/zap-*.jar >/dev/null 2>&1; then \
      rm -fv /opt/zap/plugin/oast-*.zap /opt/zap/plugin/callhome-*.zap \
             /opt/zap/plugin/ascanrules-*.zap /opt/zap/plugin/ascanrulesBeta-*.zap /opt/zap/plugin/ascanrulesAlpha-*.zap; \
      chmod +x /opt/zap/zap.sh && ln -sf /opt/zap/zap.sh /usr/local/bin/zap.sh \
      && echo "ZAP installed: $(ls /opt/zap/zap-*.jar)"; \
    else \
      rm -rf /opt/zap; echo "WARN: ZAP install failed (optional tool: the zap web step is skipped)"; \
    fi
COPY --from=gotools /gotools/ /usr/local/bin/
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

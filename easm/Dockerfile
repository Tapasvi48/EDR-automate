# syntax=docker/dockerfile:1
# Aether EASM — FastAPI app + the full external-scan tool chain bundled into one image.
# Scans execute inside this container, isolated from the host (the "scan sandbox").

# ---- 1. the ProjectDiscovery tool chain from the KALI apt mirror ----
# Kali packages the ProjectDiscovery tools as prebuilt .debs and serves them from its APT mirror at several
# MB/s — unlike GitHub's release CDN, which this network throttles to ~40 KB/s. Kali is Debian-based (glibc),
# so the binaries run unmodified in the python:3.12-slim runtime below (verified: nuclei/subfinder/dnsx/
# naabu/katana all exec cleanly there).
# The stage runs on the BUILD machine's architecture and only DOWNLOADS the target architecture's .debs and unpacks
# them (dpkg-deb -x): nothing of the target architecture executes, so an amd64 image built on an arm64 Mac (or the
# reverse) needs no emulation here.
FROM --platform=$BUILDPLATFORM kalilinux/kali-rolling AS tools
ARG TARGETARCH
RUN set -e; \
    [ "$TARGETARCH" = "$(dpkg --print-architecture)" ] || dpkg --add-architecture "$TARGETARCH"; \
    apt-get update; mkdir -p /debs /x /tools; cd /debs; \
    apt-get download nuclei:$TARGETARCH subfinder:$TARGETARCH httpx-toolkit:$TARGETARCH dnsx:$TARGETARCH \
      naabu:$TARGETARCH katana:$TARGETARCH; \
    for f in *.deb; do dpkg-deb -x "$f" /x; done; \
    for b in nuclei subfinder dnsx naabu katana httpx-toolkit; do \
      p=/x/usr/bin/$b; \
      while [ -L "$p" ]; do t=$(readlink "$p"); case "$t" in /*) p="/x$t";; *) p="$(dirname "$p")/$t";; esac; done; \
      cp "$p" "/tools/${b%-toolkit}"; \
    done; \
    chmod +x /tools/*; ls -l /tools; rm -rf /var/lib/apt/lists/* /debs /x

# ---- 1a. nuclei template content: architecture-independent, so fetched once, natively, and copied in ----
FROM --platform=$BUILDPLATFORM kalilinux/kali-rolling AS templates
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends nuclei ca-certificates \
    && rm -rf /var/lib/apt/lists/*; \
    for i in 1 2 3; do nuclei -update-templates >/dev/null 2>&1 && break || { echo "nuclei-templates retry $i"; sleep 15; }; done; \
    mkdir -p /tpl; \
    for d in .local/nuclei-templates nuclei-templates .config/nuclei; do \
      [ -e "/root/$d" ] && mkdir -p "/tpl/root/$(dirname "$d")" && cp -a "/root/$d" "/tpl/root/$d"; \
    done; \
    ls -d /tpl/root/.local/nuclei-templates /tpl/root/nuclei-templates 2>/dev/null \
      && echo "nuclei templates OK" || echo "WARN: nuclei templates missing — web template scans will be skipped"
# (tlsx, asnmap, mapcidr, gau, amass are not packaged by Kali — they are compiled in the Go stage below.)

# ---- 1b. Go build stage: the tools Kali does not package — asnmap, tlsx, mapcidr, gau, and OWASP amass ----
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
      github.com/projectdiscovery/asnmap/cmd/asnmap@v1.1.1 \
      github.com/projectdiscovery/tlsx/cmd/tlsx@v1.4.2 \
      github.com/projectdiscovery/mapcidr/cmd/mapcidr@v1.1.97 \
      github.com/projectdiscovery/cdncheck/cmd/cdncheck@v1.3.2 \
      github.com/lc/gau/v2/cmd/gau@v2.2.4 ; do \
      echo ">> go install $mod"; go install -ldflags="-s -w" "$mod" || echo "WARN: failed $mod"; \
    done; \
    (echo ">> go install amass"; go install -ldflags="-s -w" github.com/owasp-amass/amass/v4/...@v4.2.0 || echo "WARN: amass failed"); \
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
    done

# ---- 2b. toolbase: pybase + every scan tool except Chromium ----
FROM pybase AS toolbase
# System scanners + web/TLS tools that the app uses "if installed":
#   nmap + masscan (ports, OS -O; need libpcap), whatweb (web tech), testssl.sh + sslscan (TLS audit),
#   whois + bind9-dnsutils (RDAP/whois + DNS records), openssl + ca-certificates (TLS). whatweb pulls the ruby
#   stack — accepted here so the full pipeline (stage 7 WhatWeb, stage 9 testssl.sh) is complete. The
#   ProjectDiscovery tools come from the Kali stage above; amass is covered by subfinder + crt.sh + OSINT.
# APT::Acquire::Retries + a long socket timeout: this link drops large .debs mid-transfer, and plain apt
# treats that as fatal.
RUN apt-get update && apt-get install -y --no-install-recommends \
      -o APT::Acquire::Retries=10 -o Acquire::Retries-Sleep=10 -o Acquire::http::Timeout=600 \
      nmap masscan libpcap0.8 ca-certificates git perl libxml-writer-perl libjson-perl \
      whatweb testssl.sh sslscan whois bind9-dnsutils openssl \
    && rm -rf /var/lib/apt/lists/*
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
# theHarvester: pinned to tag 4.9.2 — master requires Python >=3.14, and this image runs 3.12.
# OPT-IN (--build-arg INSTALL_THEHARVESTER=1): it drags in Playwright and ~100 MB of wheels, which on a slow link
# stalled the build for tens of minutes. It is an optional OSINT source — subfinder, amass, crt.sh and the keyless
# OSINT feeds already cover sub-domain discovery, and the app skips theHarvester when it is not installed.
ARG INSTALL_THEHARVESTER=0
RUN if [ "$INSTALL_THEHARVESTER" = "1" ]; then \
      pip install --no-cache-dir --timeout 120 --retries 10 \
        "git+https://github.com/laramies/theHarvester.git@4.9.2" || echo "WARN: theHarvester install failed (optional tool)"; \
    else echo "theHarvester skipped (build with --build-arg INSTALL_THEHARVESTER=1 to include it)"; fi
# nikto: clone from GitHub (sullo/nikto) and symlink the Perl entry point so `nikto` is on PATH
RUN git clone --depth 1 https://github.com/sullo/nikto.git /opt/nikto \
    && ln -s /opt/nikto/program/nikto.pl /usr/local/bin/nikto \
    && chmod +x /opt/nikto/program/nikto.pl \
    && echo "nikto installed" || echo "WARN: nikto install failed (optional tool)"
# BBOT (blacklanternsecurity/bbot), pinned. Its own virtualenv so its pinned dependencies never collide with the app's
# (FastAPI / pydantic / httpx); the `bbot` entry point is symlinked onto PATH. Optional engine: the app reports it
# missing and skips it if this layer fails. Off by default in Settings (bbot_enabled=0), so it is also OPT-IN here
# (--build-arg INSTALL_BBOT=1): ~220 MB that a default scan never runs.
ARG BBOT_VERSION=3.0.2
ARG INSTALL_BBOT=0
RUN if [ "$INSTALL_BBOT" = "1" ]; then \
      python -m venv /opt/bbot \
      && /opt/bbot/bin/pip install --no-cache-dir --timeout 120 --retries 10 "bbot==${BBOT_VERSION}" \
      && ln -sf /opt/bbot/bin/bbot /usr/local/bin/bbot \
      && bbot --version \
      || echo "WARN: bbot install failed (optional engine)"; \
    else echo "bbot skipped (build with --build-arg INSTALL_BBOT=1 to include it)"; fi
# Copy the ProjectDiscovery binaries AFTER pip so PD `httpx` wins the /usr/local/bin/httpx path over the
# python-httpx console script that pip may install there (they share the name; the app shells out to PD httpx).
COPY --from=tools /tools/ /usr/local/bin/
COPY --from=gotools /gotools/ /usr/local/bin/
# nuclei template content (fetched natively in the `templates` stage). The nuclei binary ships without its detection
# templates, and with none installed every web scan exits rc=1 with "no templates provided for scan" — which the
# product would otherwise show as a host with zero vulnerabilities. Last, because it changes most often.
COPY --from=templates /tpl/ /
RUN mkdir -p /data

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
     easm/sources.py easm/takeover.py easm/nettrust.py easm/procutil.py easm/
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
     easm/sources.py easm/takeover.py easm/nettrust.py easm/procutil.py easm/
ENV EASM_DB_PATH=/data/agent.db
VOLUME ["/data"]
HEALTHCHECK --interval=30s --timeout=10s --start-period=30s CMD python -m easm.agent --health
CMD ["python", "-m", "easm.agent"]

# ---- 4. console (the default target): the full app ----
FROM toolchain AS console
COPY easm/ easm/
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
# their code stays. asnmap is kept for org-name seeds. Built and pushed with easm/scripts/push-images.sh.
FROM pybase AS production
COPY --from=gotools /gotools/asnmap /usr/local/bin/asnmap
COPY easm/ easm/
ENV EASM_EDITION=production \
    EASM_SCAN_MODE=remote
RUN mkdir -p /data
EXPOSE 8770
VOLUME ["/data"]
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s \
  CMD python -c "import urllib.request,os; urllib.request.urlopen(f'http://127.0.0.1:{os.environ.get(\"EASM_PORT\",\"8770\")}/api/easm/health', timeout=4)" || exit 1
CMD ["sh", "-c", "exec uvicorn easm.server:app --host 0.0.0.0 --port ${EASM_PORT}"]

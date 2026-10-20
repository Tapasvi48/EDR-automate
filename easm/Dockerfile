# syntax=docker/dockerfile:1
# Aether EASM — FastAPI app + the full external-scan tool chain bundled into one image.
# Scans execute inside this container, isolated from the host (the "scan sandbox").

# ---- 1. install the ProjectDiscovery tool chain from the KALI apt mirror ----
# Kali packages the ProjectDiscovery tools as prebuilt .debs and serves them from its APT mirror at several
# MB/s — unlike GitHub's release CDN, which this network throttles to ~40 KB/s. Kali is Debian-based (glibc),
# so the binaries run unmodified in the python:3.12-slim runtime below (verified: nuclei/subfinder/dnsx/
# naabu/katana all exec cleanly there). tlsx and asnmap are not packaged by Kali — they are optional and can
# be added later via easm/scripts/vendor-pd-tools.sh (asnmap also has a keyless RIPEstat fallback in-app).
FROM kalilinux/kali-rolling AS tools
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      nuclei subfinder httpx-toolkit dnsx naabu katana \
    && mkdir -p /tools \
    && cp -L /usr/bin/nuclei /usr/bin/subfinder /usr/bin/dnsx /usr/bin/naabu /usr/bin/katana /tools/ \
    && cp -L /usr/bin/httpx-toolkit /tools/httpx \
    && chmod +x /tools/* \
    && ls -l /tools
# (tlsx, asnmap, mapcidr, gau, amass are not packaged by Kali — they are compiled in the Go stage below.)

# ---- 1b. Go build stage: the tools Kali does not package — asnmap, tlsx, mapcidr, gau, and OWASP amass ----
# Compiled from the Go module proxy (proxy.golang.org, a fast CDN) rather than GitHub's throttled release CDN.
# go-installed binaries are statically linked, so they run unmodified in the slim runtime. Each install is
# best-effort (|| true) so one tool failing to compile never fails the whole image build.
FROM golang:1.24-bookworm AS gotools
ENV GOTOOLCHAIN=auto GOBIN=/gotools
RUN mkdir -p /gotools
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    for mod in \
      github.com/projectdiscovery/asnmap/cmd/asnmap@v1.1.1 \
      github.com/projectdiscovery/tlsx/cmd/tlsx@v1.4.2 \
      github.com/projectdiscovery/mapcidr/cmd/mapcidr@v1.1.97 \
      github.com/projectdiscovery/cdncheck/cmd/cdncheck@v1.3.2 \
      github.com/lc/gau/v2/cmd/gau@v2.2.4 ; do \
      echo ">> go install $mod"; go install "$mod" || echo "WARN: failed $mod"; \
    done; \
    (echo ">> go install amass"; go install github.com/owasp-amass/amass/v4/...@v4.2.0 || echo "WARN: amass failed"); \
    ls -l /gotools

# ---- 2. runtime: Python app + system scanners + the Go tools ----
FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    EASM_DB_PATH=/data/easm.db \
    EASM_PORT=8770 \
    PATH="/usr/local/bin:${PATH}"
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
WORKDIR /app
COPY requirements.txt .
# python-gvm powers the OpenVAS/Greenbone deep-scan connector; wafw00f is a pip package.
# theHarvester: install from GitHub (laramies/theHarvester) — the PyPI version is a stub.
# Retry loop + long per-request timeout so a transient DNS/network blip on this link does not fail the build.
RUN for i in 1 2 3 4 5 6; do \
      pip install --no-cache-dir --timeout 120 --retries 10 \
        -r requirements.txt python-gvm wafw00f && break || { echo "pip retry $i"; sleep 15; }; \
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
# missing and skips it if this layer fails. Off by default in Settings (bbot_enabled=0).
ARG BBOT_VERSION=3.0.2
RUN python -m venv /opt/bbot \
    && /opt/bbot/bin/pip install --no-cache-dir --timeout 120 --retries 10 "bbot==${BBOT_VERSION}" \
    && ln -sf /opt/bbot/bin/bbot /usr/local/bin/bbot \
    && bbot --version \
    || echo "WARN: bbot install failed (optional engine)"
# Copy the ProjectDiscovery binaries AFTER pip so PD `httpx` wins the /usr/local/bin/httpx path over the
# python-httpx console script that pip may install there (they share the name; the app shells out to PD httpx).
COPY --from=tools /tools/ /usr/local/bin/
COPY --from=gotools /gotools/ /usr/local/bin/
# nuclei template content. The nuclei binary ships without its detection templates (they are a separate download),
# and with none installed every web scan exits rc=1 with "no templates provided for scan" — which the product would
# otherwise show as a host with zero vulnerabilities. Best-effort like chromium: a failed download is reported, and
# the scan then logs "nuclei skipped · no templates" instead of pretending the engine ran.
RUN for i in 1 2 3; do nuclei -update-templates >/dev/null 2>&1 && break || { echo "nuclei-templates retry $i"; sleep 15; }; done; \
    ls -d /root/.local/nuclei-templates /root/nuclei-templates >/dev/null 2>&1 \
      && echo "nuclei templates OK" || echo "WARN: nuclei templates missing — web template scans will be skipped"
COPY easm/ easm/
RUN mkdir -p /data
EXPOSE 8770
VOLUME ["/data"]
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s \
  CMD python -c "import urllib.request,os; urllib.request.urlopen(f'http://127.0.0.1:{os.environ.get(\"EASM_PORT\",\"8770\")}/api/easm/health', timeout=4)" || exit 1
# Runs as root so nmap SYN / masscan can open raw sockets inside the sandbox.
CMD ["sh", "-c", "exec uvicorn easm.server:app --host 0.0.0.0 --port ${EASM_PORT}"]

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
      github.com/projectdiscovery/asnmap/cmd/asnmap@latest \
      github.com/projectdiscovery/tlsx/cmd/tlsx@latest \
      github.com/projectdiscovery/mapcidr/cmd/mapcidr@latest \
      github.com/projectdiscovery/cdncheck/cmd/cdncheck@latest \
      github.com/lc/gau/v2/cmd/gau@latest ; do \
      echo ">> go install $mod"; go install "$mod" || echo "WARN: failed $mod"; \
    done; \
    (echo ">> go install amass"; go install github.com/owasp-amass/amass/v4/...@master || echo "WARN: amass failed"); \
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
RUN apt-get update && apt-get install -y --no-install-recommends \
      nmap masscan libpcap0.8 ca-certificates \
      whatweb testssl.sh sslscan whois bind9-dnsutils openssl \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY requirements.txt .
# python-gvm powers the OpenVAS/Greenbone deep-scan connector; wafw00f is a pip package.
# (theHarvester is intentionally omitted — the PyPI "theHarvester" is a stub; the app treats it as optional.)
# Retry loop + long per-request timeout so a transient DNS/network blip on this link does not fail the build.
RUN for i in 1 2 3 4 5 6; do \
      pip install --no-cache-dir --timeout 120 --retries 10 \
        -r requirements.txt python-gvm wafw00f && break || { echo "pip retry $i"; sleep 15; }; \
    done
# Copy the ProjectDiscovery binaries AFTER pip so PD `httpx` wins the /usr/local/bin/httpx path over the
# python-httpx console script that pip may install there (they share the name; the app shells out to PD httpx).
COPY --from=tools /tools/ /usr/local/bin/
COPY --from=gotools /gotools/ /usr/local/bin/
COPY easm/ easm/
RUN mkdir -p /data
EXPOSE 8770
VOLUME ["/data"]
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s \
  CMD python -c "import urllib.request,os; urllib.request.urlopen(f'http://127.0.0.1:{os.environ.get(\"EASM_PORT\",\"8770\")}/api/easm/overview', timeout=4)" || exit 1
# Runs as root so nmap SYN / masscan can open raw sockets inside the sandbox.
CMD ["sh", "-c", "exec uvicorn easm.server:app --host 0.0.0.0 --port ${EASM_PORT}"]

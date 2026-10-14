#!/usr/bin/env bash
# Host-side pre-fetch: download the ProjectDiscovery release zips into easm/vendor/tools/ so the Docker build
# can install them from the build context with NO in-container network I/O. Run on the machine that will build
# the image, matching that machine's architecture. Resumes partial downloads and retries hard, because this is
# exactly the flaky-network work we do NOT want happening inside a one-shot `docker build` layer.
set -u
# Ordered by importance so a partial run still yields a usable scanner set (nuclei = vuln scanning first).
TOOLS="nuclei httpx subfinder dnsx naabu katana tlsx asnmap"
HERE="$(cd "$(dirname "$0")/.." && pwd)"          # easm/
DEST="${HERE}/vendor/tools"
mkdir -p "$DEST"

case "$(uname -m)" in
  x86_64|amd64)  ARCH="linux_amd64" ;;
  aarch64|arm64) ARCH="linux_arm64" ;;
  *)             ARCH="linux_amd64" ;;
esac
echo "vendoring ProjectDiscovery tools for ${ARCH} into ${DEST}"

for tool in $TOOLS; do
  repo="projectdiscovery/${tool}"
  out="${DEST}/${tool}_${ARCH}.zip"
  if [ -s "$out" ] && unzip -tq "$out" >/dev/null 2>&1; then
    echo "[$tool] already vendored, skipping"
    continue
  fi
  tag=$(curl -sfL --max-time 60 "https://api.github.com/repos/${repo}/releases/latest" | sed -n 's/.*"tag_name": *"v\{0,1\}\([^"]*\)".*/\1/p' | head -1)
  if [ -z "$tag" ]; then echo "[$tool] could not resolve version"; continue; fi
  url="https://github.com/${repo}/releases/download/v${tag}/${tool}_${tag}_${ARCH}.zip"
  echo "[$tool] ${tag} -> ${url}"
  ok=0
  tmp="${out}.part"
  for attempt in $(seq 1 30); do
    # Fresh download every attempt (NO curl -C - resume): GitHub redirects each request to a different signed
    # S3 URL, so resuming a partial appends bytes from a different/expired object and corrupts the zip (it
    # grows past the real size and never validates). -o truncates; --speed-time/-limit aborts only on a true
    # stall (<0.5 KB/s for 180s), not on slow-but-progressing transfers, so a steady slow link finishes.
    rm -f "$tmp"
    if curl -fL --retry 5 --retry-delay 5 --speed-limit 512 --speed-time 180 -o "$tmp" "$url"; then
      if unzip -tq "$tmp" >/dev/null 2>&1; then mv -f "$tmp" "$out"; ok=1; break; fi
      echo "[$tool] downloaded but zip invalid, retrying ($attempt)"
    else
      echo "[$tool] transfer stalled/failed, retrying ($attempt)"
    fi
    sleep 6
  done
  rm -f "$tmp"
  [ "$ok" = 1 ] && echo "[$tool] vendored OK ($(du -h "$out" | cut -f1))" || echo "[$tool] STILL MISSING after retries"
done

echo "=== vendored zips ==="
ls -lh "$DEST" 2>/dev/null || true

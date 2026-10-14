#!/usr/bin/env bash
# Download the ProjectDiscovery tool chain as prebuilt linux_amd64 release binaries, all in parallel.
# Each tool's latest release tag is resolved from the GitHub API, then its release zip is pulled with
# retries and unzipped into /tools. Runs every tool concurrently so a slow link is used fully instead of
# serially stalling on one download at a time.
set -u

TOOLS="subfinder dnsx naabu httpx tlsx nuclei katana asnmap"
DEST=/tools
mkdir -p "$DEST" /tmp/pd

# Match the release asset to the image's architecture (arm64 on Apple Silicon, amd64 on x86) so the
# binaries actually execute in the container rather than failing with "exec format error".
case "$(uname -m)" in
  x86_64|amd64)  ARCH="linux_amd64" ;;
  aarch64|arm64) ARCH="linux_arm64" ;;
  *)             ARCH="linux_amd64" ;;
esac
echo "fetching ProjectDiscovery tools for ${ARCH}"

# GitHub API tolerates a few anonymous calls; a token (if present) just raises the rate limit.
AUTH=()
[ -n "${GITHUB_TOKEN:-}" ] && AUTH=(-H "Authorization: Bearer ${GITHUB_TOKEN}")

fetch_one() {
  tool="$1"
  repo="projectdiscovery/${tool}"
  work="/tmp/pd/${tool}"
  mkdir -p "$work"

  # Fast path: a zip pre-downloaded on the host (via vendor-pd-tools.sh) and COPY'd into /vendor. This avoids
  # all in-container network I/O, which is the fragile part on a flaky link.
  vz="/vendor/${tool}_${ARCH}.zip"
  if [ -f "$vz" ] && unzip -o -q "$vz" -d "$work" 2>/dev/null && [ -f "${work}/${tool}" ]; then
    install -m 0755 "${work}/${tool}" "${DEST}/${tool}"
    echo "[$tool] installed from vendored zip"
    rm -rf "$work"
    return 0
  fi

  # FETCH_TOOLS=0 => do not attempt the (possibly throttled) network download; rely on vendored zips only.
  # Keeps the image build fast and reliable when the tools will be added later via vendor-pd-tools.sh.
  if [ "${FETCH_TOOLS:-1}" = "0" ]; then
    echo "[$tool] not vendored and FETCH_TOOLS=0 — skipping download"
    return 0
  fi

  for attempt in 1 2 3 4 5; do
    # Resolve the latest version tag (e.g. v2.17.0 -> 2.17.0).
    tag=$(curl -sfL --max-time 60 "${AUTH[@]}" \
          "https://api.github.com/repos/${repo}/releases/latest" 2>/dev/null \
          | jq -r '.tag_name' 2>/dev/null)
    ver="${tag#v}"
    if [ -z "$ver" ] || [ "$ver" = "null" ]; then
      echo "[$tool] could not resolve version (attempt $attempt), retrying..."
      sleep 6; continue
    fi

    url="https://github.com/${repo}/releases/download/v${ver}/${tool}_${ver}_${ARCH}.zip"
    echo "[$tool] downloading ${ver}..."
    # No hard total-time cap: on a slow link a 40 MB zip (nuclei) legitimately takes many minutes. Abort only
    # on a genuine stall — transfer under 1 KB/s for 120s — so slow-but-progressing downloads are not killed.
    if curl -sfL --retry 5 --retry-delay 5 --speed-limit 1024 --speed-time 120 -o "${work}/pkg.zip" "$url"; then
      if unzip -o -q "${work}/pkg.zip" -d "$work" && [ -f "${work}/${tool}" ]; then
        install -m 0755 "${work}/${tool}" "${DEST}/${tool}"
        echo "[$tool] installed ${ver}"
        rm -rf "$work"
        return 0
      fi
      echo "[$tool] unzip/binary-missing (attempt $attempt)"
    else
      echo "[$tool] download failed (attempt $attempt)"
    fi
    sleep 6
  done
  echo "[$tool] FAILED after retries" >&2
  return 1
}

pids=""
for t in $TOOLS; do
  fetch_one "$t" &
  pids="$pids $!"
done

rc=0
for p in $pids; do
  wait "$p" || rc=1
done

echo "=== installed into ${DEST} ==="
ls -1 "$DEST" || true

# Never fail the image build over the optional recon tools. The app degrades gracefully when any of them is
# absent (nmap/masscan still provide the core scan sandbox), and the ProjectDiscovery chain can be added later
# on a healthy network via easm/scripts/vendor-pd-tools.sh + rebuild. On this environment GitHub's release CDN
# and Docker Hub are intermittently throttled to ~40 KB/s, so a build-time fetch is best-effort only.
if [ -z "$(ls -A "$DEST" 2>/dev/null)" ]; then
  echo "WARNING: no ProjectDiscovery tools bundled (network throttled?). Image still builds; add them later" >&2
  echo "         with: ./easm/scripts/vendor-pd-tools.sh && docker build ... (see easm/docs/docker.md)." >&2
fi
exit 0

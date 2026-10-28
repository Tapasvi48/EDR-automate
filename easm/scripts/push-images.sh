#!/bin/sh
# Build and push the two Aether images, for amd64 and arm64, to a registry you are logged in to:
#   <repo>/aether-console  Dockerfile target "production": the console only, no scan tools, remote-only
#                          (every scan runs on a scanner), Labs / Queries & Automation modules turned off
#   <repo>/aether-scanner  Dockerfile target "scanner": every scan tool + the worker modules, no console code
#
#   docker login <registry>
#   easm/scripts/push-images.sh <registry>/<namespace> [tag]      e.g. docker.io/acme 2026.10.28
#   PLATFORMS=linux/amd64 easm/scripts/push-images.sh …            one architecture only
#
# Then on the console host: image <repo>/aether-console:<tag>, and EASM_SCANNER_IMAGE=<repo>/aether-scanner:<tag> so
# the docker-compose.yml it generates for each scanner pulls the pushed scanner image.
set -eu
repo="${1:?usage: $0 <registry>/<namespace> [tag]}"
tag="${2:-$(date -u +%Y.%m.%d)}"
platforms="${PLATFORMS:-linux/amd64,linux/arm64}"
root="$(cd "$(dirname "$0")/../.." && pwd)"
console="$repo/aether-console" scanner="$repo/aether-scanner"
builder=aether-multi
# multi-platform images need the docker-container driver; the builder (and its layer cache) is reused across runs
docker buildx inspect "$builder" >/dev/null 2>&1 || docker buildx create --name "$builder" --driver docker-container >/dev/null

has_any() {  # has_any <image> <path>… : true when the image contains one of the paths; aborts if it cannot check
  image="$1"; shift
  rc=0
  docker run --rm --entrypoint sh "$image" -c 'for p in "$@"; do [ -e "$p" ] && exit 0; done; exit 1' sh "$@" || rc=$?
  [ "$rc" -le 1 ] || { echo "cannot inspect $image (docker run exit $rc)" >&2; exit 1; }
  return "$rc"
}

build() {  # build <target> <extra buildx args…>
  target="$1"; shift
  docker buildx build --builder "$builder" -f "$root/easm/Dockerfile" --target "$target" "$@" "$root"
}

# 1. this machine's architecture, loaded locally, to check what each image contains before anything is published
build production -t "$console:check" --load
build scanner -t "$scanner:check" --load
if has_any "$console:check" /app/easm/data /app/easm/backups /usr/bin/nmap /usr/local/bin/nuclei; then
  echo "refusing to push: local data or scan tools found in $console" >&2; exit 1
fi
if has_any "$scanner:check" /app/easm/server.py /app/easm/static /app/easm/data; then
  echo "refusing to push: console files found in $scanner" >&2; exit 1
fi
docker image rm "$console:check" "$scanner:check" >/dev/null

# 2. every platform, pushed straight from the builder (the native platform comes from the cache of step 1)
build production --platform "$platforms" -t "$console:$tag" -t "$console:latest" --push
build scanner --platform "$platforms" -t "$scanner:$tag" -t "$scanner:latest" --push
echo
echo "Pushed $console:$tag and $scanner:$tag ($platforms)"
echo "Console host: image $console:$tag, EASM_SCANNER_IMAGE=$scanner:$tag"

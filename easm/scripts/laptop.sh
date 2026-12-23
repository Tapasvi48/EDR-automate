#!/usr/bin/env sh
# Start Aether EASM on a laptop: the web console and the scanner in one container.
#   easm/scripts/laptop.sh            build (first run) and start
#   easm/scripts/laptop.sh --pull     git pull first
# Then open http://127.0.0.1:8770 and, to send scans to the central console on the VM,
# Administration → Central console sync.
set -eu
cd "$(dirname "$0")/../.."
[ "${1:-}" = "--pull" ] && git pull --ff-only
mkdir -p easm/certs
if ! ls easm/certs/*.crt easm/certs/*.cer easm/certs/*.pem >/dev/null 2>&1; then
  echo "(easm/certs is empty: fine on a direct connection. Only behind Zscaler or another inspecting proxy, put its root CA there.)"
fi
docker compose -f easm/docker-compose.yml up -d --build
printf "waiting for the console"
i=0
until docker exec aether-easm python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8770/api/easm/health', timeout=3)" >/dev/null 2>&1; do
  i=$((i+1)); [ "$i" -gt 90 ] && { echo; echo "the console did not answer; see: docker logs aether-easm"; exit 1; }
  printf "."; sleep 2
done
echo
echo "Console: http://127.0.0.1:8770"
docker logs aether-easm 2>&1 | grep -A1 "One-time password" | tail -2 || true
echo "Sync to the VM console: Administration → Central console sync (URL, scanner id, token, CA)."

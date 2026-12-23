#!/usr/bin/env sh
# Start the Aether EASM central console on a Linux VM, reachable from the laptop.
#
#   easm/scripts/vm.sh               HTTPS on port 443 (Caddy with its own CA, no internet needed) - recommended
#   easm/scripts/vm.sh --http        plain http://<vm>:8770 (only on a network you trust: the scanner token and the
#                                    results cross it unencrypted)
#   EASM_VM_ADDRESS=10.20.30.40 easm/scripts/vm.sh     the address the laptop uses, when the first IP is not it
#   easm/scripts/vm.sh --hub <user>  pull the prebuilt image <user>/aether-scan from Docker Hub instead of building
#   easm/scripts/vm.sh --offline ../easm-images.tar      a VM with no internet: load the images that
#                                    easm/scripts/make-offline-bundle.sh (or .ps1) saved on the laptop, start them with
#                                    no build and no download (combine with --http if you like)
#
# Run it from the repository root (git clone, git checkout <branch>). It writes easm/.env, builds and starts the console
# (it can also scan by itself: the image holds every scan tool), starts the HTTPS proxy, saves the proxy's CA
# certificate as easm/vm-console-ca.crt for the laptop, and prints the address and the first-run admin password.
set -eu
cd "$(dirname "$0")/../.."
MODE=https
IMAGES=""
HUB=""
while [ $# -gt 0 ]; do
  case "$1" in
    --http) MODE=http ;;
    --hub) shift; HUB="${1:-}"; [ -n "$HUB" ] || { echo "--hub needs your Docker Hub user name"; exit 1; } ;;
    --offline) shift; IMAGES="${1:-}"
               [ -n "$IMAGES" ] || { echo "--offline needs the images file: $0 --offline ../easm-images.tar"; exit 1; } ;;
    *) echo "unknown option: $1 (use --http, --hub <user> and/or --offline <images.tar>)"; exit 1 ;;
  esac
  shift
done
command -v docker >/dev/null 2>&1 || { echo "Docker is not installed on this VM (it needs Docker Engine with the compose plugin)."; exit 1; }
docker compose version >/dev/null 2>&1 || { echo "The docker compose plugin is missing on this VM."; exit 1; }
if [ -n "$IMAGES" ]; then
  [ -f "$IMAGES" ] || { echo "images file not found: $IMAGES"; exit 1; }
  echo "loading the images from $IMAGES (a few minutes)..."
  docker load -i "$IMAGES"
fi
ADDR="${EASM_VM_ADDRESS:-$(hostname -I 2>/dev/null | awk '{print $1}')}"
[ -n "$ADDR" ] || { echo "Could not tell this VM's address: run it as EASM_VM_ADDRESS=<ip or name> $0"; exit 1; }
mkdir -p easm/certs

# easm/.env: compose reads it on every start, so a restart keeps the same address and binding
setenv() {
  key="$1"; val="$2"; f=easm/.env
  touch "$f"
  if grep -q "^$key=" "$f"; then
    tmp="$f.tmp"; grep -v "^$key=" "$f" > "$tmp"; mv "$tmp" "$f"
  fi
  echo "$key=$val" >> "$f"
}
if [ "$MODE" = https ]; then
  setenv EASM_BIND 127.0.0.1
  setenv EASM_PUBLIC_URL "https://$ADDR"
  setenv EASM_TRUST_PROXY 1
else
  setenv EASM_BIND 0.0.0.0
  setenv EASM_PUBLIC_URL "http://$ADDR:8770"
  setenv EASM_TRUST_PROXY 0
fi
if [ -n "$IMAGES" ]; then setenv EASM_OFFLINE 1; else setenv EASM_OFFLINE 0; fi
if [ -n "$HUB" ]; then setenv EASM_IMAGE "$HUB/aether-scan:latest"; fi
chmod 600 easm/.env

if [ -n "$IMAGES" ]; then
  # nothing is built or downloaded: the image came from the bundle
  docker compose --env-file easm/.env -f easm/docker-compose.yml up -d --no-build --pull never
elif [ -n "$HUB" ]; then
  docker compose --env-file easm/.env -f easm/docker-compose.yml pull
  docker compose --env-file easm/.env -f easm/docker-compose.yml up -d --no-build
else
  docker compose --env-file easm/.env -f easm/docker-compose.yml up -d --build
fi

if [ "$MODE" = https ]; then
  p=easm/deploy/proxy
  if [ ! -f "$p/proxy.env" ]; then
    printf 'EASM_DOMAIN=%s\nEASM_UPSTREAM=127.0.0.1:8770\nEASM_TLS=internal\n' "$ADDR" > "$p/proxy.env"
  fi
  if [ -n "$IMAGES" ]; then (cd "$p" && docker compose up -d --pull never); else (cd "$p" && docker compose up -d); fi
fi

printf "waiting for the console"
i=0
until docker exec aether-easm python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8770/api/easm/health', timeout=3)" >/dev/null 2>&1; do
  i=$((i+1)); [ "$i" -gt 120 ] && { echo; echo "the console did not answer; see: docker logs aether-easm"; exit 1; }
  printf "."; sleep 2
done
echo

if [ "$MODE" = https ]; then
  # Caddy makes its own CA the first time it serves the address; the laptop trusts the console through it
  i=0
  until docker exec aether-proxy test -f /data/caddy/pki/authorities/local/root.crt 2>/dev/null; do
    i=$((i+1)); [ "$i" -gt 30 ] && break
    curl -sk -o /dev/null "https://$ADDR/" || true
    sleep 2
  done
  if docker exec aether-proxy cat /data/caddy/pki/authorities/local/root.crt > easm/vm-console-ca.crt 2>/dev/null; then
    CA_NOTE="Copy easm/vm-console-ca.crt to the laptop and upload it on the laptop's sync page (CA certificate)."
  else
    rm -f easm/vm-console-ca.crt
    CA_NOTE="The proxy's CA was not ready yet; run this script again, or see: docker logs aether-proxy"
  fi
  URL="https://$ADDR"
else
  CA_NOTE="Plain HTTP: no certificate needed."
  URL="http://$ADDR:8770"
fi

echo "Central console: $URL"
docker logs aether-easm 2>&1 | grep -A1 "One-time password" | tail -2 || true
echo "$CA_NOTE"
echo "Next: sign in, Scanners -> Add scanner (the laptop), note its id and token, then fill them in on the laptop's"
echo "Administration -> Central console sync page with $URL."
[ "$MODE" = https ] && echo "Firewall: allow TCP 443 from the laptop to this VM." || echo "Firewall: allow TCP 8770 from the laptop to this VM."

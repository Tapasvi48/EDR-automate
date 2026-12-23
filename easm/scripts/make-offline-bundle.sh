#!/usr/bin/env sh
# Build everything the central console needs into one folder, on a machine WITH internet (the laptop), for a VM
# WITHOUT internet. Run it from the repository root, on the branch you want on the VM:
#
#   easm/scripts/make-offline-bundle.sh                  writes ./easm-offline/
#   easm/scripts/make-offline-bundle.sh /path/to/out     another folder
#   EASM_PLATFORM=linux/arm64 easm/scripts/make-offline-bundle.sh   only for an ARM VM (default linux/amd64)
#   EASM_HUB_USER=<user> easm/scripts/make-offline-bundle.sh   take the prebuilt <user>/aether-scan from Docker Hub, no build
#
# The folder holds:
#   easm-images.tar           the console image (GUI + every scan tool + nuclei templates) and the caddy:2 HTTPS proxy
#   edr-automate-src.tar.gz   the committed repository (git archive HEAD): scripts, compose files, docs
# Copy the whole folder to the VM, then on the VM:
#   mkdir edr-automate && tar -xzf easm-offline/edr-automate-src.tar.gz -C edr-automate
#   cd edr-automate && easm/scripts/vm.sh --offline ../easm-offline/easm-images.tar
set -eu
cd "$(dirname "$0")/../.."
OUT="${1:-easm-offline}"
PLATFORM="${EASM_PLATFORM:-linux/amd64}"
command -v docker >/dev/null 2>&1 || { echo "Docker is needed on this machine to build the bundle."; exit 1; }
command -v git >/dev/null 2>&1 || { echo "git is needed on this machine to build the bundle."; exit 1; }
if [ -n "$(git status --porcelain --untracked-files=no 2>/dev/null)" ]; then
  echo "note: uncommitted changes are NOT in the bundle (it packs the last commit, $(git rev-parse --short HEAD))."
fi
mkdir -p "$OUT"
export DOCKER_DEFAULT_PLATFORM="$PLATFORM"
if [ -n "${EASM_HUB_USER:-}" ]; then
  echo "pulling $EASM_HUB_USER/aether-scan:latest for $PLATFORM..."
  docker pull --platform "$PLATFORM" "$EASM_HUB_USER/aether-scan:latest"
  docker tag "$EASM_HUB_USER/aether-scan:latest" aether-easm:latest   # the name the VM's compose file runs
else
  echo "building the console image for $PLATFORM (the first build takes a while)..."
  docker compose -f easm/docker-compose.yml build
fi
docker pull --platform "$PLATFORM" caddy:2
echo "saving the images (several GB)..."
docker save -o "$OUT/easm-images.tar" aether-easm:latest caddy:2
git archive --format=tar.gz -o "$OUT/edr-automate-src.tar.gz" HEAD
ls -l "$OUT"
echo
echo "Bundle ready in $OUT. Copy that folder to the VM (scp -r $OUT user@<vm>:~/ or a USB disk), then on the VM:"
echo "  mkdir edr-automate && tar -xzf $(basename "$OUT")/edr-automate-src.tar.gz -C edr-automate"
echo "  cd edr-automate && easm/scripts/vm.sh --offline ../$(basename "$OUT")/easm-images.tar"

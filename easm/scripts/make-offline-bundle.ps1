# Build everything the central console needs into one folder, on a Windows laptop WITH internet (Docker Desktop and
# git), for a VM WITHOUT internet. Run it from the repository folder, on the branch you want on the VM:
#   powershell -ExecutionPolicy Bypass -File easm\scripts\make-offline-bundle.ps1
#   powershell -ExecutionPolicy Bypass -File easm\scripts\make-offline-bundle.ps1 -Out D:\easm-offline
#   ... -Platform linux/arm64        only for an ARM VM (default linux/amd64)
#   ... -Hub <user>                  take the prebuilt <user>/aether-scan from Docker Hub instead of building
# The folder holds easm-images.tar (console image + caddy:2 HTTPS proxy) and edr-automate-src.tar.gz (the committed
# repository). Copy the whole folder to the VM, then on the VM:
#   mkdir edr-automate && tar -xzf easm-offline/edr-automate-src.tar.gz -C edr-automate
#   cd edr-automate && easm/scripts/vm.sh --offline ../easm-offline/easm-images.tar
param([string]$Out = "easm-offline", [string]$Platform = "linux/amd64", [string]$Hub = "")
$ErrorActionPreference = "Stop"
Set-Location (Join-Path $PSScriptRoot "..\..")
function Invoke-Step([string]$exe, [string[]]$argv) {
  & $exe @argv
  if ($LASTEXITCODE -ne 0) { throw "$exe $($argv -join ' ') failed" }
}
$dirty = git status --porcelain --untracked-files=no
if ($dirty) { Write-Host "note: uncommitted changes are NOT in the bundle (it packs the last commit)." }
New-Item -ItemType Directory -Force -Path $Out | Out-Null
$env:DOCKER_DEFAULT_PLATFORM = $Platform
if ($Hub) {
  Write-Host "pulling $Hub/aether-scan:latest for $Platform..."
  Invoke-Step docker @("pull", "--platform", $Platform, "$Hub/aether-scan:latest")
  Invoke-Step docker @("tag", "$Hub/aether-scan:latest", "aether-easm:latest")   # the name the VM's compose file runs
} else {
  Write-Host "building the console image for $Platform (the first build takes a while)..."
  Invoke-Step docker @("compose", "-f", "easm/docker-compose.yml", "build")
}
Invoke-Step docker @("pull", "--platform", $Platform, "caddy:2")
Write-Host "saving the images (several GB)..."
Invoke-Step docker @("save", "-o", (Join-Path $Out "easm-images.tar"), "aether-easm:latest", "caddy:2")
Invoke-Step git @("archive", "--format=tar.gz", "-o", (Join-Path $Out "edr-automate-src.tar.gz"), "HEAD")
Get-ChildItem $Out | Format-Table Name, Length
$name = Split-Path $Out -Leaf
Write-Host "Bundle ready in $Out. Copy that folder to the VM (scp -r $Out user@<vm>:~/ or a USB disk), then on the VM:"
Write-Host "  mkdir edr-automate && tar -xzf $name/edr-automate-src.tar.gz -C edr-automate"
Write-Host "  cd edr-automate && easm/scripts/vm.sh --offline ../$name/easm-images.tar"

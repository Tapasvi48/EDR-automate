# Start Aether EASM on a Windows laptop (Docker Desktop): the web console and the scanner in one container.
#   powershell -ExecutionPolicy Bypass -File easm\scripts\laptop.ps1          build (first run) and start
#   powershell -ExecutionPolicy Bypass -File easm\scripts\laptop.ps1 -Pull    git pull first
#   powershell -ExecutionPolicy Bypass -File easm\scripts\laptop.ps1 -Hub <user>   prebuilt <user>/aether-scan, no build
# Then open http://127.0.0.1:8770 and, to send scans to the central console on the VM,
# Administration -> Central console sync.
param([switch]$Pull, [string]$Hub = "")
$ErrorActionPreference = "Stop"
Set-Location (Join-Path $PSScriptRoot "..\..")
if ($Pull) { git pull --ff-only }
New-Item -ItemType Directory -Force -Path "easm\certs" | Out-Null
$certs = Get-ChildItem "easm\certs" -Include *.crt,*.cer,*.pem -Recurse -ErrorAction SilentlyContinue
if (-not $certs) { Write-Host "(easm\certs is empty: fine on a direct connection. Only behind Zscaler or another inspecting proxy, put its root CA there.)" }
if ($Hub) {
  $env:DOCKERHUB_USER = $Hub
  docker compose -f easm/docker-compose.hub.yml pull
  if ($LASTEXITCODE -ne 0) { throw "docker compose pull failed (is $Hub/aether-scan pushed and public?)" }
  docker compose -f easm/docker-compose.hub.yml up -d
} else {
  docker compose -f easm/docker-compose.yml up -d --build
}
if ($LASTEXITCODE -ne 0) { throw "docker compose failed" }
Write-Host -NoNewline "waiting for the console"
$ok = $false
for ($i = 0; $i -lt 90; $i++) {
  docker exec aether-easm python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8770/api/easm/health', timeout=3)" 2>$null | Out-Null
  if ($LASTEXITCODE -eq 0) { $ok = $true; break }
  Write-Host -NoNewline "."; Start-Sleep -Seconds 2
}
Write-Host ""
if (-not $ok) { throw "the console did not answer; see: docker logs aether-easm" }
Write-Host "Console: http://127.0.0.1:8770"
docker logs aether-easm 2>&1 | Select-String -Context 0,1 "One-time password" | Select-Object -Last 1 | ForEach-Object { $_.ToString() }
Write-Host "Sync to the VM console: Administration -> Central console sync (URL, scanner id, token, CA)."

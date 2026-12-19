# start-demo.ps1 - starts the live attack lab.
#
#   1. checks that Node.js is installed
#   2. checks that nothing else is using the backend port (8080), so the demo can start the AMANAV backend
#      itself and read its live risk log. If your backend is already running the demo still works, but
#      without the live score (it then only shows requests and answers).
#   3. starts server.js and opens the page
#
# Usage:   .\start-demo.ps1
#          .\start-demo.ps1 -BackendDir "D:\somewhere\AMANAV\backend"
# Parameters. BackendDir is the AMANAV backend folder (it must contain the .env file). Port is the page port.
param(
  [string]$BackendDir = "C:\Users\Adam\source\repos\AMANAV\backend",
  [int]$Port = 4000,
  # real = your AMANAV backend (default). before / after = the built-in Python test lab, no Rust backend or .env needed.
  [ValidateSet("real", "before", "after")][string]$Mode = "real"
)
# Stop at the first error instead of carrying on in a broken state. Work from the folder where this script lives.
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

# Check 1: Node.js must be installed. The demo server is plain Node and needs no packages.
if (-not (Get-Command node -ErrorAction SilentlyContinue)) {
  Write-Host "Node.js 18 or newer is required. Install it from https://nodejs.org and run this again." -ForegroundColor Red
  exit 1
}
# Check 2: the backend folder must have a .env file. The demo reads the app signing key from it and never prints it.
if ($Mode -eq "real" -and -not (Test-Path (Join-Path $BackendDir ".env"))) {
  Write-Host "No .env in $BackendDir . Pass -BackendDir pointing at the AMANAV backend folder." -ForegroundColor Red
  exit 1
}
# Check 3: warn if something already listens on port 8080. Then the demo can only attach to it and cannot read the live risk log.
$busy = Get-NetTCPConnection -LocalPort 8080 -State Listen -ErrorAction SilentlyContinue
if ($Mode -eq "real" -and $busy) {
  Write-Host "A backend is already listening on port 8080 (process $($busy[0].OwningProcess))." -ForegroundColor Yellow
  Write-Host "The demo will attach to it, but the live RISK SCORE needs the demo to start the backend itself." -ForegroundColor Yellow
  Write-Host "For the full demo: stop that backend (Ctrl+C in its window) and run this script again." -ForegroundColor Yellow
}

# Pass the settings to server.js through environment variables, open the page in the browser and start the demo server.
$env:BACKEND_DIR = $BackendDir
$env:AMANAV_ENV_FILE = Join-Path $BackendDir ".env"
$env:PORT = "$Port"
$env:DEMO_MODE = $Mode
Start-Process "http://localhost:$Port"
node server.js

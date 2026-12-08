$ErrorActionPreference = "Stop"

$Root = Split-Path -Parent $PSScriptRoot

Write-Host ""
Write-Host "========================================" -ForegroundColor Cyan
Write-Host " SecurityIQ Startup" -ForegroundColor Cyan
Write-Host "========================================" -ForegroundColor Cyan
Write-Host ""

# --------------------------------------------------
# 1. Configure Node.js certificate trust
# --------------------------------------------------

$CaBundle = Join-Path $Root "securityiq-ca-bundle.pem"

if (-not (Test-Path $CaBundle)) {
    Write-Host "ERROR: CA bundle not found:" -ForegroundColor Red
    Write-Host $CaBundle -ForegroundColor Red
    exit 1
}

$env:NODE_EXTRA_CA_CERTS = $CaBundle

Write-Host "[OK] Node CA bundle configured" -ForegroundColor Green
Write-Host "     $CaBundle"

# --------------------------------------------------
# 2. Start required integration containers
# --------------------------------------------------

$containers = @(
    "single-node-wazuh.manager-1",
    "single-node-wazuh.indexer-1",
    "single-node-wazuh.dashboard-1",
    "securityiq-fleet",
    "securityiq-fleet-mysql",
    "securityiq-fleet-redis",
    "securityiq-velociraptor",
    "greenbone-community-edition-gvm-api-1"
)

Write-Host ""
Write-Host "[INFO] Starting integration containers..." -ForegroundColor Cyan

foreach ($container in $containers) {

    $exists = docker ps -a --format "{{.Names}}" |
        Where-Object { $_ -eq $container }

    if (-not $exists) {
        Write-Host "[WARN] Container not found: $container" -ForegroundColor Yellow
        continue
    }

    $running = docker ps --format "{{.Names}}" |
        Where-Object { $_ -eq $container }

    if ($running) {
        Write-Host "[OK] Already running: $container" -ForegroundColor Green
    }
    else {
        Write-Host "[START] $container" -ForegroundColor Cyan
        docker start $container | Out-Null
    }
}

# --------------------------------------------------
# 3. Wait for Greenbone
# --------------------------------------------------

Write-Host ""
Write-Host "[INFO] Waiting for Greenbone..." -ForegroundColor Cyan

$greenboneReady = $false

for ($i = 1; $i -le 30; $i++) {

    try {
        $response = Invoke-RestMethod `
            -Uri "http://127.0.0.1:18081/health" `
            -TimeoutSec 3

        if ($response.status -eq "ok") {
            $greenboneReady = $true
            break
        }
    }
    catch {
        # Greenbone is still starting
    }

    Start-Sleep -Seconds 2
}

if ($greenboneReady) {
    Write-Host "[OK] Greenbone is ready" -ForegroundColor Green
}
else {
    Write-Host "[WARN] Greenbone did not become ready within timeout" -ForegroundColor Yellow
}

# --------------------------------------------------
# 4. Wait for Fleet
# --------------------------------------------------

Write-Host ""
Write-Host "[INFO] Waiting for Fleet..." -ForegroundColor Cyan

$fleetReady = $false

for ($i = 1; $i -le 30; $i++) {

    try {
        $tcp = Test-NetConnection `
            -ComputerName 127.0.0.1 `
            -Port 8080 `
            -WarningAction SilentlyContinue

        if ($tcp.TcpTestSucceeded) {
            $fleetReady = $true
            break
        }
    }
    catch {
        # Fleet is still starting
    }

    Start-Sleep -Seconds 2
}

if ($fleetReady) {
    Write-Host "[OK] Fleet is reachable" -ForegroundColor Green
}
else {
    Write-Host "[WARN] Fleet did not become ready within timeout" -ForegroundColor Yellow
}

# --------------------------------------------------
# 5. Wait for Wazuh
# --------------------------------------------------

Write-Host ""
Write-Host "[INFO] Waiting for Wazuh..." -ForegroundColor Cyan

$wazuhReady = $false

for ($i = 1; $i -le 30; $i++) {

    try {
        $tcp = Test-NetConnection `
            -ComputerName 127.0.0.1 `
            -Port 55000 `
            -WarningAction SilentlyContinue

        if ($tcp.TcpTestSucceeded) {
            $wazuhReady = $true
            break
        }
    }
    catch {
        # Wazuh is still starting
    }

    Start-Sleep -Seconds 2
}

if ($wazuhReady) {
    Write-Host "[OK] Wazuh is reachable" -ForegroundColor Green
}
else {
    Write-Host "[WARN] Wazuh did not become ready within timeout" -ForegroundColor Yellow
}

# --------------------------------------------------
# 6. Start SecurityIQ API + Web
# --------------------------------------------------

Write-Host ""
Write-Host "========================================" -ForegroundColor Cyan
Write-Host " Starting SecurityIQ" -ForegroundColor Cyan
Write-Host "========================================" -ForegroundColor Cyan
Write-Host ""

Push-Location $Root

try {
    npm run dev:app
}
finally {
    Pop-Location
}
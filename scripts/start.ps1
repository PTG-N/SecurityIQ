$ErrorActionPreference = "Stop"

Set-Location (Join-Path $PSScriptRoot "..")

function Say($message) {
    Write-Host "`n$message" -ForegroundColor White
}

function Note($message) {
    Write-Host "  $message" -ForegroundColor DarkGray
}

$WITH_TOOLS = if ($env:SECURITYIQ_WITH_TOOLS) { $env:SECURITYIQ_WITH_TOOLS } else { "1" }

Say "1. Database and graph"

foreach ($svc in @("postgres", "neo4j")) {

    $name = "securityiq-$svc"

    $state = docker inspect -f "{{.State.Status}}" $name 2>$null

    if ($LASTEXITCODE -ne 0 -or !$state) {
        docker compose up -d $svc
    }
    elseif ($state -eq "running") {
        Note "$name already running - reusing it"
    }
    elseif ($state -eq "exited" -or $state -eq "created") {
        docker start $name | Out-Null
        Note "$name started"
    }
}

Write-Host "  waiting for postgres" -NoNewline

for ($i = 1; $i -le 60; $i++) {

    $health = docker inspect -f "{{.State.Health.Status}}" securityiq-postgres 2>$null

    if ($health -eq "healthy") {
        break
    }

    Write-Host "." -NoNewline
    Start-Sleep -Seconds 2
}

Write-Host " ready"

if ($WITH_TOOLS -eq "1") {

    Say "2. Security tools (background)"

    Note "Wazuh, Greenbone, Fleet, Velociraptor and ClamAV start behind the app."
    Note "First run pulls several GB and Greenbone's feed sync takes 20-60 min."
    Note "Track them with: npm run tools:status"

    Start-Process powershell `
        -ArgumentList "-NoProfile -ExecutionPolicy Bypass -Command `"& './scripts/tools.ps1' up`"" `
        -WindowStyle Hidden

    Note "Security tools started in background"

}
else {

    Say "2. Security tools"

    Note "Skipped (SECURITYIQ_WITH_TOOLS=0)."
}

Say "3. API and web console"

Note "api  http://localhost:8000    docs http://localhost:8000/docs"
Note "web  http://localhost:3100"

Write-Host ""

npx concurrently -n api,web -c blue,green "npm:dev:api" "npm:dev:web"
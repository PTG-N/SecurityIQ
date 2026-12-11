<#
.SYNOPSIS
  SecurityIQ LOCAL PILOT: the whole stack on this Windows machine with Docker Desktop.

.DESCRIPTION
  powershell -ExecutionPolicy Bypass -File scripts\local-pilot.ps1 up
      build, start, wait, set up; prints the console URL, sign-in and the agent commands
  ... status   containers, readiness, enrolled devices
  ... token    a new fleet enrolment token (and the agent commands)
  ... down     stop (data and keys are kept)
  ... reset    stop and delete everything: database, keys, CAs (agents must be re-installed)

  Optional environment: SIQ_PILOT_HOSTS (this machine's address the VMs use,
  comma-separated; default: the address of the default route), SIQ_API_PORT,
  SIQ_WEB_PORT, SIQ_PROXY_PORT (8000, 3100, 8443).

  NOT FOR PRODUCTION: development sign-in without a password (bound to
  127.0.0.1), development key files. See deploy\local-pilot\README.md.
  Windows PowerShell 5.1 or later.
#>
param([Parameter(Position = 0)][string]$Action = '')

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0

$Root    = Split-Path -Parent $PSScriptRoot
$Pilot   = Join-Path $Root 'deploy\local-pilot'
$State   = Join-Path $Pilot '.state'
$Compose = Join-Path $Pilot 'docker-compose.yml'
if (-not $env:SIQ_API_PORT)   { $env:SIQ_API_PORT = '8000' }
if (-not $env:SIQ_WEB_PORT)   { $env:SIQ_WEB_PORT = '3100' }
if (-not $env:SIQ_PROXY_PORT) { $env:SIQ_PROXY_PORT = '8443' }

function Fail([string]$Message) {
  Write-Host "local-pilot: $Message" -ForegroundColor Red
  exit 1
}

# Runs docker with the given arguments; stdout is returned, stderr shown.
function Invoke-Docker([string[]]$Arguments, [switch]$Quiet) {
  $old = $ErrorActionPreference
  $ErrorActionPreference = 'Continue'
  try {
    if ($Quiet) { $out = & docker @Arguments 2>$null } else { $out = & docker @Arguments }
    $script:DockerExit = $LASTEXITCODE
  } finally {
    $ErrorActionPreference = $old
  }
  return $out
}

function Invoke-Compose([string[]]$Arguments, [switch]$Tools) {
  $base = @('compose', '-f', $Compose)
  if ($Tools) { $base += @('--profile', 'tools') }
  $out = Invoke-Docker ($base + $Arguments)
  return $out
}

function Assert-Docker {
  if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
    Fail 'Docker is not installed. Install Docker Desktop (https://www.docker.com/products/docker-desktop/) and start it.'
  }
  $null = Invoke-Docker @('info') -Quiet
  if ($script:DockerExit -ne 0) { Fail 'Docker Desktop is not running. Start it, wait until it says "Engine running", then try again.' }
  $null = Invoke-Docker @('compose', 'version') -Quiet
  if ($script:DockerExit -ne 0) { Fail 'docker compose is missing. Update Docker Desktop.' }
}

# This machine's IPv4 address on the network the VMs use.
function Get-HostAddresses {
  if ($env:SIQ_PILOT_HOSTS) { return $env:SIQ_PILOT_HOSTS }
  $ip = $null
  try {
    $route = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction Stop | Sort-Object RouteMetric | Select-Object -First 1
    if ($route) {
      $ip = Get-NetIPAddress -AddressFamily IPv4 -InterfaceIndex $route.ifIndex -ErrorAction Stop |
        Where-Object { $_.IPAddress -notlike '169.254.*' } | Select-Object -First 1 -ExpandProperty IPAddress
    }
  } catch { $ip = $null }
  if (-not $ip) {
    $ip = [System.Net.Dns]::GetHostAddresses([System.Net.Dns]::GetHostName()) |
      Where-Object { $_.AddressFamily -eq 'InterNetwork' -and $_.ToString() -notlike '127.*' -and $_.ToString() -notlike '169.254.*' } |
      Select-Object -First 1 | ForEach-Object { $_.ToString() }
  }
  if (-not $ip) { $ip = '127.0.0.1' }
  return $ip
}

function Initialize-Env {
  if (-not (Test-Path -LiteralPath $State)) { New-Item -ItemType Directory -Path $State | Out-Null }
  $env:SIQ_PILOT_HOSTS = Get-HostAddresses
  $env:SIQ_ALLOW_HOSTS = $env:SIQ_PILOT_HOSTS
  $env:SIQ_HOST_UID = '-1'
}

function Wait-Http([string]$Name, [string]$Url, [int]$Seconds) {
  $deadline = (Get-Date).AddSeconds($Seconds)
  while ((Get-Date) -lt $deadline) {
    try {
      $r = Invoke-WebRequest -UseBasicParsing -Uri $Url -TimeoutSec 5
      if ($r.StatusCode -eq 200) { Write-Host "  $Name is up"; return }
    } catch { }
    Start-Sleep -Seconds 3
  }
  $null = Invoke-Compose @('ps')
  Invoke-Compose @('logs', '--tail', '80', 'security-api', 'agentproxy', 'migrate') | Write-Host
  Fail "$Name did not come up within $Seconds seconds ($Url)"
}

function Wait-Healthy([string]$Service, [int]$Seconds) {
  $name = "securityiq-local-pilot-$Service-1"
  $deadline = (Get-Date).AddSeconds($Seconds)
  while ((Get-Date) -lt $deadline) {
    $h = Invoke-Docker @('inspect', '-f', '{{.State.Health.Status}}', $name) -Quiet
    if ("$h".Trim() -eq 'healthy') { Write-Host "  $Service is up (TLS verified)"; return }
    Start-Sleep -Seconds 3
  }
  Fail "$Service did not become healthy within $Seconds seconds"
}

function Invoke-Setup([string]$Mode) {
  $out = Invoke-Compose @('run', '--rm', '-T', 'pilot-setup', 'node', '/local-pilot/setup.mjs', $Mode) -Tools
  if ($script:DockerExit -ne 0) { $out | Write-Host; Fail "pilot set-up ($Mode) failed" }
  return @($out)
}

function Get-Value([object[]]$Lines, [string]$Key) {
  $v = $null
  foreach ($l in $Lines) { if ("$l" -match "^$Key=(.*)$") { $v = $Matches[1] } }
  return $v
}

function Save-Token([string]$Token) {
  $file = Join-Path $State 'enrolment-token.txt'
  Set-Content -LiteralPath $file -Value $Token -Encoding ascii
}

function Write-AgentCommands([string]$Token, [string]$Expires) {
  $hostIp = ($env:SIQ_PILOT_HOSTS -split ',')[0]
  $server = "https://${hostIp}:$($env:SIQ_PROXY_PORT)"
  $kit = Join-Path $State 'agent'
  Write-Host ''
  Write-Host '=== Agent ===' -ForegroundColor Cyan
  Write-Host "Enrolment token (reusable, up to 20 devices, group local-pilot, expires $Expires):"
  Write-Host "  $Token"
  Write-Host "Agent kit for VMs (binaries, ca.pem, rules, installers - no secrets): $kit"
  Write-Host "Server URL for agents: $server   (this machine: https://localhost:$($env:SIQ_PROXY_PORT))"
  Write-Host ''
  Write-Host 'Windows VM (copy the agent kit folder to it) - PowerShell "Run as administrator", in that folder:'
  Write-Host "  `$env:SECURITYIQ_ENROLMENT_SECRET = '$Token'"
  Write-Host "  .\securityiq-agent-windows-amd64.exe serve --server $server --ca .\ca.pem --rules .\rules\baseline.json --state C:\siq-test\agent-state"
  Write-Host '  # or install it as a Windows service instead:'
  Write-Host "  powershell -ExecutionPolicy Bypass -File .\install-agent.ps1 -Server $server -Binary .\securityiq-agent-windows-amd64.exe -CaFile .\ca.pem"
  Write-Host ''
  Write-Host 'This machine (quick test, no isolation!) - PowerShell "Run as administrator":'
  Write-Host "  `$env:SECURITYIQ_ENROLMENT_SECRET = '$Token'"
  Write-Host "  & '$kit\securityiq-agent-windows-amd64.exe' serve --server https://localhost:$($env:SIQ_PROXY_PORT) --ca '$kit\ca.pem' --rules '$kit\rules\baseline.json' --state C:\siq-test\agent-state"
  Write-Host ''
  Write-Host 'Linux VM (copy the agent kit folder to it), in that folder:'
  Write-Host "  sudo env SECURITYIQ_ENROLMENT_SECRET='$Token' ./securityiq-agent-linux-amd64 serve --server $server --ca ca.pem --rules rules/baseline.json --state /var/tmp/siq-agent-state"
  Write-Host ''
  Write-Host 'Isolation cuts the device off everything except this machine: test it on a VM, never on the machine running Docker.' -ForegroundColor Yellow
}

function Start-Pilot {
  Assert-Docker
  Initialize-Env
  Write-Host '== building images (the first time takes several minutes)' -ForegroundColor Cyan
  $null = Invoke-Compose @('build') -Tools
  if ($script:DockerExit -ne 0) { Fail 'building the images failed (see above)' }
  Write-Host "== generating local keys and secrets into $State" -ForegroundColor Cyan
  $null = Invoke-Compose @('run', '--rm', 'local-pilot-init')
  if ($script:DockerExit -ne 0) { Fail 'generating the local keys failed (see above)' }
  $kit = Join-Path $State 'agent'
  Copy-Item -LiteralPath (Join-Path $Root 'scripts\install-agent.ps1'), (Join-Path $Root 'scripts\install-agent.sh'),
    (Join-Path $Root 'scripts\windows\release-isolation-breakglass.ps1'), (Join-Path $Root 'scripts\linux\release-isolation-breakglass.sh') -Destination $kit -Force
  Copy-Item -LiteralPath (Join-Path $kit 'rules\baseline.json') -Destination (Join-Path $kit 'baseline.json') -Force
  Write-Host '== starting' -ForegroundColor Cyan
  $null = Invoke-Compose @('up', '-d')
  if ($script:DockerExit -ne 0) { Fail 'starting the stack failed (see above)' }
  Wait-Http 'API' "http://127.0.0.1:$($env:SIQ_API_PORT)/health" 300
  Wait-Http 'console' "http://127.0.0.1:$($env:SIQ_WEB_PORT)/login" 300
  Wait-Healthy 'agentproxy' 120
  Write-Host '== setting up the pilot (token, policy, test YARA set)' -ForegroundColor Cyan
  $out = Invoke-Setup 'up'
  $out | Where-Object { "$_" -notmatch '^SIQ_' } | Write-Host
  $token = Get-Value $out 'SIQ_TOKEN'
  $expires = Get-Value $out 'SIQ_TOKEN_EXPIRES'
  if (-not $token) { Fail 'no enrolment token was returned' }
  Save-Token $token
  Write-Host ''
  Write-Host '=== SecurityIQ local pilot is running ===' -ForegroundColor Green
  Write-Host "Console:  http://localhost:$($env:SIQ_WEB_PORT)   (open it on THIS machine)"
  Write-Host 'Sign in:  "Local pilot: Admin"     pilot-admin@securityiq.dev     (everything except approving)'
  Write-Host '          "Local pilot: Approver"  pilot-approver@securityiq.dev  (approves isolate / collect)'
  Write-Host '          Development sign-in: no password; the console and API listen on 127.0.0.1 only.'
  Write-Host 'Then:     Agent Fleet -> Devices -> your device.'
  Write-AgentCommands $token $expires
}

function New-PilotToken {
  Assert-Docker
  Initialize-Env
  $out = Invoke-Setup 'token'
  $token = Get-Value $out 'SIQ_TOKEN'
  if (-not $token) { Fail 'could not create a token (is the stack up?)' }
  Save-Token $token
  Write-AgentCommands $token (Get-Value $out 'SIQ_TOKEN_EXPIRES')
}

function Show-Status {
  Assert-Docker
  Initialize-Env
  Invoke-Compose @('ps') | Write-Host
  Write-Host ''
  $out = Invoke-Compose @('run', '--rm', '-T', 'pilot-setup', 'node', '/local-pilot/setup.mjs', 'status') -Tools
  if ($script:DockerExit -ne 0) { Write-Host "(the API is not answering: run 'local-pilot.ps1 up')" } else { $out | Write-Host }
  $hostIp = ($env:SIQ_PILOT_HOSTS -split ',')[0]
  Write-Host ''
  Write-Host "Console: http://localhost:$($env:SIQ_WEB_PORT)   Agents: https://${hostIp}:$($env:SIQ_PROXY_PORT)"
}

function Stop-Pilot {
  Assert-Docker
  $null = Invoke-Compose @('down') -Tools
  Write-Host "stopped; data and keys kept ('local-pilot.ps1 up' starts again)"
}

function Reset-Pilot {
  Assert-Docker
  $null = Invoke-Compose @('down', '-v', '--remove-orphans') -Tools
  if (Test-Path -LiteralPath $State) {
    $null = Invoke-Docker @('run', '--rm', '-v', "${State}:/state", '--user', '0', '--entrypoint', '/usr/local/bin/agentproxy',
      'securityiq-local-pilot/agentproxy:latest', 'pilot-init', '-state', '/state', '-wipe') -Quiet
    Remove-Item -LiteralPath $State -Recurse -Force -ErrorAction SilentlyContinue
  }
  Write-Host 'reset: database, uploads, keys and CAs deleted. Agents enrolled before must be uninstalled with -PurgeState and enrolled again.'
}

switch ($Action) {
  'up'     { Start-Pilot }
  'down'   { Stop-Pilot }
  'status' { Show-Status }
  'token'  { New-PilotToken }
  'reset'  { Reset-Pilot }
  default  {
    Write-Host 'Usage: powershell -ExecutionPolicy Bypass -File scripts\local-pilot.ps1 up|status|token|down|reset'
    exit 2
  }
}

<#
.SYNOPSIS
  SecurityIQ agent installer for Windows.

.DESCRIPTION
  Installs the binary, enrols the device, and registers a Windows service that
  runs it continuously. Everything the agent does on the device is read-only —
  it never modifies security configuration.

.EXAMPLE
  .\install-agent.ps1 -Server https://securityiq.corp.example -Token <ENROLMENT_TOKEN>

.NOTES
  Run from an elevated PowerShell prompt. For fleet deployment, push via GPO
  Startup Script or Intune rather than running this by hand on 1,000 desktops.
#>
[CmdletBinding()]
param(
  [Parameter(Mandatory = $true)][string]$Server,
  [Parameter(Mandatory = $true)][string]$Token,
  [string]$Binary,
  [switch]$NoService
)

$ErrorActionPreference = 'Stop'

$identity  = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  throw 'Run this from an elevated PowerShell prompt.'
}

$InstallDir = "$env:ProgramFiles\SecurityIQ"
$StateDir   = "$env:ProgramData\SecurityIQ"
$ConfigPath = "$StateDir\config.json"
$ExePath    = "$InstallDir\securityiq-agent.exe"

if (-not $Binary) {
  $Binary = Join-Path $PSScriptRoot '..\dist\agent\securityiq-agent-windows-amd64.exe'
}
if (-not (Test-Path $Binary)) { throw "Binary not found at $Binary" }

Write-Host 'SecurityIQ agent installer'
Write-Host "  server      $Server"
Write-Host "  install to  $ExePath"
Write-Host ''

New-Item -ItemType Directory -Force -Path $InstallDir, $StateDir | Out-Null
Copy-Item $Binary $ExePath -Force

# Lock down the install directory: Administrators and SYSTEM full control,
# authenticated users read-only. A local user must not be able to replace the
# binary the service executes.
$acl = Get-Acl $InstallDir
$acl.SetAccessRuleProtection($true, $false)
foreach ($rule in @(
  @('BUILTIN\Administrators', 'FullControl'),
  @('NT AUTHORITY\SYSTEM',    'FullControl'),
  @('BUILTIN\Users',          'ReadAndExecute')
)) {
  $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule(
    $rule[0], $rule[1], 'ContainerInherit,ObjectInherit', 'None', 'Allow')))
}
Set-Acl $InstallDir $acl

$rulesSrc = Join-Path $PSScriptRoot '..\agent\securityiq-agent\rules\baseline.json'
if (Test-Path $rulesSrc) { Copy-Item $rulesSrc "$StateDir\rules.json" -Force }

@{
  server_url           = $Server
  state_dir            = $StateDir
  rule_bundle_path     = "$StateDir\rules.json"
  max_spool_bytes      = 524288000
  max_batch_events     = 200
  insecure_skip_verify = $false
} | ConvertTo-Json | Set-Content -Path $ConfigPath -Encoding UTF8

# Enrol. The token lives in the environment for this one call and is never
# written to disk.
Write-Host 'enrolling device...'
$env:SECURITYIQ_ENROLMENT_SECRET = $Token
& $ExePath enrol --config $ConfigPath
Remove-Item Env:\SECURITYIQ_ENROLMENT_SECRET

if ($NoService) {
  Write-Host ''
  Write-Host 'done (service not installed). Run manually with:'
  Write-Host "  `"$ExePath`" run --config `"$ConfigPath`""
  exit 0
}

$svc = Get-Service -Name 'SecurityIQAgent' -ErrorAction SilentlyContinue
if ($svc) {
  Stop-Service 'SecurityIQAgent' -Force -ErrorAction SilentlyContinue
  sc.exe delete SecurityIQAgent | Out-Null
  Start-Sleep -Seconds 2
}

New-Service -Name 'SecurityIQAgent' `
  -DisplayName 'SecurityIQ Endpoint Agent' `
  -Description 'Read-only endpoint posture discovery and control validation.' `
  -BinaryPathName "`"$ExePath`" run --config `"$ConfigPath`"" `
  -StartupType Automatic | Out-Null

# Restart on failure rather than silently staying down — a silent agent is a
# finding, and the server alerts on the heartbeat gap either way.
sc.exe failure SecurityIQAgent reset=86400 actions=restart/30000/restart/60000/restart/120000 | Out-Null

Start-Service 'SecurityIQAgent'

Write-Host ''
Write-Host 'installed. Check this device''s score with:'
Write-Host "  `"$ExePath`" status --config `"$ConfigPath`""

<#
.SYNOPSIS
  GPO Computer Startup Script wrapper — installs the native SecurityIQ agent
  AND enrols the Wazuh agent, in one pass.

.DESCRIPTION
  One endpoint, one change window: this bundles both installs rather than
  running two separate GPO pushes against the same machines. Wazuh's MSI does
  install + enrol in a single step (its WAZUH_* properties are read by the
  installer itself, which then talks to WAZUH_REGISTRATION_SERVER:1515
  directly) — unlike the native agent, there is no separate enrol call.

  install-agent.ps1 itself is not idempotent — safe to run twice, but not
  designed to skip work on a re-run. GPO startup scripts execute on EVERY
  boot, so this wrapper adds the marker-file check that makes repeated runs
  a no-op after the first successful install. The Wazuh MSI is naturally
  idempotent (msiexec no-ops a repeat install of the same product), but it is
  still gated behind the same marker to avoid a wasted install attempt and a
  needless service restart on every boot.

.NOTES
  Deploy from:  \\corp.local\SYSVOL\corp.local\scripts\securityiq\
    Also stage here: wazuh-agent.msi (from the Wazuh release the manager runs)
                      wazuh.secret (the Wazuh registration password — see the
                      NTFS ACL note below; a DIFFERENT secret from enrol.secret)
  Wire up in:   gpmc.msc -> [GPO] -> Computer Configuration -> Policies ->
                Windows Settings -> Scripts -> Startup -> PowerShell Scripts
  Script Parameters field:
    -Server https://securityiq.corp.example -WazuhManager wazuh-manager.internal -WazuhGroup pilot
#>
param(
  [Parameter(Mandatory = $true)][string]$Server,
  [Parameter(Mandatory = $true)][string]$WazuhManager,
  [string]$WazuhGroup = 'default'
)

$ErrorActionPreference = 'Stop'
$ScriptRoot   = Split-Path -Parent $MyInvocation.MyCommand.Path
$InstallMarker = "$env:ProgramData\SecurityIQ\.gpo-installed"
$LogFile      = "$env:ProgramData\SecurityIQ\gpo-deploy.log"

New-Item -ItemType Directory -Force -Path (Split-Path $LogFile) | Out-Null
Start-Transcript -Path $LogFile -Append | Out-Null

if (Test-Path $InstallMarker) {
  Write-Host "SecurityIQ agent already installed by this GPO script — skipping."
  Stop-Transcript | Out-Null
  exit 0
}

# ── The shared enrolment secret ──────────────────────────────────────────────
# This is ONE secret per tenant, not per-device — that is the real current
# state of SecurityIQ's enrolment (see IngestService.enrol()), not a
# simplification made for this script. Restrict NTFS permissions on this file
# to "Domain Computers" + "Domain Admins" READ ONLY — remove "Authenticated
# Users", which is SYSVOL's default and would let any domain user read it.
$TokenPath = "$ScriptRoot\enrol.secret"
if (-not (Test-Path $TokenPath)) {
  throw "Enrolment secret not found at $TokenPath — see the NTFS ACL note above before staging it here."
}
$Token = (Get-Content -Raw $TokenPath).Trim()

$Binary    = "$ScriptRoot\securityiq-agent-windows-amd64.exe"
$Installer = "$ScriptRoot\install-agent.ps1"

& $Installer -Server $Server -Token $Token -Binary $Binary

# ── Wazuh agent — a separate secret from the SecurityIQ enrolment token above.
# Same NTFS ACL requirement: "Domain Computers" + "Domain Admins" READ ONLY.
$WazuhTokenPath = "$ScriptRoot\wazuh.secret"
if (-not (Test-Path $WazuhTokenPath)) {
  throw "Wazuh registration password not found at $WazuhTokenPath."
}
$WazuhPassword = (Get-Content -Raw $WazuhTokenPath).Trim()
$WazuhMsi = "$ScriptRoot\wazuh-agent.msi"
if (-not (Test-Path $WazuhMsi)) {
  throw "wazuh-agent.msi not found at $WazuhMsi — stage the release the manager runs."
}

Write-Host "Installing and enrolling the Wazuh agent..."
$msiArgs = @(
  '/i', "`"$WazuhMsi`"", '/q',
  "WAZUH_MANAGER=`"$WazuhManager`"",
  "WAZUH_REGISTRATION_SERVER=`"$WazuhManager`"",
  "WAZUH_AGENT_GROUP=`"$WazuhGroup`"",
  "WAZUH_REGISTRATION_PASSWORD=`"$WazuhPassword`""
)
$proc = Start-Process msiexec.exe -ArgumentList $msiArgs -Wait -PassThru
if ($proc.ExitCode -ne 0) {
  throw "wazuh-agent.msi exited $($proc.ExitCode) — the SecurityIQ agent above installed regardless; investigate Wazuh separately."
}
Start-Service -Name WazuhSvc

New-Item -ItemType File -Path $InstallMarker -Force | Out-Null
Write-Host "SecurityIQ agent + Wazuh agent installed; marker written to $InstallMarker"
Stop-Transcript | Out-Null

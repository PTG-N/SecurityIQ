<#
.SYNOPSIS
  GPO Computer Startup Script: installs and enrols the SecurityIQ agent
  (MSI when staged, raw binary otherwise). Optionally still installs the
  Wazuh agent during the migration (-IncludeWazuh).

.DESCRIPTION
  GPO startup scripts run as SYSTEM on every boot. This wrapper is a no-op
  once the agent is enrolled and its service is running, so repeated boots
  cost one service query.

  Enrolment tokens are SINGLE USE (agent-control burns them on success), so
  one shared file cannot enrol a fleet. Stage one token per computer:

    \\corp.local\SYSVOL\corp.local\scripts\securityiq\tokens\<COMPUTERNAME>.token

  issued from the console (POST /api/v1/agent-control/admin/enrolment-tokens).
  Give each file an NTFS ACL of "<COMPUTERNAME>$" + "Domain Admins" read only,
  never "Authenticated Users" (SYSVOL's default). enrol.secret is still read
  as a fallback for one-off installs. Multi-use fleet tokens are proposed in
  docs/agent/proposals/release-fleet-enrolment-tokens.md.

  The token is handed to the installer as a FILE PATH (MSI) or in-process
  (install-agent.ps1); it never appears on a command line.

.NOTES
  Stage in \\corp.local\SYSVOL\corp.local\scripts\securityiq\ :
    securityiq-agent-<ver>-x64.msi   (preferred; from the agent-release workflow)
      or securityiq-agent-windows-amd64.exe + install-agent.ps1 + apply-update.ps1 + baseline.json
    ca.pem                           the control plane's CA certificate: REQUIRED (SR-05)
    tokens\<COMPUTERNAME>.token      (see above)
    wazuh-agent.msi + wazuh.secret   (only with -IncludeWazuh)
  Script Parameters field:
    -Server https://securityiq.corp.example
    -Server https://securityiq.corp.example -IncludeWazuh -WazuhManager wazuh-manager.internal -WazuhGroup pilot
#>
param(
  [Parameter(Mandatory = $true)][string]$Server,
  [switch]$IncludeWazuh,
  [string]$WazuhManager,
  [string]$WazuhGroup = 'default'
)

$ErrorActionPreference = 'Stop'

# Deployment logs go to %SystemRoot%\Logs\SecurityIQ, never into
# C:\ProgramData\SecurityIQ: the MSI may have to move an untrusted state
# folder aside (SR-06), which an open log file inside it would block, and a
# folder a user pre-created there must not receive SYSTEM's writes. The log
# folder is created SYSTEM/Administrators-only and refused if anyone else
# owns it.
function New-DeployLogDir {
  $dir = Join-Path $env:SystemRoot 'Logs\SecurityIQ'
  $sec = New-Object Security.AccessControl.DirectorySecurity
  $sec.SetAccessRuleProtection($true, $false)
  $sec.SetOwner((New-Object Security.Principal.SecurityIdentifier('S-1-5-32-544')))
  foreach ($sid in 'S-1-5-18', 'S-1-5-32-544') {
    $sec.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule(
      (New-Object Security.Principal.SecurityIdentifier($sid)), 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')))
  }
  if (-not (Test-Path -LiteralPath $dir)) { [void][IO.Directory]::CreateDirectory($dir, $sec) }
  $item  = Get-Item -LiteralPath $dir -Force
  $owner = (Get-Acl -LiteralPath $dir).GetOwner([Security.Principal.SecurityIdentifier]).Value
  if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or (@('S-1-5-18', 'S-1-5-32-544') -notcontains $owner)) {
    throw "$dir is not owned by SYSTEM or Administrators ($owner); refusing to log there."
  }
  Set-Acl -LiteralPath $dir -AclObject $sec
  return $dir
}

$ScriptRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$StateDir   = Join-Path $env:ProgramData 'SecurityIQ'
$Creds      = Join-Path $StateDir 'controlplane.json'
$LogDir     = New-DeployLogDir
$LogFile    = Join-Path $LogDir 'gpo-deploy.log'

Start-Transcript -Path $LogFile -Append | Out-Null
try {
  $svc = Get-Service -Name 'SecurityIQAgent' -ErrorAction SilentlyContinue
  $agentDone = ($svc -and $svc.Status -eq 'Running' -and (Test-Path -LiteralPath $Creds))
  $wazuhDone = $true
  if ($IncludeWazuh) {
    $w = Get-Service -Name 'WazuhSvc' -ErrorAction SilentlyContinue
    $wazuhDone = ($w -and $w.Status -eq 'Running')
  }
  if ($agentDone -and $wazuhDone) {
    Write-Host 'SecurityIQ agent already installed, enrolled and running; nothing to do.'
    exit 0
  }

  if (-not $agentDone) {
    $tokenFile = Join-Path $ScriptRoot "tokens\$($env:COMPUTERNAME).token"
    if (-not (Test-Path -LiteralPath $tokenFile)) { $tokenFile = Join-Path $ScriptRoot 'enrol.secret' }
    if (-not (Test-Path -LiteralPath $Creds) -and -not (Test-Path -LiteralPath $tokenFile)) {
      throw "No enrolment token for $($env:COMPUTERNAME): stage tokens\$($env:COMPUTERNAME).token (see the ACL note above)."
    }

    # The control plane's CA is required (SR-05): stage it next to the MSI.
    $caFile = Join-Path $ScriptRoot 'ca.pem'
    if (-not (Test-Path -LiteralPath $caFile)) { throw "Stage the control plane's CA as ca.pem next to this script and the MSI (SR-05); the agent refuses to start without it." }
    $msi = Get-ChildItem -LiteralPath $ScriptRoot -Filter 'securityiq-agent-*-x64.msi' -ErrorAction SilentlyContinue |
           Sort-Object Name | Select-Object -Last 1
    if ($msi) {
      Write-Host "Installing $($msi.Name)..."
      $msiLog = Join-Path $LogDir 'msi-install.log'
      $msiArgs = "/i `"$($msi.FullName)`" /qn /norestart /l*v `"$msiLog`" SERVER_URL=`"$Server`" ENROLMENT_TOKEN_FILE=`"$tokenFile`" CA_FILE=`"$caFile`""
      $proc = Start-Process -FilePath msiexec.exe -ArgumentList $msiArgs -Wait -PassThru
      if ($proc.ExitCode -ne 0 -and $proc.ExitCode -ne 3010) {
        throw "SecurityIQ MSI exited $($proc.ExitCode); see $msiLog"
      }
    } else {
      Write-Host 'No MSI staged; installing from the raw binary with install-agent.ps1...'
      & (Join-Path $ScriptRoot 'install-agent.ps1') -Server $Server -TokenFile $tokenFile -CaFile $caFile `
        -Binary (Join-Path $ScriptRoot 'securityiq-agent-windows-amd64.exe')
    }
  }

  if ($IncludeWazuh -and -not $wazuhDone) {
    # Migration only: remove once the SecurityIQ agent has replaced Wazuh on
    # this OU. Same ACL rule for wazuh.secret as for the token files.
    if (-not $WazuhManager) { throw '-IncludeWazuh needs -WazuhManager.' }
    $WazuhTokenPath = Join-Path $ScriptRoot 'wazuh.secret'
    $WazuhMsi = Join-Path $ScriptRoot 'wazuh-agent.msi'
    if (-not (Test-Path -LiteralPath $WazuhTokenPath)) { throw "Wazuh registration password not found at $WazuhTokenPath." }
    if (-not (Test-Path -LiteralPath $WazuhMsi)) { throw "wazuh-agent.msi not found at $WazuhMsi." }
    $WazuhPassword = (Get-Content -Raw -LiteralPath $WazuhTokenPath).Trim()
    $msiArgs = @(
      '/i', "`"$WazuhMsi`"", '/q',
      "WAZUH_MANAGER=`"$WazuhManager`"",
      "WAZUH_REGISTRATION_SERVER=`"$WazuhManager`"",
      "WAZUH_AGENT_GROUP=`"$WazuhGroup`"",
      "WAZUH_REGISTRATION_PASSWORD=`"$WazuhPassword`""
    )
    $proc = Start-Process msiexec.exe -ArgumentList $msiArgs -Wait -PassThru
    if ($proc.ExitCode -ne 0) { throw "wazuh-agent.msi exited $($proc.ExitCode)." }
    Start-Service -Name WazuhSvc
  }
  Write-Host 'Done.'
} finally {
  Stop-Transcript | Out-Null
}

# Intune Win32 app: install logic. install.cmd just calls this file (a -File
# call avoids cmd.exe caret escaping fighting PowerShell quoting).
#
# Installs the SecurityIQ agent MSI from the .intunewin content, enrolling with
# enrol.token from the same content folder (Intune extracts it to a
# SYSTEM-only, auto-cleaned folder). The token reaches msiexec as a FILE PATH,
# never as a value on a command line.
#
# Enrolment tokens are SINGLE USE today, and one Win32 app delivers the same
# content to every device, so this enrols exactly one device per token. Until
# multi-use fleet tokens exist (docs/agent/proposals/release-fleet-enrolment-tokens.md),
# use it for a pilot of one, or rebuild the package per device.
#
# The Wazuh agent is installed too only when wazuh-agent.msi and wazuh.secret
# are in the package (migration period); detect.ps1 then checks both services.

$ErrorActionPreference = 'Stop'
$Here   = $PSScriptRoot
$Server = 'https://securityiq.corp.example'

$msi = Get-ChildItem -LiteralPath $Here -Filter 'securityiq-agent-*.msi' | Sort-Object Name | Select-Object -Last 1
if (-not $msi) { throw 'securityiq-agent-*.msi is missing from the package.' }
$tokenFile = Join-Path $Here 'enrol.token'
$log = Join-Path $env:ProgramData 'SecurityIQ\msi-install.log'
New-Item -ItemType Directory -Force -Path (Split-Path $log) | Out-Null

$msiArgs = "/i `"$($msi.FullName)`" /qn /norestart /l*v `"$log`" SERVER_URL=`"$Server`""
if (Test-Path -LiteralPath $tokenFile) { $msiArgs += " ENROLMENT_TOKEN_FILE=`"$tokenFile`"" }
$proc = Start-Process -FilePath msiexec.exe -ArgumentList $msiArgs -Wait -PassThru
if ($proc.ExitCode -ne 0 -and $proc.ExitCode -ne 3010) {
  throw "SecurityIQ MSI exited $($proc.ExitCode); see $log"
}

$wazuhMsi = Join-Path $Here 'wazuh-agent.msi'
$wazuhSecret = Join-Path $Here 'wazuh.secret'
if ((Test-Path -LiteralPath $wazuhMsi) -and (Test-Path -LiteralPath $wazuhSecret)) {
  $WazuhPassword = (Get-Content -Raw -LiteralPath $wazuhSecret).Trim()
  $wArgs = @(
    '/i', "`"$wazuhMsi`"", '/q',
    'WAZUH_MANAGER=wazuh-manager.internal',
    'WAZUH_REGISTRATION_SERVER=wazuh-manager.internal',
    'WAZUH_AGENT_GROUP=pilot',
    "WAZUH_REGISTRATION_PASSWORD=$WazuhPassword"
  )
  $p = Start-Process msiexec.exe -ArgumentList $wArgs -Wait -PassThru
  if ($p.ExitCode -ne 0) { throw "wazuh-agent.msi exited $($p.ExitCode); the SecurityIQ agent above installed regardless." }
  Start-Service -Name WazuhSvc
}
exit $proc.ExitCode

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

$Here   = $PSScriptRoot
$Server = 'https://securityiq.corp.example'

$msi = Get-ChildItem -LiteralPath $Here -Filter 'securityiq-agent-*.msi' | Sort-Object Name | Select-Object -Last 1
if (-not $msi) { throw 'securityiq-agent-*.msi is missing from the package.' }
$tokenFile = Join-Path $Here 'enrol.token'
$log = Join-Path (New-DeployLogDir) 'msi-install.log'

$msiArgs = "/i `"$($msi.FullName)`" /qn /norestart /l*v `"$log`" SERVER_URL=`"$Server`""
if (Test-Path -LiteralPath $tokenFile) { $msiArgs += " ENROLMENT_TOKEN_FILE=`"$tokenFile`"" }
# The control plane's CA (ca.pem in the package) is required (SR-05): the
# agent refuses to start without it, and so does the MSI.
$caFile = Join-Path $Here 'ca.pem'
if (-not (Test-Path -LiteralPath $caFile)) { throw 'ca.pem (the control plane''s CA) is missing from the package; rebuild it with package.ps1.' }
$msiArgs += " CA_FILE=`"$caFile`""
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

# Intune Win32 app — actual install logic. install.cmd just calls this file;
# keeping the logic here (rather than inline in the .cmd via -Command) avoids
# cmd.exe's caret-escaping and PowerShell's own quoting fighting each other,
# which is fragile in ways that are easy to write and hard to catch without
# running it on a real Windows host.
#
# Installs native SecurityIQ agent AND Wazuh agent — one Win32 app, one
# assignment, instead of two separate rollouts against the same machines.

$ErrorActionPreference = 'Stop'
$Here = $PSScriptRoot

$Token = (Get-Content -Raw (Join-Path $Here 'enrol.secret')).Trim()
& (Join-Path $Here 'install-agent.ps1') `
  -Server 'https://securityiq.corp.example' `
  -Token $Token `
  -Binary (Join-Path $Here 'securityiq-agent-windows-amd64.exe')

$WazuhPassword = (Get-Content -Raw (Join-Path $Here 'wazuh.secret')).Trim()
$msiArgs = @(
  '/i', (Join-Path $Here 'wazuh-agent.msi'), '/q',
  'WAZUH_MANAGER=wazuh-manager.internal',
  'WAZUH_REGISTRATION_SERVER=wazuh-manager.internal',
  'WAZUH_AGENT_GROUP=pilot',
  "WAZUH_REGISTRATION_PASSWORD=$WazuhPassword"
)
$proc = Start-Process msiexec.exe -ArgumentList $msiArgs -Wait -PassThru
if ($proc.ExitCode -ne 0) {
  throw "wazuh-agent.msi exited $($proc.ExitCode) — the SecurityIQ agent above installed regardless."
}
Start-Service -Name WazuhSvc

# Run once, on a Windows machine with the Win32 Content Prep Tool, to build the
# .intunewin package Intune uploads.
#   https://github.com/microsoft/Microsoft-Win32-Content-Prep-Tool
#
# Inputs (from scripts/deploy/intune/):
#   ..\..\..\dist\packages\securityiq-agent-<ver>-x64.msi   from the agent-release workflow artefacts
#   ca.pem          the control plane's CA certificate: REQUIRED (SR-05)
#   enrol.token     placed by hand, out of source control (single-use: see install.ps1)
#   wazuh-agent.msi + wazuh.secret   optional, migration period only

$ErrorActionPreference = 'Stop'
$Source = '.\intune-src'
$Output = '.\intune-out'
New-Item -ItemType Directory -Force -Path $Source, $Output | Out-Null

$msi = Get-ChildItem -Path '..\..\..\dist\packages' -Filter 'securityiq-agent-*-x64.msi' | Sort-Object Name | Select-Object -Last 1
if (-not $msi) { throw 'No securityiq-agent-*-x64.msi in dist\packages; download the agent-release artefacts first.' }
Copy-Item -LiteralPath $msi.FullName -Destination $Source
Copy-Item .\install.cmd, .\install.ps1, .\uninstall.ps1 -Destination $Source
if (-not (Test-Path -LiteralPath '.\ca.pem')) { throw 'ca.pem (the control plane''s CA) is required: the agent refuses to start without it (SR-05).' }
Copy-Item -LiteralPath '.\ca.pem' -Destination $Source
foreach ($optional in @('enrol.token', 'wazuh-agent.msi', 'wazuh.secret')) {
  if (Test-Path -LiteralPath $optional) { Copy-Item -LiteralPath $optional -Destination $Source }
}
if (-not (Test-Path -LiteralPath (Join-Path $Source 'enrol.token'))) {
  Write-Warning 'No enrol.token: devices will install the agent but stay unenrolled (service stopped).'
}

.\IntuneWinAppUtil.exe -c $Source -s install.cmd -o $Output

Write-Host "Upload $Output\install.intunewin in:"
Write-Host '  Intune admin center > Apps > Windows > Add > Windows app (Win32)'
Write-Host '  Install command:   install.cmd'
Write-Host '  Uninstall command: powershell.exe -NoProfile -ExecutionPolicy Bypass -File uninstall.ps1'
Write-Host '  Install behavior:  System'
Write-Host '  Detection rule:    custom detection script -> detect.ps1'
Write-Host '  Assignment:        the pilot device group FIRST'

# Run once, from a machine with the Win32 Content Prep Tool, to build the
# .intunewin package Intune actually uploads.
#
# https://github.com/microsoft/Microsoft-Win32-Content-Prep-Tool

$Source = ".\intune-src"   # everything below, plus enrol.secret + wazuh.secret + wazuh-agent.msi
$Output = ".\intune-out"
New-Item -ItemType Directory -Force -Path $Source, $Output | Out-Null

# From scripts/deploy/intune/: ..\.. -> scripts/, ..\..\.. -> repo root.
Copy-Item ..\..\install-agent.ps1 $Source
Copy-Item ..\..\..\dist\agent\securityiq-agent-windows-amd64.exe $Source
Copy-Item .\install.cmd $Source
Copy-Item .\install.ps1 $Source
# enrol.secret is placed manually, out of source control. It is the SAME
# shared per-tenant secret every install path uses today (IngestService.enrol()
# checks one AGENT_ENROLMENT_SECRET, not a per-device token) — see
# docs/AGENT-DEPLOYMENT.md and the caveat in install.ps1 before scaling
# this past a pilot group.
#
# wazuh.secret (the Wazuh registration password) is a SEPARATE secret from
# enrol.secret — also placed manually, out of source control.
#
# wazuh-agent.msi is downloaded from the Wazuh release the manager runs —
# https://documentation.wazuh.com/current/installation-guide/wazuh-agent/wazuh-agent-package-windows.html

.\IntuneWinAppUtil.exe -c $Source -s install.cmd -o $Output

Write-Host "Upload $Output\install.intunewin in:"
Write-Host "  Intune admin center > Apps > Windows > Add > Windows app (Win32)"
Write-Host "  Install command:   install.cmd"
Write-Host "  Uninstall command: (see repo scripts/ — no uninstaller exists yet, see note)"
Write-Host "  Detection rule:    Use a custom detection script -> detect.ps1"
Write-Host "  Assignment:        the pilot Azure AD device group FIRST"

# Intune Win32 app: custom detection script. Exit 0 with output = installed.
#
# "Installed" means the SecurityIQ agent service is running AND the device is
# enrolled (an installed-but-unenrolled agent stays stopped by design). When
# the Wazuh agent is installed too (migration period), WazuhSvc must be
# running as well, or Intune would report success while Wazuh silently failed.
# (Detection runs from Intune's own temp folder, not the package content.)

$agent = Get-Service -Name 'SecurityIQAgent' -ErrorAction SilentlyContinue
$enrolled = Test-Path -LiteralPath (Join-Path $env:ProgramData 'SecurityIQ\controlplane.json')
$ok = ($agent -and $agent.Status -eq 'Running' -and $enrolled)

$wazuh = Get-Service -Name 'WazuhSvc' -ErrorAction SilentlyContinue
if ($wazuh -and $wazuh.Status -ne 'Running') { $ok = $false }
if ($ok) {
  Write-Output 'SecurityIQ agent running and enrolled'
  exit 0
}
exit 1

# Intune Win32 app — custom detection script.
# Win32 apps need a detection RULE, not just an install exit code — Intune
# runs this separately, on a schedule, to decide if the app is "installed".
# Exit 0 + any stdout = detected. Non-zero = not detected, Intune retries.
#
# install.ps1 installs two services — both must be running for this app to
# count as "installed", or Intune will report success while Wazuh silently
# failed (or vice versa).

$agent = Get-Service -Name 'SecurityIQAgent' -ErrorAction SilentlyContinue
$wazuh = Get-Service -Name 'WazuhSvc' -ErrorAction SilentlyContinue

if ($agent -and $agent.Status -eq 'Running' -and $wazuh -and $wazuh.Status -eq 'Running') {
  Write-Output 'SecurityIQ agent and Wazuh agent both running'
  exit 0
}
exit 1

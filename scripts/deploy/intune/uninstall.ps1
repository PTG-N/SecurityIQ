# Intune Win32 app: uninstall command
#   powershell.exe -NoProfile -ExecutionPolicy Bypass -File uninstall.ps1
# Removes the SecurityIQ agent MSI by its display name (the ProductCode
# changes with every build). Device state in C:\ProgramData\SecurityIQ is
# kept, so a reinstall keeps the same device identity; delete it by hand to
# retire the device.
#
# Lane agentctl: an enrolled agent refuses removal without an uninstall
# token for this device (console, two people) or its offline code. Put the
# token in uninstall.token next to this script (it is passed as
# UNINSTALL_TOKEN_FILE), or remove with a policy that turns uninstall
# protection off (agentctl.uninstall_protection.enabled: false).
$ErrorActionPreference = 'Stop'
$tokenArg = ''
$tokenFile = Join-Path $PSScriptRoot 'uninstall.token'
if (Test-Path -LiteralPath $tokenFile) { $tokenArg = " UNINSTALL_TOKEN_FILE=`"$tokenFile`"" }
$keys = @(
  'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
  'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
)
$products = Get-ItemProperty -Path $keys -ErrorAction SilentlyContinue |
  Where-Object { $_.PSObject.Properties['DisplayName'] -and $_.DisplayName -eq 'SecurityIQ Endpoint Agent' }
$code = 0
foreach ($p in $products) {
  $id = $p.PSChildName
  if ($id -notmatch '^\{[0-9A-Fa-f-]{36}\}$') { continue }
  $proc = Start-Process -FilePath msiexec.exe -ArgumentList "/x $id /qn /norestart$tokenArg" -Wait -PassThru
  if ($proc.ExitCode -ne 0 -and $proc.ExitCode -ne 3010) { $code = $proc.ExitCode }
}
exit $code

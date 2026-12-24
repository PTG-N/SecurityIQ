<#
.SYNOPSIS
  Break-glass: remove the SecurityIQ App Control policies from this Windows
  device when the console cannot (device offline, agent broken or removed).

.DESCRIPTION
  Normal removal is central, from the SecurityIQ console (App Control,
  rollout "remove", which sends REMOVE_APP_CONTROL_POLICY). Use this script
  only when that is impossible, for example when the device cannot reach
  the console and a program the user needs is blocked
  (docs/agent/APP-CONTROL.md section 8.3).

  Run it from an elevated Windows PowerShell 5.1 window (Run as
  administrator) at the device. It:

    1. refuses to start without -Reason (ticket number and why);
    2. touches exactly two App Control policies, by their fixed IDs:
         base         {B7E4C2A1-5D3F-4E8B-9A61-3C5D2E7F0A11}
         supplemental {B7E4C2A1-5D3F-4E8B-9A61-3C5D2E7F0A12}
       never another policy, never a wildcard;
    3. removes them with CiTool.exe --remove-policy where CiTool exists
       (Windows 11 22H2+, Server 2025), otherwise deletes
       C:\Windows\System32\CodeIntegrity\CiPolicies\Active\{ID}.cip for
       those two IDs only (and the same names on the EFI partition's
       Microsoft\Boot\CiPolicies\Active if present);
    4. leaves a record in C:\ProgramData\SecurityIQ\appcontrol-breakglass.json;
       the agent notices at its next check (5 minutes, or its next start)
       that its policy is gone, reports app_control_status "lost", drops
       its record and does not re-apply without a new command;
    5. logs to C:\Windows\Logs\SecurityIQ\appcontrol-breakglass-<UTC>.log
       and the Application event log (source "SecurityIQ Break-Glass":
       9111 removed, 9112 nothing to remove, 9113 failed);
    6. tells you whether Windows needs a restart to unload the policies
       (every build before Windows 11 24H2 / Server 2025, and every build
       without CiTool).

  If Windows itself does not start, use the Advanced Boot Options menu
  (allowed by the SecurityIQ base policy) to reach the recovery command
  prompt and delete the same two files from
  \Windows\System32\CodeIntegrity\CiPolicies\Active\.

.PARAMETER Reason
  Ticket number and why the console could not be used. Required.

.PARAMETER WhatIf
  Show what would be removed without changing anything.
#>
[CmdletBinding()]
param(
  [Parameter(Mandatory = $true)][ValidateLength(3, 500)][string]$Reason,
  [switch]$WhatIf
)
$ErrorActionPreference = 'Stop'
$ids = @('{B7E4C2A1-5D3F-4E8B-9A61-3C5D2E7F0A12}', '{B7E4C2A1-5D3F-4E8B-9A61-3C5D2E7F0A11}')  # supplemental first
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  Write-Error 'Run this from an elevated PowerShell window (Run as administrator).'
  exit 2
}
$logDir = Join-Path $env:SystemRoot 'Logs\SecurityIQ'
New-Item -ItemType Directory -Force -Path $logDir | Out-Null
$stamp = (Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssZ')
$log = Join-Path $logDir "appcontrol-breakglass-$stamp.log"
function Log([string]$m) { $line = "$((Get-Date).ToUniversalTime().ToString('o')) $m"; Add-Content -Path $log -Value $line; Write-Host $line }
function Event([int]$id, [string]$m) {
  try {
    if (-not [Diagnostics.EventLog]::SourceExists('SecurityIQ Break-Glass')) { New-EventLog -LogName Application -Source 'SecurityIQ Break-Glass' }
    Write-EventLog -LogName Application -Source 'SecurityIQ Break-Glass' -EventId $id -EntryType Warning -Message $m
  } catch { Log "event log: $($_.Exception.Message)" }
}

Log "App Control break-glass by $env:USERDOMAIN\$env:USERNAME on $env:COMPUTERNAME; reason: $Reason"
$build = [int](Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').CurrentBuildNumber
$citool = Join-Path $env:SystemRoot 'System32\CiTool.exe'
$hasCiTool = Test-Path -LiteralPath $citool
Log "Windows build $build; CiTool present: $hasCiTool"
$active = Join-Path $env:SystemRoot 'System32\CodeIntegrity\CiPolicies\Active'
$removed = @()
$failed = @()
$restart = (-not $hasCiTool) -or ($build -lt 26100)

$listed = @()
if ($hasCiTool) {
  try {
    $json = (& $citool -lp -json) -join "`n"
    $start = $json.IndexOf('{')
    if ($start -ge 0) { $listed = @((ConvertFrom-Json $json.Substring($start)).Policies | ForEach-Object { ('{' + ([string]$_.PolicyID).Trim('{}').ToUpper() + '}') }) }
  } catch { Log "CiTool -lp failed: $($_.Exception.Message)" }
}

foreach ($id in $ids) {
  $file = Join-Path $active "$id.cip"
  $present = (Test-Path -LiteralPath $file) -or ($listed -contains $id)
  if (-not $present) { Log "$id not present"; continue }
  if ($WhatIf) { Log "WhatIf: would remove $id"; continue }
  try {
    if ($hasCiTool -and ($listed -contains $id)) {
      $out = (& $citool --remove-policy $id -json) -join ' '
      Log "CiTool --remove-policy $id : exit $LASTEXITCODE $out"
      if ($LASTEXITCODE -ne 0) { throw "CiTool exit $LASTEXITCODE" }
    }
    if (Test-Path -LiteralPath $file) { Remove-Item -LiteralPath $file -Force; Log "deleted $file" }
    $removed += $id
  } catch {
    Log "failed to remove ${id}: $($_.Exception.Message)"
    $failed += $id
  }
}
# The EFI copy (signed policies or older deployment tools), same two names only.
try {
  $efi = (Get-Partition -ErrorAction SilentlyContinue | Where-Object { $_.GptType -eq '{c12a7328-f81f-11d2-ba4b-00a0c93ec93b}' } | Select-Object -First 1)
  if ($efi -and -not $WhatIf) {
    $letter = 'S'
    Log 'EFI partition found; checking Microsoft\Boot\CiPolicies\Active'
    & mountvol "${letter}:" /S 2>$null
    foreach ($id in $ids) {
      $f = "${letter}:\EFI\Microsoft\Boot\CiPolicies\Active\$id.cip"
      if (Test-Path -LiteralPath $f) { Remove-Item -LiteralPath $f -Force; Log "deleted $f"; if ($removed -notcontains $id) { $removed += $id } }
    }
    & mountvol "${letter}:" /D 2>$null
  }
} catch { Log "EFI check skipped: $($_.Exception.Message)" }

if (-not $WhatIf) {
  $markerDir = Join-Path $env:ProgramData 'SecurityIQ'
  if (Test-Path -LiteralPath $markerDir) {
    $marker = @{ removed = $removed; reason = $Reason; by = "$env:USERDOMAIN\$env:USERNAME"; at = (Get-Date).ToUniversalTime().ToString('o') } | ConvertTo-Json -Compress
    Set-Content -LiteralPath (Join-Path $markerDir 'appcontrol-breakglass.json') -Value $marker -Encoding UTF8
  }
}
if ($failed.Count -gt 0) {
  Event 9113 "SecurityIQ App Control break-glass failed for $($failed -join ', '). Reason: $Reason. Log: $log"
  Log 'FAILED; see above. Nothing else was changed.'
  exit 1
}
if ($removed.Count -eq 0) {
  Event 9112 "SecurityIQ App Control break-glass: no SecurityIQ policy present. Reason: $Reason. Log: $log"
  Log 'No SecurityIQ App Control policy was present.'
  exit 0
}
Event 9111 "SecurityIQ App Control break-glass removed $($removed -join ', '). Reason: $Reason. Log: $log"
if ($restart) { Log 'Removed. Restart Windows to unload the policies (this build unloads App Control policies only at restart).' }
else { Log 'Removed; no restart needed.' }
exit 0

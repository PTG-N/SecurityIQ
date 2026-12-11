<#
.SYNOPSIS
  Break-glass: remove SecurityIQ network isolation from this Windows device
  when the console cannot release it (agent removed, broken or unreachable).

.DESCRIPTION
  Normal release is centrally, from the SecurityIQ console
  (RELEASE_ISOLATION). Use this script only when that is impossible, for
  example after the agent was uninstalled from an isolated device: the
  isolation is deliberately left in place by the uninstaller
  (docs/agent/DEPLOY-INTERNAL.md, section 14).

  Run it from an elevated Windows PowerShell 5.1 window (Run as
  administrator), at the device's console or through an out-of-band tool
  that does not need the network the isolation blocks. It:

    1. refuses to start without -Reason (ticket number and why);
    2. dumps every WFP filter with `netsh wfp show filters` and keeps the
       ones whose provider is the SecurityIQ provider
       {5E1A3C2B-7D4F-4B8E-9A61-0C2D3E4F5A6B} (internal/modules/respond/
       wfp_plan.go). Nothing else is ever touched;
    3. deletes exactly those filters by key in one WFP transaction, then the
       SecurityIQ sublayer {5E1A3C2B-7D4F-4B8E-9A61-0C2D3E4F5A6C} and the
       provider (fwpuclnt.dll FwpmFilterDeleteByKey0 and friends: netsh and
       the NetSecurity cmdlets cannot delete WFP objects of another
       provider);
    4. removes the Windows Firewall rules named "SecurityIQ-Isolation" (the
       agent's netsh fallback) with Remove-NetFirewallRule, and restores
       each profile's state and default policy from the agent's
       isolation.json when it exists;
    5. moves the agent's isolation records (isolation-intent.json,
       isolation-wfp.json, isolation.json) aside, so an agent that is
       reinstalled or restarted does not isolate the device again;
    6. logs what it found and removed to
       C:\Windows\Logs\SecurityIQ\breakglass-<UTC time>.log and writes an
       event to the Windows Application log (source "SecurityIQ Break-Glass":
       9101 released, 9102 nothing to release, 9103 failed).

  The console still shows the device as isolated afterwards. If the agent
  is (re)installed, send RELEASE_ISOLATION from the console to reconcile;
  otherwise record the ticket on the device in the console.

  PowerShell 5.1 compatible. No network access, no downloads.

.PARAMETER Reason
  Required. Ticket number and reason, e.g. "INC0012345 agent removed while
  isolated; SOC approved release". Written to the log and the event.

.PARAMETER ListOnly
  Show what would be removed and change nothing (still logged).

.PARAMETER StopAgent
  The SecurityIQAgent service is running: stop it first, release, then start
  it again (the isolation records are moved aside, so it does not re-isolate).
  Without this switch the script refuses while the agent runs: use the
  console instead.

.PARAMETER RestoreDefaultPolicy
  Only for the netsh fallback when isolation.json is gone (state purged):
  set every firewall profile to Windows' default policy
  (blockinbound,allowoutbound). Without it the script removes the rules and
  tells you the profiles may still block outbound traffic.

.EXAMPLE
  powershell -NoProfile -ExecutionPolicy Bypass -File .\release-isolation-breakglass.ps1 -Reason "INC0012345 agent uninstalled while isolated, approved by SOC lead"

.EXAMPLE
  .\release-isolation-breakglass.ps1 -Reason "INC0012345 check" -ListOnly

.NOTES
  Exit codes: 0 released or nothing to release, 1 failed, 2 usage
  (no -Reason, not elevated), 3 the agent is running (see -StopAgent).
#>
[CmdletBinding()]
param(
  [string]$Reason,
  [switch]$ListOnly,
  [switch]$StopAgent,
  [switch]$RestoreDefaultPolicy
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0

# Fixed identities: never change them (internal/modules/respond/wfp_plan.go).
$ProviderKey = [Guid]'5E1A3C2B-7D4F-4B8E-9A61-0C2D3E4F5A6B'
$SubLayerKey = [Guid]'5E1A3C2B-7D4F-4B8E-9A61-0C2D3E4F5A6C'
$NetshRuleName = 'SecurityIQ-Isolation'        # firewall_netsh.go isolationRuleName
$ServiceName = 'SecurityIQAgent'
$StateDir = Join-Path $env:ProgramData 'SecurityIQ'
$RetainedDir = Join-Path $env:SystemRoot 'Logs\SecurityIQ\retained-isolation'   # install-agent.ps1 -Uninstall -PurgeState
$IsolationFiles = @('isolation-intent.json', 'isolation-wfp.json', 'isolation.json')
$EventSource = 'SecurityIQ Break-Glass'
$LogDir = Join-Path $env:SystemRoot 'Logs\SecurityIQ'
$Stamp = (Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssZ')
$LogFile = Join-Path $LogDir "breakglass-$Stamp.log"
$NetshExe = Join-Path $env:SystemRoot 'System32\netsh.exe'

$script:Lines = New-Object System.Collections.ArrayList

function Write-Log([string]$Message) {
  $line = '{0:u} {1}' -f (Get-Date).ToUniversalTime(), $Message
  [void]$script:Lines.Add($line)
  Write-Host $Message
  try { Add-Content -LiteralPath $LogFile -Value $line -Encoding UTF8 } catch { }
}

function Write-AppEvent([int]$Id, [string]$Type, [string]$Message) {
  try {
    if (-not [Diagnostics.EventLog]::SourceExists($EventSource)) {
      New-EventLog -LogName Application -Source $EventSource
    }
    Write-EventLog -LogName Application -Source $EventSource -EventId $Id -EntryType $Type -Message $Message
    Write-Host "Application log: event $Id ($Type) from source '$EventSource'."
  } catch {
    Write-Warning "Could not write to the Application log: $($_.Exception.Message)"
  }
}

# ── 1. Preconditions ─────────────────────────────────────────────────────────
if ([string]::IsNullOrWhiteSpace($Reason) -or $Reason.Trim().Length -lt 8) {
  Write-Host 'Refused: -Reason is required (at least 8 characters): the ticket number and why the' -ForegroundColor Red
  Write-Host 'console cannot release this device, e.g. -Reason "INC0012345 agent removed while isolated".' -ForegroundColor Red
  exit 2
}
$Reason = ($Reason.Trim() -replace '[\r\n]+', ' ')
$id = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not (New-Object Security.Principal.WindowsPrincipal($id)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  Write-Host 'Refused: run this from an elevated PowerShell window (Run as administrator).' -ForegroundColor Red
  exit 2
}

if (-not (Test-Path -LiteralPath $LogDir)) {
  New-Item -ItemType Directory -Force -Path $LogDir | Out-Null
  # SYSTEM and Administrators only: the log names the device's allow list.
  & (Join-Path $env:SystemRoot 'System32\icacls.exe') $LogDir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
}

Write-Log "SecurityIQ isolation break-glass on $env:COMPUTERNAME by $($id.Name)"
Write-Log "reason: $Reason"
if ($ListOnly) { Write-Log 'mode: list only (nothing is changed)' }

$svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
$restartAgent = $false
if ($null -ne $svc -and $svc.Status -ne 'Stopped' -and -not $ListOnly) {
  if (-not $StopAgent) {
    Write-Log "refused: the $ServiceName service is $($svc.Status). Release from the console; if the console cannot reach the device, run again with -StopAgent."
    Write-AppEvent 9103 'Error' "SecurityIQ break-glass refused on $env:COMPUTERNAME by $($id.Name): the agent service is running. Reason given: $Reason"
    exit 3
  }
  Write-Log "stopping $ServiceName"
  Stop-Service -Name $ServiceName -Force
  $restartAgent = $true
}

# ── 2. Find the SecurityIQ filters (netsh dump, provider key match) ─────────
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
namespace SecurityIQBreakGlass {
  public static class Wfp {
    [DllImport("fwpuclnt.dll")] public static extern uint FwpmEngineOpen0(IntPtr serverName, uint authnService, IntPtr authIdentity, IntPtr session, out IntPtr engine);
    [DllImport("fwpuclnt.dll")] public static extern uint FwpmEngineClose0(IntPtr engine);
    [DllImport("fwpuclnt.dll")] public static extern uint FwpmTransactionBegin0(IntPtr engine, uint flags);
    [DllImport("fwpuclnt.dll")] public static extern uint FwpmTransactionCommit0(IntPtr engine);
    [DllImport("fwpuclnt.dll")] public static extern uint FwpmTransactionAbort0(IntPtr engine);
    [DllImport("fwpuclnt.dll")] public static extern uint FwpmFilterDeleteByKey0(IntPtr engine, ref Guid key);
    [DllImport("fwpuclnt.dll")] public static extern uint FwpmSubLayerDeleteByKey0(IntPtr engine, ref Guid key);
    [DllImport("fwpuclnt.dll")] public static extern uint FwpmProviderDeleteByKey0(IntPtr engine, ref Guid key);
  }
}
'@

$FWP_E_FILTER_NOT_FOUND   = [uint32]2150760451  # 0x80320003
$FWP_E_PROVIDER_NOT_FOUND = [uint32]2150760453  # 0x80320005
$FWP_E_SUBLAYER_NOT_FOUND = [uint32]2150760455  # 0x80320007
$FWP_E_NOT_FOUND          = [uint32]2150760456  # 0x80320008
$FWP_E_IN_USE             = [uint32]2150760458  # 0x8032000A
function Hex([uint32]$Code) { return ('0x{0:X8}' -f $Code) }

$dump = Join-Path $LogDir "breakglass-$Stamp-filters.xml"
$p = Start-Process -FilePath $NetshExe -ArgumentList @('wfp', 'show', 'filters', "file=`"$dump`"") -Wait -PassThru -NoNewWindow
if ($p.ExitCode -ne 0 -or -not (Test-Path -LiteralPath $dump)) {
  Write-Log "failed: netsh wfp show filters exited $($p.ExitCode)"
  Write-AppEvent 9103 'Error' "SecurityIQ break-glass failed on $env:COMPUTERNAME by $($id.Name): cannot list WFP filters (netsh exit $($p.ExitCode)). Reason given: $Reason"
  exit 1
}
$xml = New-Object Xml.XmlDocument
$xml.Load($dump)

function ConvertTo-Guid($Text) {
  $g = [Guid]::Empty
  if ($null -ne $Text -and [Guid]::TryParse(([string]$Text).Trim(), [ref]$g)) { return $g }
  return [Guid]::Empty
}

$ours = New-Object System.Collections.ArrayList
$foreignInSubLayer = 0
foreach ($item in $xml.SelectNodes('//item[filterKey]')) {
  $prov = $item.SelectSingleNode('providerKey')
  $sub = $item.SelectSingleNode('subLayerKey')
  $provGuid = if ($prov) { ConvertTo-Guid $prov.InnerText } else { [Guid]::Empty }
  $subGuid = if ($sub) { ConvertTo-Guid $sub.InnerText } else { [Guid]::Empty }
  if ($provGuid -ne $ProviderKey) {
    if ($subGuid -eq $SubLayerKey) { $foreignInSubLayer++ }
    continue
  }
  $key = ConvertTo-Guid $item.SelectSingleNode('filterKey').InnerText
  if ($key -eq [Guid]::Empty) { continue }
  $name = $item.SelectSingleNode('displayData/name')
  $layer = $item.SelectSingleNode('layerKey')
  $action = $item.SelectSingleNode('action/type')
  $fid = $item.SelectSingleNode('filterId')
  [void]$ours.Add([pscustomobject]@{
    Key = $key
    Id = if ($fid) { $fid.InnerText } else { '' }
    Name = if ($name) { $name.InnerText } else { '' }
    Layer = if ($layer) { $layer.InnerText } else { '' }
    Action = if ($action) { $action.InnerText } else { '' }
  })
}
Write-Log "WFP: $($ours.Count) filter(s) of provider {$ProviderKey} (netsh dump kept as $dump)"
foreach ($f in $ours) { Write-Log ("  filter {0} id {1} {2} {3} '{4}'" -f $f.Key, $f.Id, $f.Layer, $f.Action, $f.Name) }
if ($foreignInSubLayer -gt 0) {
  Write-Log "WFP: $foreignInSubLayer filter(s) of another provider sit in the SecurityIQ sublayer; they are left alone and the sublayer stays"
}

$rules = @(Get-NetFirewallRule -DisplayName $NetshRuleName -ErrorAction SilentlyContinue)
Write-Log "Windows Firewall: $($rules.Count) rule(s) named '$NetshRuleName' (netsh fallback)"
foreach ($r in $rules) { Write-Log ("  rule {0} {1} {2}" -f $r.Name, $r.Direction, $r.Action) }

$records = @()
foreach ($dir in @($StateDir, $RetainedDir)) {
  foreach ($n in $IsolationFiles) {
    $path = Join-Path $dir $n
    if (Test-Path -LiteralPath $path -PathType Leaf) { $records += $path }
  }
}
Write-Log "isolation records: $(if ($records.Count) { $records -join ', ' } else { 'none' })"

if ($ListOnly) {
  Write-Log 'list only: nothing changed'
  exit 0
}

# ── 3. Delete the filters, the sublayer and the provider ────────────────────
$errors = New-Object System.Collections.ArrayList
$removed = New-Object System.Collections.ArrayList
$h = [IntPtr]::Zero
$rc = [SecurityIQBreakGlass.Wfp]::FwpmEngineOpen0([IntPtr]::Zero, 10, [IntPtr]::Zero, [IntPtr]::Zero, [ref]$h)   # RPC_C_AUTHN_WINNT
if ($rc -ne 0) {
  [void]$errors.Add("FwpmEngineOpen0 $(Hex $rc)")
} else {
  try {
    if ($ours.Count -gt 0) {
      $rc = [SecurityIQBreakGlass.Wfp]::FwpmTransactionBegin0($h, 0)
      if ($rc -ne 0) { throw "FwpmTransactionBegin0 $(Hex $rc)" }
      $ok = $true
      foreach ($f in $ours) {
        $k = $f.Key
        $rc = [SecurityIQBreakGlass.Wfp]::FwpmFilterDeleteByKey0($h, [ref]$k)
        if ($rc -eq 0) { continue }
        if ($rc -eq $FWP_E_FILTER_NOT_FOUND -or $rc -eq $FWP_E_NOT_FOUND) { Write-Log "  filter {$k} already gone"; continue }
        [void]$errors.Add("delete filter {$k}: $(Hex $rc)")
        $ok = $false
        break
      }
      if ($ok) {
        $rc = [SecurityIQBreakGlass.Wfp]::FwpmTransactionCommit0($h)
        if ($rc -ne 0) { [void]$errors.Add("FwpmTransactionCommit0 $(Hex $rc)") }
        else { foreach ($f in $ours) { [void]$removed.Add("WFP filter {$($f.Key)}") } }
      } else {
        [void][SecurityIQBreakGlass.Wfp]::FwpmTransactionAbort0($h)
        Write-Log 'no filter was deleted (transaction aborted)'
      }
    }
    if ($errors.Count -eq 0) {
      $k = $SubLayerKey
      $rc = [SecurityIQBreakGlass.Wfp]::FwpmSubLayerDeleteByKey0($h, [ref]$k)
      if ($rc -eq 0) { [void]$removed.Add("WFP sublayer {$SubLayerKey}") }
      elseif ($rc -eq $FWP_E_IN_USE) { Write-Log "WFP sublayer {$SubLayerKey} kept: still used by another provider's filters" }
      elseif ($rc -ne $FWP_E_SUBLAYER_NOT_FOUND -and $rc -ne $FWP_E_NOT_FOUND) { [void]$errors.Add("delete sublayer: $(Hex $rc)") }
      $k = $ProviderKey
      $rc = [SecurityIQBreakGlass.Wfp]::FwpmProviderDeleteByKey0($h, [ref]$k)
      if ($rc -eq 0) { [void]$removed.Add("WFP provider {$ProviderKey}") }
      elseif ($rc -eq $FWP_E_IN_USE) { Write-Log "WFP provider {$ProviderKey} kept: still referenced" }
      elseif ($rc -ne $FWP_E_PROVIDER_NOT_FOUND -and $rc -ne $FWP_E_NOT_FOUND) { [void]$errors.Add("delete provider: $(Hex $rc)") }
    }
  } catch {
    [void]$errors.Add($_.Exception.Message)
  } finally {
    [void][SecurityIQBreakGlass.Wfp]::FwpmEngineClose0($h)
  }
}

# ── 4. netsh fallback: rules and profile policy ─────────────────────────────
$netshRecord = $null
foreach ($dir in @($StateDir, $RetainedDir)) {
  $path = Join-Path $dir 'isolation.json'
  if (Test-Path -LiteralPath $path -PathType Leaf) { $netshRecord = $path; break }
}
if ($rules.Count -gt 0) {
  try {
    $rules | Remove-NetFirewallRule
    [void]$removed.Add("$($rules.Count) firewall rule(s) '$NetshRuleName'")
  } catch { [void]$errors.Add("Remove-NetFirewallRule: $($_.Exception.Message)") }
}
# Closed sets, exactly what the agent recorded (firewall_netsh.go).
$inWords = @('blockinboundalways', 'blockinbound', 'allowinbound', 'notconfigured')
$outWords = @('allowoutbound', 'blockoutbound', 'notconfigured')
$profiles = @('domainprofile', 'privateprofile', 'publicprofile')
if ($null -ne $netshRecord) {
  try {
    $rec = Get-Content -LiteralPath $netshRecord -Raw | ConvertFrom-Json
    foreach ($prof in $profiles) {
      # StrictMode: absent properties are checked, never dereferenced.
      if (-not $rec.PSObject.Properties['profiles'] -or -not $rec.profiles.PSObject.Properties[$prof]) { continue }
      $ps = $rec.profiles.$prof
      $in = ([string]$ps.inbound).ToLowerInvariant()
      $out = ([string]$ps.outbound).ToLowerInvariant()
      if ($inWords -notcontains $in -or $outWords -notcontains $out) { throw "invalid policy words for $prof in $netshRecord" }
      $state = if ($ps.on) { 'on' } else { 'off' }
      & $NetshExe advfirewall set $prof firewallpolicy "$in,$out" | Out-Null
      if ($LASTEXITCODE -ne 0) { throw "netsh advfirewall set $prof firewallpolicy failed ($LASTEXITCODE)" }
      & $NetshExe advfirewall set $prof state $state | Out-Null
      if ($LASTEXITCODE -ne 0) { throw "netsh advfirewall set $prof state failed ($LASTEXITCODE)" }
      [void]$removed.Add("restored $prof to $in,$out state $state")
    }
  } catch { [void]$errors.Add("restore firewall profiles: $($_.Exception.Message)") }
} elseif ($rules.Count -gt 0) {
  if ($RestoreDefaultPolicy) {
    foreach ($prof in $profiles) {
      & $NetshExe advfirewall set $prof firewallpolicy 'blockinbound,allowoutbound' | Out-Null
      if ($LASTEXITCODE -ne 0) { [void]$errors.Add("netsh advfirewall set $prof firewallpolicy failed ($LASTEXITCODE)") }
      else { [void]$removed.Add("set $prof to the Windows default blockinbound,allowoutbound") }
    }
  } else {
    Write-Log 'WARNING: no isolation.json to restore the firewall profiles from; outbound traffic may still be blocked by the default policy. Run again with -RestoreDefaultPolicy, or fix it with Set-NetFirewallProfile.'
  }
}

# ── 5. Move the agent's isolation records aside ─────────────────────────────
if ($errors.Count -eq 0) {
  foreach ($r in $records) {
    try {
      $aside = "$r.breakglass-$Stamp"
      Move-Item -LiteralPath $r -Destination $aside
      [void]$removed.Add("moved $r aside to $aside")
    } catch { [void]$errors.Add("move $r aside: $($_.Exception.Message)") }
  }
}

if ($restartAgent) {
  try { Start-Service -Name $ServiceName; Write-Log "started $ServiceName again" }
  catch { [void]$errors.Add("start ${ServiceName}: $($_.Exception.Message)") }
}

# ── 6. Report ───────────────────────────────────────────────────────────────
foreach ($r in $removed) { Write-Log "removed: $r" }
foreach ($e in $errors) { Write-Log "ERROR: $e" }
$summary = "SecurityIQ isolation break-glass on $env:COMPUTERNAME by $($id.Name).`r`nReason: $Reason`r`n" +
  "Removed:`r`n  " + $(if ($removed.Count) { $removed -join "`r`n  " } else { '(nothing: no SecurityIQ isolation found)' }) +
  $(if ($errors.Count) { "`r`nErrors:`r`n  " + ($errors -join "`r`n  ") } else { '' }) +
  "`r`nLog: $LogFile`r`nThe console still shows the device as isolated: reconcile it there."
if ($errors.Count -gt 0) {
  Write-AppEvent 9103 'Error' $summary
  Write-Log "FAILED; see $LogFile"
  exit 1
}
if ($removed.Count -eq 0) {
  Write-AppEvent 9102 'Information' $summary
  Write-Log 'nothing to release'
  exit 0
}
Write-AppEvent 9101 'Warning' $summary
Write-Log "released; log: $LogFile"
exit 0

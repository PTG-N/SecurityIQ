<#
.SYNOPSIS
  CI test for release-isolation-breakglass.ps1 (Windows runner, elevated).

.DESCRIPTION
  Adds a SecurityIQ-shaped WFP provider, sublayer and two PERMIT filters
  (same GUIDs as internal/modules/respond/wfp_plan.go), plus a decoy
  provider with one filter, and a firewall rule named SecurityIQ-Isolation.
  PERMIT filters without conditions change no traffic on the runner. Then:
    - no -Reason      -> exit 2, nothing removed
    - -ListOnly       -> exit 0, nothing removed
    - real run        -> exit 0; our filters, sublayer, provider and rule are
                         gone; the decoy is intact; an Application log event
                         9101 from "SecurityIQ Break-Glass" exists; the
                         isolation record in a fake state folder is moved aside
    - second run      -> exit 0, event 9102 (nothing to release)
  The decoy and anything left over are removed at the end.
#>
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0

$script = Join-Path $PSScriptRoot 'release-isolation-breakglass.ps1'
$ProviderKey = [Guid]'5E1A3C2B-7D4F-4B8E-9A61-0C2D3E4F5A6B'
$SubLayerKey = [Guid]'5E1A3C2B-7D4F-4B8E-9A61-0C2D3E4F5A6C'
$DecoyProvider = [Guid]::NewGuid()
$LayerConnectV4 = [Guid]'C38D57D1-05A7-4C33-904F-7FBCEEE60E82'
$ours = @([Guid]::NewGuid(), [Guid]::NewGuid())
$decoyFilter = [Guid]::NewGuid()

Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
namespace SiqBreakGlassTest {
  [StructLayout(LayoutKind.Sequential)] public struct DisplayData { public IntPtr Name; public IntPtr Description; }
  [StructLayout(LayoutKind.Sequential)] public struct ByteBlob { public uint Size; public IntPtr Data; }
  [StructLayout(LayoutKind.Sequential)] public struct Provider { public Guid ProviderKey; public DisplayData Display; public uint Flags; public ByteBlob Data; public IntPtr ServiceName; }
  [StructLayout(LayoutKind.Sequential)] public struct SubLayer { public Guid SubLayerKey; public DisplayData Display; public uint Flags; public IntPtr ProviderKey; public ByteBlob Data; public ushort Weight; }
  [StructLayout(LayoutKind.Sequential)] public struct Value0 { public uint Type; public IntPtr Value; }
  [StructLayout(LayoutKind.Sequential)] public struct Action0 { public uint Type; public Guid FilterType; }
  [StructLayout(LayoutKind.Sequential)] public struct Filter {
    public Guid FilterKey; public DisplayData Display; public uint Flags; public IntPtr ProviderKey; public ByteBlob Data;
    public Guid LayerKey; public Guid SubLayerKey; public Value0 Weight; public uint NumConditions; public IntPtr Conditions;
    public Action0 Action; public ulong Context0; public ulong Context1; public IntPtr Reserved; public ulong FilterId; public Value0 EffectiveWeight;
  }
  public static class Api {
    [DllImport("fwpuclnt.dll")] public static extern uint FwpmEngineOpen0(IntPtr s, uint a, IntPtr i, IntPtr sess, out IntPtr h);
    [DllImport("fwpuclnt.dll")] public static extern uint FwpmEngineClose0(IntPtr h);
    [DllImport("fwpuclnt.dll")] public static extern uint FwpmProviderAdd0(IntPtr h, ref Provider p, IntPtr sd);
    [DllImport("fwpuclnt.dll")] public static extern uint FwpmSubLayerAdd0(IntPtr h, ref SubLayer s, IntPtr sd);
    [DllImport("fwpuclnt.dll")] public static extern uint FwpmFilterAdd0(IntPtr h, ref Filter f, IntPtr sd, out ulong id);
    [DllImport("fwpuclnt.dll")] public static extern uint FwpmFilterDeleteByKey0(IntPtr h, ref Guid k);
    [DllImport("fwpuclnt.dll")] public static extern uint FwpmSubLayerDeleteByKey0(IntPtr h, ref Guid k);
    [DllImport("fwpuclnt.dll")] public static extern uint FwpmProviderDeleteByKey0(IntPtr h, ref Guid k);
    [DllImport("fwpuclnt.dll")] public static extern uint FwpmFilterGetByKey0(IntPtr h, ref Guid k, out IntPtr f);
    [DllImport("fwpuclnt.dll")] public static extern void FwpmFreeMemory0(ref IntPtr p);

    static IntPtr Str(string s) { return Marshal.StringToHGlobalUni(s); }
    static IntPtr GuidPtr(Guid g) { IntPtr p = Marshal.AllocHGlobal(16); Marshal.Copy(g.ToByteArray(), 0, p, 16); return p; }

    public static uint AddProvider(IntPtr h, Guid key, string name) {
      Provider p = new Provider(); p.ProviderKey = key; p.Display.Name = Str(name); p.Flags = 1;
      return FwpmProviderAdd0(h, ref p, IntPtr.Zero);
    }
    public static uint AddSubLayer(IntPtr h, Guid key, Guid provider, string name) {
      SubLayer s = new SubLayer(); s.SubLayerKey = key; s.Display.Name = Str(name); s.Flags = 1; s.ProviderKey = GuidPtr(provider); s.Weight = 0xFFFF;
      return FwpmSubLayerAdd0(h, ref s, IntPtr.Zero);
    }
    public static uint AddPermit(IntPtr h, Guid key, Guid provider, Guid layer, Guid sublayer, string name) {
      Filter f = new Filter(); f.FilterKey = key; f.Display.Name = Str(name); f.Flags = 1; f.ProviderKey = GuidPtr(provider);
      f.LayerKey = layer; f.SubLayerKey = sublayer; f.Action.Type = 0x1002; ulong id;
      return FwpmFilterAdd0(h, ref f, IntPtr.Zero, out id);
    }
    public static bool FilterExists(IntPtr h, Guid key) {
      IntPtr f; uint rc = FwpmFilterGetByKey0(h, ref key, out f);
      if (rc == 0) { FwpmFreeMemory0(ref f); return true; }
      return false;
    }
  }
}
'@

function Open-Engine {
  $h = [IntPtr]::Zero
  $rc = [SiqBreakGlassTest.Api]::FwpmEngineOpen0([IntPtr]::Zero, 10, [IntPtr]::Zero, [IntPtr]::Zero, [ref]$h)
  if ($rc -ne 0) { throw ('FwpmEngineOpen0 0x{0:X8}' -f $rc) }
  return $h
}
function Assert([bool]$Cond, [string]$What) {
  if (-not $Cond) { throw "FAIL: $What" }
  Write-Host "ok    $What"
}
function Invoke-BreakGlass([string[]]$Arguments) {
  $p = Start-Process -FilePath powershell.exe -ArgumentList (@('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$script`"") + $Arguments) -Wait -PassThru -NoNewWindow
  return $p.ExitCode
}

$h = Open-Engine
$fakeState = Join-Path $env:ProgramData 'SecurityIQ'
$createdState = $false
try {
  foreach ($c in @(
      [SiqBreakGlassTest.Api]::AddProvider($h, $ProviderKey, 'SecurityIQ Endpoint Agent'),
      [SiqBreakGlassTest.Api]::AddSubLayer($h, $SubLayerKey, $ProviderKey, 'SecurityIQ Isolation'),
      [SiqBreakGlassTest.Api]::AddPermit($h, $ours[0], $ProviderKey, $LayerConnectV4, $SubLayerKey, 'SecurityIQ test permit 1'),
      [SiqBreakGlassTest.Api]::AddPermit($h, $ours[1], $ProviderKey, $LayerConnectV4, $SubLayerKey, 'SecurityIQ test permit 2'),
      [SiqBreakGlassTest.Api]::AddProvider($h, $DecoyProvider, 'Decoy provider'),
      [SiqBreakGlassTest.Api]::AddPermit($h, $decoyFilter, $DecoyProvider, $LayerConnectV4, [Guid]::Empty, 'Decoy permit'))) {
    if ($c -ne 0) { throw ('setup: WFP add failed 0x{0:X8}' -f $c) }
  }
  New-NetFirewallRule -DisplayName 'SecurityIQ-Isolation' -Direction Outbound -Action Allow -RemoteAddress 192.0.2.1 | Out-Null
  if (-not (Test-Path $fakeState)) { New-Item -ItemType Directory $fakeState | Out-Null; $createdState = $true }
  '{"allow":["192.0.2.1/32"],"command_id":"ci"}' | Set-Content -Encoding ascii (Join-Path $fakeState 'isolation-intent.json')
  Assert ([SiqBreakGlassTest.Api]::FilterExists($h, $ours[0])) 'setup: SecurityIQ filter present'

  Assert ((Invoke-BreakGlass @()) -eq 2) 'no -Reason: exit 2'
  Assert ((Invoke-BreakGlass @('-Reason', 'short')) -eq 2) 'too short -Reason: exit 2'
  Assert ([SiqBreakGlassTest.Api]::FilterExists($h, $ours[0])) 'refused run removed nothing'

  Assert ((Invoke-BreakGlass @('-Reason', '"CI-1 list only"', '-ListOnly')) -eq 0) '-ListOnly: exit 0'
  Assert ([SiqBreakGlassTest.Api]::FilterExists($h, $ours[0])) '-ListOnly removed nothing'

  $since = Get-Date
  Assert ((Invoke-BreakGlass @('-Reason', '"CI-1 break-glass test"')) -eq 0) 'release: exit 0'
  Assert (-not [SiqBreakGlassTest.Api]::FilterExists($h, $ours[0])) 'SecurityIQ filter 1 removed'
  Assert (-not [SiqBreakGlassTest.Api]::FilterExists($h, $ours[1])) 'SecurityIQ filter 2 removed'
  Assert ([SiqBreakGlassTest.Api]::FilterExists($h, $decoyFilter)) 'decoy filter of another provider kept'
  $k = $SubLayerKey
  Assert ([SiqBreakGlassTest.Api]::FwpmSubLayerDeleteByKey0($h, [ref]$k) -eq [uint32]2150760455) 'SecurityIQ sublayer removed'
  $k = $ProviderKey
  Assert ([SiqBreakGlassTest.Api]::FwpmProviderDeleteByKey0($h, [ref]$k) -eq [uint32]2150760453) 'SecurityIQ provider removed'
  Assert (@(Get-NetFirewallRule -DisplayName 'SecurityIQ-Isolation' -ErrorAction SilentlyContinue).Count -eq 0) 'firewall rule SecurityIQ-Isolation removed'
  Assert (-not (Test-Path (Join-Path $fakeState 'isolation-intent.json'))) 'isolation-intent.json moved aside'
  Assert (@(Get-ChildItem $fakeState -Filter 'isolation-intent.json.breakglass-*').Count -eq 1) 'isolation-intent.json kept as .breakglass-<time>'
  $ev = @(Get-EventLog -LogName Application -Source 'SecurityIQ Break-Glass' -After $since.AddSeconds(-5) -ErrorAction SilentlyContinue | Where-Object { $_.EventID -eq 9101 })
  Assert ($ev.Count -ge 1 -and $ev[0].Message -match 'CI-1 break-glass test') 'Application log event 9101 with the reason'
  Write-Host $ev[0].Message

  Assert ((Invoke-BreakGlass @('-Reason', '"CI-1 second run"')) -eq 0) 'second run: exit 0'
  $ev = @(Get-EventLog -LogName Application -Source 'SecurityIQ Break-Glass' -After $since.AddSeconds(-5) -ErrorAction SilentlyContinue | Where-Object { $_.EventID -eq 9102 })
  Assert ($ev.Count -ge 1) 'second run: event 9102 (nothing to release)'
  Write-Host 'break-glass tests passed'
} finally {
  foreach ($g in @($ours[0], $ours[1], $decoyFilter)) { $k = $g; [void][SiqBreakGlassTest.Api]::FwpmFilterDeleteByKey0($h, [ref]$k) }
  $k = $SubLayerKey; [void][SiqBreakGlassTest.Api]::FwpmSubLayerDeleteByKey0($h, [ref]$k)
  foreach ($g in @($ProviderKey, $DecoyProvider)) { $k = $g; [void][SiqBreakGlassTest.Api]::FwpmProviderDeleteByKey0($h, [ref]$k) }
  [void][SiqBreakGlassTest.Api]::FwpmEngineClose0($h)
  Get-NetFirewallRule -DisplayName 'SecurityIQ-Isolation' -ErrorAction SilentlyContinue | Remove-NetFirewallRule
  if ($createdState) { Remove-Item -Recurse -Force $fakeState -ErrorAction SilentlyContinue }
  else { Get-ChildItem $fakeState -Filter 'isolation-intent.json*' -ErrorAction SilentlyContinue | Remove-Item -Force }
}

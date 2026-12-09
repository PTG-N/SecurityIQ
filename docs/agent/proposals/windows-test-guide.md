# Windows test guide (windows lane)

Who this is for: anyone with a Windows 10/11 PC and Go installed who is
asked to "run the Windows tests". No security or Go knowledge needed. Copy
each command exactly, one line at a time, into **Windows PowerShell**
(the normal blue one, version 5.1, is fine). Do not join commands with
`&&` — PowerShell 5.1 does not support it.

There are three levels. Do (a) on your own PC. Do (b) on your own PC only
if you are happy to open an administrator window. Do (c) **only on a
disposable virtual machine**, never on your own PC.

| Level | Where | Window | What it may touch |
| --- | --- | --- | --- |
| (a) safe tests | your own PC | normal PowerShell | temp folders; starts and kills only copies of the test program it made itself; reads (never changes) the list of open ports and signed-in sessions |
| (b) live ETW test | your own PC or a VM | **Run as administrator** | as (a), plus: one ETW trace session named `SecurityIQ-Telemetry-Test` (stopped at the end) and the registry key `HKCU\Software\SecurityIQ-Test` (created and deleted) |
| (c) isolation | **disposable VM only** | **Run as administrator** | cuts the VM off the network for about 30 seconds, then restores it |

No test in (a) or (b) changes the firewall, stops a service, or kills any
program you were running.

## 0. Get the code (once)

```powershell
cd $env:USERPROFILE
git clone https://github.com/PTG-N/securityiq.git
```

If you already have it, skip that. Then, every time:

```powershell
cd $env:USERPROFILE\securityiq
git fetch origin
git checkout lane/windows
git pull
cd agent\securityiq-agent
go version
```

`go version` must print `go1.24` or newer.

## (a) Safe tests — normal PowerShell, your own PC

```powershell
go test -count=1 -v ./internal/modules/respond/ ./internal/modules/telemetry/ ./internal/sensors/etw/ 2>&1 | Tee-Object -FilePath $env:USERPROFILE\siq-a.txt
```

Takes about a minute. The last lines should say `ok` three times. Some
tests print `SKIP` — that is expected (they belong to (b) and (c)).

Windows Defender may scan the copied test programs (`siqtest-….exe`,
`siqtel-….exe` in your temp folder); that is harmless.

**Send back:** the file `siq-a.txt` from your user folder.

## (b) Live ETW test — administrator PowerShell

Start menu → type `PowerShell` → right-click **Windows PowerShell** →
**Run as administrator**. Then:

```powershell
cd $env:USERPROFILE\securityiq\agent\securityiq-agent
$env:SECURITYIQ_ETW_LIVE = "1"
go test -count=1 -v -run "TestETWFileRegistryLive|TestSensorLive|TestAuxSourcesLive|TestWFPEngineReadOnly|TestQuarantineStoreDACL|TestBlockProcess" ./internal/modules/telemetry/ ./internal/modules/respond/ 2>&1 | Tee-Object -FilePath $env:USERPROFILE\siq-b.txt
Remove-Item Env:\SECURITYIQ_ETW_LIVE
```

This confirms on a real machine the event field names the agent relies
on (file rename old path, file write, full registry key path). If
`TestETWFileRegistryLive` fails, that is useful information, not a
problem with your PC: the output lists exactly what was seen.

**Send back:** `siq-b.txt`.

## (c) Isolation — disposable VM only

Use a Windows 10/11 VM you can throw away or revert (take a snapshot
first). The VM needs one address it can still reach while isolated, for
example its default gateway. Find it with `ipconfig` ("Default Gateway").

In an **administrator** PowerShell on the VM:

```powershell
cd $env:USERPROFILE\securityiq\agent\securityiq-agent
$env:SECURITYIQ_ISOLATION_TEST = "1"
$env:SECURITYIQ_ISOLATION_ALLOW = "192.168.1.1"
go test -count=1 -v -run "TestWFPIsolationLive|TestIsolationLive" ./internal/modules/respond/ 2>&1 | Tee-Object -FilePath $env:USERPROFILE\siq-c.txt
Remove-Item Env:\SECURITYIQ_ISOLATION_TEST
Remove-Item Env:\SECURITYIQ_ISOLATION_ALLOW
```

Replace `192.168.1.1` with the gateway address you found.

What happens: the test blocks all traffic except loopback, DHCP, DNS to
the VM's DNS servers and the allow address; checks that `1.1.1.1:443` is
unreachable and loopback still works; deletes one filter by hand and
checks the agent repairs it; then removes everything.

If the run is interrupted (window closed, VM paused) the VM may stay
isolated — **even after a reboot**, by design. To undo: run the same
commands again (the test first removes what an earlier run left), or
revert the VM snapshot. Running the tests needs no network.

To check by hand that nothing is left (administrator PowerShell):

```powershell
netsh wfp show filters file=$env:USERPROFILE\wfp-filters.xml
Select-String -Path $env:USERPROFILE\wfp-filters.xml -Pattern "SecurityIQ isolation" | Measure-Object
```

`Count` must be `0` after the test.

**Send back:** `siq-c.txt` and, if possible, the `Count` line.

## Measuring CPU and memory (optional, any level)

While the agent or a live test runs, in another PowerShell:

```powershell
Get-Process -Name "telemetry.test","respond.test","securityiq-agent" -ErrorAction SilentlyContinue | Select-Object Name, CPU, @{n="MB";e={[int]($_.WorkingSet64/1MB)}}
```

**Send back** the lines it prints.

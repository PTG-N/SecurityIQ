# Windows test guide (windows lane)

> **For testers:** the ordered checklist for every OS is now `docs/agent/TESTING.md`. This guide stays as the detailed reference.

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
| (b) live ETW test | your own PC or a VM | **Run as administrator** | as (a), plus: one ETW trace session named `SecurityIQ-Telemetry-Test` (stopped at the end), the registry key `HKCU\Software\SecurityIQ-Test` (created and deleted), and **one failed sign-in** of a made-up account `siq-test-nouser-…` (it does not exist; nothing is created or locked; it appears in the Security log as event 4625) |
| (c) isolation | **disposable VM only** | **Run as administrator** | cuts the VM off the network for about 30 seconds (longer if you ask it to hold), then restores it |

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

Round 4 adds quarantine tests that create **directory junctions** inside
the test's own temp folder with `cmd /c mklink /J` (no administrator
rights needed) and check that restore refuses to write through them
(`TestRestoreRefusesJunctionParent`, `TestQuarantineRefusesJunctionFolder`),
that a restored file keeps its owner (`TestRestoreKeepsOwnerAndDACL`) and
that `\\?\`, `\\localhost\C$` and 8.3 forms of Windows system files are
refused (`TestWindowsProtectedPathCanonical`). They touch nothing outside
the temp folder.

Windows Defender may scan the copied test programs (`siqtest-….exe`,
`siqtel-….exe` in your temp folder); that is harmless.

**Send back:** the file `siq-a.txt` from your user folder.

## (b) Live ETW test — administrator PowerShell

Start menu → type `PowerShell` → right-click **Windows PowerShell** →
**Run as administrator**. Then:

```powershell
cd $env:USERPROFILE\securityiq\agent\securityiq-agent
$env:SECURITYIQ_ETW_LIVE = "1"
go test -count=1 -v -run "TestETWFileRegistryLive|TestSensorLive|TestAuxSourcesLive|TestSecurityLogLive|TestWFPEngineReadOnly|TestQuarantineStoreDACL|TestBlockProcess" ./internal/modules/telemetry/ ./internal/modules/respond/ 2>&1 | Tee-Object -FilePath $env:USERPROFILE\siq-b.txt
Remove-Item Env:\SECURITYIQ_ETW_LIVE
auditpol /get /subcategory:"Logon","Logoff" | Tee-Object -FilePath $env:USERPROFILE\siq-b.txt -Append
```

This confirms on a real machine the event field names the agent relies
on (file rename old path, file write, full registry key path). If
`TestETWFileRegistryLive` fails, that is useful information, not a
problem with your PC: the output lists exactly what was seen.

`TestSecurityLogLive` (round 4) checks the logon source: it reads the
audit policy (logged as `audit policy: {LogonSuccess:… LogonFailure:…}`),
subscribes to the Security log, makes one failed sign-in of a made-up
account and expects a line `4625 seen: user=…\siq-test-nouser-… reason=unknown_user`.
If it prints `SKIP … failure auditing is off`, that machine does not
audit failed sign-ins; on a **VM** you may turn it on and run the test
again:

```powershell
auditpol /set /subcategory:"Logon" /success:enable /failure:enable
```

To see what the agent would send for logons, the same events are in
Event Viewer → Windows Logs → Security, IDs 4624, 4625, 4634, 4647:

```powershell
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4624,4625,4634,4647} -MaxEvents 10 | Format-Table TimeCreated, Id, Message -Wrap | Out-File $env:USERPROFILE\siq-b-logons.txt
```

**Send back:** `siq-b.txt`.

## (c) Isolation — disposable VM only

Use a Windows 10/11 or Server 2019+ VM you can throw away or revert
(**take a snapshot first**). The VM needs one address it can still reach
while isolated, for example its default gateway. Find it with `ipconfig`
("Default Gateway").

### (c1) Automatic test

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

What `TestWFPIsolationLive` does, in two phases:

1. **Strict** (no agent permit): blocks everything except loopback, DHCP,
   DNS to the VM's DNS servers and the allow address. Checks that
   `1.1.1.1:443` is unreachable and loopback still works; deletes one
   filter by hand and checks the agent re-adds exactly that one.
2. **With the agent permit** (round 5, SR2-03): re-isolates with
   `allow_agent` on and the permit limited to the test program's WFP
   application id (it stands in for the agent executable, printed as
   `agent app id: \device\…`), **the SYSTEM account**, and the
   "control plane" `1.1.1.1:443` (and `[2606:4700:4700::1111]:443`).
   From an administrator PowerShell the test is **not** SYSTEM, so it must
   be blocked like any other program: this is the review's "a user starts
   the agent exe" escape, now closed. `curl.exe` must be blocked too.

Then it releases and checks nothing of ours is left. `TestIsolationLive`
does the same for the netsh fallback.

Expected lines in `siq-c.txt`: `isolated with N WFP filters (no agent
permit)`, `re-isolated with N+2 WFP filters (with agent permit)`,
`SYSTEM=false`, `agent executable as a non-SYSTEM user blocked as
expected`, `curl.exe blocked as expected`, `--- PASS: TestWFPIsolationLive`.

### (c1b) The agent permit as SYSTEM (round 5)

This shows the other half: the same permit lets a SYSTEM process from the
agent's image reach exactly its control-plane endpoint and nothing else.
In an **administrator** PowerShell, replacing `192.168.1.1` as in (c1):

```powershell
cd $env:USERPROFILE\securityiq\agent\securityiq-agent
go test -c -o C:\siq-test\respond.test.exe ./internal/modules/respond/
Set-Content C:\siq-test\c1b.cmd "set SECURITYIQ_ISOLATION_TEST=1`r`nset SECURITYIQ_ISOLATION_ALLOW=192.168.1.1`r`nC:\siq-test\respond.test.exe -test.v -test.count=1 -test.run TestWFPIsolationLive > C:\siq-test\c1b.txt 2>&1"
schtasks /Create /TN SIQIsoSystem /SC ONCE /ST 23:59 /RU SYSTEM /TR C:\siq-test\c1b.cmd /F
schtasks /Run /TN SIQIsoSystem
Start-Sleep 90
schtasks /Delete /TN SIQIsoSystem /F
Get-Content C:\siq-test\c1b.txt
```

Expected: `SYSTEM=true`, `agent permit limited to the control-plane
endpoint as expected` (1.1.1.1:443 reachable; 1.0.0.1:443 and 1.1.1.1:80
not), `curl.exe blocked as expected`, `--- PASS: TestWFPIsolationLive`.
If the VM has no internet before isolation the reachability half is
skipped; the "limited" half still runs.

### (c2) Look at the filters while isolated

Run (c1) again with a hold, so the isolation stays in force for two
minutes in phase 2:

```powershell
$env:SECURITYIQ_ISOLATION_TEST = "1"
$env:SECURITYIQ_ISOLATION_ALLOW = "192.168.1.1"
$env:SECURITYIQ_ISOLATION_HOLD = "120"
go test -count=1 -v -run "TestWFPIsolationLive" ./internal/modules/respond/ 2>&1 | Tee-Object -FilePath $env:USERPROFILE\siq-c2.txt
Remove-Item Env:\SECURITYIQ_ISOLATION_TEST
Remove-Item Env:\SECURITYIQ_ISOLATION_ALLOW
Remove-Item Env:\SECURITYIQ_ISOLATION_HOLD
```

When it prints `holding the isolation for 2m0s`, open a **second**
administrator PowerShell and run:

```powershell
netsh wfp show filters file=$env:USERPROFILE\wfp-isolated.xml
Select-String -Path $env:USERPROFILE\wfp-isolated.xml -Pattern "SecurityIQ isolation" | Measure-Object
Select-String -Path $env:USERPROFILE\wfp-isolated.xml -Pattern "SecurityIQ isolation: (block all|permit agent)" | ForEach-Object { $_.Line.Trim() }
netsh wfp show sublayer file=$env:USERPROFILE\wfp-sublayers.xml
Select-String -Path $env:USERPROFILE\wfp-sublayers.xml -Pattern "SecurityIQ" -Context 0,8
Test-NetConnection 1.1.1.1 -Port 443
```

Check:

- `Count` equals the number in `re-isolated with N WFP filters`.
- Four `block all` filters (connect and receive/accept, IPv4 and IPv6)
  and two `permit agent` filters (connect, IPv4 and IPv6).
- In `wfp-isolated.xml`, each SecurityIQ filter has
  `<providerKey>{5e1a3c2b-7d4f-4b8e-9a61-0c2d3e4f5a6b}</providerKey>`,
  `<subLayerKey>{5e1a3c2b-7d4f-4b8e-9a61-0c2d3e4f5a6c}</subLayerKey>` and
  `FWPM_FILTER_FLAG_PERSISTENT` in its flags; each `permit agent` filter
  has a `FWPM_CONDITION_ALE_APP_ID` condition naming the test program's
  `\device\…` path, `FWPM_CONDITION_ALE_USER_ID` (a security descriptor,
  `O:SYG:SYD:(A;;CC;;;SY)`), `FWPM_CONDITION_IP_REMOTE_ADDRESS` 1.1.1.1
  (or 2606:4700:4700::1111), `FWPM_CONDITION_IP_REMOTE_PORT` 443 and
  `FWPM_CONDITION_IP_PROTOCOL` 6. A `permit agent` filter without an
  address or user condition is a failure (SR2-03).
- The sublayer named `SecurityIQ Isolation` has weight `65535`.
- `Test-NetConnection` (PowerShell is not the agent) shows
  `TcpTestSucceeded : False`.

Optional reboot check (proves persistence): while the hold is running,
restart the VM from the second window with `Restart-Computer`. After the
reboot the VM is **still isolated** (by design) — `Test-NetConnection
1.1.1.1 -Port 443` fails and `netsh wfp show filters` still lists the
SecurityIQ filters. Release it with the steps below.

**Send back:** `siq-c.txt`, the `Count` line and the `Test-NetConnection`
output.

### (c3) Release, and what to do if a run was interrupted

The test always releases at the end. Release deletes exactly the filter
keys stored in
`%TEMP%\securityiq-isolation-live\wfp\isolation-wfp.json`, then the
SecurityIQ sublayer and provider. If the run was interrupted (window
closed, VM rebooted during the hold), the VM stays isolated, even after
a reboot. To undo it:

1. Run the (c1) commands again: the test first removes what the earlier
   run left (it prints `releasing an isolation left by an earlier,
   interrupted run`). This needs no network.
2. Or revert the VM snapshot.

Do not delete `isolation-wfp.json` by hand: it is the list of filters to
remove. With the real agent, release is the `RELEASE_ISOLATION` command;
its state file is `isolation-wfp.json` in the respond module's state
directory.

To check by hand that nothing is left (administrator PowerShell):

```powershell
netsh wfp show filters file=$env:USERPROFILE\wfp-filters.xml
Select-String -Path $env:USERPROFILE\wfp-filters.xml -Pattern "SecurityIQ isolation" | Measure-Object
```

`Count` must be `0` after release.

### (c4) Who may still talk while isolated (round 5, SR2-04), with and without a VPN client

Since round 5 the isolation also checks **who** sends: the allow hosts are
reachable by the agent only (its image running as SYSTEM, outbound), DNS to
the configured resolvers only by the DNS client service (NETWORK SERVICE)
and SYSTEM, and DHCP only by the DHCP client service (LOCAL SERVICE),
NETWORK SERVICE and SYSTEM. Run this with the agent installed as a service
and devcp as in TESTING.md W5–W6, on a snapshot.

**Part 1, no VPN.** Load a policy whose `respond.allow_hosts` lists devcp
and one more address you can test, for example the default gateway with a
web UI, or a lab web server `10.0.0.80`:

```json
"respond": { "allow_hosts": ["127.0.0.1", "10.0.0.80"] }
```

Isolate (`.\devcp.exe send first ISOLATE_ENDPOINT`), then in a normal
(standard-user) PowerShell:

```powershell
Test-NetConnection 10.0.0.80 -Port 80          # allow host, but not the agent
Resolve-DnsName www.microsoft.com               # through the DNS client service
nslookup www.microsoft.com <your DNS server>     # its own UDP socket to port 53
ipconfig /renew                                  # administrator window
```

Expected: `TcpTestSucceeded : False` (SR2-04: only the agent reaches allow
hosts); `Resolve-DnsName` **answers** (the residual DNS channel, documented
in `windows-respond-policy.md`); `nslookup` **times out** (a raw DNS socket
from a user process is blocked); `ipconfig /renew` succeeds (the lease still
renews). `devcp devices` keeps showing LAST SEEN updating.

Then load the same policy with `"isolation": {"allow_hosts_any_process": true}`
and isolate again (release first): `Test-NetConnection 10.0.0.80 -Port 80`
now succeeds. With `"dns_dhcp_any_process": true`, `nslookup` answers too.
Release.

**Part 2, with the corporate VPN or ZTNA client installed and connected**
(GlobalProtect, AnyConnect, Zscaler, NetBird or whatever the pilot uses;
review SR2-13). Record first:

```powershell
Get-NetAdapter | Format-Table Name, InterfaceDescription, Status | Out-File $env:USERPROFILE\siq-c4-vpn.txt
route print | Out-File -Append $env:USERPROFILE\siq-c4-vpn.txt
netsh wfp show sublayers file=$env:USERPROFILE\siq-c4-sublayers.xml
```

Find the VPN gateway's public address (VPN client "details" page, or
`Get-NetRoute` for the host route the client adds).

1. **Default policy** (`allow_hosts`: devcp or the control plane only).
   Isolate. Expected: the VPN tunnel drops within a minute or so (its
   client is not the agent and the gateway is not an allow host); internal
   hosts are unreachable; the agent stays online if the control plane is
   reachable without the VPN. If the control plane is reachable **only**
   through the VPN, the device goes offline: that is why part 2 step 2
   exists. Run the W16 escape check (standard user, agent exe, 1.1.1.1):
   it must fail.
2. **VPN policy**: `allow_hosts` = control plane (its address as seen
   through the tunnel) **and** the VPN gateway's public address,
   `"isolation": {"allow_hosts_any_process": true}`. Isolate. Expected:
   the tunnel stays up; the agent stays online through it; any other
   internal address (`Test-NetConnection <some intranet server> -Port 443`)
   is blocked even though the tunnel is up (WFP sees the inner flow's
   address); `Test-NetConnection 1.1.1.1 -Port 443` is blocked.
3. In both steps, while isolated, save `netsh wfp show filters
   file=$env:USERPROFILE\siq-c4-filters.xml`. Look for VPN-vendor filters
   with `FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT` or a callout at a higher
   sublayer weight than `SecurityIQ Isolation` (65535): either can override
   our block, and must be reported.

**Send back:** `siq-c4-vpn.txt`, `siq-c4-sublayers.xml`,
`siq-c4-filters.xml` (both steps) and the PowerShell output of every
command above, with which step it belongs to.

## Measuring CPU and memory (optional, any level)

While the agent or a live test runs, in another PowerShell:

```powershell
Get-Process -Name "telemetry.test","respond.test","securityiq-agent" -ErrorAction SilentlyContinue | Select-Object Name, CPU, @{n="MB";e={[int]($_.WorkingSet64/1MB)}}
```

**Send back** the lines it prints.

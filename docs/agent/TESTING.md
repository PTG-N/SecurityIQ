# Agent test checklist

This is the one list of tests to run on real machines: Windows, Linux and
Mac. It is written for someone who is not a developer. Work through your
operating system's part from top to bottom. Each step says:

- **Do:** the exact commands. Copy them one line at a time.
- **Pass:** what you should see.
- **Send back:** which file or text to return.

Steps marked **RISK** can cut the machine off the network or change its
firewall. Run them **only on a virtual machine (VM)**, and **take a VM
snapshot first** so you can undo everything. Never run a RISK step on your
own laptop or on a shared server.

If a step fails, do not try to fix it. Note what you saw, keep the files,
and go on with the next step. A failure is a useful result.

This file replaces four older guides, which stay for reference:
`agent/securityiq-agent/cmd/devcp/README.md`,
`docs/agent/proposals/windows-test-guide.md`,
`docs/agent/proposals/linux-test-guide.md` and section 4 of
`docs/agent/proposals/macos-status.md`.

---

## Before you start (every operating system)

You need:

1. A **VM** of the operating system you are testing, with a **snapshot**
   taken before step 1. Windows: Windows 10, 11 or Server 2019 or later.
   Linux: Ubuntu 22.04, Ubuntu 24.04 or RHEL 9. Mac: a spare Mac or a
   macOS VM (for example UTM on Apple silicon).
2. Access to the VM's **own console window** (Hyper-V, VMware, VirtualBox,
   UTM or the cloud provider's serial console). Remote Desktop and SSH
   connections drop during the isolation steps.
3. **Go 1.24** installed on the VM (from go.dev), and **git**.
4. Internet access from the VM.

How the test works: you run two programs on the same VM.

- `devcp` is a **test** control plane. It stands in for the SecurityIQ
  server. It is not for production: it skips the approval steps and keeps
  its keys in plain files.
- `securityiq-agent` is the agent being tested. It connects to devcp
  exactly as it would to the real server.

You will use three windows: window 1 runs devcp, window 2 runs the agent,
window 3 is where you type test commands. On Windows, the CPU and memory
step (W14) is a single script in one administrator window, and it starts
both programs itself.

**Sending results back.** Every file named under "Send back" goes into one
folder (`C:\siq-test` on Windows, `~/siq-test` on Linux and Mac). At the
end, zip that folder and send it, with a short note of anything that
looked wrong. Do not include the `devcp-state` or `agent-state` folders:
they hold test keys.

---

## Part A: Windows

Use **Windows PowerShell** (the normal blue one, version 5.1). Type or
paste one line at a time. Do not join commands with `&&`: PowerShell 5.1
does not support it.

"Administrator window" means: Start menu, type `PowerShell`, right-click
**Windows PowerShell**, choose **Run as administrator**.

### W1. Get the code and build the programs

**Do** (normal window):

```powershell
New-Item -ItemType Directory -Force C:\src
New-Item -ItemType Directory -Force C:\siq-test
cd C:\src
git clone https://github.com/PTG-N/SecurityIQ.git securityiq
cd C:\src\securityiq
git checkout feature/endpoint-agent
git pull
cd C:\src\securityiq\agent\securityiq-agent
go version
$env:CGO_ENABLED = "0"
go build -o C:\siq-test\securityiq-agent.exe .\cmd\agent
go build -o C:\siq-test\devcp.exe .\cmd\devcp
Copy-Item -Recurse -Force .\rules C:\siq-test\rules
Copy-Item -Recurse -Force .\cmd\devcp\examples C:\siq-test\examples
git rev-parse HEAD | Out-File C:\siq-test\commit.txt
```

If the code is already there, skip `git clone` and run the rest.

**Pass:** `go version` prints `go1.24` or newer. The two `go build` lines
print nothing. `C:\siq-test` holds `securityiq-agent.exe` and `devcp.exe`.

**Send back:** `commit.txt`.

### W2. Unit tests (safe)

These touch only temporary folders and programs the tests create
themselves.

**Do** (normal window):

```powershell
cd C:\src\securityiq\agent\securityiq-agent
go test -count=1 ./... 2>&1 | Tee-Object -FilePath C:\siq-test\w2-all.txt
go test -count=1 -v ./internal/modules/respond/ ./internal/modules/telemetry/ ./internal/sensors/etw/ 2>&1 | Tee-Object -FilePath C:\siq-test\w2-windows.txt
```

**Pass:** every line starts with `ok` or says `no test files`. Some tests
print `SKIP`; that is expected.

**Send back:** `w2-all.txt` and `w2-windows.txt`.

### W3. Live event tracing (administrator)

This starts one trace session named `SecurityIQ-Telemetry-Test` (stopped
at the end), creates and deletes the registry key
`HKCU\Software\SecurityIQ-Test`, and makes **one failed sign-in** of a
made-up account `siq-test-nouser-...` (nothing is created or locked).

**Do** (administrator window):

```powershell
cd C:\src\securityiq\agent\securityiq-agent
$env:SECURITYIQ_ETW_LIVE = "1"
go test -count=1 -v -run "TestETWFileRegistryLive|TestSensorLive|TestAuxSourcesLive|TestSecurityLogLive|TestWFPEngineReadOnly|TestQuarantineStoreDACL|TestBlockProcess" ./internal/modules/telemetry/ ./internal/modules/respond/ 2>&1 | Tee-Object -FilePath C:\siq-test\w3.txt
Remove-Item Env:\SECURITYIQ_ETW_LIVE
auditpol /get /subcategory:"Logon","Logoff" | Tee-Object -FilePath C:\siq-test\w3.txt -Append
```

**Pass:** both packages end with `ok`. `w3.txt` contains a line like
`4625 seen: user=...\siq-test-nouser-... reason=unknown_user`. If it says
`SKIP ... failure auditing is off`, on a VM run
`auditpol /set /subcategory:"Logon" /success:enable /failure:enable` and
repeat this step.

**Send back:** `w3.txt`.

### W4. Start devcp (window 1)

**Do** (normal window, leave it open):

```powershell
cd C:\siq-test
.\devcp.exe serve
```

**Pass:** a banner `TEST CONTROL PLANE - NOT FOR PRODUCTION`, then
`devcp is listening`, an enrolment token, and two lines that start the
agent.

### W5. Enrol and run the agent (window 2)

**Do** (administrator window). Copy the two lines devcp printed; they look
like this, with devcp's token:

```powershell
cd C:\siq-test
$env:SECURITYIQ_ENROLMENT_SECRET = "<token printed by devcp>"
.\securityiq-agent.exe serve --server https://127.0.0.1:8443 --ca "C:\siq-test\devcp-state\ca.pem" --state C:\siq-test\agent-state
```

**Pass:** window 1 shows `ENROL ... enrolled` and then `HELLO`. Window 2
keeps running. Leave it open.

### W6. Check the device and load the test policy (window 3)

**Do** (normal window):

```powershell
cd C:\siq-test
.\devcp.exe devices
.\devcp.exe policy first examples\test-policy.json
.\devcp.exe devices | Out-File C:\siq-test\w6-devices.txt
```

**Pass:** one device with a recent LAST SEEN; `POLICY-ACK ... applied by
every module`; a `modules:` line where `telemetry` and `respond` are
`healthy`; a `command key:` line.

**Send back:** `w6-devices.txt`.

### W7. Posture report

**Do:** wait about a minute after W5, then:

```powershell
.\devcp.exe posture first | Out-File C:\siq-test\w7-posture.txt
```

**Pass:** pass and fail counts and a list of failing rules. `devices`
shows `posture=healthy`.

**Send back:** `w7-posture.txt`.

### W8. Block a program

**Do:**

```powershell
New-Item -ItemType Directory -Force C:\temp
Copy-Item C:\Windows\System32\notepad.exe C:\temp\siq-test.exe
.\devcp.exe send first BLOCK_PROCESS processName=siq-test.exe expiresAt=+3m
Start-Process C:\temp\siq-test.exe
.\devcp.exe events -type response_action | Out-File C:\siq-test\w8-events.txt
```

**Pass:** `send` prints `SUCCEEDED`. The program closes at once or never
appears. `w8-events.txt` has a line with `status=blocked` and
`trigger=blocklist_enforcement`. After 3 minutes and 15 seconds,
`Start-Process C:\temp\siq-test.exe` stays open, and
`.\devcp.exe events -type response_action` shows `trigger=block_expired`.

**Send back:** `w8-events.txt`.

### W9. Ransomware canaries

**Do** (single quotes are needed because of the `$`):

```powershell
Get-Item -Force 'C:\$SecurityIQ-Canary' | Select-Object FullName, Attributes
$f = Get-ChildItem -Force 'C:\$SecurityIQ-Canary' -Filter *.docx | Select-Object -First 1
[IO.File]::AppendAllText($f.FullName, "tripped")
Start-Sleep 15
.\devcp.exe events -type detection | Out-File C:\siq-test\w9-detection.txt
```

**Pass:** the folder exists with `Hidden` and `System` in Attributes.
`w9-detection.txt` shows `critical` with `rule=prevent.ransomware.canary`
and `change=modified`.

**Send back:** `w9-detection.txt`.

### W9a. Automatic quarantine (decision 10)

This uses a harmless test rule, `SIQ_Test_Marker`, which matches a small
text file holding one marker string. Nothing here is real malware. The
pilot policy turns on `prevent.auto_quarantine` (`min_severity` `high`,
`max_per_hour` 20).

**Do** (normal window, in `C:\siq-test`). First publish the test rule as a
pushed YARA set:

```powershell
$rule = @'
rule SIQ_Test_Marker : test
{
    meta:
        description = "SecurityIQ test marker (harmless)"
        severity = "high"
    strings:
        $m = "SIQ-TEST-MALWARE-MARKER-7F3A2C"
    condition:
        $m and filesize < 256
}
'@
$set = [ordered]@{
  format    = "securityiq.prevent.artefact/v1"
  kind      = "yara_set"
  version   = "siq-test-marker-1"
  issued_at = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
  payload   = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($rule))
}
$d = "C:\siq-test\devcp-state\artifacts\ARTIFACT_KIND_YARA_SET"
New-Item -ItemType Directory -Force $d | Out-Null
$set | ConvertTo-Json | Set-Content -Encoding ascii "$d\siq-test-marker-1"
.\devcp.exe update first ARTIFACT_KIND_YARA_SET siq-test-marker-1
Start-Sleep 60
.\devcp.exe results
.\devcp.exe policy first examples\pilot-policy.json
.\devcp.exe devices | Out-File C:\siq-test\w9a.txt
```

`devcp results` should show the update installed. `devices` should show
`prevent` healthy with `sets: yara_set:siq-test-marker-1`.

Then drop a marker file, scan its folder and check the result:

```powershell
New-Item -ItemType Directory -Force C:\siq-marker | Out-Null
Set-Content -NoNewline -Encoding ascii C:\siq-marker\siq-marker.txt "SIQ-TEST-MALWARE-MARKER-7F3A2C"
.\devcp.exe send first SCAN_PATH path=C:\siq-marker | Out-File -Append C:\siq-test\w9a.txt
Test-Path C:\siq-marker\siq-marker.txt | Out-File -Append C:\siq-test\w9a.txt
.\devcp.exe events -type detection | Out-File -Append C:\siq-test\w9a.txt
.\devcp.exe events -type response_action | Out-File -Append C:\siq-test\w9a.txt
```

**Pass:** `SCAN_PATH` succeeds with `1 malicious`. `Test-Path` prints
`False`: the file is gone. There is a `detection` line with
`rule=SIQ_Test_Marker`, and a `response_action` line with
`status=quarantined`, `rule=SIQ_Test_Marker`, `action=QUARANTINE_FILE` and
`cmd=auto-q...`. `.\devcp.exe events -type response_action -json` shows
`"automatic":true` and, under `raw_event`, `quarantine_id`, `detection`,
`detection_severity` `high`, `detected_by` `prevent` and `sha256`.

Restore the file with the quarantine id: the part of `cmd=` after `auto-`.

```powershell
.\devcp.exe send first RESTORE_FILE quarantineId=<q... id> | Out-File -Append C:\siq-test\w9a.txt
Get-Content C:\siq-marker\siq-marker.txt | Out-File -Append C:\siq-test\w9a.txt
.\devcp.exe policy first examples\test-policy.json
```

**Pass:** `RESTORE_FILE` prints `SUCCEEDED` and the file holds the marker
again. Do not scan the folder again after the restore: the pilot policy
would quarantine it again. Remove it with
`Remove-Item -Recurse C:\siq-marker`. The last line puts the test policy
back for the next steps.

**Send back:** `w9a.txt`.

### W10. Patch check (dry run)

Nothing is installed: the test policy allows installs only as a dry run.

**Do:**

```powershell
.\devcp.exe send first INSTALL_PATCHES patchIds=kb0000001 -wait 1800 | Tee-Object -FilePath C:\siq-test\w10.txt
```

**Pass:** `ACCEPTED` at once, then, after up to several minutes, a final
line. `SUCCEEDED: nothing to install: no requested id is missing` is a
correct result.

**Send back:** `w10.txt`.

### W11. Install and remove a small MSI (optional)

Do this only if you have a small MSI that you trust. The steps are in
`agent/securityiq-agent/cmd/devcp/README.md`, section 4 c).

**Pass:** `ACCEPTED`, then `SUCCEEDED`, for both install and uninstall.

**Send back:** the output of both `send` lines.

### W12. Collect a triage bundle

**Do:**

```powershell
.\devcp.exe send first COLLECT_ARTEFACT artefactId=triage -wait 300 | Tee-Object -FilePath C:\siq-test\w12.txt
.\devcp.exe uploads | Tee-Object -FilePath C:\siq-test\w12.txt -Append
```

Then, with the id from the `COMMAND` column:

```powershell
.\devcp.exe upload get <command_id> C:\siq-test\triage.bundle
Get-FileHash C:\siq-test\triage.bundle | Tee-Object -FilePath C:\siq-test\w12.txt -Append
```

**Pass:** `ACCEPTED`, then `SUCCEEDED` with a `sha256`. `uploads` shows
`complete`. `Get-FileHash` shows the same hash (upper case is fine).

**Send back:** `w12.txt` (not the bundle).

### W13. Rotate the command key

**Do:**

```powershell
.\devcp.exe devices
.\devcp.exe rotate-key -not-before +2m | Tee-Object -FilePath C:\siq-test\w13.txt
```

Wait 3 minutes, then:

```powershell
.\devcp.exe devices | Tee-Object -FilePath C:\siq-test\w13.txt -Append
.\devcp.exe send first REFRESH_POLICY | Tee-Object -FilePath C:\siq-test\w13.txt -Append
```

Then stop the agent in window 2 (Ctrl+C), start it again with the same
`serve` line, wait 30 seconds, and:

```powershell
.\devcp.exe devices | Tee-Object -FilePath C:\siq-test\w13.txt -Append
.\devcp.exe send first REFRESH_POLICY | Tee-Object -FilePath C:\siq-test\w13.txt -Append
```

**Pass:** `rotate-key` prints a new key hash. The `command key:` line in
`devices` changes to the start of that hash after about 2 minutes, and
stays changed after the restart. Window 1 shows `KEY ... now uses command
key` and `policy version ... re-signed`. Both `send` lines print
`SUCCEEDED`.

**Send back:** `w13.txt`, and the lines in window 2 that mention
`command key`.

### W14. CPU and memory over 30 minutes (one command)

The limits are **under 2% average CPU** (of the whole machine) and
**under 150 MB memory**.

One script does the whole step in **one administrator window**. It builds
fresh programs, starts devcp and the agent in the background, loads the test
policy, makes some light activity, measures the agent, and stops everything.
You do not need windows 1, 2 and 3 for this step.

**Before:** stop the agent and devcp from W4 to W13 if they are still running
(Ctrl+C in windows 1 and 2). The script refuses to start while an old
`securityiq-agent.exe` or `devcp.exe` is running. Instead of closing them,
you can add `-StopOld` to the command.

**Do** (administrator window). This is one line:

```powershell
powershell -ExecutionPolicy Bypass -File C:\src\securityiq\agent\securityiq-agent\cmd\devcp\scripts\windows-soak.ps1
```

It takes about 32 minutes. Leave the window open; you may use the VM
normally. For a quick try first, add ` -Minutes 5` to the end of the line.

What it does:

1. It checks that the window is elevated. If it is not, it says so and
   stops.
2. It builds both programs from `C:\src\securityiq` into a **new** folder,
   `C:\siq-run\<date-time>\bin`. Old programs in `C:\siq-test` are never
   used.
3. It starts devcp hidden, on free ports, and reads the agent address, the
   CA file and the enrolment token from `devcp status -json`.
4. It starts the agent hidden, with a new state folder, then waits for
   `ENROL` and `HELLO`. It loads `examples\test-policy.json` and waits up to
   90 s for every module to report `healthy`.
5. Every 10 seconds it:
   - starts `whoami` and a `ping` that the next round stops;
   - creates, appends to, renames and deletes small files in the temp folder;
   - looks up three DNS names;
   - every third round, makes one HTTPS request to www.microsoft.com.
6. Every 10 seconds it records the agent's CPU (as a share of all cores)
   and memory in `usage.csv`.
7. It stops the agent and devcp with Ctrl+Break, so they shut down
   properly. It does this at the end, after an error, and after Ctrl+C.
8. It writes `summary.txt`.

**Pass:** the last lines are

```
Send back this one folder (zip it). It holds no keys:
    C:\siq-run\<date-time>\send-back
```

and `summary.txt` in that folder starts with `RESULT PASS`, with
`cpu avg ... PASS` and `working set max ... PASS`.

`summary.txt` also shows:

- the health of each module at the start and at the end;
- the events devcp received, by type: there should be `process_start`,
  `process_exit`, `file_create` and `file_delete`, and on most VMs
  `dns_query` and `network_connect`.

If you stop the script with Ctrl+C, it still cleans up and writes the
summary, which then says `stopped early (Ctrl+C)`.

**Send back:** zip the `send-back` folder. Do not send the `private` folder
next to it: it holds the test keys and the agent state.

If the script itself fails (for example, PowerShell refuses to run it), use
the manual W14 below and say what the script printed.

**Optional, noisy machine.** This is the same step with a file flood
(thousands of file operations a second) for the whole run. It checks that
the agent sheds work instead of going over budget:

```powershell
powershell -ExecutionPolicy Bypass -File C:\src\securityiq\agent\securityiq-agent\cmd\devcp\scripts\windows-soak.ps1 -Minutes 10 -Noisy
```

A `FAIL` on CPU here is a useful result. Send that folder back as well.

#### W14 manual fallback (three windows)

Use this only if the script cannot run. It needs devcp running (W4) and the
agent running (W5).

**Do:** leave the agent running and use the VM normally. In window 3, run
this one line. It takes a sample every 10 seconds for 30 minutes:

```powershell
$n=[Environment]::ProcessorCount; $prev=(Get-Process securityiq-agent).TotalProcessorTime.TotalSeconds; 1..180 | ForEach-Object { Start-Sleep 10; $g=Get-Process securityiq-agent; $cpu=$g.TotalProcessorTime.TotalSeconds; [pscustomobject]@{Time=(Get-Date -Format s); CpuPercent=[math]::Round(($cpu-$prev)/10/$n*100,2); WorkingSetMB=[math]::Round($g.WorkingSet64/1MB,1); PrivateMB=[math]::Round($g.PrivateMemorySize64/1MB,1)}; $prev=$cpu } | Export-Csv C:\siq-test\w14-usage.csv -NoTypeInformation
```

Then:

```powershell
Import-Csv C:\siq-test\w14-usage.csv | ForEach-Object { [double]$_.CpuPercent } | Measure-Object -Average -Maximum | Tee-Object -FilePath C:\siq-test\w14-summary.txt
Import-Csv C:\siq-test\w14-usage.csv | ForEach-Object { [double]$_.WorkingSetMB } | Measure-Object -Average -Maximum | Tee-Object -FilePath C:\siq-test\w14-summary.txt -Append
```

**Pass:** CPU `Average` below 2. Memory `Maximum` below 150.

**Send back:** `w14-usage.csv` and `w14-summary.txt`.

### W15. RISK: firewall isolation test (VM only, snapshot first)

This cuts the VM off the network for about 30 seconds, then restores it.
Find the VM's default gateway first with `ipconfig` ("Default Gateway");
the examples use `192.168.1.1`.

**Do** (administrator window, on the VM console):

```powershell
cd C:\src\securityiq\agent\securityiq-agent
$env:SECURITYIQ_ISOLATION_TEST = "1"
$env:SECURITYIQ_ISOLATION_ALLOW = "192.168.1.1"
go test -count=1 -v -run "TestWFPIsolationLive|TestIsolationLive" ./internal/modules/respond/ 2>&1 | Tee-Object -FilePath C:\siq-test\w15.txt
Remove-Item Env:\SECURITYIQ_ISOLATION_TEST
Remove-Item Env:\SECURITYIQ_ISOLATION_ALLOW
netsh wfp show filters file=C:\siq-test\wfp-after.xml
Select-String -Path C:\siq-test\wfp-after.xml -Pattern "SecurityIQ isolation" | Measure-Object
```

**Pass:** `w15.txt` contains `isolated with N WFP filters`,
`re-isolated with N+2 WFP filters (with agent permit)`,
`agent executable as a non-SYSTEM user blocked as expected` (round 5,
SR2-03: the agent permit is limited to SYSTEM and the control-plane
endpoint, so an administrator's copy of the image gets nothing),
`curl.exe blocked as expected` and `--- PASS: TestWFPIsolationLive`.
For the SYSTEM half, run step (c1b) of
`docs/agent/proposals/windows-test-guide.md` too. The
last line shows `Count : 0` (nothing left behind).

If the run was interrupted and the VM stays offline: run the same
commands again (the test first removes what the earlier run left), or
revert the snapshot.

The longer check with the filter listing while isolated is in
`docs/agent/proposals/windows-test-guide.md`, step (c2). Do it if you
have time.

**Send back:** `w15.txt` and the `Count` line.

### W16. RISK: isolate the VM through the agent (VM only, snapshot first)

Isolation blocks **all** traffic except to devcp on this VM. It survives a
reboot and stopping the agent; only `RELEASE_ISOLATION` removes it. Use the
VM console, not Remote Desktop.

**Do** (window 3):

```powershell
.\devcp.exe send first ISOLATE_ENDPOINT | Tee-Object -FilePath C:\siq-test\w16.txt
.\devcp.exe devices | Tee-Object -FilePath C:\siq-test\w16.txt -Append
Test-NetConnection www.microsoft.com -Port 443 | Tee-Object -FilePath C:\siq-test\w16.txt -Append
.\devcp.exe send first RELEASE_ISOLATION | Tee-Object -FilePath C:\siq-test\w16.txt -Append
Test-NetConnection www.microsoft.com -Port 443 | Tee-Object -FilePath C:\siq-test\w16.txt -Append
```

Before the release, also run the SR2-03 escape check (round 5) from a
**standard-user** PowerShell (not elevated), while still isolated. It
starts a second copy of the agent executable as that user and makes it
connect out:

```powershell
$env:SECURITYIQ_SERVER = "https://1.1.1.1"
$env:SECURITYIQ_STATE_DIR = "$env:TEMP\siq-escape"
$env:SECURITYIQ_ENROLMENT_SECRET = "escape-test"
& "C:\Program Files\SecurityIQ\securityiq-agent.exe" enrol 2>&1 | Tee-Object -FilePath C:\siq-test\w16-escape.txt
Remove-Item -Recurse -Force "$env:TEMP\siq-escape"
```

**Pass:** the first `send` prints `SUCCEEDED`; `devices` shows
`ISOLATED true` with LAST SEEN still updating; the first
`Test-NetConnection` shows `TcpTestSucceeded : False`. `w16-escape.txt`
shows a connection failure to `1.1.1.1:443` (for example "An attempt was
made to access a socket in a way forbidden by its access permissions" or a
timeout), **not** a TLS or HTTP error, which would mean it got through.
After the release:
`SUCCEEDED` and `TcpTestSucceeded : True`. If the release fails, revert
the snapshot.

Round 5 (SR2-04) also limits DNS, DHCP and the allow hosts by account.
While isolated, before the release, in the same standard-user window:

```powershell
Resolve-DnsName www.microsoft.com 2>&1 | Tee-Object -FilePath C:\siq-test\w16-dns.txt
nslookup www.microsoft.com (Get-DnsClientServerAddress -AddressFamily IPv4 | Select-Object -ExpandProperty ServerAddresses -First 1) 2>&1 | Tee-Object -FilePath C:\siq-test\w16-dns.txt -Append
```

Expected: `Resolve-DnsName` answers (through the DNS client service: the
documented residual channel), `nslookup` times out (a user process's own
DNS socket is blocked). If the VM has a VPN client, also run step (c4) of
`docs/agent/proposals/windows-test-guide.md`.

**Send back:** `w16.txt`, `w16-escape.txt` and `w16-dns.txt`.

### W17. Finish

Stop the agent (Ctrl+C in window 2) and devcp (Ctrl+C in window 1). Zip
`C:\siq-test` **without** `devcp-state` and `agent-state`, and send it.
Then revert the VM to its snapshot.

---

## Part B: Linux

Use a terminal on the VM console. Commands that need root start with
`sudo`. Before step L1, run `sudo nft list tables > /tmp/nft-before.txt`
so you can compare the firewall later.

### L1. Get the code, build, and record the system

**Do:**

```sh
mkdir -p ~/src ~/siq-test
cd ~/src && git clone https://github.com/PTG-N/SecurityIQ.git securityiq
cd ~/src/securityiq && git checkout feature/endpoint-agent && git pull
cd ~/src/securityiq/agent/securityiq-agent
export GOTOOLCHAIN=local
go version
CGO_ENABLED=0 go build -o ~/siq-test/securityiq-agent ./cmd/agent
CGO_ENABLED=0 go build -o ~/siq-test/devcp ./cmd/devcp
cp -R rules ~/siq-test/rules && cp -R cmd/devcp/examples ~/siq-test/examples
git rev-parse HEAD > ~/siq-test/commit.txt
(uname -a; cat /etc/os-release; systemctl --version | head -1; grep -E 'CONFIG_INET_DIAG_DESTROY|CONFIG_INET_UDP_DIAG|CONFIG_PROC_EVENTS' /boot/config-$(uname -r); ls -l /var/log/wtmp /var/log/btmp /run/utmp /run/systemd/resolve/io.systemd.Resolve.Monitor) > ~/siq-test/l1-system.txt 2>&1
```

Ubuntu needs `sudo apt install nftables`; RHEL has it.

**Pass:** `go version` prints `go1.24` or newer; the builds print nothing.

**Send back:** `commit.txt` and `l1-system.txt`.

### L2. Unit tests, as a normal user and as root

**Do:**

```sh
cd ~/src/securityiq/agent/securityiq-agent
go test -race ./... 2>&1 | tee ~/siq-test/l2-all.txt
sudo env PATH=$PATH GOTOOLCHAIN=local go test -race -v ./internal/sensors/linux/ ./internal/modules/telemetry/ ./internal/modules/respond/ 2>&1 | tee ~/siq-test/l2-root.txt
```

**Pass:** every package `ok`. In `l2-root.txt` these say `PASS`, not
`SKIP`: `TestProcessSensorNetlinkSeesSleep`, `TestProcConnectorENOBUFS`,
`TestSockDiagMatchesProcNet`, `TestFIMOverflowRescan`,
`TestFirewallIsolateAndReleaseInNetns`,
`TestIsolationResetsEstablishedConnections` (which logs
`software caused connection abort`), `TestParseRealWtmp`,
`TestParseRealBtmpAndUtmp`.

**Send back:** `l2-all.txt` and `l2-root.txt`.

### L3. Start devcp, enrol the agent, load a policy

**Do**, window 1:

```sh
cd ~/siq-test && ./devcp serve
```

Window 2, with the token devcp printed:

```sh
cd ~/siq-test
sudo env SECURITYIQ_ENROLMENT_SECRET=<token> ./securityiq-agent serve --server https://127.0.0.1:8443 --ca "$HOME/siq-test/devcp-state/ca.pem" --state /var/tmp/siq-agent-state
```

Window 3: create `~/siq-test/linux-policy.json` with this content:

```json
{
  "telemetry": {
    "enabled": true,
    "event_types": ["process_start", "process_exit", "network_connect", "network_listen",
      "dns_query", "file_create", "file_modify", "file_rename", "file_delete",
      "logon", "logoff"],
    "fim": { "paths": ["/etc/siq-fim-test", "/etc/sudoers"] }
  },
  "respond": { "enforce_blocklist": true, "allow_hosts": ["127.0.0.1"] }
}
```

then:

```sh
sudo mkdir -p /etc/siq-fim-test
cd ~/siq-test && ./devcp policy first linux-policy.json
./devcp devices | tee ~/siq-test/l3-devices.txt
```

**Pass:** `POLICY-ACK`; one device; `telemetry` healthy, its detail names
the sources (for example `inotify+wtmp+btmp+sock-diag+netlink-proc`;
Ubuntu 24.04 adds `resolved-varlink`); a `command key:` line.

**Send back:** `l3-devices.txt`.

### L4. Process events

**Do:**

```sh
for i in $(seq 20); do /bin/true; done; sleep 3
./devcp events -type process_start | grep -c ' true' | tee ~/siq-test/l4.txt
for i in $(seq 20000); do /bin/true; done
./devcp devices | tee -a ~/siq-test/l4.txt
```

**Pass:** the count is 20 or more. The agent is still running after the
20,000 starts. If `telemetry` shows degraded with `ENOBUFS`, it must be
healthy again about 5 minutes later.

**Send back:** `l4.txt`.

### L5. Network events

**Do:**

```sh
python3 -m http.server 8099 --bind :: &
curl -s -o /dev/null https://example.com/ ; curl -6 -s -o /dev/null https://example.com/
sleep 12; kill %1
./devcp events -type network_listen | grep 8099 | tee ~/siq-test/l5.txt
./devcp events -type network_connect -json | tail -5 | tee -a ~/siq-test/l5.txt
```

**Pass:** a `network_listen` on port 8099 by `python3`; a
`network_connect` to port 443 by `curl` (and an IPv6 one where the VM has
IPv6). Connections shorter than 10 seconds may be missing; that is a known
limit.

**Send back:** `l5.txt`.

### L6. DNS (Ubuntu 24.04 only)

**Do:**

```sh
resolvectl query example.org; getent hosts siq-test.invalid
./devcp events -type dns_query -json | tail -2 | tee ~/siq-test/l6.txt
```

**Pass (24.04):** a `dns_query` for `example.org`, and one for
`siq-test.invalid` with `rcode` 3. **Pass (22.04, RHEL 9):** no
`dns_query` events and `telemetry` still healthy.

**Send back:** `l6.txt`.

### L7. Logon, logoff and failed logon

**Do** (from another machine, or with `ssh localhost`; use a real local
account for `testuser`):

```sh
ssh testuser@<vm>          # log in, then type exit
ssh nosuchuser@<vm>        # type a wrong password 3 times
./devcp events -type logon -json | tail -4 | tee ~/siq-test/l7.txt
./devcp events -type logoff | tail -1 | tee -a ~/siq-test/l7.txt
```

**Pass:** a `logon` for `testuser` with `outcome` success; a `logoff` for
the same session; one `logon` per failed attempt for `nosuchuser` with
`outcome` failure.

**Send back:** `l7.txt`.

### L8. File events

**Do:**

```sh
cd /etc/siq-fim-test
sudo sh -c 'echo a > f1'; sudo mv f1 f2; sudo mkdir d; sudo mv d d2; sudo sh -c 'echo b > d2/x'
sudo rm f2; sudo mv d2/x /tmp/x-out; sudo mv /tmp/x-out ./back
cd ~/siq-test
./devcp events -json | grep -E 'file_(create|modify|rename|delete)' | tail -15 | tee ~/siq-test/l8.txt
```

**Pass:** `file_create` f1, `file_rename` f1 to f2, `file_rename` d to d2,
`file_modify` `d2/x`, `file_delete` f2, `file_delete` `d2/x`,
`file_create` `back`.

**Send back:** `l8.txt`.

### L8a. Automatic quarantine (decision 10)

This uses a harmless test rule, `SIQ_Test_Marker`, which matches a small
text file holding one marker string. Nothing here is real malware. The
pilot policy turns on `prevent.auto_quarantine` (`min_severity` `high`,
`max_per_hour` 20).

**Do**, window 3. First publish the test rule as a pushed YARA set:

```sh
cd ~/siq-test
cat > /tmp/siq-marker.yar <<'RULE'
rule SIQ_Test_Marker : test
{
    meta:
        description = "SecurityIQ test marker (harmless)"
        severity = "high"
    strings:
        $m = "SIQ-TEST-MALWARE-MARKER-7F3A2C"
    condition:
        $m and filesize < 256
}
RULE
mkdir -p devcp-state/artifacts/ARTIFACT_KIND_YARA_SET
printf '{"format":"securityiq.prevent.artefact/v1","kind":"yara_set","version":"siq-test-marker-1","issued_at":"%s","payload":"%s"}\n' \
  "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$(base64 -w0 /tmp/siq-marker.yar)" \
  > devcp-state/artifacts/ARTIFACT_KIND_YARA_SET/siq-test-marker-1
./devcp update first ARTIFACT_KIND_YARA_SET siq-test-marker-1
sleep 60
./devcp results
./devcp policy first ../securityiq/agent/securityiq-agent/cmd/devcp/examples/pilot-policy.json
./devcp devices | tee ~/siq-test/l8a.txt
```

(Use the path of `pilot-policy.json` in your clone.) `devcp results`
should show the update installed; `devices` shows `prevent` healthy with
`sets: yara_set:siq-test-marker-1`.

Then drop a marker file, scan its folder and check the result:

```sh
mkdir -p ~/siq-marker
printf 'SIQ-TEST-MALWARE-MARKER-7F3A2C' > ~/siq-marker/siq-marker.txt
./devcp send first SCAN_PATH path=$HOME/siq-marker | tee -a ~/siq-test/l8a.txt
ls -l ~/siq-marker | tee -a ~/siq-test/l8a.txt
./devcp events -type detection | tail -3 | tee -a ~/siq-test/l8a.txt
./devcp events -type response_action -json | grep '"automatic":true' | tail -1 | tee -a ~/siq-test/l8a.txt
sudo ls -l /var/tmp/siq-agent-state/modules/respond/quarantine | tee -a ~/siq-test/l8a.txt
```

**Pass:** `SCAN_PATH` succeeds with `1 malicious`; `~/siq-marker` is
empty; a `detection` with `rule=SIQ_Test_Marker`; one `response_action`
JSON line with `"automatic":true`, `"command_id":"auto-q..."`,
`"response_status":"quarantined"` and, in `raw_event`, `quarantine_id`,
`detection` `SIQ_Test_Marker`, `detection_severity` `high`, `detected_by`
`prevent` and `sha256`; the quarantine folder holds `<id>.bin` as
`-rw-------` owned by root.

Restore it with the `quarantine_id`:

```sh
./devcp send first RESTORE_FILE quarantineId=<q... id> | tee -a ~/siq-test/l8a.txt
ls -l ~/siq-marker/siq-marker.txt | tee -a ~/siq-test/l8a.txt
./devcp policy first linux-policy.json
```

**Pass:** `RESTORE_FILE` prints `SUCCEEDED`; the file is back, owned by
you. Do not scan the folder again (it would be quarantined again); remove
it with `rm -r ~/siq-marker`. The last line puts the L3 policy back.

**Send back:** `l8a.txt`.

### L9. Rotate the command key

**Do:**

```sh
./devcp rotate-key -not-before +2m | tee ~/siq-test/l9.txt
sleep 180
./devcp devices | tee -a ~/siq-test/l9.txt
./devcp send first REFRESH_POLICY | tee -a ~/siq-test/l9.txt
```

Stop the agent in window 2 (Ctrl+C), start it again with the same line,
wait 30 seconds, then:

```sh
./devcp devices | tee -a ~/siq-test/l9.txt
./devcp send first REFRESH_POLICY | tee -a ~/siq-test/l9.txt
```

**Pass:** the `command key:` line changes to the start of the new hash
after about 2 minutes and stays changed after the restart; both `send`
lines print `SUCCEEDED`.

**Send back:** `l9.txt`.

### L10. CPU and memory over 30 minutes (one command: L-soak)

The limits are **under 2% average CPU** (of the whole machine) and
**under 150 MB memory**. One script does the whole step, like W14 on
Windows. You do not need windows 1, 2 and 3 for this step.

**Before:** stop the agent and devcp from L3 to L9 (Ctrl+C in windows 1 and
2), and an installed agent (`sudo systemctl stop securityiq-agent`). The
script refuses while an old `securityiq-agent` or `devcp` runs; add
`--stop-old` to have it stop them. It needs Go 1.24+ on root's PATH (or in
`/usr/local/go/bin`) and `python3`.

**Do** (one line, from the checkout):

```sh
sudo ~/src/securityiq/agent/securityiq-agent/cmd/devcp/scripts/linux-soak.sh
```

It takes about 33 minutes. For a quick try first, add ` --minutes 5`. Use
` --pilot` to load `examples/pilot-policy.json` instead of
`examples/test-policy.json`, or ` --policy FILE` for your own.

What it does:

1. Checks that it runs as root.
2. Builds both programs into a **new** folder
   `/var/tmp/siq-run/<date-time>/bin`.
3. Starts devcp on free loopback ports and reads the agent address, CA file
   and enrolment token from `devcp status -json`.
4. Starts the agent with `--ca` and a new state folder (the token only in
   the agent's environment), waits for `ENROL` and `HELLO`, loads the policy
   and waits up to 90 s for every module to report `healthy`.
5. Every 10 seconds: runs `true` and a `sleep` the next round stops;
   creates, appends to, renames and deletes small files in
   `/tmp/siq-soak-<time>`; looks up three DNS names; every third round, one
   HTTPS request (needs internet; a failure is only counted).
6. Every 10 seconds records the agent's CPU (share of all cores, from
   `/proc/<pid>/stat`) and RSS in `usage.csv`.
7. Stops the agent and devcp with SIGINT, also after an error or Ctrl+C
   (trap), and writes `summary.txt`.

**Pass:** the last lines are

```
Send back this one folder (zip it). It holds no keys:
    /var/tmp/siq-run/<date-time>/send-back
```

and `summary.txt` starts with `RESULT PASS`, with `cpu avg ... PASS` and
`rss max ... PASS`. The exit code is 0 on PASS. It also lists module health
at start and end, and the events devcp received by type (`process_start`,
`process_exit`, `network_connect` on most VMs).

**Send back:** `tar czf ~/l10-soak.tgz -C /var/tmp/siq-run/<date-time> send-back`.
Never send the `private` folder next to it (test keys, agent state).
Enrolment tokens in `devcp.log` are redacted.

**Optional, noisy machine:** add ` --minutes 10 --noisy` (a file flood for
the whole run). A `FAIL` on CPU there is a useful result; send it back too.

Smoke test of the script (release lane, 11 Dec 2026, Ubuntu 24.04, 2 CPUs,
3 minutes): `RESULT PASS`, cpu avg 0.12%, rss max 23.35 MB.

#### L10 manual fallback

The limits are **under 2% average CPU** of the machine and **under
150 MB memory**.

**Do:** run normal work meanwhile (a package update or a build). The
lines below take a sample every 10 seconds for 30 minutes:

```sh
n=$(nproc); pid=$(pgrep -f 'securityiq-agent serve' | head -1); hz=$(getconf CLK_TCK); echo "time,cpu_percent,rss_mb" > ~/siq-test/l10-usage.csv
prev=$(awk '{print $14+$15}' /proc/$pid/stat); for i in $(seq 180); do sleep 10; cur=$(awk '{print $14+$15}' /proc/$pid/stat); rss=$(awk '/VmRSS/{print $2}' /proc/$pid/status); echo "$(date +%T),$(echo "($cur-$prev)/$hz/10/$n*100" | bc -l | xargs printf '%.2f'),$((rss/1024))" >> ~/siq-test/l10-usage.csv; prev=$cur; done
awk -F, 'NR>1{c+=$2; if($3>m)m=$3; n++} END{printf "avg cpu %.2f%%, max rss %d MB\n", c/n, m}' ~/siq-test/l10-usage.csv | tee ~/siq-test/l10-summary.txt
```

(`bc` may need `sudo apt install bc` or `sudo dnf install bc`.)

**Pass:** `avg cpu` below 2%, `max rss` below 150 MB.

**Send back:** `l10-usage.csv` and `l10-summary.txt`.

### L11. RISK: isolate the VM (VM console only, snapshot first)

SSH drops during this step. Isolation comes back after a reboot until it
is released.

**Do** (on the console):

```sh
cd ~/siq-test
./devcp send first ISOLATE_ENDPOINT | tee ~/siq-test/l11.txt
sudo nft list table inet securityiq_isolation | tee -a ~/siq-test/l11.txt
curl -m 5 -s https://example.com/ ; echo "curl exit $?" | tee -a ~/siq-test/l11.txt
./devcp devices | tee -a ~/siq-test/l11.txt
./devcp send first RELEASE_ISOLATION | tee -a ~/siq-test/l11.txt
sudo nft list tables | tee -a ~/siq-test/l11.txt
diff /tmp/nft-before.txt <(sudo nft list tables) && echo "firewall tables unchanged" | tee -a ~/siq-test/l11.txt
curl -m 5 -s -o /dev/null -w '%{http_code}\n' https://example.com/ | tee -a ~/siq-test/l11.txt
```

**Pass:** `SUCCEEDED`; the table is listed; `curl exit` is not 0;
`ISOLATED true` with LAST SEEN still updating. After the release:
`SUCCEEDED`, no `securityiq_isolation` table, `firewall tables
unchanged`, and `200`. The longer version (open connection cut, reboot)
is in `docs/agent/proposals/linux-test-guide.md`, step 8. If the release
fails, revert the snapshot.

**Send back:** `l11.txt`.

### L12. Finish

Stop the agent and devcp (Ctrl+C). Zip `~/siq-test` **without**
`devcp-state`, and send it. Then revert the VM snapshot.

---

## Part C: Mac

Use Terminal. Commands with `sudo` ask for your password. Use a spare Mac
or a macOS VM for the whole part: step M13 can cut the Mac off the
network.

### M1. Get the code and build

**Do:**

```sh
mkdir -p ~/src ~/siq-test ~/siq-watch
cd ~/src && git clone https://github.com/PTG-N/SecurityIQ.git securityiq
cd ~/src/securityiq && git checkout feature/endpoint-agent && git pull
cd ~/src/securityiq/agent/securityiq-agent
go version
CGO_ENABLED=0 go build -o ~/siq-test/securityiq-agent ./cmd/agent
CGO_ENABLED=0 go build -o ~/siq-test/devcp ./cmd/devcp
cp -R rules ~/siq-test/rules && cp -R cmd/devcp/examples ~/siq-test/examples
git rev-parse HEAD > ~/siq-test/commit.txt; sw_vers >> ~/siq-test/commit.txt; uname -m >> ~/siq-test/commit.txt
```

**Pass:** `go1.24` or newer; the builds print nothing.

**Send back:** `commit.txt`.

### M2. Unit tests (no root needed)

**Do:**

```sh
cd ~/src/securityiq/agent/securityiq-agent
go test ./... 2>&1 | tee ~/siq-test/m2.txt
```

**Pass:** every package `ok` or `no test files`.

**Send back:** `m2.txt`.

### M3. Start devcp and enrol

**Do**, window 1:

```sh
cd ~/siq-test && ./devcp serve
```

Window 2, with devcp's token:

```sh
cd ~/siq-test
sudo env SECURITYIQ_ENROLMENT_SECRET=<token> ./securityiq-agent serve --server https://127.0.0.1:8443 --ca "$HOME/siq-test/devcp-state/ca.pem" --state /var/tmp/siq-agent-state
```

**Pass:** window 1 shows `ENROL ... enrolled` and `HELLO`.

### M4. Load the Mac policy

**Do:** copy `examples/test-policy.json` to `examples/mac-policy.json`
and, in the copy, replace the `telemetry` line with this one (put your
own user name in the path):

```json
"telemetry": { "enabled": true, "poll_interval_seconds": 2, "event_types": ["process_start", "process_exit", "file_create", "file_delete", "file_rename", "fim_change", "network_connect", "network_listen", "logon", "logoff"], "fim": { "paths": ["/Users/YOUR-NAME/siq-watch"] } },
```

Then, in window 3:

```sh
cd ~/siq-test
./devcp policy first examples/mac-policy.json
./devcp devices | tee ~/siq-test/m4.txt
```

**Pass:** `POLICY-ACK`; `telemetry` and `respond` **healthy**; a
`command key:` line.

**Send back:** `m4.txt`.

### M5. Process and file events

**Do:**

```sh
/bin/sleep 5
echo hello > ~/siq-watch/a.txt
mv ~/siq-watch/a.txt ~/siq-watch/b.txt
rm ~/siq-watch/b.txt
sleep 5
./devcp events | tail -20 | tee ~/siq-test/m5.txt
```

**Pass:** `process_start` for `sleep` with path `/bin/sleep`, then
`process_exit`; `file_create`, `file_rename` and `file_delete` for the
files in `siq-watch`.

**Send back:** `m5.txt`.

### M6. Network events

**Do:**

```sh
curl -sS -o /dev/null --limit-rate 20k https://www.apple.com/library/test/success.html
nc -l 7777 &
sleep 8; kill %1
./devcp events -type network_connect | tail -3 | tee ~/siq-test/m6.txt
./devcp events -type network_listen | grep 7777 | tee -a ~/siq-test/m6.txt
```

**Pass:** a `network_connect` to port 443 by `curl`; a `network_listen`
on port 7777 by `nc`.

**Send back:** `m6.txt`.

### M7. Logon and logoff

**Do:** open a new Terminal tab, type `exit` in it, then:

```sh
sleep 5
./devcp events -type logon | tail -2 | tee ~/siq-test/m7.txt
./devcp events -type logoff | tail -2 | tee -a ~/siq-test/m7.txt
```

**Pass:** a `logon` and a `logoff` for your user with the same `ttys`
name.

**Send back:** `m7.txt`.

### M8. Block a program

**Do:**

```sh
cp /bin/sleep /tmp/siq-test
./devcp send first BLOCK_PROCESS processName=siq-test expiresAt=+3m
/tmp/siq-test 60
./devcp events -type response_action | tail -2 | tee ~/siq-test/m8.txt
```

**Pass:** `SUCCEEDED`; `/tmp/siq-test` is killed within about 2 seconds
(on a Mac the program is stopped just after it starts, not before);
`status=blocked`, `trigger=blocklist_enforcement`.

**Send back:** `m8.txt`.

### M9. Stop one process

**Do:**

```sh
/bin/sleep 300 &
./devcp send first TERMINATE_PROCESS pid=$! processName=sleep | tee ~/siq-test/m9.txt
./devcp send first TERMINATE_PROCESS pid=1 processName=launchd | tee -a ~/siq-test/m9.txt
```

**Pass:** the first `SUCCEEDED`; the second `FAILED` with "refused".

**Send back:** `m9.txt`.

### M10. Quarantine and restore

**Do:**

```sh
echo test > ~/siq-watch/q.txt
shasum -a 256 ~/siq-watch/q.txt
./devcp send first QUARANTINE_FILE path=$HOME/siq-watch/q.txt sha256=<hash from shasum> | tee ~/siq-test/m10.txt
sudo ls -l /var/tmp/siq-agent-state/modules/respond/quarantine | tee -a ~/siq-test/m10.txt
./devcp send first RESTORE_FILE quarantineId=<id from the result> | tee -a ~/siq-test/m10.txt
ls -l ~/siq-watch/q.txt | tee -a ~/siq-test/m10.txt
```

**Pass:** the file disappears, shows in the quarantine folder as
`-rw-------` owned by root, and is back after the restore.

**Send back:** `m10.txt`.

### M11. Rotate the command key

**Do:** as in Linux step L9, with `~/siq-test/m11.txt` as the file name.

**Pass:** as in L9.

**Send back:** `m11.txt`.

### M12. CPU and memory over 30 minutes

**Do:** keep the `mac-policy.json` policy loaded and use the Mac normally:

```sh
n=$(sysctl -n hw.ncpu); pid=$(pgrep -f 'securityiq-agent serve' | head -1); echo "time,cpu_percent,rss_mb" > ~/siq-test/m12-usage.csv; for i in $(seq 180); do ps -o %cpu=,rss= -p $pid | awk -v n=$n -v t=$(date +%H:%M:%S) '{printf "%s,%.2f,%.1f\n", t, $1/n, $2/1024}' >> ~/siq-test/m12-usage.csv; sleep 10; done
awk -F, 'NR>1{c+=$2; if($3>m)m=$3; k++} END{printf "avg cpu %.2f%%, max rss %.0f MB\n", c/k, m}' ~/siq-test/m12-usage.csv | tee ~/siq-test/m12-summary.txt
```

**Pass:** `avg cpu` below 2%, `max rss` below 150 MB.

**Send back:** `m12-usage.csv` and `m12-summary.txt`.

### M13. RISK: isolate the Mac (spare Mac or Mac VM only)

Isolation cuts the Mac off the network except devcp. It survives stopping
the agent and comes back when the agent starts, even after a reboot. You
need the keyboard and screen (or the UTM window), not screen sharing.

**Do:**

```sh
sudo pfctl -s rules | grep 'com.apple' | tee ~/siq-test/m13.txt
./devcp send first ISOLATE_ENDPOINT | tee -a ~/siq-test/m13.txt
curl -m 5 -sS https://www.apple.com -o /dev/null; echo "curl exit $?" | tee -a ~/siq-test/m13.txt
./devcp devices | tee -a ~/siq-test/m13.txt
./devcp send first RELEASE_ISOLATION | tee -a ~/siq-test/m13.txt
curl -m 5 -sS https://www.apple.com -o /dev/null; echo "curl exit $?" | tee -a ~/siq-test/m13.txt
```

**Pass:** the first line shows `anchor "com.apple/*" all`. Isolate:
`SUCCEEDED`, `curl exit` not 0, `ISOLATED true`. Release: `SUCCEEDED`,
`curl exit 0`.

**If the release fails**, recover in this order:

```sh
sudo rm /var/tmp/siq-agent-state/modules/respond/isolation-intent.json
sudo pfctl -a com.apple/000.com.securityiq.isolation -F rules
```

If the network is still blocked, `sudo pfctl -d` turns pf off; a reboot
without the agent also clears it.

**Send back:** `m13.txt`.

### M14. Finish

Stop the agent and devcp (Ctrl+C). Zip `~/siq-test` **without**
`devcp-state`, and send it. Remove the test state with
`sudo rm -rf /var/tmp/siq-agent-state`.

---

## Part D: Level 2 (pilot server) checks in the console

For the Level-2 test against the pilot server (`docs/agent/DEPLOY-SERVER.md`)
the same checks can be done in the web console instead of `curl`. Sign in
as a user whose role holds the capability named in each step; a button you
may not use is shown as "Requires …". A panel marked **API pending** means
the server does not have that route yet
(`docs/agent/proposals/console-missing-apis.md`): use the `curl` in
DEPLOY-SERVER.md for that step.

### D1. Readiness (`endpoint:agent_manage`)

- **Do:** open **Agent Fleet** in the left menu. Press **Re-run readiness**.
- **Pass:** the badge says **Ready** and no red problem is listed. Yellow
  warnings are allowed but write them down.
- **Send back:** a screenshot of the readiness card.

### D2. Enrolment token (`endpoint:agent_manage`)

- **Do:** **Enrolment tokens** → Kind *Reusable*, Label `pilot wave 1`,
  Device group (e.g. `pilot-windows`), Max devices, Expires in 14 days →
  **Create token**. Press **Copy**, store the token in the deployment tool,
  then press **I have stored it: hide**.
- **Pass:** the token is shown once, in the yellow box, and never again
  (reload the page: the list shows the token without its value). An expiry
  above 90 days is refused before sending.
- **Send back:** a screenshot of the list (never of the token).

### D3. Policy (`agent_policy:publish`)

- **Do:** **Policies** → **Load pilot template**. Replace every `CHANGE-ME`
  value. Set the device group or leave it empty for the tenant default.
  **Review and publish…** → **Publish**.
- **Pass:** the green note gives the new version and `devices_targeted`
  above 0 once devices have enrolled (0 usually means a mistyped group).
  An unknown section name is refused before sending.

### D4. Enrol the pilot devices

- **Do:** install the agent with the token from D2 (Parts A–C). Then
  **Enrolment tokens** → the number under **Uses** → open each device.
- **Pass:** each device page shows its states (Online), **Module health**
  with every module `ok` or explained, and **Policy** applied = target.

### D5. Rule bundle and hash set (`endpoint:agent_manage`)

- **Do:** **Releases** → Kind *Rule bundle*, Version `2026.12.11.1`,
  platform and arch `any`, choose the file → **Publish release**. Repeat
  for *Hash set*. Then publish the same version again.
- **Pass:** the first publish shows size and SHA-256; the repeat shows a
  red **Refused: version not higher.** with the server's message. On a
  device page, **Command key and releases** lists the new versions after
  the next poll.

### D6. Commands, evidence and release of isolation (`response:execute`)

- **Do:** isolate a **VM** through the normal response flow (approval
  gates; not from the Agent Fleet pages). Open the VM's device page.
- **Pass:** **Recent commands** shows `ISOLATE_ENDPOINT` going issued →
  delivered → (accepted →) succeeded, and the device shows **Isolated**.
- **Do:** under **Reversals**, **Release isolation**, type a reason, issue.
- **Pass:** a `RELEASE_ISOLATION` command appears and succeeds, the
  Isolated state clears, and the audit log has `agent.reversal_issued`
  with your reason. A blank reason is refused.
- **Do:** after an approved `COLLECT_ARTEFACT`, **Evidence** (or the device
  page) → **Download**.
- **Pass:** the file downloads and the page shows the expected SHA-256;
  the audit log has `agent.artefact_downloaded`.

### D7. Key rotation (`config:write` and `endpoint:agent_manage`)

- **Do:** with all pilot devices online, **Key rotation** → **Start
  rotation…**, switch in 5 minutes, tick the box, **Start rotation**.
- **Pass:** the page shows the switch time, the grace end 24 h later and
  *Reporting new key* rising to all devices within a few polls.

### D8. Revoke a device (`endpoint:agent_manage`)

- **Do:** on a throw-away VM's device page, **Revoke device**, give a
  reason and type the hostname.
- **Pass:** the dialog reports certificates revoked and commands closed
  (and warns if the device was isolated); the agent's next calls are
  refused.

---

## What each part proves

| Area | Windows | Linux | Mac |
| --- | --- | --- | --- |
| Unit tests on the real OS | W2, W3 | L2 | M2 |
| Enrolment, policy, posture | W5–W7 | L3 | M3, M4 |
| Telemetry | W3 | L4–L8 | M5–M7 |
| Response actions | W8, W9 | L11 | M8–M10 |
| Patch, software, triage | W10–W12 | — | — |
| Command-key rotation (SR-22) | W13 | L9 | M11 |
| CPU and memory budget | W14 | L10 | M12 |
| Isolation (RISK) | W15, W16 | L11 | M13 |
| Pilot server through the console (Level 2) | D1–D8 | D1–D8 | D1–D8 |

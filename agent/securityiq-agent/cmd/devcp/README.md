# devcp: test control plane for the SecurityIQ agent

> **For testers:** the ordered checklist for every OS is now `docs/agent/TESTING.md`. This guide stays as the detailed reference.

**TEST ONLY. NOT FOR PRODUCTION.** Use devcp on a throwaway VM that you can
reset from a snapshot.

devcp is a small program that stands in for the SecurityIQ server. You run
it on the same VM as the agent. The agent connects to it exactly as it
would connect to the real server: same encryption, same signature checks.
From devcp's command line you then send the agent signed commands and
policies, and you read what the agent reports back.

What is different from the real server:

- No decision gates. Every command gets a made-up approval id, and devcp
  says so each time.
- devcp keeps its keys in plain files in `devcp-state`.
- It listens only on this machine (127.0.0.1) unless you add
  `-i-understand-this-is-a-test-server`.
- It refuses to start if the environment variable `SECURITYIQ_ENV` is
  `production`.

Before you start: **take a VM snapshot.**

---

## 1. Get the two programs

You need `securityiq-agent` (the agent) and `devcp`. Either a developer
gives you both files, or you build them yourself with Go 1.24.

### Windows (PowerShell 5.1)

Build on the VM (Go installed, repository at `C:\src\securityiq`):

```powershell
New-Item -ItemType Directory -Force C:\siq-test
cd C:\src\securityiq\agent\securityiq-agent
$env:CGO_ENABLED = "0"
go build -o C:\siq-test\securityiq-agent.exe .\cmd\agent
go build -o C:\siq-test\devcp.exe .\cmd\devcp
Copy-Item -Recurse -Force .\rules C:\siq-test\rules
Copy-Item -Recurse -Force .\cmd\devcp\examples C:\siq-test\examples
```

A developer can build the same files on a Mac or Linux machine:

```sh
cd agent/securityiq-agent
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -o out/securityiq-agent.exe ./cmd/agent
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -o out/devcp.exe ./cmd/devcp
```

Then copy `out\*.exe`, the `rules` folder and the `cmd\devcp\examples`
folder into `C:\siq-test` on the VM. If Windows blocks a copied file, run
`Unblock-File C:\siq-test\*.exe`.

### Mac (Terminal)

```sh
mkdir -p ~/siq-test
cd ~/src/securityiq/agent/securityiq-agent
CGO_ENABLED=0 go build -o ~/siq-test/securityiq-agent ./cmd/agent
CGO_ENABLED=0 go build -o ~/siq-test/devcp ./cmd/devcp
cp -R rules ~/siq-test/rules
cp -R cmd/devcp/examples ~/siq-test/examples
```

---

## 2. Start devcp

Open a PowerShell window ("window 1"). It shows everything the agent sends.

```powershell
cd C:\siq-test
.\devcp.exe serve
```

Mac:

```sh
cd ~/siq-test
./devcp serve
```

On first start devcp creates `devcp-state` (its test CA, keys and logs) and
prints a banner, the enrolment token and **the exact command to start the
agent**. Leave this window open.

Options you may need: `-key ed25519` (default is `p256`; only on first
start), `-token <text>` to choose the enrolment token.

The enrolment token works once. After an agent enrols, devcp prints a new
one. `.\devcp.exe token` shows the current one at any time.

---

## 3. Enrol and run the agent

Open a second PowerShell window **as Administrator** ("window 2"). Copy the
two lines devcp printed. They look like this:

```powershell
cd C:\siq-test
$env:SECURITYIQ_ENROLMENT_SECRET = "<token printed by devcp>"
.\securityiq-agent.exe serve --server https://127.0.0.1:8443 --ca "C:\siq-test\devcp-state\ca.pem" --state C:\siq-test\agent-state
```

Mac (Terminal, asks for your password):

```sh
cd ~/siq-test
sudo env SECURITYIQ_ENROLMENT_SECRET=<token> ./securityiq-agent serve --server https://127.0.0.1:8443 --ca "$HOME/siq-test/devcp-state/ca.pem" --state /var/tmp/siq-agent-state
```

`--ca` makes the agent trust only devcp's test CA. No check is switched off.
`--ca` is required: the agent refuses to start without a pinned CA, refuses
any `http://` server URL, and does not follow redirects. Release builds have
no way to skip TLS verification (`--insecure` works only in a binary built
with `-tags devtls`, which is never shipped).
The agent runs in the foreground; Ctrl+C stops it. Start it again with the
same command; it does not need a new token.

Open a third window ("window 3", PowerShell is fine without Administrator)
for the devcp commands below:

```powershell
cd C:\siq-test
.\devcp.exe devices
```

**Pass:** one device, recent LAST SEEN, and a modules line. Then load the
test policy:

```powershell
.\devcp.exe policy first examples\test-policy.json
```

**Pass:** `POLICY-ACK ... applied by every module`.

**Pass:** the `devices` modules line shows `posture=healthy` and a
`posture:` line with pass/fail counts a minute or so after start-up (the
first sweep). See the failing rules with:

```powershell
.\devcp.exe posture first
```

If `posture` shows degraded, the detail says why: before enrolment the
report is queued, and any delivery error leaves it queued until the next
sweep (every 60 minutes by default; restarting the agent sweeps at once).

Useful commands:

| Command | What it does |
| --- | --- |
| `.\devcp.exe devices` | Lists devices, CPU, memory, isolation, module health |
| `.\devcp.exe posture first` | Latest posture report: summary and failing rules |
| `.\devcp.exe events -f` | Shows events as they arrive (Ctrl+C to stop) |
| `.\devcp.exe events -type response_action` | Only one event type |
| `.\devcp.exe results` | Command results, policy acks, update states |
| `.\devcp.exe uploads` | Artefact bundles uploaded by `COLLECT_ARTEFACT` |
| `.\devcp.exe upload get <command_id> <file>` | Saves one uploaded bundle |
| `.\devcp.exe types` | Every command and its parameters |

Everything is also saved, one JSON object per line, in
`devcp-state\events.jsonl`, `devcp-state\results.jsonl` and (full posture
reports) `devcp-state\posture.jsonl`.

`send` waits up to 60 seconds for the result (change with `-wait`). A
long command first shows `ACCEPTED` and then its final result.

---

## 4. VM tests

### a) Block a program (Windows)

Needs `test-policy.json` loaded (it has `enforce_blocklist: true`).

```powershell
New-Item -ItemType Directory -Force C:\temp
Copy-Item C:\Windows\System32\notepad.exe C:\temp\siq-test.exe
.\devcp.exe send first BLOCK_PROCESS processName=siq-test.exe expiresAt=+3m
Start-Process C:\temp\siq-test.exe
```

**Pass:**

- `send` prints `SUCCEEDED`.
- The program closes at once (or never appears).
- `.\devcp.exe events -type response_action` shows a line with
  `status=blocked` and `trigger=blocklist_enforcement` for `siq-test.exe`.

Then wait 3 minutes and 15 seconds. **Pass:** a new `response_action` line
with `status=allowed` and `trigger=block_expired`, and
`Start-Process C:\temp\siq-test.exe` now stays open.

To lift a block early: `.\devcp.exe send first UNBLOCK_PROCESS processName=siq-test.exe`.

### b) Ransomware canaries

Windows: each fixed drive gets a hidden, system folder `X:\$SecurityIQ-Canary`.
Use single quotes, because of the `$`:

```powershell
Get-Item -Force 'C:\$SecurityIQ-Canary' | Select-Object FullName, Attributes
Get-ChildItem -Force 'C:\$SecurityIQ-Canary'
```

**Pass:** the folder exists on every fixed drive, `Attributes` includes
`Hidden` and `System`, and it holds the canary files.

Trip one by changing a canary file:

```powershell
$f = Get-ChildItem -Force 'C:\$SecurityIQ-Canary' -Filter *.docx | Select-Object -First 1
[IO.File]::AppendAllText($f.FullName, "tripped")
```

**Pass:** within about 10 seconds, `.\devcp.exe events -type detection`
shows `critical` with `rule=prevent.ransomware.canary` and `change=modified`.

Mac: the folder is `/var/lib/securityiq/canary`. Check it with
`sudo ls -la /var/lib/securityiq/canary`, and trip it with
`sudo sh -c 'echo tripped >> "$(ls -d /var/lib/securityiq/canary/*.docx | head -1)"'`.
The pass is the same.

### c) Install and remove a small MSI (Windows)

Use a small MSI that you trust and that may be freely redistributed. Put it
at `C:\siq-test\tool.msi`. Get its ProductCode (one line):

```powershell
$i = New-Object -ComObject WindowsInstaller.Installer; $db = $i.GetType().InvokeMember('OpenDatabase','InvokeMethod',$null,$i,@('C:\siq-test\tool.msi',0)); $v = $db.GetType().InvokeMember('OpenView','InvokeMethod',$null,$db,@("SELECT Value FROM Property WHERE Property='ProductCode'")); [void]$v.GetType().InvokeMember('Execute','InvokeMethod',$null,$v,$null); $r = $v.GetType().InvokeMember('Fetch','InvokeMethod',$null,$v,$null); $r.GetType().InvokeMember('StringData','GetProperty',$null,$r,1)
```

It prints something like `{12345678-ABCD-...}`. Add the package to devcp.
Keep the quotes round the GUID, because PowerShell treats `{...}` as code:

```powershell
.\devcp.exe package add testtool C:\siq-test\tool.msi --product-code "{12345678-ABCD-1234-ABCD-123456789ABC}" --name "Test Tool" --version 1.0
.\devcp.exe send first INSTALL_SOFTWARE softwareId=testtool -wait 600
```

**Pass:** `ACCEPTED`, then `SUCCEEDED`. The devcp window shows the agent
fetching the manifest and the package. The program appears in Settings >
Apps (or in Control Panel > Programs and Features).

```powershell
.\devcp.exe send first UNINSTALL_SOFTWARE softwareId=testtool -wait 600
```

**Pass:** `ACCEPTED`, then `SUCCEEDED`, and the program is gone.

The software id must be lower-case letters, digits, `.`, `_` or `-`.
Packages up to 2 GB are accepted. devcp and the agent stream them to disk
(the agent checks the size and SHA-256 against the signed manifest), so a
large MSI does not use more memory than a small one.

### d) Patch install (accepted, then final)

`test-policy.json` allows installs all day, as a **dry run** (nothing is
really installed).

```powershell
.\devcp.exe send first INSTALL_PATCHES patchIds=kb0000001 -wait 1800
```

**Pass:** `ACCEPTED` at once, then a final line after the agent has checked
Windows Update (this can take several minutes). `SUCCEEDED: nothing to
install: no requested id is missing` is a correct result. A real missing
update id appears in `.\devcp.exe events -type patch_status -json`.

### e) Isolate the VM, then release it (VM ONLY)

> **WARNING. Do this only on a disposable VM with a snapshot.**
> Isolation cuts **all** network traffic except to the hosts in the policy.
> Your **Remote Desktop / SSH session will drop**. Use the hypervisor's own
> console window (Hyper-V, VMware, VirtualBox, or the cloud provider's
> serial console). Isolation **survives a reboot and stopping the agent**.
> Only `RELEASE_ISOLATION` removes it. If that fails, revert the snapshot.

The agent must keep talking to devcp while isolated, or you could not send
the release. The isolation always allows loopback traffic (127.0.0.1), and
the agent refuses to isolate unless `respond.allow_hosts` is not empty.
`test-policy.json` has:

```json
"respond": { "enforce_blocklist": true, "allow_hosts": ["127.0.0.1"] }
```

If devcp runs on another machine, put that machine's IP address in
`allow_hosts` instead, and load the policy again before isolating.

```powershell
.\devcp.exe send first ISOLATE_ENDPOINT
```

**Pass:**

- `SUCCEEDED`, and a `response_action` event with `status=isolated`.
- `.\devcp.exe devices` shows `ISOLATED true` and LAST SEEN keeps updating.
- `Test-NetConnection www.microsoft.com -Port 443` fails.

Release it:

```powershell
.\devcp.exe send first RELEASE_ISOLATION
```

**Pass:** `SUCCEEDED`, `ISOLATED false`, and `Test-NetConnection` works
again.

### f) CPU and memory over 30 minutes

Budget: **under 2% average CPU** (of the whole machine) and **under 150 MB
memory**.

**Windows: use the script.** `scripts\windows-soak.ps1` does the whole
step from one administrator window. It builds new programs, starts devcp
and the agent hidden, loads the test policy, generates activity, samples
the agent every 10 s, writes a PASS or FAIL summary and stops both programs
cleanly. See `docs/agent/TESTING.md` W14. It uses two devcp commands:

- `devcp status -json` gives the agent URL, the CA path, the enrolment
  token, device and module health, and event counts by type;
- `devcp interrupt <pid>` sends Ctrl+Break to the process's own console
  on Windows, or SIGINT elsewhere.

Manual fallback: let the agent run normally. In a PowerShell window, run
this one line. It takes a sample every 10 seconds for 30 minutes and writes
a CSV file:

```powershell
$n=[Environment]::ProcessorCount; $prev=(Get-Process securityiq-agent).TotalProcessorTime.TotalSeconds; 1..180 | ForEach-Object { Start-Sleep 10; $g=Get-Process securityiq-agent; $cpu=$g.TotalProcessorTime.TotalSeconds; [pscustomobject]@{Time=(Get-Date -Format s); CpuPercent=[math]::Round(($cpu-$prev)/10/$n*100,2); WorkingSetMB=[math]::Round($g.WorkingSet64/1MB,1); PrivateMB=[math]::Round($g.PrivateMemorySize64/1MB,1)}; $prev=$cpu } | Export-Csv C:\siq-test\agent-usage.csv -NoTypeInformation
```

Then summarise:

```powershell
Import-Csv C:\siq-test\agent-usage.csv | ForEach-Object { [double]$_.CpuPercent } | Measure-Object -Average -Maximum
Import-Csv C:\siq-test\agent-usage.csv | ForEach-Object { [double]$_.WorkingSetMB } | Measure-Object -Average -Maximum
```

**Pass:** CPU `Average` below 2, and memory `Maximum` below 150. Attach
the CSV file to the test report.

Mac (CPU is per core in `ps`, so the line divides by the number of cores):

```sh
n=$(sysctl -n hw.ncpu); pid=$(pgrep -f 'securityiq-agent serve' | head -1); echo "time,cpu_percent,rss_mb" > ~/siq-test/agent-usage.csv; for i in $(seq 180); do ps -o %cpu=,rss= -p $pid | awk -v n=$n -v t=$(date +%H:%M:%S) '{printf "%s,%.2f,%.1f\n", t, $1/n, $2/1024}' >> ~/siq-test/agent-usage.csv; sleep 10; done
```

### g) Collect a triage bundle and save the upload

> The `collect` module uploads the bundle after it completes the command
> (merged; the Linux soak of 10 Dec 2026 uploaded a triage bundle this way).

```powershell
.\devcp.exe send first COLLECT_ARTEFACT artefactId=triage -wait 300
.\devcp.exe uploads
.\devcp.exe upload get <command_id> C:\siq-test\triage.bundle
```

`<command_id>` is the `COMMAND` column of `devcp uploads` (the same id that
`send` printed).

**Pass:**

- `send` shows `ACCEPTED`, then `SUCCEEDED` with the bundle's `sha256`.
- The devcp console shows `UPLOAD ... started` and then
  `UPLOAD ... complete: <bytes> bytes, sha256 <hex>, ref devcp-artefact-...`.
- `devcp uploads` shows the command as `complete`, all chunks held (for
  example `1/1`), and the same SHA-256 as the command result.
- `upload get` prints `saved ... (N bytes, sha256 ...)`. Check the file:
  `Get-FileHash C:\siq-test\triage.bundle` (Mac: `shasum -a 256`) gives the
  same hash.

devcp stores uploads under `devcp-state\uploads\<command_id>\`. It checks
every chunk's hash, the total size and SHA-256, and the `sha256` in the
command's final result; a mismatch is refused and shown on the console.
Bundles are capped at 200 MiB (the agent's `max_artefact_upload_bytes`).

### h) Rotate the command key

devcp makes a new command key. Every agent gets a signed rotation on its
next poll, switches to the new key at `not_before`, and still accepts the
old key for 24 hours after that.

```powershell
.\devcp.exe devices
.\devcp.exe rotate-key -not-before +2m
```

**Pass:**

- `rotate-key` prints `new ... command key <hash>`, the time it takes over
  and the time the old key is refused.
- The devcp window shows `SENT ... key rotation`.
- Before the take-over time, `devices` shows the old `command key:` hash.
- About 2 minutes later `devices` shows the new hash, the devcp window
  shows `KEY ... now uses command key` and `QUEUED ... policy version ...
  re-signed`, and `.\devcp.exe send first REFRESH_POLICY` prints
  `SUCCEEDED`.
- Stop the agent (Ctrl+C) and start it again with the same command:
  `devices` still shows the new hash and `send first REFRESH_POLICY`
  still succeeds.

Send back: the output of `rotate-key` and of `devices` before and after,
and the agent window lines that mention `command key`.

---

## What does not work yet

- **Mac:** blocking (a) and isolation (e) now work in user mode, but a
  blocked program is stopped about a second after it starts, not before.
  Network and logon events are not collected yet, so `telemetry` shows
  degraded. The Mac steps are in `docs/agent/proposals/macos-status.md`,
  section 4. Test isolation only on a spare Mac or a Mac VM. Software
  install (c) supports only MSI on Windows.
- devcp sends each command once. If the agent was offline until the command
  expired, devcp records it as `EXPIRED`. Send it again.

## Starting again

Stop both programs. Delete `C:\siq-test\agent-state` to make the agent
enrol again with a new token. Delete `C:\siq-test\devcp-state` to make
devcp create new keys; then you must also delete the agent state. Never
copy `devcp-state` anywhere else: it holds test keys.

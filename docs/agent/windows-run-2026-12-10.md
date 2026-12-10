# Windows run of 10 Dec 2026: failures, root causes, fixes

Evidence: `go test -count=1 ./...` on a Windows Server VM, Go 1.27.4
windows/amd64, **not elevated** (21 packages ok, 7 failed), and the
**elevated** run of the live tests with `SECURITYIQ_ETW_LIVE=1`
(`TestETWFileRegistryLive`: registry-full-path=false). Fixes are on branch
`lane/winfix-1`, one commit per package.

Three Windows rules explain most of these failures:

- An open file cannot be deleted or renamed over unless every handle on it
  shares delete (`FILE_SHARE_DELETE`). Go's `os.Open` does not share it.
- `t.TempDir` cleanup fails while any handle in the directory is open.
- `os.Rename` onto a file another handle has open fails, and an open of a
  file that is being renamed over can fail with "being used by another
  process".

## Failures

### 1. `internal/modules/respond`: restore reports failure after restoring

`TestRestoreKeepsOwnerAndDACL`, `TestQuarantineRestoreRoundTrip`,
`TestQuarantineStoreDACL`: "restored, but removing the stored copy failed
... being used by another process". This was a **product bug**: every
successful restore on Windows reported failure.

**Root cause.** `winPutBack` (`quarantine_windows.go`) opened the stored
copy with `os.Open`, deferred its close, and called `os.Remove` on it while
that handle was still open. The hash check in `Restore` had already closed
its own handle, so it was not involved.

**Fix.** The stored copy is opened by handle with DELETE access, without
following a reparse point, and with read-only sharing (nobody can change
it during the copy). After the copy, it is marked for deletion through
that same handle (`FileDispositionInfo`), and the handle is closed. The
object deleted is exactly the one copied. SR-03 is unchanged: the user-side
path is still handle-verified with `GetFinalPathNameByHandleW`, and no
links are followed. Unix was not affected (unlinking an open file is
allowed).

### 2. `internal/modules/collect`: `TestCollectionNotBlockedByUpload`

"open ...uploads.json: being used by another process".

**Root cause.** The test polled `uploads.json` with an unsynchronised
`os.ReadFile` while the uploader goroutine replaced it with `os.Rename`.
Handles were closed on every path; the problem was the overlap.

**Fix.** Every read and write of `uploads.json` goes through the module's
`fileMu` (`readUploadsFile`, `saveUploads`), and the tests read through the
same lock. On Windows the replace is retried briefly (five tries over
10-160 ms) for outside processes, such as an AV scanner, that hold the file
open for a moment.

### 3. `cmd/agent`: `TestServeRequiresPinnedHTTPS`

`commands\executed-commands.log` was still open at TempDir cleanup.

**Root cause.** The missing-CA refusal was already clean: it refuses
before any state is opened. The leak came from the test's `http://` case.
`agent.New` opened the replay log, then `controlplane.New` rejected the
non-https URL, and `New` returned without closing the log. Every other
error return after the replay store opened leaked it the same way. `join`
never closed the agent on any path.

**Fix.** `agent.New` closes the replay log on every failure return
(`internal/agent`; `TestNewRefusalClosesState` checks for leftover
descriptors on Linux). `join` defers `a.Close()` (`cmd/agent`). `serve`'s
`Run` already closed the agent on return.

### 4. `cmd/devcp`: `TestNonLoopbackRefused`

`posture.jsonl` was still open at TempDir cleanup.

**Root cause.** The refusals validate addresses before anything is opened.
In the test's success case, the server was closed field by field, and
`postureLog` (added later) was missed. `newServer` also returned with its
logs and listeners open when a step after the first log failed.

**Fix.** `server.close()` releases every listener and log. `newServer`
calls it on every failure return, `Serve` calls it on exit, and the test
uses it.

### 5. `internal/modules/prevent`: `TestArchiveNested`, `TestArchiveEncryptedAndCorrupt`

The VM showed an extra finding `bundle.tar!pkg/inner.zip=SIQ_Test_Marker`,
and a first finding with member `""`.

**Root cause.** This is Go-version-specific, not Windows-specific, and not
a path-separator problem: member names are joined with `!` from the raw
zip/tar names and never pass through `filepath`. Go 1.27's deflate writes
the small test sample as a *stored* (uncompressed) block, where Go 1.24
compresses it. The marker is then readable in the zip's raw bytes, and the
container's own rule scan repeats its member's match. In the second test
the repeat on the outer file sorts first, hence member `""`. This was
reproduced on Go 1.24 by writing the member with `zip.Store`.

**Decision (product behaviour).** Match ClamAV: one detection per piece of
content, and the same result whether a writer stores or deflates.

- A rule finding on a container (the file itself, or a nested archive
  member) is dropped when the same rule also matched a member inside it.
  The match is reported once, on the most specific member, with that
  member's SHA-256.
- A rule that matches the container but no member inside it is still
  reported on the container, for example data appended after the
  archive.
- Hash findings are never dropped: they identify distinct content.

**Also fixed (same package).** With `GODEBUG=zipinsecurepath=0`,
`zip.NewReader` returns `ErrInsecurePath` *together with a usable reader*,
and the engine skipped the whole archive. A zip with `../` member names,
typical of malicious archives, therefore went unscanned. Such archives are
now scanned. Member names are only reported, never used as paths.

New tests: `TestArchiveStoredMemberReportedOnce` (stored zip, nested stored
zip, marker appended after the archive) and
`TestArchiveInsecureMemberNamesScanned`. Both failed before the fix on
Go 1.24, and neither depends on the Go version's compressor.

### 6. `internal/sensors/esf`: `TestDiffDir`, `TestFirewallIsolateReleaseSequence`

**Root cause.** `DiffDir` is darwin path logic in a platform-neutral file,
and it used `filepath.Join`, so Windows produced `\w\b.txt`.
`pf_test.go:150` asserted 0600 files and a 0700 folder, which Windows
cannot represent (Go reports 0666/0777 there).

**Fix.** `DiffDir` uses `path.Join`. It is called only from
`kqueue_darwin.go`, where the result is identical. The mode assertions
are skipped on Windows, with a comment saying they check darwin-only
behaviour; the files must still exist. `pf.go`'s `filepath` use builds
real state-file paths on the host and is correct.

### 7. `internal/modules/telemetry`: registry key without its full path (elevated run)

`TestETWFileRegistryLive`: registry-full-path=false. File events were all
correct.

**Not a code regression.** Since f825631 (9 Dec), nothing has changed in
the registry mapping, the key tracker (`trackers.go`), the Kernel-Registry
provider set-up or the live assertion; windows round 4 (rate caps,
per-minute de-dup with `repeat_count`) touched only network and DNS
events. That run has the first full-path assertion this repository has
recorded. The STATUS line for 9 Dec covers process, file and registry
events, not the full key path.

**There is no KCB path to restore.** Microsoft-Windows-Kernel-Registry, the
provider a private session can enable, has no KCB create/rundown events;
those exist only in the classic NT Kernel Logger. The provider's
CreateKey/OpenKey events carry `KeyObject`, `BaseObject` and a relative
`RelativeName`, with `BaseName` normally empty. SetValueKey and CloseKey
carry only `KeyObject`, plus an empty or relative `KeyName`. The full
path must be built by correlating `KeyObject` and `BaseObject`, which the
tracker does.

**Root cause.** The tracker assumed events arrive in order. The sensor's
real-time session delivers each CPU's buffer when it flushes (FlushTimer
1 s) and does not merge buffers by time. When `reg.exe`'s thread moves
between CPUs, three things can happen:

- the SetValueKey arrives before the CreateKey that names its `KeyObject`
- the CreateKey arrives before the OpenKey of its base
  (`\REGISTRY\USER\<SID>`), which breaks the chain
- the CloseKey arrives before the SetValueKey, which removes the name
  first

Each leaves the relative `Software\SecurityIQ-Test`, which the test
rejects because it lacks the `HKU\` prefix.

**Fix (`trackers.go`, `sensor_windows.go`).**

- An entry whose base is not known yet is kept as (base, relative name)
  and resolved when the base's open arrives.
- A closed key is kept for 3 s before it is forgotten.
- A change event whose key is unknown is held for up to 3 s (at most 4096
  held). `Run` releases held events every 500 ms: resolved if the key is
  now known, otherwise as before (relative name, `key_resolved=false`).
  Everything held is emitted when the sensor stops.
- Keys opened before the session started still cannot be resolved; their
  events are now delayed by up to 3 s.

**Recorded-sequence tests.**

- `TestRegistryFullPathRecordedSequence` (runs on every OS) replays the
  `reg add HKCU\Software\SecurityIQ-Test /v probe` sequence: OpenKey of
  `\REGISTRY\USER\<SID>`, then CreateKey relative to it with an empty
  `BaseName`, then SetValueKey with an empty `KeyName`, then two
  CloseKeys. It replays this in order and in four reordered deliveries,
  and asserts `HKU\<SID>\Software\SecurityIQ-Test` with
  `key_resolved=true`.
- `TestRegistryUnknownKeyReleasedAfterHold` checks that an unknown key is
  released after the hold and that the hold limit is applied.
- `TestSensorRegistryReorderedRecords` (Windows) drives the reordered
  records through `handleRegistry`.

**Residual risk.** OpenKey and CloseKey decodes are still capped at
4000/s (`maxRegOpenDecodes`, a CPU-budget decision). On a host with more
registry opens than that, the open that names a key can still be sampled
away. The status detail then says "high-volume file/registry events
sampled (N skipped)". If the live test still fails, paste every
`registry_set key=... resolved=...` line and the `health:` line from its
output.

## Same bug classes elsewhere (sweep of the whole agent)

| Class | Found | Fix |
| --- | --- | --- |
| Files left open on early returns | `agent.New` replay log; devcp `newServer`; `join` (above) | as above; every other open in the agent closes on all paths |
| State files replaced while another goroutine reads them | `internal/agent`: modules read `<kind>/current` and `<version>.sig` (posture on every sweep) while an update or SR-22 re-sign renames over them, so an update could fail while a sweep was reading | `artMu` RWMutex orders reads and installs |
| | `internal/modules/software`: `installs.json` was read on the command goroutine while jobs replaced it; install and uninstall did unlocked load-modify-save; uninstall saved the copy loaded before msiexec, losing records written meanwhile (all OSes) | `recMu` with `readRecords` / `updateRecords`; uninstall re-reads under the lock; `TestInstallRecordsConcurrentUpdates` |
| `filepath` on non-OS paths | esf `DiffDir` (above). Archive members already use `!` and raw names | — |
| Mode assertions in tests that run on Windows | esf `pf_test.go` (above). Every other one is already behind `runtime.GOOS != "windows"` | — |

Checked and left as they are:

- Patch, inventory, collect-schedule, prevent-canary, FIM, policy and
  keyring state are read only at start or under the writer's own lock.
- Spool files have unique names.
- `health.json` is written by the agent and read by the separate
  apply-update process. A collision is transient: apply-update polls and
  treats a failed read as "not yet", and the writer retries.
- `staged.go` (agent binary `current`) is read by apply-update, another
  process. No in-process lock can cover it, and the release lane owns
  that hand-over.

## Go 1.24 (here) vs Go 1.27.4 (VM)

Only Go 1.24.7 is available here, and `go.mod` says `go 1.24`, which fixes
the GODEBUG defaults. No fix depends on behaviour that differs between the
two versions:

- **prevent:** the failure *was* a compressor difference. The fix makes
  findings independent of it, and the new test uses `zip.Store` explicitly.
  The `ErrInsecurePath` fix handles both `zipinsecurepath` settings; its
  test sets `GODEBUG` itself.
- **respond:** the fix uses its own `CreateFile` and `FileDispositionInfo`
  and does not depend on how `os.Open` or `os.Remove` share files in a
  given Go release.
- **collect, agent, software:** the mutexes work whatever `os.Rename`
  does on Windows.
- **telemetry:** ETW delivery order does not depend on Go.

What could not be verified here: the Windows behaviour itself. Every
package compiles for Windows (`GOOS=windows go test -c`), and the logic
of every fix is unit-tested on Linux with `-race`.

## Re-run on the VM

Update the checkout to `lane/winfix-1` first:

```powershell
cd C:\src\securityiq
git fetch origin
git checkout lane/winfix-1
git pull --ff-only
cd C:\src\securityiq\agent\securityiq-agent
New-Item -ItemType Directory -Force C:\siq-test | Out-Null
```

**1. Normal (not elevated) PowerShell:**

```powershell
cd C:\src\securityiq\agent\securityiq-agent
go version | Tee-Object -FilePath C:\siq-test\w4-all.txt
go test -count=1 ./... 2>&1 | Tee-Object -FilePath C:\siq-test\w4-all.txt -Append
go test -count=1 -v ./internal/modules/respond/ ./internal/modules/collect/ ./internal/modules/prevent/ ./internal/sensors/esf/ ./cmd/agent/ ./cmd/devcp/ 2>&1 | Tee-Object -FilePath C:\siq-test\w4-fixed.txt
```

Pass: every package line starts with `ok` or says `no test files`.

**2. Administrator PowerShell (live ETW; one trace session, the key
`HKCU\Software\SecurityIQ-Test` created and deleted, one failed sign-in of
a made-up account):**

```powershell
cd C:\src\securityiq\agent\securityiq-agent
$env:SECURITYIQ_ETW_LIVE = "1"
go test -count=1 -v ./internal/modules/telemetry/ ./internal/sensors/etw/ 2>&1 | Tee-Object -FilePath C:\siq-test\w4-live.txt
go test -count=1 -v -run "TestQuarantineStoreDACL|TestRestoreKeepsOwnerAndDACL|TestWFPEngineReadOnly|TestBlockProcess" ./internal/modules/respond/ 2>&1 | Tee-Object -FilePath C:\siq-test\w4-live.txt -Append
Remove-Item Env:\SECURITYIQ_ETW_LIVE
```

Pass: `--- PASS: TestETWFileRegistryLive` with a line
`registry_set key=HKU\S-1-5-21-...\Software\SecurityIQ-Test value=probe resolved=true`.
`TestSecurityLogLive` skips until Logon auditing is on. On the VM:
`auditpol /set /subcategory:"Logon" /success:enable /failure:enable`,
then repeat step 2.

**3. Isolation live tests: VM only, RISK.** Take a VM snapshot first. They
cut the VM off the network, and an interrupted run can leave it offline
until you run them again or revert the snapshot. They stay behind
`SECURITYIQ_ISOLATION_TEST=1`. Run them only on the VM console, as in
TESTING.md step W15:

```powershell
cd C:\src\securityiq\agent\securityiq-agent
$env:SECURITYIQ_ISOLATION_TEST = "1"
$env:SECURITYIQ_ISOLATION_ALLOW = "192.168.1.1"   # the VM's default gateway (ipconfig)
go test -count=1 -v -run "TestWFPIsolationLive|TestIsolationLive" ./internal/modules/respond/ 2>&1 | Tee-Object -FilePath C:\siq-test\w4-isolation.txt
Remove-Item Env:\SECURITYIQ_ISOLATION_TEST
Remove-Item Env:\SECURITYIQ_ISOLATION_ALLOW
```

Send back: `w4-all.txt`, `w4-fixed.txt`, `w4-live.txt` and, if run,
`w4-isolation.txt`.

## Run 2 (elevated, 10 Dec 2026, 16:26 IST)

Evidence: `2026-12-10-windows-run2-elevated.txt`, the elevated live block
of step 2 above. Fixes are on branch `lane/winfix-2`.

**That run was not on `lane/winfix-1`.** The telemetry package ran with
`-v` and listed every test, but not the three that 68da53d added
(`TestRegistryFullPathRecordedSequence`,
`TestRegistryUnknownKeyReleasedAfterHold`,
`TestSensorRegistryReorderedRecords`). The checkout was older than the
round-1 merge. The re-run steps below print the commit and check for a
round-2 test, so this cannot happen silently again.

### 8. `internal/modules/telemetry`: `TestSecurityLogLive`, "no 4625 within 20 s"

Logon auditing was on, and Windows recorded the 4625 (unknown user, type
3, `Advapi`/`Negotiate`, `TargetUserSid` S-1-0-0, `IpAddress` `-`). The
test logged no "parse:" line and no "other logon event" line, so the
callback never ran.

**Root cause (confidence: high that the subscription ended; medium on
the exact error, because the old test discarded it).** `Run` in
`sensors/etw/seclog_windows.go` drains at once, because the signal event
starts signalled. It calls `EvtNext` with a zero timeout. On an empty
pull subscription, `EvtNext` can answer `ERROR_INVALID_OPERATION` (4317)
with zero handles. Some builds answer `ERROR_TIMEOUT`. Elastic's
winlogbeat maps the same answer to "no more items" for the same reason.
`drain` accepted only `ERROR_NO_MORE_ITEMS` and treated anything else as
fatal, so `Run` returned on its first, empty wake-up, before the failed
logon. The test never read `Run`'s error and waited out the 20 s. In the
agent, `runLogons` logged "Security log subscription ended" and fell back
to WTS sessions, so failed logons (the brute-force signal) were never
reported on any machine.

**Ruled out with fixtures.** The query (`*[System[(EventID=...)]]` on
`Security`, future events only) does not filter on logon type or SID. The
parser handles the event namespace, `-` for address and port, and the
padded `LogonProcessName`. The mapper never drops a 4625 for its SID,
type or source: the noise rules apply to 4624/4634/4647 only.

**Fix.**
- `evtNextEmpty`: ERROR_NO_MORE_ITEMS, and ERROR_INVALID_OPERATION or
  ERROR_TIMEOUT with zero handles, end the drain, not the subscription.
- RPC_S_INVALID_BOUND halves the batch.
- The signal is reset before the drain, not after, so an event that
  arrives during a drain is not left waiting for the 1 s poll.
- Render failures are counted, with the last error kept, instead of
  being dropped silently.
- `SecLogSubscription.Stats()` reports wakes, signalled wakes, handles
  fetched, events delivered and render errors.
- `secLogonMapper.MapWhy` returns the drop reason. `Map` behaves as before.

**Self-explaining live test.** The live test logs these lines on every
outcome:
- `subscription: {Wakes Signalled Fetched Delivered RenderErrors LastRenderError}`
- `callbacks=... parse_errors=... by_event_id=... mapper_drops=...`
- `records for siq-test-nouser-...: N, dropped by the mapper as [...]`

It fails at once with `Run`'s error if the subscription ends early.

How to read a failure:
- `Fetched=0`: the subscription saw nothing (query, channel or access).
- `Fetched>0` and `Delivered=0`: rendering failed.
- `parse_errors>0`: parsing failed.
- `records for ...: 1` with a drop reason: the mapper dropped it.

**Fixtures** (`sensors/etw/testdata`, built from the VM's own records;
the subject account name is anonymised):
- `sec4625-vm-nouser.xml`
- `sec4624-vm-network.xml`
- `sec4634-vm-network.xml`

**Tests.**
- `TestParseSecEventVM` (etw) parses all three.
- `TestSecLogonVMFailedLogonOfUnknownUser` (telemetry) maps the 4625 in
  both modes. It checks the repeat within the window, a second unknown
  name, and an `ANONYMOUS LOGON` failure.
- `TestSecLogonVMNetworkLogonAndLogoff` (telemetry) checks the type-3
  logon de-dup and that the logoff of a network logon is not reported.
- `TestEvtNextEmpty` (etw, Windows) checks the EvtNext error mapping.

### 9. `internal/modules/respond`: restore "removing the stored copy failed ... used by another process"

`TestRestoreKeepsOwnerAndDACL` and `TestQuarantineStoreDACL` failed in
run 2. `TestQuarantineRestoreRoundTrip` failed in run 1, not elevated.

**Root cause (confidence: high).** These are the same failures as #1. The
run used code from before round 1, and its `os.Remove(src)` ran while the
same function's `os.Open` handle was still open. Round 1's message has the
same wording, so the error text alone cannot tell the two apart; the
missing round-1 tests can (see above).

**No other open handle was found.** We checked every handle on the stored
copy:
- `sha256File` in `Quarantine` and `Restore` closes its handle (`defer`).
- `SetNamedSecurityInfoW` / `GetNamedSecurityInfoW` (`protectQuarantinePath`,
  `daclSDDL`) close theirs inside the call.
- `winTakeOut` closes its file handle before returning.
- The tests' `openNoFollow`/`securityOfHandle` checks call `closeH`, and
  they open the original file, not the `.bin`.

A sharing violation is checked when a file is opened, so a handle that
does not share delete would have made the open of `sh` fail, not the
delete.

**Hardening (an on-access scanner can still hold a new file briefly).**
- `deleteByHandle` first uses `FileDispositionInfoEx` with
  `FILE_DISPOSITION_FLAG_DELETE|POSIX_SEMANTICS` (Windows 10 1709 /
  Server 2019 and later, NTFS). The name goes away when our handle
  closes, even while a scanner that shares delete still has the file open.
- It falls back to `FileDispositionInfo` on ERROR_INVALID_FUNCTION,
  ERROR_NOT_SUPPORTED or ERROR_INVALID_PARAMETER.
- Opening the stored copy, and deleting it, retry sharing violations for
  about 0.3 s (10 to 160 ms).
- If the open still fails, nothing has been restored, and the restore
  fails honestly.

**Honest status.** Once the file is back, a failure to remove the stored
copy is a `storedCopyLeftError` (Windows and Unix). `Restore` tries
`os.Remove` once more.

If the copy still stays, `RESTORE_FILE` reports **succeeded**. The
problem goes in `Detail` and `Output["warning"]`, and in the event's
`raw.warning`. This matches how `ISOLATE_ENDPOINT` reports a re-apply
record it could not write.

The previous "failed" status was false. A retry would also have been
refused, because the destination exists. The copy stays in the protected
store.

**Tests.**
- `TestRestoreLeftoverCopyIsAWarning` (every OS)
- `TestRestoreWhileStoredCopyHeld` (Windows): a scanner-like handle that
  shares delete does not affect the restore. A handle that does not share
  delete makes the restore fail before anything is restored, and the
  restore then works once that handle closes.

### Re-run (run 3)

Each block is self-contained. Blocks A and C run in a **normal** PowerShell
window. Block B needs an **Administrator** PowerShell window.

**A. Normal PowerShell: update to `lane/winfix-2`, check the checkout,
run the non-elevated respond and parser tests.**

```powershell
cd C:\src\securityiq\agent\securityiq-agent
git pull --ff-only
git fetch origin
git checkout lane/winfix-2
git pull --ff-only
git log -1 --oneline | Tee-Object -FilePath C:\siq-test\w5-all.txt
Select-String -Path internal\modules\respond\quarantine_windows_test.go -Pattern "func TestRestoreWhileStoredCopyHeld" | Tee-Object -FilePath C:\siq-test\w5-all.txt -Append
go version | Tee-Object -FilePath C:\siq-test\w5-all.txt -Append
go test -count=1 -v ./internal/modules/respond/ ./internal/sensors/etw/ 2>&1 | Tee-Object -FilePath C:\siq-test\w5-all.txt -Append
```

The `Select-String` line must print a match. If it prints nothing, the
checkout is stale: stop and fix the checkout first. Pass:
`TestQuarantineRestoreRoundTrip`, `TestRestoreKeepsOwnerAndDACL`,
`TestRestoreWhileStoredCopyHeld`, `TestRestoreLeftoverCopyIsAWarning`,
`TestParseSecEventVM` and `TestEvtNextEmpty` PASS.

**B. Administrator PowerShell: live Security log and elevated respond
tests (one failed sign-in of a made-up account).**

```powershell
cd C:\src\securityiq\agent\securityiq-agent
git pull --ff-only
git log -1 --oneline | Tee-Object -FilePath C:\siq-test\w5-live.txt
auditpol /get /subcategory:"Logon" | Tee-Object -FilePath C:\siq-test\w5-live.txt -Append
$env:SECURITYIQ_ETW_LIVE = "1"
go test -count=1 -v -run "TestSecurityLogLive|TestSecLogon|TestETWFileRegistryLive|TestRegistryFullPathRecordedSequence" ./internal/modules/telemetry/ 2>&1 | Tee-Object -FilePath C:\siq-test\w5-live.txt -Append
go test -count=1 -v -run "TestQuarantineStoreDACL|TestRestoreKeepsOwnerAndDACL|TestRestoreWhileStoredCopyHeld|TestWFPEngineReadOnly|TestBlockProcess" ./internal/modules/respond/ 2>&1 | Tee-Object -FilePath C:\siq-test\w5-live.txt -Append
Remove-Item Env:\SECURITYIQ_ETW_LIVE
```

Pass: `4625 seen: user=...\siq-test-nouser-... reason=unknown_user
type=network`, and `--- PASS` for every respond test. On a failure, the
`subscription:`, `callbacks=` and `records for` lines say where the event
stopped (see #8).

**C. Normal PowerShell: the whole suite.**

```powershell
cd C:\src\securityiq\agent\securityiq-agent
git pull --ff-only
go test -count=1 ./... 2>&1 | Tee-Object -FilePath C:\siq-test\w5-suite.txt
```

Pass: every package line starts with `ok` or says `no test files`.

Send back `w5-all.txt`, `w5-live.txt` and `w5-suite.txt`.

## Run 3 (Go 1.27.4, at 75505cc)

Evidence: `TestArchiveBombs` (`slow.zip`, no "time budget") and
`TestSensorRegistryReorderedRecords` (`got []` in 0.00s) failed in the
non-elevated suite; everything else, elevated tests included, passed.

### 10. `internal/modules/prevent`: `TestArchiveBombs` `slow.zip`

**Cause.** The test only. It set a 1 ns `MaxDuration` and relied on the
wall clock moving between `scanArchive` setting the deadline and
`member` checking it. On Windows `time.Now` can return the same reading for
the whole one-member scan, so `Now().After(deadline)` stayed false and the
archive completed. The product's budget check was correct.

**Fix.** `Engine` has an unexported `now` clock (nil means `time.Now`).
`archScan` reads the deadline and both budget checks (before each member,
and in `countReader` as bytes flow) from it. `slow.zip` now runs on an
engine whose clock moves forward 1 s on every reading, against a 1 ms
budget. The new `TestArchiveTimeBudgetClock` checks that a frozen clock
never stops a scan, and that a clock which expires mid-member stops the
scan in `countReader` with `Members: 1`. It checks no verdict, because Go
1.27 stores the small marker member, so the container's raw scan can see it
(#5). Production behaviour is unchanged.

### 11. `internal/modules/telemetry`: `TestSensorRegistryReorderedRecords`

**Cause.** A product bug, and the test exposed it correctly. When a
SetValueKey arrives before the CreateKey/OpenKey that names its
KeyObject, it carries an empty `KeyName`. In that case `mapRegistry`
resolved it to `""` and returned `ok=false` ("no key"). The sensor
therefore dropped the event before `keyTracker.hold` could see it, and the
later release had nothing to name. The OS-neutral
`TestRegistryFullPathRecordedSequence` passed because its `feedReg`
built the event itself and called `hold` directly, so it skipped
`mapRegistry`. The round-1 author never ran the Windows-only test. On a
real machine, a reordered `reg add` value lost its event entirely (the
live test passed because its records arrived in order).

**Fix.**
- When it has a resolver and a non-zero KeyObject, `mapRegistry` now maps
  a nameless record with an empty `Registry.Key`.
- A new OS-neutral `keyTracker.route` decides what to do with the event:
  - a resolved event is emitted now;
  - an unresolved event is held;
  - an event it cannot hold is emitted as is, or dropped if it has no name.
- `handleRegistry` and the test helper `feedReg` both call `route`, so the
  Linux test exercises the product path.
- `release` (the sensor's 500 ms tick) emits a held event as soon as its key
  resolves. If the key does not resolve within `keyHold` (3 s), it emits the
  event once as `key_resolved=false`. An event that still has no name gets
  the key `<unresolved KeyObject 0x...>` so that it passes `Validate`.
- The new `TestRegistryHeldEventTiming` runs on every OS with an injected
  clock. It checks that:
  - a late name is emitted resolved;
  - when the name never arrives, nothing is emitted up to 2.5 s and the
    event is emitted exactly once at 3 s;
  - a nameless event that cannot be held is dropped.
- `TestSensorRegistryReorderedRecords` uses the same injected clock and adds
  the never-named case through `s.handle`.

Verified here: `gofmt`, `go vet` (linux/windows/darwin), `go test -race
./...`, `GOOS=windows go test -c` for both packages, and the Windows build
of `./cmd/agent`. On the VM, re-run C above (the normal PowerShell suite).

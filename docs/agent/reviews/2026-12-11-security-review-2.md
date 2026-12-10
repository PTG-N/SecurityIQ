# Security review 2: SecurityIQ endpoint agent and agent-control plane

- **Date:** 11 Dec 2026
- **Reviewer:** independent review, round 2, lane `review-2`. I did not build any of this code.
- **Snapshot:** `feature/endpoint-agent` at `9c71857`. Every file:line below refers to that commit.
- **Previous review:** `2026-12-10-security-review.md`, snapshot `dca7646` (24 findings, SR-01 to SR-24).
- **Scope:**
  - every fix claimed for SR-01 to SR-24;
  - everything new since `dca7646` (439 files, about 45,000 lines). I concentrated on the areas the programme owner listed: command-key rotation, artefact upload and storage, Azure Blob, per-tenant releases, software install, Windows quarantine, WFP isolation, ETW and Security-log parsing, the Linux sensors, collect, prevent, devcp and the installers.
- **Method:**
  - I re-ran the four proofs of concept from round 1 against `9c71857`.
  - I read each fix and tried to get around it.
  - I wrote new proofs of concept (`docs/agent/reviews/poc2/`) and ran each one in a throw-away copy of the agent tree. None was added to a code folder.
  - I fuzzed ten new parsers for 60 seconds each (harnesses in `poc2/fuzz/`).
  - I ran the server's dependency-free wire self-check under Node 22 (26 checks pass) and the agent's rotation end-to-end tests with devcp.
  - Baseline: `gofmt -l` prints nothing, `go vet` is clean for linux, windows and darwin, and `go test -race ./...` passes (29 packages).
  - **Limit:** this sandbox is Linux. Every Windows behaviour below comes from reading the code against Microsoft's documented semantics; I mark those PLAUSIBLE. The server has no `node_modules`, so I traced the Nest services by reading them.

## Executive summary (for the programme owner)

**The fixes are real.** Of the 24 first-round findings, 20 are fixed and I could not get around them. Four are only partly fixed. None got worse. The round-1 proofs of concept now all fail, which is the correct result:

- the agent refuses `http://` and enrolment without a pinned CA;
- restore refuses a swapped folder;
- network (UNC) paths are refused in commands and policy;
- padding no longer hides a YARA match.

Approvals are now tied to the exact parameters, used once and short-lived. Artefact signatures carry a domain, the kind and the version, and downgrades are refused.

**The new code is careful.** The new areas held up under review:

- key rotation;
- per-tenant artefact releases;
- chunked uploads;
- handle-based quarantine on Windows;
- WinVerifyTrust with a write-locked package;
- the parsers.

The fuzzers found no crash or hang in any of the ten parsers.

**What I found** is mostly about what an attacker who is *already on a device* can still do, and what the telemetry does not show:

1. **Isolation on Windows can be escaped (High, SR2-03).**
   - By default, isolation lets any program built from the agent's own file reach any address on the internet over TCP.
   - Windows identifies "the agent" by its file path only. Any logged-in user can start a second copy of the agent and take control of it.
   - Malware on an isolated laptop can therefore keep talking to its operator.
   - A one-line policy change (`respond.isolation.allow_agent: false`) closes this for the pilot until the code is fixed.
2. **The old unauthenticated posture endpoint is still open (SR-01, partly fixed).**
   - It now writes only into the tenant named `default`.
   - If the pilot runs in that tenant, anyone who can reach the API can still fake "all controls pass" for pilot devices, and can create detections.
3. **Software install trusts any code-signing certificate by default (Medium, SR2-07).**
   - The agent now checks that the installer is validly signed. With the default policy, though, any signer in the world is accepted, and the publisher name approvers see is only a text match.
   - Setting `software.allowed_publishers` for the pilot closes this.
4. **Four detection blind spots** (Medium):
   - logons by accounts whose names end in `$` are never reported (SR2-05);
   - a burst of failed logons shows as a single failure (SR2-06);
   - archives that hit a limit are reported clean (SR2-08);
   - several common ways of typing a password on a command line still reach analysts unredacted (SR-10).
5. **Key rotation can be undone by moving the device clock back** (Medium, SR2-01).

Severity counts for new findings: Critical 0, High 1, Medium 6, Low 5, Info 2.

**Recommendation: a conditional GO** for a small internal pilot on IT-managed Windows and Linux devices, once the four blocking items in the last section are done. Three of the four are configuration or deployment settings, not code changes. Production needs the High and Medium items fixed and the VM measurements that are still missing.

## Fix verification: SR-01 to SR-24

**Legend:**

- **VERIFIED:** the fix is in place, the round-1 proof of concept (where there was one) now fails, and I found no way around it.
- **INCOMPLETE:** part of the finding remains; the bypass is given.
- **REGRESSED:** worse than before. None.

"Not on a VM" means the Windows- or macOS-specific part has not yet run on a real machine (`docs/agent/TESTING.md`).

| ID | Round-1 finding | Result | Evidence and remaining gap |
| --- | --- | --- | --- |
| SR-01 | Posture endpoint unauthenticated, writes into any tenant | **INCOMPLETE** | The agent now uses the authenticated `POST agent-control/posture` (`agent-control.controller.ts:223`), and cross-tenant routing is gone (`ingest.service.ts:114-117`). However, `POST /api/v1/agent/report` is still `@Public()` (`ingest.controller.ts:37-41`). It still writes posture snapshots, rule results, `authoritative` evidence (`ingest.service.ts:120-170`) and EDR detections for **any** `device_id`, with no existence check, into the `default` tenant. The authenticated route writes the same tables. If the pilot tenant is `default`, forgery of pilot devices' posture is unchanged. **Fix:** switch the v1 route off for agent-control deployments (an environment flag), or refuse every `DEV-` id on it. This needs the architect's sign-off (`modules/ingest`). |
| SR-02 | Approvals reusable, not bound to parameters | VERIFIED | `GATED_APPROVAL_SQL` (`wire/approval-sql.ts:57-65`): same type, same endpoint, at most 60 minutes old, no failed gate in the batch. `approvalParamsMatch` compares canonical agent-parameter strings exactly (`wire/approval-binding.ts:12-33`), and `agent_approval_use` has `UNIQUE (response_action_id)`. I found no undeclared-parameter or list-reordering bypass. |
| SR-03 | Restore and quarantine follow swapped parents (LPE) | VERIFIED (Windows not on a VM) | The PoC now fails: "a component of the folder path is a symbolic link". On Unix, every component is opened with `openat` and `O_NOFOLLOW`; the code checks the parent's identity, uses `O_EXCL`, never creates parents and drops set-id bits (`quarantine_unix.go`). On Windows, the code holds handles with `FILE_FLAG_OPEN_REPARSE_POINT` and checks `GetFinalPathNameByHandle` before writing. The parent is held without share-delete, and the file is renamed or deleted through its handle (`quarantine_windows.go:121-310`). Residual: hard links, see SR2-09. |
| SR-04 | UNC and device paths (NTLM coercion) | VERIFIED (server defence in depth still open) | The PoC fails for all four forms (`parameter "path": network (UNC), device or namespace paths are not allowed`, `must not contain '..'`). The prevent policy refuses a UNC rule path. `pathsafe` covers every slash spelling of `\??\` and `\GLOBAL??\`, and the server port has the same rules (`wire/pathsafe.ts`, interop vectors). Still open, as declared: the `QUARANTINE_FILE.path` pattern in `modules/response/action-catalogue.ts`. The agent refuses such paths anyway. |
| SR-05 | TLS fails open | VERIFIED | The PoC fails: `only https:// URLs are allowed`. `TrustConfig` requires a pinned CA and never uses the system roots (`controlplane/trust.go:37-50`). `InsecureSkipVerify` exists only under the `devtls` build tag (`devtls_on.go`), and the release workflow builds without it (`agent-release.yml:91-93`). Redirects are not followed (`client.go:126`). The installers refuse to run without a CA. |
| SR-06 | State directory takeover | VERIFIED (Windows not on a VM) | The installers take ownership and reset the whole tree (`install-agent.ps1:294-298`, `packaging/common/secure-dir`). The agent checks at start-up and before reading key files (`config/statedir*.go`, `CheckPrivateFile`). The agent-side check is narrower than it says; see SR2-10. |
| SR-07 | Raw artefact signatures, signing oracle | VERIFIED | `securityiq-artifact-v1` signing bytes bind the kind, version, platform, arch and SHA-256 (`agent/update.go:68-76`). The agent refuses a version that is not newer, per kind (`update.go:199-219`). The server's signer refuses bytes without a known domain (`command-key.service.ts:219-231`). Pushed kinds are served only from the device tenant's own registry rows and storage prefix (`artifact-release.ts:99-111`). Version numbers increase strictly per tenant and kind (`wire/artifact-version.ts:92-113`). |
| SR-08 | Software trust taken from the uploader | **INCOMPLETE** | Fixed: packages are private to the tenant that published them (`agent-software-catalog.service.ts`); the agent verifies the Authenticode signature and the ProductCode on a write-locked handle before `msiexec` (`software/install.go:410-449`). Remaining: `allowed_publishers` is empty by default, so **any** valid code-signing certificate is accepted, and the publisher check is a match on the CN string only. See SR2-07. |
| SR-09 | No device revoke | VERIFIED | `POST admin/devices/:deviceId/revoke` (`agent-control-admin.controller.ts:229`). The request guard refuses revoked devices (`agent-request.guard.ts:133-142`). Re-enrolment is refused after a device revoke or an operator certificate revoke (`agent-enrolment.service.ts:183-190`). |
| SR-10 | Redaction gaps; token on a command line | **INCOMPLETE** | The nine round-1 strings are now redacted. Eleven other common forms pass both the shared redactor and collect's (PoC `poc2/redaction_gaps2_test.go`): `sqlcmd -P`, `psexec -p`, `docker login -p`, `net use … /user:x PASS` (shared redactor), `smbclient -U user%PASS`, impacket `dom/user:PASS@host`, `ldapsearch -w`, `openssl -passin pass:`, `7z -pPASS`, `rdesktop -p`, `ConvertTo-SecureString "PASS"`. The high-entropy heuristic is only in collect, not in telemetry events. Also, `agent.wxs:13` still documents `msiexec … ENROLMENT_TOKEN=<token>`: a hidden MSI property stays out of the MSI log, but not out of 4688 or Sysmon records of the `msiexec` command line. Make `ENROLMENT_TOKEN_FILE` the only documented form. |
| SR-11 | YARA padding evasion | VERIFIED | The PoC now reports "still matched" for both padding forms. An exhausted budget is reported as `SIQ.Heuristics.Scan.Incomplete` (suspicious; `scan.go:371-376`). The same problem remains for archives, though: see SR2-08. |
| SR-12 | Posture probes through PATH | VERIFIED | Absolute System32 paths and a fixed `PATH` (`internal/collect/exec.go:92`, `:139`). |
| SR-13 | Predictable temp file | VERIFIED | The usage text is read from standard output in memory (`install-agent.ps1:156-169`, `apply-update.ps1:106-108`). |
| SR-14 | Adopted canary folder | VERIFIED (Windows not on a VM) | Owner and write checks run on every path, including a folder that already exists (`canary_folders.go:128-133`, `canary_owner_*.go`). |
| SR-15 | Rate limit before authentication; JSON parsed before authentication | **INCOMPLETE (as declared)** | The guard part is fixed: the bucket is keyed by the verified certificate, else by the client address, never by the unauthenticated device id (`agent-request.guard.ts:112-123`), and agent JSON is parsed after authentication. Still open: `main.ts:21-29` keeps the global 16 MB `express.json` limit (architect, decision 3). |
| SR-16 | Redirects followed | VERIFIED | `CheckRedirect: NoRedirects` (`trust.go:52-55`, `client.go:126`). |
| SR-17 | Tenant-wide approval check | VERIFIED | The same SQL as SR-02, bound to the action, type and target. |
| SR-18 | Protected-path prefix test | VERIFIED (Windows not on a VM) | Whole-component `PathWithin` on the canonical, final path, run again after the handle is opened (`responder_windows.go:285-288`, `quarantine_windows.go:182-187`). |
| SR-19 | Budget overshoots | VERIFIED | Agent binaries are streamed through hashing (`staged.go:34-80`). At most one deferred update per kind waits. |
| SR-20 | Hostname not validated | VERIFIED | `wire/hostname.ts`; `logSafe` for log lines. |
| SR-21 | ES256 malleability | VERIFIED (documented accepted risk) | One encoding (r‖s). The low-S form is stored. High S is accepted on purpose, and nothing is keyed on signature bytes. |
| SR-22 | No key rotation; DPAPI reported as keystore | VERIFIED, with new issues | Forged, replayed, cross-device, wrong-key and older-`not_before` rotations are all refused (`keyring.go:256-309`; the end-to-end tests pass). `KEY_BACKEND_DPAPI_MACHINE` is mapped. New problems in the design: SR2-01 and SR2-02. |
| SR-23 | Exec test by name only | VERIFIED | Every process-starting call site is listed and counted (`command_test.go:167-171+`). |
| SR-24 | Self-reported result stored as authoritative | VERIFIED | `authority: 'self_reported'` (`agent-command.service.ts:79-108`). |

**Totals:** 20 VERIFIED, 4 INCOMPLETE (SR-01, SR-08, SR-10, SR-15), 0 REGRESSED.

## New findings

**Severity:** my estimate, with a CVSS-style rationale.

**Status:**

- **CONFIRMED:** a proof of concept in `poc2/` ran and showed the behaviour.
- **PLAUSIBLE:** the code is as described, but exploitation depends on Windows behaviour or a deployment that I could not run here.

**Owner:** the lane named in the CLAUDE.md ownership table.

---

### SR2-03: WFP isolation lets any process started from the agent's image make outbound TCP connections to any address (isolation escape)

- **Severity:** High. AV:L/AC:L/PR:L/UI:N/S:C/C:H/I:N/A:N.
  - Isolation is the response used on a device believed to be compromised, so the attacker is by definition already running code there as a user.
  - The escape needs no privilege and defeats the control's whole purpose.
- **Status:** PLAUSIBLE.
  - The filter shape and the default are confirmed by the code and its tests.
  - That `FWPM_CONDITION_ALE_APP_ID` identifies a process only by its image path is documented WFP behaviour, but I did not run it on Windows.
- **Where:**
  - `internal/modules/respond/wfp_plan.go:372-380`: "permit agent": `ALE_APP_ID == agent exe` and `protocol == TCP`, with no address, port or user condition, at weight 11 above block-all;
  - `policy.go:64`: `AllowAgent: true` by default;
  - `wfp_windows.go:346-376`: the app id comes from `FwpmGetAppIdFromFileName0`;
  - the installer grants Users read and execute on `C:\Program Files\SecurityIQ` (`install-agent.ps1:494`).
- **Issue:**
  - The ALE app id is the NT path of the process image.
  - Any user can start `securityiq-agent.exe` (suspended, or with harmless arguments) and then inject code into that process, which they own: `WriteProcessMemory`/`CreateRemoteThread`, process hollowing, or a DLL load through the user's own environment.
  - That process matches the agent permit, so it can open TCP connections to any host and port while the machine is isolated.
  - Injection into the real agent (SYSTEM) needs admin, but it is not needed.
- **Impact:**
  - Malware on an isolated laptop keeps its command-and-control channel and can exfiltrate data, while the console shows the device as isolated.
  - Combined with SR-24, the agent's own "isolated" result is the only evidence.
- **Fix:**
  - Immediately, for the pilot: publish `respond.isolation.allow_agent: false`. The allow-host permits already cover the control plane, and the comment's reason ("changing addresses, artefact storage") can be met by listing those hosts.
  - In code:
    - add `FWPM_CONDITION_ALE_USER_ID` with a security descriptor that matches only `S-1-5-18` (`O:SYG:SYD:(A;;CC;;;SY)`);
    - restrict the permit to remote port 443 and to the resolved control-plane addresses;
    - keep `AllowAgent` off by default until both are in.
  - Add a VM test to `TESTING.md`: as a standard user, launch the agent exe and connect out while isolated; it must fail.
- **Owner:** windows (`wfp_plan.go`, `policy.go`, `wfp_windows.go`).

### SR2-01: A retired command key becomes the only accepted key again when the device clock goes back

- **Severity:** Medium. AV:N/AC:H/PR:H/UI:N/S:U/C:L/I:H/A:H.
  - The usual reason to rotate is that the old key is suspected compromised.
  - Exploiting this needs the old key, a way to deliver messages to the device, and control of its clock. Unauthenticated NTP on non-domain machines, a VM resumed from an old snapshot, or a bad RTC all move the clock.
  - The availability impact needs no attacker at all.
- **Status:** CONFIRMED (PoC `poc2/keyring_rollback_test.go` `TestPoC2RetiredKeyAcceptedAfterClockRollback`). After the grace period the agent restarts with the clock set back: the retired key verifies, the new key does not, and `command_key_sha256` reports the old key.
- **Where:**
  - `internal/agent/keyring.go:173-199`: `keysAt` and `currentAt` decide on the current wall clock every time;
  - `:64-71`: the record has no "retired" state;
  - `:225`, `:240`, `:250`.
- **Issue:** the agent never remembers that it has seen the grace period end. Any time before `not_before` maps back to "old key only".
- **Impact:**
  1. The retired key is trusted again for commands, policy and artefacts.
  2. The device reports the old key's hash. After the grace period the server refuses to sign anything for it (`wire/key-rotation.ts:148-150`), but the device is **not** flagged for re-enrolment, because the flag is set only once, by the sweep (`key-rotation-sql.ts:48-59`). It silently stops receiving commands and policy.
- **Fix:**
  - Persist the retirement. When `verify` or `CurrentSHA256` first runs at or after `not_before + 24 h`, write `retired_at` into the record, or keep a monotonic "latest time seen" high-water mark in the state directory and evaluate `keysAt` with `max(now, highWater)`. After that, never return `prev`.
  - Once the agent has used the new key as current (after `not_before`), never report the old one again.
  - Server: flag a device for re-enrolment whenever it reports the retired key after the grace period, not only at the sweep.
- **Owner:** core (`keyring.go`). The server flag is control-plane.

### SR2-04: Isolation still leaves outbound channels open to every process

- **Severity:** Medium. AV:L/AC:L/PR:L/UI:N/S:C/C:L/I:N/A:N. These are known, slower channels than SR2-03, but every one is open to unprivileged malware on an isolated host.
- **Status:** CONFIRMED for the rule shapes (code). Exploitation is PLAUSIBLE.
- **Where:**
  - Windows `wfp_plan.go`: `:366-370` DNS, `:362-364` DHCP, `:382-384` allow hosts;
  - Linux `sensors/linux/nftables.go:59-84`;
  - `respond/policy.go:179-190`: allow hosts are resolved by DNS at isolation time.
- **Issue:**
  1. DNS to the host's configured resolvers is allowed for every process. A recursive corporate resolver forwards anything to an attacker's authoritative server, so DNS tunnelling (iodine/dnscat-style) still works. The comment at `nftables.go:24-26` treats only "port 53 to anywhere" as a tunnel.
  2. Windows only: "permit dhcp out" is UDP local 68 → remote 67 to **any** address. Windows has no privileged ports, so a user process that can bind UDP 68 (when the DHCP client does not hold it exclusively) has a UDP channel to any internet host. Linux requires root to bind port 68, so there it is not a user-level channel.
  3. Allow-host permits are any process, any protocol, any port. If the control plane sits behind a shared front end (Azure Front Door, Application Gateway on shared IPs, a CDN), its addresses are shared with other sites, and the permit reaches them too.
  4. `allow_hosts` names are resolved through ordinary DNS at isolation time, so an on-path DNS spoof at that moment widens the allow list.
- **Fix:**
  - Document DNS as a residual channel, and offer `allow_dns: false` for high-confidence incidents.
  - On Windows, scope the DHCP permit to the DHCP client service: `ALE_USER_ID` for LocalService plus the svchost app id, or the service SID.
  - Scope allow-host permits to the agent's SYSTEM identity and port 443, except for entries marked as incident-response hosts.
  - Recommend IP literals for `allow_hosts`, and never a shared front-end address.
- **Owner:** windows (`wfp_plan.go`, `respond/policy.go`) and linux (`nftables.go`).

### SR2-05: Successful logons by any account whose name ends in `$` are dropped

- **Severity:** Medium. AV:N/AC:L/PR:H/UI:N/S:U/C:N/I:L/A:N. This is a detection blind spot for two well-known attacker techniques:
  - a hidden user named `something$`, which a domain or local admin can create and which `net user` does not list;
  - logons with a stolen or created machine account: NTLM relay, resource-based constrained delegation, or `MachineAccountQuota` abuse.
- **Status:** CONFIRMED (PoC `poc2/seclogon_blindspots_test.go`). Logon types 2, 3 and 10 by `CORP\backdoor$` from 10.9.9.9 are all dropped as `service_identity`.
- **Where:** `internal/modules/telemetry/seclogons.go:55-58`, which drops 4624, 4634 and 4647 records via `:155-156` and `:183-185`.
- **Issue:** `strings.HasSuffix(e.User, "$")` is used as "this is the machine itself". It matches every account with that name shape, from any source, for every logon type, including RDP (type 10) and interactive (type 2).
- **Fix:**
  - Drop only the local machine's own account: `e.User` equals `COMPUTERNAME$` and the source is loopback or empty, or the SID is in `serviceSIDs`.
  - Keep and report everything else, perhaps at a lower severity for network logons (type 3).
  - Never drop types 2, 7, 10 or 11.
- **Owner:** windows (platform-neutral telemetry code).

### SR2-06: A burst of failed logons is reported as a single failure

- **Severity:** Medium. AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N. Brute force and password spraying are the main things failed-logon telemetry exists to show.
- **Status:** CONFIRMED (PoC `TestPoC2BruteForceBurstCountLost`): 5,000 failed logons in 50 seconds give 1 event with no `repeat_count`.
- **Where:** `internal/modules/telemetry/dedup.go:41-66` (the count is emitted only when the same key recurs after the 60-second window, and is lost when the map is reset at `:58-62`); `seclogons.go:146-153`.
- **Issue:**
  - The suppressed count is held until the key recurs, which may never happen.
  - An attacker who stops within 60 seconds, or who rotates the source or username, is never counted.
- **Fix:**
  - Flush the pending counts when the window closes: a periodic sweep emits a summary event per key with `repeat_count`.
  - Also emit a threshold event, for example 10 failures in the window.
  - Do the same for the network-connection and DNS dedup that share this code.
- **Owner:** windows (`dedup.go`, `seclogons.go`).

### SR2-07: Software install trusts any code-signing certificate by default, and matches the publisher by CN string only

- **Severity:** Medium. AV:N/AC:L/PR:H/UI:R/S:C/C:L/I:H/A:H.
  - It needs an operator able to publish packages and an approval, so High privileges.
  - But the approver decides on names the uploader chose. Code from any signer then runs as SYSTEM.
- **Status:** CONFIRMED (trace). The decision logic and default are unit-tested (`install_test.go:398-449`). How `CertGetNameStringW` treats a subject with several CNs is PLAUSIBLE and not tested.
- **Where:**
  - `internal/modules/software/publisher.go:41-47`, `:61-96`;
  - `software.go:53-65`;
  - `verify_windows.go:145-156` (the CN only, through `CERT_NAME_ATTR_TYPE`);
  - server `agent-software-catalog.service.ts:18-24` (manifest product fields stored as uploaded).
- **Issue:**
  - With the default policy (`allowed_publishers` empty, `require_signed_packages` true), any MSI with a valid Authenticode signature from any CA in the machine store passes.
  - The manifest's publisher may be left empty, in which case no publisher comparison happens at all.
  - When the publisher is set, it only has to equal the signer CN exactly, and CNs are not unique: two companies can have the same legal name, enterprise CAs issue code-signing certificates with requester-chosen names, and Unicode lookalikes such as `Мicrosoft` (Cyrillic М) are valid CNs.
  - The product name and version approvers see are typed by the uploader; only the ProductCode is cross-checked against the package.
  - The policy has two similar keys with different meanings: `allow_publishers` (inventory, a case-insensitive glob) and `allowed_publishers` (install, exact). Setting the first does not restrict installs.
- **Fix:**
  - Pilot: publish `software.allowed_publishers` with the exact CNs of the vendors you install, and do not issue INSTALL_SOFTWARE without it.
  - Code:
    - pin the certificate (issuer plus serial or thumbprint, or the issuing CA's SPKI) rather than the CN;
    - refuse a subject with several CN values and non-ASCII or mixed-script CNs unless they are listed explicitly;
    - make an empty allow-list mean "refuse INSTALL_SOFTWARE", not "any signer";
    - have the server extract and show the signer, ProductName, Manufacturer and ProductVersion from the uploaded MSI so that approvers see the package's facts;
    - rename `allow_publishers` (for example `inventory_allow_publishers`), or refuse a policy that sets it without `allowed_publishers`.
- **Owner:** patch (`internal/modules/software`) and control-plane (upload metadata).

### SR2-08: An archive whose content sits past a limit, or is encrypted, is reported clean

- **Severity:** Medium. AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N. This is deterministic detection evasion for any malware author. It is the archive version of SR-11, which was fixed only for the rule budget.
- **Status:** CONFIRMED (PoC `poc2/archive_incomplete_clean_test.go`). All three cases give `verdict=clean` and no findings:
  - the marker as the 1,001st member (incomplete `more than 1000 members`);
  - the marker at nesting depth 4 (`nesting deeper than 3`);
  - the marker as an encrypted member (`encrypted=1`).
- **Where:**
  - `internal/modules/prevent/scan.go:398-410`: the verdict comes from findings only;
  - `archive.go:312`, `:327-329`, `:243`, plus the skip paths at `:234-296` and `:370-396`;
  - the limits at `archive.go:44-51`.
- **Issue:**
  - `Archive.Incomplete`, `Skipped` and `Encrypted` are recorded but never change the verdict.
  - The result is not cached (`scan.go:323`), so the next scan gives "clean" again.
- **Fix:**
  - Raise a `SIQ.Heuristics.Archive.Incomplete` finding (suspicious, low) whenever a limit stops expansion or a member is skipped for size or corruption.
  - Raise a separate finding for an encrypted member that has an executable or script extension.
  - Report both in the event.
- **Owner:** prevent.

### SR2-02: The stored rotation record certifies itself and is not anchored to the enrolment key

- **Severity:** Low. It needs write access to the state directory, which only SYSTEM, root or an administrator has after SR-06. Such an attacker can already replace `controlplane.json`. This is defence in depth, but the code's comment claims more than it does.
- **Status:** CONFIRMED (PoC `TestPoC2UnanchoredRotationRecord`). A record whose previous key the agent never held loads, and the attacker's key then verifies commands while the enrolment key does not.
- **Where:** `internal/agent/keyring.go:98-127` and `:149-171`. `keys()` verifies the record against the record's own `PreviousPublicKey`, and nothing compares that key with the enrolled key.
- **Fix:**
  - Keep the full chain from the enrolment key (one entry per accepted rotation) and verify each link at load.
  - At minimum, require that the first link's previous key equals `creds.CommandPublicKey`.
- **Owner:** core.

### SR2-09: Windows quarantine of a hard-linked file changes the other link's permissions and leaves the content in place

- **Severity:** Low. AV:L/AC:H/PR:L/UI:R/S:U/C:N/I:L/A:L. QUARANTINE_FILE needs an approved command.
- **Status:** PLAUSIBLE. Windows behaviour was not run here. Since 2019, Windows has refused to create a hard link to a file the user cannot write, which limits the first impact.
- **Where:** `quarantine_windows.go:193` (rename by handle moves one name); `quarantine.go:199-204` (`platformProtectStore(bin)` replaces the DACL of the shared file object). The Unix version copies and unlinks one name, so only the second impact applies there.
- **Issue:**
  - A file with several links keeps its content under the other names. Quarantine reports success, but the malware is still on disk.
  - The protected DACL applied to the stored copy is also applied to every other link.
- **Fix:**
  - Read `NumberOfLinks` from `GetFileInformationByHandle` (Unix: `st.Nlink`).
  - Refuse when it is greater than 1, or quarantine by copy-then-delete and report the other links.
  - Never change the DACL of an object with more than one link.
- **Owner:** windows (`quarantine*.go`), with linux and macos for `st.Nlink`.

### SR2-10: The Windows state-directory self-check ignores some ACE types and nested entries

- **Severity:** Low. The installer is the primary control and resets the whole tree. This only affects the agent's own fail-closed check.
- **Status:** CONFIRMED (trace).
- **Where:** `internal/config/statedir_windows.go:117-129` (owners of direct children only) and `:176-189` (only `ACCESS_ALLOWED_ACE_TYPE`). Allow-callback ACEs (types 9 and 11) and object ACEs (type 5) are skipped, although NTFS honours conditional allow ACEs.
- **Fix:**
  - Treat any allow ACE type other than 0 as unsafe.
  - Walk the tree (artefacts, module state) or at least the trust-bearing folders (`artifacts\`, `modules\`) for owners and explicit ACEs.
- **Owner:** core.

### SR2-11: Azure storage and authority URLs are not restricted to Azure hosts

- **Severity:** Low. Only someone who sets the API's environment can exploit it. It is still a cheap guard against a typo or a planted variable sending managed-identity tokens elsewhere.
- **Status:** CONFIRMED (trace).
- **Where:**
  - `artifacts/azure-blob.ts:105-114`: any `https://` host gets `Authorization: Bearer <storage token>`;
  - `keys/azure-key-vault.ts:103`: `AZURE_AUTHORITY_HOST` is used unchecked with the client secret or federated assertion;
  - `:121-123`: `IDENTITY_ENDPOINT` is used unchecked;
  - Key Vault URLs are checked for shape but not domain (`azure-key-vault.ts:161-163`).
- **Fix:** allow-list the hosts:
  - `*.blob.core.windows.net` (plus sovereign-cloud suffixes when configured) for storage;
  - `*.vault.azure.net` and `*.managedhsm.azure.net` for Key Vault;
  - `login.microsoftonline.com` (or the sovereign authority) for the authority;
  - `IDENTITY_ENDPOINT` only on `localhost`/`127.0.0.1`, as App Service sets it.
  - Refuse to start otherwise in production.
  - SSRF from tenant input: none. No tenant setting holds a URL (`wire/tenant-settings.ts`).
- **Owner:** control-plane.

### SR2-12: The MSI documentation puts the enrolment token on the `msiexec` command line

- **Severity:** Low. The fleet token expires, is capped and can be revoked, but it is reusable while valid.
- **Status:** CONFIRMED (documentation, `packaging/windows/agent.wxs:13`, `:21-31`).
- **Issue:**
  - `Hidden="yes"` keeps the property out of the MSI log only.
  - Intune, GPO and SCCM run `msiexec … ENROLMENT_TOKEN=…`, which Security event 4688 with command-line auditing, Sysmon event 1 and other EDRs record and forward to the SIEM.
- **Fix:** document only `ENROLMENT_TOKEN_FILE` (or a transform), and warn in the deployment guide.
- **Owner:** release.

### SR2-13 (Info): Another product's hard permit can override isolation

- **Where:** `wfp_plan.go:131-133`.
- **Issue:**
  - The sublayer weight is the maximum (0xFFFF), but Microsoft documents that a *hard permit* (a permit filter with its action right cleared) in another sublayer can be overridden only by a callout veto, not by a filter block.
  - VPN, ZTNA and other security products sometimes install hard permits for their own traffic.
- **Recommendation:** add a pilot test with Quest Global's standard VPN or ZTNA client installed. While isolated, traffic through the tunnel and from that product's process must fail. Record the result in `TESTING.md`.
- **Owner:** windows.

### SR2-14 (Info): The devcp test CA has no name constraints

- **Where:** `cmd/devcp/keys.go:211-226`.
- **Issue:**
  - devcp is well fenced:
    - loopback by default;
    - admin API loopback only;
    - refuses `SECURITYIQ_ENV=production`;
    - CN "SecurityIQ devcp TEST CA - not for production";
    - not built by the release workflow;
    - never installed in an OS trust store by any script or guide (I searched).
  - However, its CA can sign any name for one year, and its key sits in the devcp state folder. If a tester ever imports `ca.pem` into a machine trust store, that machine trusts it for every site.
- **Recommendation:**
  - Add `PermittedDNSDomains`/`PermittedIPRanges` (the `-host` names, `localhost` and loopback) and `ExtKeyUsage` server and client auth to the test CA.
  - Shorten its life to 30 days.
  - Add one line to `cmd/devcp/README.md`: never import `ca.pem` into a trust store.
- **Owner:** core.

## Areas reviewed with no new issue found

- **Key rotation:**
  - **Agent:** signature by the current key over length-prefixed bytes; device-bound; `not_before` strictly increasing; repeats are idempotent; a bad record stops the agent; `forgetRotation` runs on re-enrolment.
  - **Server:**
    - one active rotation per tenant (advisory lock plus a partial unique index);
    - the new key's SHA-256 is checked against the provider;
    - notices are signed by the OLD key and cached per device;
    - per-device key choice comes from the authenticated `command_key_sha256`;
    - the sweep flags devices for re-enrolment.
  - **Re-sign queue:** only the tenant's own release rows at the version the device reports, signed by the new key; abandoned at the grace end. A device lying about what it holds gains nothing.
- **Artefact upload:**
  - The size and SHA-256 are bound at the first chunk.
  - Every chunk has an exact length, index range and checksum, and is committed create-only (a conflict is refused).
  - Uploads are bound to the device's own COLLECT_ARTEFACT command and its window.
  - Assembly is checked against the declared size and SHA-256 and the command's final result.
  - Storage keys are `azblob:<tenant>/<uuid>` and opened only for the same tenant.
  - Blob names are made of UUIDs and integers, and checked again in `checkName`.
  - The tenant cap is re-checked at completion.
- **Per-tenant releases:** dotted-numeric versions strictly increasing per tenant and kind (database trigger plus an early check); bytes under `tenants/<uuid>/`; served only when the bytes' SHA-256 equals a registry row of the device's tenant.
- **Software install mechanics:**
  - one write-locked handle (no write, delete or rename sharing) from hashing through `msiexec`;
  - `GetFinalPathNameByHandle` compared with `GetLongPathName`, so links are refused;
  - WinVerifyTrust with whole-chain revocation checks and MD2/MD4 refused;
  - DLLs loaded by absolute System32 path;
  - a fixed MSI query;
  - the ProductCode taken from the package.
- **Windows quarantine and restore:** see SR-03. The POSIX delete falls back to the legacy delete on `ERROR_INVALID_FUNCTION`, `ERROR_NOT_SUPPORTED` or `ERROR_INVALID_PARAMETER` only. Retries are bounded (about 0.3 s) and limited to sharing violations. A stored copy left behind is reported as a warning, never as a failed restore.
- **Security-log parsing:**
  - each rendered event is capped at 64 KiB;
  - `encoding/xml`, which has a nesting limit;
  - unknown event ids are refused;
  - every value goes into JSON fields, so there is no structural injection;
  - the dedup and name tables are bounded at 16,384 keys.
  - Note for the console lane: `TargetUserName` and `WorkstationName` in 4625 records are chosen by the remote attacker. Escape them on display.
- **Linux sensors:**
  - **Proc connector:** datagrams not from the kernel (`nl_pid != 0`) are dropped and counted. The kernel refuses unprivileged unicast to the connector anyway.
  - **SOCK_DESTROY:** only sockets in the agent's network namespace, filtered by the allow-list callback.
  - **nftables:** a `delete table` / `table` script in one transaction; policy drop on input, output and forward at priority -10; `/0` allow prefixes refused; nft from fixed paths only.
  - **utmp/wtmp:** fixed 384-byte records, strings converted to valid UTF-8.
  - **FIM:** hashing uses `HashFileNoFollow` on regular files only.
- **Collect:**
  - collectors run fixed argument vectors from absolute paths (SR-23 count);
  - the catalogue is read only through `module.VerifiedArtefacts`;
  - bundle sections share a byte budget;
  - bundles are pruned by count and total size.
- **Prevent:** YARA-subset limits are enforced at compile time; the rule budget gives a suspicious result (SR-11); the ratio, total and time limits apply per archive; pathsafe is used for policy paths; canary folders are checked for owner.
- **devcp:** see SR2-14. Nothing could be mistaken for production.
- **Installers:**
  - **Windows:** state-tree take-over and reset (`/setowner`, `/reset /T`); the token comes from a SYSTEM-only staged file or an ACL-checked file, and is passed in one child process's environment.
  - **Linux:** `enrol.env` is checked for root ownership and mode 0600.
  - **systemd unit:** root with a bounded capability set; `NoNewPrivileges`; `ProtectSystem=full`; `ProtectClock`; a system-call filter; `Type=notify` so isolation is back before `network-pre.target`.

## Fuzzing

Each harness is in `docs/agent/reviews/poc2/fuzz/`. It ran for 60 seconds with `go test -fuzz` in a throw-away copy of the tree, on two shared cores.

| Target | Parser | Executions | Result |
| --- | --- | --- | --- |
| `FuzzParseSecEvent` | `etw.ParseSecEvent` (Security-log XML) | 661,342 | no crash |
| `FuzzSecLogonMapper` | XML → `secLogonMapper.Map` → `Event.Validate` | 446,929 | no crash; every kept event valid |
| `FuzzDecodeProcEvents` | netlink proc connector datagrams | 1,281,898 | no crash |
| `FuzzParseInetDiag` | sock_diag dump replies (the SOCK_DESTROY input) | 1,403,384 | no crash |
| `FuzzParseUtmp` | utmp/wtmp/btmp records | 1,819,261 | no crash |
| `FuzzVarlink` | systemd-resolved varlink framing, JSON, DNS event | 1,084,356 | no crash; every event valid. The first run stopped at once on a nil emitter *in my harness* (a zero-value `DNSSensor`); after fixing the harness to use `NewDNSSensor`, it was clean |
| `FuzzParseUtmpx` | macOS utmpx and the logon tracker | 1,590,753 | no crash |
| `FuzzRedactCommandLine` | shared redactor: time (≤ 500 ms per 64 KiB) and idempotence | 627,613 | no slow input, idempotent |
| `FuzzCompileRules` | YARA-subset compiler and matcher (≤ 2 s per scan) | 769,326 | no crash, no slow scan |
| `FuzzArchiveScan` | zip, tar and gzip expansion through `ScanFile` (≤ 35 s) | 78,526 | no crash, no budget overrun |

Sixty seconds per target finds shallow bugs only. I recommend adding these harnesses to the lanes' own test files and running them for longer in nightly CI.

## CLAUDE.md non-negotiable rules (round 2)

| # | Rule | Holds? | Change since round 1 |
| --- | --- | --- | --- |
| 1 | No generic execution | Yes, with SR2-07 | Approvals are bound (SR-02) and the signature is verified (SR-08). Any signer is accepted by default (SR2-07). |
| 2 | Every command verified | Yes | The verifier uses the key ring. SR2-01 can widen the ring backwards in time. |
| 3 | Emit only `events.Event` | Yes on the agent | The v1 posture route still accepts anonymous reports server-side (SR-01). |
| 4 | Fail closed | Yes on the agent | The CA pin is mandatory and `InsecureSkipVerify` is dev-only. Archive limits fail open as "clean" (SR2-08). |
| 5 | User mode first | Yes | — |
| 6 | Resource budget | **Not measured on any VM** | Unchanged: `TESTING.md` W14 and L10 are still open. |
| 7 | No device change outside a command handler | Partly | Isolation re-applied at start-up still has no written decision (STATUS decision 1). |
| 8 | Additive changes only | Yes | The six new migrations create tables, triggers and policies, or add columns. |
| 9 | No secrets committed | Yes | No private keys in the diff. The devcp keys are generated at run time. |

## Pilot recommendation: internal Windows and Linux devices

**Conditional GO** for a small pilot ring (IT-owned machines, not executives' or developers' build hosts). It requires the four blocking items below; three are policy or deployment settings and can be done today.

**Blocking, before the first pilot device:**

1. **SR2-03:** publish `respond.isolation.allow_agent: false` in the pilot policy, and list the control-plane addresses in `allow_hosts`. Until then, Windows isolation cannot be relied on.
2. **SR-01:** confirm the pilot tenant is **not** the `default` tenant, or switch off `POST /api/v1/agent/report` for this deployment. Otherwise anyone who can reach the API can forge pilot devices' posture and create detections.
3. **SR2-07:** publish `software.allowed_publishers` with the exact signer names of the vendors you will install, and do not issue INSTALL_SOFTWARE in the pilot without it.
4. **Evidence on real VMs** for the items that only exist on paper:
   - the CPU and memory budget (rule 6: `TESTING.md` W14, L10);
   - WFP isolation with the standard corporate VPN or ZTNA client installed (SR2-13), including the standard-user test from SR2-03;
   - the SR-06 Windows ACL check;
   - one key rotation per OS.

**Before production (not blocking the pilot):**

- the code fixes for SR2-03 and SR2-04;
- SR2-01;
- the detection gaps SR2-05, SR2-06 and SR2-08;
- the SR-10 redaction gaps;
- SR2-07 in code;
- SR-15's body limit;
- the Low items.

The open architect decisions in `STATUS.md` (isolation re-apply, automatic quarantine, countersignature of decisions 1–4, 8 and 9) also gate production.

## Proofs of concept and harnesses

To run one:

1. Copy the agent tree to a temporary directory.
2. Drop the file into the package named in its header.
3. Run the command in its header.

Never add these files to the code folders.

| File | Shows |
| --- | --- |
| `poc2/keyring_rollback_test.go` | SR2-01: the retired key is accepted after a clock rollback. SR2-02: an unanchored rotation record is accepted |
| `poc2/seclogon_blindspots_test.go` | SR2-05: logons by `$` accounts are dropped. SR2-06: a 5,000-failure burst gives 1 event |
| `poc2/archive_incomplete_clean_test.go` | SR2-08: member-count, depth and encrypted members give a clean verdict |
| `poc2/redaction_gaps2_test.go` | SR-10 re-test: 11 credential forms are not redacted |
| `poc2/fuzz/*.go` | Fuzz harnesses for the Security log, the logon mapper, the proc connector, inet_diag, utmp, varlink, utmpx, the redactor, the YARA subset and archives |
| `poc/*` (round 1) | Re-run against `9c71857`: all four now fail, as the fixes intend |

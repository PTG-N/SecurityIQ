# Security review: SecurityIQ endpoint agent and agent-control plane

- **Date:** 10 Dec 2026
- **Reviewer:** independent review, lane `review-1`
- **Snapshot:** `feature/endpoint-agent` at `dca7646`. Other lanes are changing code in parallel, so every file:line below refers to that commit.
- **Scope:**
  - the Go agent (`agent/securityiq-agent/`: `cmd/agent`, `cmd/devcp`, `internal/`);
  - `services/security-api/src/modules/agent-control/`;
  - the `agent_operation` and `edr_delegate` dispatcher paths;
  - the agent migrations;
  - `packaging/` and `scripts/install-agent.*`;
  - the v1 posture endpoint, which the agent still calls (`modules/ingest`).
- **Method:**
  - I read the code and traced the data flow from the wire to the point where it takes effect.
  - I ran `go vet ./...` for linux, windows and darwin. All three are clean, and `gofmt -l` prints nothing.
  - I wrote Go proofs of concept in `docs/agent/reviews/poc/`. Each one ran in a throw-away copy of the tree; none was added to the code folders.
  - The server has no `node_modules` in this checkout, so I traced server findings by reading the code and did not run them.

## Executive summary

The command path on the agent is well built:

- every command carries a signature that is checked;
- each command is bound to one device and expires;
- the replay store is durable;
- the parameter checks are strict;
- no command can run a shell.

I found no way for a server, a man in the middle or a local user to make the agent run a command that is not in its catalogue.

The serious problems are around that core:

1. **The decision gates can be bypassed for software installs and other gated operations** (SR-02, Critical):
   - An approval is not tied to *what* was approved, and it can be used again.
   - An operator with the `ENDPOINT_SECURITY` role can reuse any past INSTALL_SOFTWARE approval for a device to install any package on that device.
   - That role can also upload the package. Its name and metadata are whatever the uploader types (SR-08).
   - The installer runs as SYSTEM, so this gives code execution as SYSTEM with no new approval.
2. **Posture reports are accepted from anyone** (SR-01, High):
   - The endpoint the agent uses for full posture reports has no authentication.
   - The tenant routing added for agent-control devices now lets an anonymous caller write posture data into any tenant, if it knows a device id.
3. **Local users can get root or SYSTEM through quarantine restore** (SR-03, High). A proof of concept confirms the redirect.
4. **The agent does not insist on a pinned server certificate** (SR-05, High):
   - The agent learns the key that verifies commands at enrolment.
   - The CA pin is optional, plain `http://` is accepted, and the "skip TLS verification" switch is present in production builds.
   - Anyone who can intercept TLS with a trusted CA during enrolment can take over the device. A corporate TLS-inspection proxy is one example.
5. **Operators can make Windows machines authenticate to an attacker** (SR-04, High). Commands and policy accept network (UNC) paths. One policy publish makes every Windows machine send its machine-account NTLM authentication to an attacker's server.
6. **The state folders can be taken over before install** (SR-06, High, plausible). On Windows and on Intel Macs with Homebrew, a non-admin user can own the agent's state folder before install. The agent trusts that folder for its keys and its staged binaries.

Severity counts: Critical 1, High 5, Medium 6, Low 8, Info 4.

None of the High or Critical items needs a redesign. Most need a check added at a single point. SR-01, SR-02 and SR-05 should be fixed before any production rollout.

## Findings

Severity is my estimate with a CVSS-style rationale (AV, PR, UI, scope and impact).

**Status:**

- **CONFIRMED (PoC):** the proof of concept in `docs/agent/reviews/poc/` ran and showed the behaviour.
- **CONFIRMED (trace):** the code path is unambiguous from reading it, but was not run.
- **PLAUSIBLE:** the code is as described, but exploitation depends on platform behaviour or deployment that I could not test.

---

### SR-02: Gated-operation approvals are not bound to parameters and can be reused

- **Severity:** Critical. AV:N/AC:L/PR:H/UI:N/S:C/C:H/I:H/A:H, about 9.1.
  - One role inside the tenant gets SYSTEM on any device that ever had a gated operation approved.
  - This defeats the central safety promise of decision 4.
- **Status:** CONFIRMED (trace).
- **Where:**
  - `services/security-api/src/modules/agent-control/wire/approval-sql.ts:20-27`
  - `agent-command.service.ts:110-118` and `:386-415`
  - `agent-control-admin.controller.ts:132-147`
- **Issue:**
  - `GATED_APPROVAL_SQL` checks four things: a passed evaluation, the same tenant, the same `action_type` and the same `target_id`.
  - It never compares the approved action's `parameters` (`softwareId`, `patchIds`, `artefactId`) with the parameters of the command being issued.
  - The approval is not consumed, and it has no age limit.
  - `POST admin/devices/:id/gated-commands` takes `params` from the request body and needs only `agent_command:issue`. The catalogue capability is `response:execute`.
- **Impact:** a user with `ENDPOINT_SECURITY` can do the following:
  1. Upload any MSI under a harmless name. That role also holds `endpoint:agent_manage`; see SR-08.
  2. Take any past INSTALL_SOFTWARE approval for device D, for example "install vlc".
  3. Issue INSTALL_SOFTWARE for the new package on D, as often as wanted.
  4. MSI custom actions then run as SYSTEM.

  The same reuse works for the other gated operations:
  - COLLECT_ARTEFACT: an approved "prefetch" collection becomes any forensic collection, such as browser history.
  - INSTALL_PATCHES: any patch ids.
  - UNINSTALL_SOFTWARE.

  At fleet scale, one rollout that was approved per device opens every one of those devices.
- **Fix:**
  - Bind the approval to the exact parameters: require `response_action.parameters` to equal the canonical command params, and make the server derive the params from the action, not from the request body.
  - Make approvals single-use: record `consumed_by_command_id` with a unique constraint.
  - Reject approvals older than a short window, for example 24 hours.
  - Require `response:execute` on the gated-commands route, or remove the route and go only through the dispatcher.
  - Add a spec: an approval for `{softwareId: vlc}` must not issue `{softwareId: other}`, and must not issue twice.
- **Owner:** control-plane.

### SR-01: The v1 posture endpoint is unauthenticated and now writes into any tenant

- **Severity:** High. AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:L, about 8.2.
  - The attacker needs a device id. Ids are 64-bit and visible in consoles, logs and events, so they are not secret.
- **Status:** CONFIRMED (trace).
- **Where:**
  - `services/security-api/src/modules/ingest/ingest.controller.ts:38-42`
  - `ingest.service.ts:102-115`, `:367-376`
  - `entities/posture-snapshot.entity.ts:40` ("Signature enforcement on /agent/report is deliberately off for the demo")
  - It contradicts `docs/agent/WIRE.md` "Posture reports".
- **Issue:**
  - `POST /api/v1/agent/report` is `@Public()`. It takes no signature, no client certificate and no device check.
  - It ingests each `report.device_id` as given.
  - The transition change (`tenantForDevice`, proposal `control-plane-posture-transition.md`) routes `DEV-…` ids through `agent_device_route` to their real tenant.
  - The agent does send mTLS and a signature (`controlplane.Client.ReportPosture`), but the server checks neither.
- **Impact:** anyone who can reach the API can do the following:
  - forge or overwrite posture snapshots and rule results for any agent-control device in any tenant, for example "all controls pass" for a compromised host;
  - flood a tenant with fake data;
  - poison compliance and identity scoring, and anything that is driven by posture.
- **Fix:**
  - Put `/api/v1/agent/report` behind `AgentRequestGuard`, or an equivalent that checks the enrolled key, the signature over the raw body and a live client certificate.
  - Take the tenant from the authenticated device, never from the body.
  - Reject any report whose `device_id` is not the authenticated device.
  - Until then, refuse routed `DEV-…` ids on this route.
  - Correct WIRE.md.
- **Owner:** control-plane. `modules/ingest` is outside every lane, so the change needs the architect's sign-off. The core lane owns the WIRE.md correction.

### SR-03: Quarantine and restore follow a parent symlink or junction swapped in by a local user (LPE)

- **Severity:** High. AV:L/AC:L/PR:L/UI:R/S:C/C:H/I:H/A:H, about 7.8. UI:R is the analyst approving RESTORE_FILE, which is the normal way to undo a false positive.
- **Status:**
  - CONFIRMED (PoC `poc/quarantine_restore_redirect_test.go`, Linux symlink).
  - On Windows, junctions need no privilege; that part is PLAUSIBLE.
- **Where:** `internal/modules/respond/quarantine.go`:
  - `:89-160`, Quarantine: `Lstat` checks the final component only, then `moveFile` at `:122`;
  - `:166-200`, Restore: `MkdirAll` at `:189` and `moveFileExclusive` at `:192`.
- **Issue:**
  - Restore checks only that `OriginalPath` does not exist. It then creates parents and links or copies the stored bytes there. Every parent component is followed.
  - The user who owned the original folder can replace it with a symlink or junction at any time after quarantine. No race is needed.
  - Restore never re-applies `protectedPath`, and it restores the recorded mode, which the attacker chose.
  - Quarantine itself has the mirror race: the parent is swapped between `Lstat` and `rename`. On Windows, oplocks make that race reliable.
- **Impact:** the agent writes attacker bytes, as root or SYSTEM, into any directory with a name the attacker chose. Examples:
  - `/var/spool/cron/crontabs/root` with mode 0600, owned by root. `ProtectSystem=full` leaves `/var` writable.
  - `/root/.ssh/authorized_keys`.
  - A DLL in a SYSTEM service's search path.

  The PoC output was: "restore wrote 26 attacker bytes into …/root-only".

  The quarantine direction gives an arbitrary file move or delete as SYSTEM, which is a known path to LPE.
- **Fix:**
  - Open the parent directories without following links: `openat2` with `RESOLVE_NO_SYMLINKS`/`RESOLVE_BENEATH` on Linux, `O_NOFOLLOW` per component on macOS, and handle-relative opens with `FILE_FLAG_OPEN_REPARSE_POINT` plus a reparse-point check on every component on Windows.
  - Record the parent directory's identity (dev/inode or file ID) and owner at quarantine time. At restore, refuse if it changed, or if any component is a link or is writable by a non-admin.
  - At restore, never create missing parents, and re-run `protectedPath`.
  - Restore with a fixed safe mode, not the recorded one.
- **Owner:**
  - windows lane: `quarantine.go` is platform-neutral `respond` code;
  - linux and macos lanes: OS-specific open helpers.

### SR-04: UNC and device paths are accepted in commands and policy (machine-account NTLM coercion)

- **Severity:** High. AV:N/AC:L/PR:H/UI:N/S:C/C:H/I:H/A:N, about 8.0.
  - One role (`ENDPOINT_SECURITY`) can do this fleet-wide with no approval.
  - Relaying the machine-account authentication (for example to AD CS or LDAP) can compromise the domain.
- **Status:**
  - CONFIRMED (PoC `poc/unc_and_redaction_test.go` `TestPoCUNCPathsPassVerifier`, and `poc/yara_budget_evasion_test.go` `TestPoCPreventPolicyAcceptsUNC`).
  - The outbound SMB authentication is standard Windows behaviour and was not tested here.
- **Where:**
  - `internal/command/command.go:328-334`, `:363-369` (`isWindowsAbs` accepts `\\…`);
  - server `wire/catalogue.ts:140-146` (`isWindowsAbs`) and `:164-171` (`abs_path`);
  - `internal/modules/prevent/policy.go:144-150`, `:178-181`, `:209`, `:224`;
  - `prevent/module.go:398`.
- **Issue:**
  - `SCAN_PATH` needs no approval, and the server lets `agent_command:issue` issue it. It accepts all of the following, and the PoC confirmed each:
    - `\\attacker\share`
    - `\\?\UNC\attacker\share`
    - `\\.\pipe\x`
    - a trailing `C:\x\..`
  - A signed `prevent` policy (`agent_policy:publish`, fleet-wide) accepts UNC in three places:
    - `rule_sets`/`hash_sets` file paths;
    - `schedule.paths`;
    - `canaries.extra_roots`, where the agent even creates folders and files on the share.
  - QUARANTINE_FILE (gated) accepts UNC as well.
- **Impact:**
  - Each Windows agent, running as LocalSystem, authenticates to the attacker's SMB server with the machine account.
  - Hashes from the whole fleet can be relayed or cracked.
  - It is also a data-exfiltration path: the scan results, and canaries written off-host.
- **Fix:**
  - On both agent and server, reject paths that start with `\\` or `//`, and reject `\\?\` and `\\.\` prefixes.
  - Reject drive-relative paths and trailing `..`.
  - Resolve the path and refuse anything that is not on a local fixed volume (`GetDriveType == DRIVE_FIXED`).
  - Apply this to command `abs_path`, to every policy path field (prevent, telemetry FIM) and to canary roots.
- **Owner:**
  - core: `command.go` contract change;
  - control-plane: `catalogue.ts` mirror;
  - prevent: policy validation;
  - windows: a fixed-volume check helper.

### SR-05: TLS trust fails open (optional CA pin, `http://` accepted, InsecureSkipVerify in production binaries)

- **Severity:** High. AV:N/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:H, about 8.1. The attacker needs a network position plus a certificate from any root the device trusts. Corporate TLS inspection provides exactly that.
- **Status:** CONFIRMED (PoC `poc/enrol_plain_http_test.go`: the agent enrolled over `http://127.0.0.1:…`, stored the responder's command key, and then verified a command signed by the attacker).
- **Where:**
  - `cmd/agent/serve.go:99-114`: an empty `--ca` means system roots;
  - `internal/controlplane/client.go:84-125`: no scheme check, `InsecureSkipVerify: c.opts.Insecure`;
  - `internal/config/config.go:45-47`, `:52` (default `http://localhost:8000`) and `:64` (`SECURITYIQ_INSECURE=1`);
  - `cmd/agent/main.go:75`, `:93` (`--insecure`);
  - `internal/agent/agent.go:207-243`: the command key is trusted on first use.
  - Installers: `CA_FILE`, `--ca` and `-CaFile` are all optional. See `packaging/windows/agent.wxs:69`, `packaging/common/securityiq-enrol:30` and `scripts/install-agent.ps1:51`.
- **Issue:**
  - The command key is the root of trust for every command, policy and artefact, and it is learned once at enrolment.
  - That enrolment is protected only by whatever TLS the agent accepts:
    - with no pin, any CA in the OS store;
    - with an `http://` URL, nothing at all;
    - with `--insecure`, an env var or `insecure_skip_verify` in the config, nothing at all.
  - Later sessions are also verified only against the system roots.
  - The installers refuse `http://`, but the agent binary does not.
  - `config.go`'s comment says production "pins the SecurityIQ CA and refuses to run when validation fails"; the code does neither.
- **Impact:** a TLS-inspecting proxy, or any holder of a trusted CA, can:
  - swap the command key at enrolment;
  - or MITM later sessions;
  - and then drive every catalogue command, including isolation, quarantine and, with SR-02 or SR-08, software install.

  Rule 4 ("no InsecureSkipVerify outside dev") does not hold: the switch ships in the production binary.
- **Fix:**
  - Make `--ca` (or a CA bundle compiled in) mandatory for `serve` and `join`, and never fall back to system roots.
  - Refuse any non-`https` URL in `controlplane.New`.
  - Compile the insecure switch out of release builds with a `//go:build dev` tag.
  - Pin the server leaf or its SPKI if the CA is shared.
  - Provide a signed command-key rotation message, so that a pinned key can be replaced without re-enrolment.
- **Owner:**
  - core: client, config, `cmd/agent`;
  - release: installers must require a CA.

### SR-06: A non-admin can own the state directory before install (Windows ProgramData; macOS `/usr/local/var`)

- **Severity:** High. AV:L/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H, about 8.8, if exploitable.
- **Status:** PLAUSIBLE. Platform ACL behaviour was not tested on a VM.
- **Where:**
  - `scripts/install-agent.ps1:95-112`, `:231-232`: `Set-RestrictedAcl` fixes only the top folder;
  - `packaging/windows/agent.wxs:128-134`;
  - `packaging/macos/scripts/postinstall:24`;
  - `internal/config/config.go:92` (`/usr/local/var/securityiq`).
  - The consumers that trust the state directory:
    - `internal/agent/staged.go:29-79`: the command key is read from `<state>/controlplane.json`;
    - `internal/modules/collect/catalogue.go:257-277`: trusts any file that has a non-empty `.sig` next to it;
    - `cmd/agent/serve.go:63-67`: the rule bundle is loaded with no signature check;
    - `internal/modules/software/install.go:314-355` followed by `:408`: hash, then a later `msiexec`;
    - `internal/modules/patch/wua.go:55-72`: script written, re-read, then executed.
- **Issue:**
  - **Windows:**
    - Users can create folders in `C:\ProgramData` and become their owner, so a user can create `SecurityIQ\` and its children before the agent is installed.
    - The installer resets the top folder's DACL and owner, but children keep their owner and any explicit ACEs.
    - `config.json` is rewritten with `WriteAllText`, which keeps the existing file's ACL.
  - **macOS:** on Intel Macs, Homebrew chowns `/usr/local/var` to the user, so that user can rename the root-owned `securityiq` folder and put their own in its place at any time.
  - **The agent never checks** who owns its state, or what DACL it has, at start-up.
- **Impact:**
  - The attacker can supply `controlplane.json`, which holds the command key, plus a staged binary signed by that key. apply-update, running as root or SYSTEM, then runs and installs it.
  - Or the attacker can swap the MSI between the hash check and `msiexec`.
  - Or the attacker can edit `config.json`, for example `insecure_skip_verify` or `server_url`.
  - Each of these gives root or SYSTEM.
- **Fix:**
  - Installers: if the state directory exists and its owner is not SYSTEM, Administrators or root, refuse or move it aside. Otherwise reset the whole tree: `takeown /F … /R /A` and `icacls … /reset /T /C`, then apply the protected DACL recursively.
  - macOS: use `/Library/Application Support/SecurityIQ` (root-owned parents) instead of `/usr/local/var`.
  - Agent and apply-update: at start, verify that the state directory and every parent are owned by root or SYSTEM and not writable by others, and fail closed if not.
  - Modules should get verified artefact bytes from the runtime (as the collect proposal already asks), not re-read files.
- **Owner:**
  - release: installers and macOS paths;
  - core: state-directory self-check and the default path in `config.go`.

### SR-07: Artefact signatures are raw (no domain, no kind or version binding, no rollback protection), and the server is a raw signing oracle

- **Severity:** Medium. AV:N/AC:H/PR:H/UI:N/S:U/C:N/I:H/A:L, about 4.9.
- **Status:** CONFIRMED (trace).
- **Where:**
  - `internal/agent/update.go:106`: `key.Verify(data, sig)` over the raw bytes;
  - `:143-160`;
  - `internal/agent/staged.go:71`;
  - server `artifacts/artifact-serving.ts:39-50` and `agent-control.controller.ts:119-141`: signs whatever `get()` returns, per request, for any enrolled device.
- **Issue:**
  - Commands, policies and manifests use length-prefixed signing bytes, each with its own domain, so those three do not collide with each other.
  - Raw artefacts (rule bundles, YARA sets, catalogues, agent binaries) are signed over the bytes alone. Nothing binds the kind, version, platform or issue time.
  - So:
    - one artefact can be served as another kind;
    - an older signed rule bundle or query catalogue can be pushed again (rollback), because the agent has no monotonic check;
    - any file in `AGENT_ARTIFACT_DIR` gets a valid signature from **every tenant's** key on request. That includes a file whose bytes are `21:securityiq-command-v1\n…` or `20:securityiq-policy-v1\n…`. Write access to that directory therefore becomes a forging oracle for commands and policies.
  - Agent binaries are partly protected: apply-update runs the candidate and compares its `version` output (`cmd/agent/applyupdate.go:100-119`).
- **Impact:**
  - Downgrade of detection content.
  - Kind confusion.
  - A store-write compromise (a CI user, a shared volume) is enough to forge commands and policies for every tenant.
- **Fix:**
  - Sign the length-prefixed bytes `securityiq-artefact-v1, kind, version, platform, arch, sha256(body)`.
  - Require the version to increase for each kind, and store the highest version accepted.
  - Pre-sign artefacts in the release pipeline, rather than signing on download, and refuse to sign bytes that start with any other domain prefix.
  - Keep a separate store per tenant, or a signed provenance record.
- **Owner:**
  - core: agent verification and the WIRE.md contract;
  - control-plane: server signing and the store.

### SR-08: The software catalogue's trust comes from the uploader's own words, and the store is shared by every tenant

- **Severity:** Medium. AV:N/AC:L/PR:H/UI:R/S:C/C:L/I:H/A:H, about 7.0. Rated Medium because the publish allow-list is empty by default.
- **Status:** CONFIRMED (trace).
- **Where:**
  - `artifacts/artifact-files.ts:212-231`: the manifest fields come from query parameters;
  - `:276-279`: the path has no tenant component;
  - `agent-control-admin.controller.ts:179-215`;
  - agent `internal/modules/software/install.go:397-402` (deny policy) and `:421` (records `msi_product_code`).
- **Issue:**
  - `product.name`, `version`, `publisher` and `msi_product_code` are typed by the uploader. Nothing checks the MSI's Authenticode signature or its real ProductCode.
  - The agent's software deny policy matches on that self-declared name.
  - UNINSTALL_SOFTWARE runs `msiexec /x <recorded product code>`. A "harmless" package that declares the ProductCode of the corporate EDR (or of this agent) therefore uninstalls that product when an innocent-looking uninstall is approved.
  - Packages live at `<root>/ARTIFACT_KIND_SOFTWARE_PACKAGE/<id>/…` for all tenants, first come first served. A publishing tenant can take ids that another tenant later installs, and anyone may serve them.
- **Impact:**
  - Approvers see metadata that the uploader controls.
  - The deny policy can be bypassed.
  - Security tooling can be removed.
  - There is no isolation between tenants.
  - Together with SR-02 the result is code execution as SYSTEM.
- **Fix:**
  - On upload, derive the ProductCode, name, version and publisher from the MSI (Property table) and verify its Authenticode signer against an allow-list for each tenant.
  - Show the derived values to approvers.
  - Put the tenant in the store path and in the manifest, and check it at serve time.
  - On the agent, verify the MSI's Authenticode signature before `msiexec`, and refuse an uninstall when the recorded ProductCode does not match the one read from the package at install time.
- **Owner:**
  - control-plane;
  - patch: agent-side checks in `internal/modules/software`.

### SR-09: Revocation is incomplete: no device revoke, and a reusable token re-enrols a revoked certificate

- **Severity:** Medium. AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:L, about 6.3.
- **Status:** CONFIRMED (trace).
- **Where:**
  - `agent-control-admin.controller.ts:147-155`: only certificate and token revoke exist;
  - `agent-enrolment.service.ts:156-179` and `:239-258`: a reusable token lets a device that already used it re-enrol without taking a new slot;
  - `agent-request.guard.ts:103`: `status === 'revoked'` is never set by any code path.
- **Issue:**
  - An operator who revokes a stolen laptop's certificate has not cut it off.
  - The holder of the device key can enrol again with the fleet token, which is still valid for up to 90 days and is spread across Intune or GPO, and gets a new certificate. `DeviceAgent.status = 'revoked'` cannot be set.
- **Impact:**
  - A lost or compromised device keeps sending telemetry.
  - It keeps receiving policy.
  - It can keep requesting signed artefacts (the SR-07 oracle).
- **Fix:**
  - Add `POST admin/devices/:id/revoke`, which sets the status, revokes all certificates, deletes `agent_device_route`, and is audited.
  - Refuse to re-enrol a revoked device with any token.
  - Optionally, allow a device-group denylist.
- **Owner:** control-plane.

### SR-10: Gaps in command-line redaction, and the enrolment token on a SYSTEM process command line

- **Severity:** Medium. AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N, about 6.5. User and service credentials are shipped to the server, where many analysts can read them.
- **Status:** CONFIRMED (PoC `TestPoCRedactionGaps`). These forms passed through unredacted:
  - `mysql -pPASS`
  - `curl -u user:PASS`
  - `-H "Authorization: Bearer …"`
  - `net use \\srv\c$ PASS /user:…`
  - `postgresql://app:PASS@db`
  - `sshpass -p PASS`
  - `cmdkey /pass:PASS`
  - `schtasks /rp PASS`
  - `az login -p PASS`
- **Where:**
  - `internal/events/redact.go:9-12`;
  - `packaging/windows/agent.wxs:153`: `-Token "[ENROLMENT_TOKEN]"` on the `powershell.exe` command line.
- **Issue:**
  - The name-based regex misses:
    - short flags (`-p`);
    - `user:pass` pairs;
    - URL userinfo;
    - `Authorization` headers;
    - Windows `/flag:value` and positional password forms.
  - The MSI log is hidden, but the custom action's command line is recorded by process-creation auditing (4688 with command line), Sysmon and other EDRs. That leaks a reusable fleet token.
- **Fix:**
  - Extend the redactor with:
    - URL userinfo;
    - `Authorization:`/`Bearer`;
    - `-p<val>`/`-p <val>` for known tools;
    - `/pass:`, `/rp`, `/p:`;
    - `user:pass@`;
    - and a high-entropy-token heuristic.
  - Pass the token to the custom action through a file or `CustomActionData`, never on the command line.
- **Owner:**
  - core: `redact.go`;
  - release: `agent.wxs`.

### SR-11: The YARA-subset matcher can be blinded by padding (detection evasion)

- **Severity:** Medium. AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N. It is a security-control bypass for any author of a malicious file.
- **Status:** CONFIRMED (PoC `poc/yara_budget_evasion_test.go`). 256 KiB of repeated atom bytes in front of a real match made `{ 4D 5A 90 00 [0-1000] 50 45 00 00 }` report clean.
- **Where:** `internal/modules/prevent/yara_match.go:17-26` and `:483-503`. Also `maxVerifySteps`: a jump wider than 4096 can never match.
- **Issue:**
  - After the per-buffer budget is spent, strings with jumps "count as not found".
  - The scanned file controls how quickly the budget is spent.
- **Impact:** any rule built on jump strings can be evaded deterministically.
- **Fix:**
  - When the budget runs out, report the file as `suspicious`/"scan incomplete", not clean. Add an event field for it.
  - Make the per-candidate cost O(1) amortised: precompute the positions of the next fragment (bitmap or second automaton) instead of looping over each gap.
  - At compile time, refuse rules with a jump over 4096.
- **Owner:** prevent.

### SR-12: Legacy posture probes run bare program names through PATH as SYSTEM on Windows

- **Severity:** Low. AV:L/AC:H/PR:L/UI:N/S:U/C:H/I:H/A:H. It needs a user-writable directory in the system PATH ahead of `System32\WindowsPowerShell\v1.0`, which is a common misconfiguration.
- **Status:** PLAUSIBLE.
- **Where:** `internal/collect/exec.go:16-24`; the callers are `collect_windows.go:33`, `:104`, `:161` (`powershell.exe`) and `:167` (`dsregcmd.exe`). Linux and macOS are safe because the unit files pin PATH.
- **Fix:** use absolute paths from `%SystemRoot%`, as `patch/runner` and `modules/collect/runner.go` already do. Bring `internal/collect` under the same allow-list.
- **Owner:** core. `internal/collect` is the posture collector and is not listed under any lane.

### SR-13: Predictable temp file in SYSTEM-run scripts

- **Severity:** Low.
- **Status:** PLAUSIBLE.
- **Where:**
  - `packaging/windows/apply-update.ps1:53` (scheduled task as SYSTEM, every 30 minutes);
  - `scripts/install-agent.ps1:116`: `$env:TEMP\securityiq-usage-$PID.txt` in `C:\Windows\Temp`.
- **Issue:** a user can pre-create candidate files, or link tricks via the object manager. That lets them suppress updates, which is a denial of service of patching, or redirect a SYSTEM write.
- **Fix:** read the usage text from standard output in memory, or use `[IO.Path]::GetRandomFileName()` in a directory that only SYSTEM can write.
- **Owner:** release.

### SR-14: The agent "adopts" a canary folder that a user pre-created

- **Severity:** Low.
- **Status:** PLAUSIBLE. Standard users can create folders at `C:\`.
- **Where:** `internal/modules/prevent/canary_folders.go:94-118`, with `CanaryFolderName = "$SecurityIQ-Canary"` at `:31`.
- **Issue:**
  - An existing empty folder is adopted, but its owner and ACL are left as they were.
  - Decision 2 requires an "agent-owned" folder.
  - The user keeps full control of the canaries, so can delete or modify them to raise ransomware alerts on demand, or read them to recognise and skip them.
- **Fix:**
  - On Windows, set owner SYSTEM and a protected DACL (Users: read) on the folder and the canaries, or refuse folders not owned by SYSTEM or Administrators.
  - On Unix, check the owner uid with `Lstat`.
- **Owner:** prevent.

### SR-15: Agent-route rate limits are consumed before authentication; JSON is parsed before authentication

- **Severity:** Low. A targeted denial of service of one device; it needs that device's public key.
- **Status:** CONFIRMED (trace).
- **Where:**
  - `agent-request.guard.ts:79-84`: `consume()` runs after a header-format check only;
  - `services/security-api/src/main.ts:21-28`: `express.json` with a 16 MB limit and a raw-body copy for every agent-control route, before any guard.
- **Issue:**
  - Anyone who knows a device's public key can drain that device's `session` and `events` buckets.
  - Anonymous callers can make the API parse 16 MB JSON bodies, and hold two copies of each.
- **Fix:**
  - Consume after authentication, keyed by device. Add a separate bucket per IP before authentication.
  - Lower the JSON limit on agent routes to the documented 5 MB.
- **Owner:** control-plane.

### SR-16: The agent HTTP client follows redirects (including https to http and to other hosts)

- **Severity:** Low.
- **Status:** CONFIRMED (trace).
- **Where:** `internal/controlplane/client.go:125`: no `CheckRedirect`.
- **Issue:** a 307 or 308 from anything on the path makes the agent re-send event batches and posture data in plain text, or to another host.
- **Fix:** add `CheckRedirect: func(...) error { return http.ErrUseLastResponse }`.
- **Owner:** core.

### SR-17: The approval check for response actions in `issue()` is tenant-wide

- **Severity:** Low. Defence in depth; there is no exploit path today.
- **Status:** CONFIRMED (trace).
- **Where:** `agent-command.service.ts:120-125`.
- **Issue:**
  - For non-gated `needsApproval` types, `issue()` accepts any passed evaluation in the tenant.
  - The current callers pre-check (`checkExplicitApproval`, and `issueOperatorCommand` refuses `needsApproval`), but a future caller would get a weak check.
- **Fix:** always require that the evaluation's `response_action_id` matches the command's `responseActionId`, and that its type and target match too.
- **Owner:** control-plane.

### SR-18: The Windows protected-path check is a string-prefix test

- **Severity:** Low. QUARANTINE_FILE is gated.
- **Status:** CONFIRMED (trace).
- **Where:** `internal/modules/respond/responder_windows.go:235-248`.
- **Issue:** the check is easily bypassed with `\\?\C:\Windows\…`, `\\localhost\C$\…`, 8.3 names or junctions. It protects against operator mistakes only.
- **Fix:** resolve the path first (`GetFinalPathNameByHandle`) and compare the volume plus file ID. Refuse after SR-04's prefix rejection.
- **Owner:** windows.

### SR-19: Two resource-budget overshoots

- **Severity:** Low.
- **Status:** CONFIRMED (trace).
- **Where:** `internal/agent/update.go:31-37`, the 200 MB agent-binary limit, which is read fully into memory; `staged.go:34`, `:68`, where apply-update reads it twice.
- **Issue:**
  - Peak memory goes over the 150 MB budget (rule 6) and the Linux `MemoryMax=300M` limit.
  - `handleUpdate` starts a goroutine for each `not_before` notice, with no cap.
- **Fix:**
  - Stream agent binaries to disk with hashing, as software packages already are.
  - Cap pending updates at one per kind.
- **Owner:** core.

### SR-20: Unvalidated hostname in enrolment logs and storage

- **Severity:** Low.
- **Status:** CONFIRMED (trace).
- **Where:** `agent-enrolment.service.ts:129` and `:215`.
- **Issue:** `hostname` can be up to 255 arbitrary characters, including CR/LF and control characters. It is logged and shown in the console.
- **Fix:** restrict it to RFC 1123 characters, or escape it on output.
- **Owner:** control-plane.

### SR-21 (Info): ES256 signatures are malleable, and two encodings are accepted

- **Where:** `internal/sigkey/sigkey.go:73-86`.
- **Issue:** `(r, n-s)` and the DER form of the same signature both verify. There is no impact today, because replay is keyed on the command id rather than the signature. Do not use signatures as identifiers.

### SR-22 (Info): No command-key rotation; DPAPI machine scope reported as "os_keystore"

- **Where:** `internal/identity/keyprotect_windows.go`.
- **Issue:**
  - `CRYPTPROTECT_LOCAL_MACHINE` with fixed entropy can be decrypted by any process on the host. The real protection is the file ACL (see SR-06), yet the server records `KEY_BACKEND_OS_KEYSTORE`.
  - The command key is pinned forever, with no signed rotation.

### SR-23 (Info): `TestNoGenericExecution` checks command names only

- **Where:** `internal/command/command_test.go:163-172`.
- **Issue:**
  - The test does not look at `exec` call sites.
  - INSTALL_SOFTWARE runs an arbitrary uploaded MSI as SYSTEM by design (decision 4). Rule 1 therefore holds only as long as the approval (SR-02) and the provenance of the package (SR-08) hold.
- **Recommendation:** add a test that lists every `exec.Command` call site and fails on any new one.

### SR-24 (Info): An endpoint's own result is stored as "authoritative" evidence

- **Where:** `agent-command.service.ts:642-655`.
- **Issue:** a compromised host can report its own isolation as `succeeded`, and that is stored as `authority: 'authoritative', confidence: 1.0`.
- **Recommendation:** label it as self-reported, and verify through another source, such as the missing heartbeat or network telemetry.

## Areas checked with no issue found

- **Command Verifier order and checks** (`command.go:237-286`):
  - signature first, then device, type, lifetime of 15 minutes or less, approval present, params checked against the declared kinds, and no undeclared params;
  - the durable replay store fails closed (`agentrt/replay.go:99-118`).
- **Signing bytes:** command, policy and manifest encodings are length-prefixed with distinct domains, and I found no collision between them.
- **Exec call sites:** every module exec path uses absolute allow-listed binaries with fixed argument vectors:
  - `patch/runner`, `modules/collect/runner.go`, netsh, nft, pfctl, apply-update;
  - patch ids must match the catalogue regex, so they cannot start with `-`;
  - WUA ids are GUIDs;
  - `msiexec` uses `/i <path> /qn` and `/x {GUID}`.
- **Enrolment:**
  - CSR proof of possession;
  - the device id is derived from the key;
  - the token row is locked `FOR UPDATE` and consumed by a conditional UPDATE, so there is no race over `max_devices`;
  - tokens are stored as hashes.
- **Server isolation:**
  - RLS is FORCED on every new tenant table;
  - `agent_device_route` deliberately has no RLS and is granted SELECT and INSERT only.
- **Artefact upload:**
  - paths are built from UUIDs and checked to stay under the root;
  - storage keys are checked against the tenant;
  - chunks have a size limit before the body is read;
  - a device can only upload for its own `COLLECT_ARTEFACT`.
- **Command results:** accepted only from the device the command was sent to, with conditional status transitions.
- **devcp:**
  - loopback by default;
  - the admin API is loopback only;
  - refuses `SECURITYIQ_ENV=production`;
  - not packaged in any installer;
  - generates its own keys.
- **Packaging:**
  - no installer fetches anything from the network;
  - the Linux and macOS unit files pin PATH;
  - the systemd sandboxing is reasonable;
  - `enrol.env` is checked for root ownership and mode 0600, and is parsed without `eval`.
- **Secrets:** no private keys are committed (I searched the repo for `PRIVATE KEY`).

## CLAUDE.md non-negotiable rules

| # | Rule | Holds? | Evidence |
| --- | --- | --- | --- |
| 1 | No generic execution | **Partly** | No command, policy field or artefact reaches a shell or an argument vector. However, INSTALL_SOFTWARE runs an arbitrary uploaded MSI as SYSTEM, and its approval can be bypassed (SR-02, SR-08). The test is name-only (SR-23). |
| 2 | Every command verified by `command.Verifier` | **Yes** | `agent.go:446-452`: verification comes before dispatch. Modules receive only verified commands. (The verifier accepts UNC paths: SR-04.) |
| 3 | Emit only `events.Event` | **Yes, with a documented exception** | The runtime redacts and validates every event (`agentrt/runtime.go:151-153`). Full posture reports go to the v1 endpoint outside `events.Event` (WIRE.md transition), and that endpoint is unauthenticated (SR-01). |
| 4 | Fail closed; no InsecureSkipVerify outside dev | **No** | The CA pin is optional, `http://` is accepted, and the insecure switch is in release builds (SR-05). The posture endpoint takes no credentials (SR-01). Modules trust state-directory files on the presence of a `.sig` file (SR-06). |
| 5 | User mode first | **Yes** | I found no driver, kext or eBPF program. ETW, ESF via kqueue, netlink, nft and WFP are all used from user mode. |
| 6 | Resource budget | **Partly** | A 200 MB agent binary is held in memory (twice in apply-update), and pending update goroutines are not capped (SR-19). Not measured on a VM. |
| 7 | No device mutation outside a command handler | **Partly** | Canaries are allowed by decision 2, but they can be written to UNC roots from policy (SR-04), and a user-owned folder is adopted, which breaks "agent-owned" (SR-14). Block-list enforcement is allowed by decision 1. |
| 8 | Additive changes only to migrations, entities and gates | **Yes** | The five agent migrations only create tables, policies and grants, or add columns. The gates themselves are unchanged, though they can be bypassed for gated operations (SR-02). |
| 9 | No secrets, keys, dumps or installers committed | **Yes** | No private keys. `dev-enrolment-secret` appears only in `.env.example` and the legacy dev default, and `requireInProduction` refuses it. |

## Proofs of concept

These files are in `docs/agent/reviews/poc/`. To run one:

1. Copy the agent tree to a temporary directory.
2. Drop the file into the package named in its header.
3. Run `GOTOOLCHAIN=local go test -run TestPoC… ./<package>/`.

Never add them to the code folders.

| File | Shows |
| --- | --- |
| `quarantine_restore_redirect_test.go` | SR-03: restore writes into a directory reached through a swapped parent folder |
| `enrol_plain_http_test.go` | SR-05: enrolment over `http://` stores the responder's command key |
| `unc_and_redaction_test.go` | SR-04: UNC and device paths pass the Verifier with no approval. SR-10: redaction gaps |
| `yara_budget_evasion_test.go` | SR-11: padding hides a match. SR-04: the prevent policy accepts UNC paths |

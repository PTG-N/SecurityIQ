# BitLocker key escrow (SME MGT-02.1) and ransomware guard (SME EPP-04)

**Status:** built, 24 Dec 2026, lane `bitransom` (branch `lane/bitransom`).
Written before the code; where they disagree the code wins and this file is
then the bug. Decision 17, gap 5.

**Requirements (SME design v1.3):**

- MGT-02.1: each laptop reports per control "disk encryption on with the
  recovery key escrowed" (Appendix A.4); ZTA-02.1 makes "disk encrypted" a
  posture input for private access; RPT-01 shows it per laptop and per
  control.
- EPP-04 (Appendix A.3): simulated ransomware (mass rename or encryption of
  test files, deletion of shadow copies) is stopped with its process tree
  within [to agree] seconds, and fewer than [to agree] files are changed; no
  false trigger from backup, compression or software build tools in the
  compatibility suite. SME section 5 places the ransomware guard in user
  mode ("with driver events"; there is no driver, decision 17, so it uses
  the agent's user-mode file telemetry).
- Section 10: security events hold file paths and hashes, never file
  contents. Recovery passwords are secrets: never in events, logs or the
  event store.

Nothing here uses an open-source tool: BitLocker and its WMI provider are
part of Windows; the guard is SecurityIQ code.

## 1. Ownership

| Path | What |
| --- | --- |
| `agent/securityiq-agent/internal/modules/bitlocker/` | New module `bitlocker` (Windows): volume status, escrow, rotation, gated enable; fixture backend for the local pilot (`-tags bitlockerfixture`) |
| `agent/securityiq-agent/internal/modules/ransomguard/` | New module `ransomguard`: mass-encryption and shadow-copy-deletion detection, process-tree kill, binary quarantine, optional isolation; Linux close-write sensor (fanotify, notification class only) |
| `agent/securityiq-agent/internal/escrow/` | Sealing the escrow message (ECDH P-256, HKDF-SHA256, AES-256-GCM), standard library only |
| `tools/ransomsim/` | The safe ransomware simulator: its own Go module outside the agent module, `//go:build ransomsim`, never shipped |
| `services/security-api/src/modules/agent-control/bitlocker/` | Server: escrow endpoint, envelope encryption, fleet status, retrieval with two-person approval, gated enable, compliance control |
| `services/security-api/src/modules/agent-control/ransomware/` | Server: guard policy, detections, stops, measured times |
| `apps/security-web/src/app/bitlocker/`, `src/app/endpoint-security/ransomware/` | Console |
| `deploy/local-pilot/ci/scope-bitransom.mjs`, `bitransom-e2e.mjs` | Pilot proof |

Small edits outside these folders are listed in the lane report: contracts
(`events`, `command`, `module`, proto, `CONTRACTS.md`, `WIRE.md`), `respond`
(the process-tree terminate and isolate providers), `agentrt` and `agent`
(three runtime routes), the guard (one feature, one module, three allow
checks), `cmd/agent/modules.go`, the server catalogue and policy section
list, capabilities (`bitlocker:recover`), `agent-guard/guard-core.ts`,
`agent-control.module.ts`, `detect/protection.service.ts` (rule ids),
`Shell.tsx`, the security sub-navigation, `e2e.mjs`, the workflows, the
coverage map and `REPLACEMENT-PLAN.md`.

## 2. BitLocker (module `bitlocker`)

### 2.1 Reading state, fixed calls only

The Windows backend runs one embedded script, `bitlocker.ps1`, through the
shared runner (`patch/runner`: PowerShell from System32 only, no shell, fixed
environment, timeout, capped output). The script has a closed `ValidateSet`
of modes and takes only a drive letter (`^[A-Z]:$`) and a protector id
(`^\{[0-9A-F-]{36}\}$`), both checked by the agent before the call and again
by the script. It calls the `Win32_EncryptableVolume` class in
`root\CIMV2\Security\MicrosoftVolumeEncryption` and `Win32_Tpm` in
`root\CIMV2\Security\MicrosoftTpm`:

| Mode | WMI methods | Output |
| --- | --- | --- |
| `status` | `GetProtectionStatus`, `GetConversionStatus`, `GetEncryptionMethod`, `GetKeyProtectors`, `GetKeyProtectorType`, `VolumeType`; `Win32_Tpm.IsEnabled/IsActivated/IsOwned` | Per volume: letter, type (os / fixed / removable), protection on/off/unknown, conversion status and percentage, encryption method, protectors (id + type: `tpm`, `tpm_pin`, `tpm_startup_key`, `tpm_pin_startup_key`, `recovery_password`, `external_key`, `password`, `public_key`, `ad_account`); TPM present and ready. **Never a password.** |
| `read-recovery` | `GetKeyProtectors(3)` then `GetKeyProtectorNumericalPassword(id)` | The recovery password protector ids and passwords of one volume. Read only inside `ESCROW_BITLOCKER_KEY` and `ENABLE_BITLOCKER` |
| `add-recovery` | `ProtectKeyWithNumericalPassword()` (Windows generates the password) | The new protector id |
| `delete-protector` | `DeleteKeyProtector(id)`, refused unless it is a recovery password protector and another recovery password or TPM protector remains | — |
| `add-tpm` | `ProtectKeyWithTPM()` | The new protector id |
| `encrypt` | `Encrypt(EncryptionMethod=7 XTS-AES 256, EncryptionFlags=1 used space only)` | Return code |

The script prints one JSON object; on error only `{error: <WMI return
code or exception message>}`. The agent never logs the script's standard
output, the runner's capped output never reaches an event, and the
`read-recovery` output is parsed into `[]byte` that is overwritten after use
(best effort: the PowerShell process's memory is outside the agent's
control and ends with it).

`bitlocker_status` (one event per volume) is sent at start, every
`report_interval` (default 6 h, as MGT-01) and whenever a volume's state
changes, plus after each command. `raw_event` (CONTRACTS.md): `volume`,
`volume_type`, `protection`, `conversion`, `encryption_percentage`,
`encryption_method`, `protectors[]` {`id`, `type`}, `recovery_password`
(bool: a recovery password protector exists), `tpm` {`present`, `ready`},
`escrowed_protector_ids` (the ids this agent escrowed and the server
acknowledged), `source` `wmi` | `fixture`. Protector ids are GUIDs, not
secrets.

### 2.2 Escrow: `ESCROW_BITLOCKER_KEY`

A signed command (catalogue entry, verified by `command.Verifier` like every
other) with `volume` (optional drive letter; default every fixed and OS
volume that has a recovery password protector) and `addProtector`
(optional, only `yes`). No decision-gate approval: escrow only copies a key
to the place it is supposed to be. The console issues it with
`agent_command:issue`; the server also issues it once after a device first
reports a recovery password that is not escrowed (auto-escrow, tenant
setting, on by default).

1. Fail closed: no `bitlocker` policy section, `enabled: false`, or no valid
   `escrow_public_key` → `failed`.
2. Read the recovery password protectors of the volume (`read-recovery`).
3. None: with `addProtector: yes` **and** policy `allow_add_protector: true`
   run `add-recovery`, then read again; otherwise `failed` ("no recovery
   password protector; policy does not allow adding one").
4. For each protector: seal `{volume, protector_id, recovery_password}` to
   the escrow key (2.3) and send it over the mutual-TLS control-plane
   channel with the agent's request signature (`POST
   api/v1/agent-control/bitlocker/escrow`, WIRE.md "BitLocker key escrow").
   The server answers `{stored, escrow_id, fingerprint}`; `fingerprint` is
   HMAC-SHA256 keyed with the sealed message's per-message key over
   `protector_id ‖ password`, so the agent knows the server decrypted and
   stored exactly this password without the server echoing it.
5. A matching fingerprint marks the protector escrowed in the module's state
   file (`escrowed.json`: protector ids and server escrow ids only). One
   `bitlocker_escrow` event per protector: `outcome` `escrowed` | `failed`,
   `protector_id`, `escrow_id`, `added` (a protector was added), `reason`.
   Never the password.

### 2.3 The dedicated encrypted message

Defence in depth on top of mutual TLS (the TLS proxy, request logs and
body-parsing middleware never see the password):

- The `bitlocker` policy section carries `escrow_public_key` (base64 DER
  SPKI, P-256) and `escrow_key_id`. The policy is signed with the command
  key, so a server that cannot sign cannot substitute the key.
- The agent makes an ephemeral P-256 key (`crypto/ecdh`), derives
  `HKDF-SHA256(ECDH, salt = ephemeral public key ‖ escrow public key,
  info = "securityiq-bitlocker-escrow/v1")` → 32-byte AES key + 32-byte MAC
  key, and encrypts the JSON `{protector_id, recovery_password}` with
  AES-256-GCM. The additional data binds `device_id ‖ command_id ‖ volume ‖
  protector_id ‖ escrow_key_id`, so a sealed message cannot be replayed for
  another device, command or protector.
- Proto `BitLockerEscrowRequest` / `BitLockerEscrowAck` (agent.proto).

### 2.4 Server storage: envelope encryption

`bitlocker/escrow-crypto.ts`, provider chosen by `SIQ_BITLOCKER_KEYS`:

| Provider | Transport private key (opens 2.3) | Key-encryption key (KEK) |
| --- | --- | --- |
| `local` (pilot; refused when `NODE_ENV=production`) | P-256 PKCS#8 in `SIQ_BITLOCKER_KEY_DIR` (created 0600 on first use) | 32 random bytes in the same folder; AES-256-GCM wrap |
| `keyvault` (production) | Key Vault secret (PEM) per tenant, read at use, cached 10 min | Key Vault RSA-HSM key, `wrapKey` / `unwrapKey` RSA-OAEP-256; key id stored with each row |

Each recovery password gets a fresh 256-bit data key (DEK). The password is
encrypted with the DEK (AES-256-GCM, AAD = tenant ‖ device ‖ protector id);
the DEK is wrapped by the KEK. `bitlocker_recovery_key` stores ciphertext,
IV, tag, wrapped DEK, KEK id and provider, never plain text. No log line,
audit payload, event or error message contains the password; the escrow
route is excluded from request-body logging and from the event pipeline.

A newer escrow for the same protector replaces the stored value (rotation
keeps one live row per protector; superseded rows are kept, marked, for
24 months as detections, then purged by a dated job: not built in the
pilot).

### 2.5 Retrieval with two people

New capability `bitlocker:recover` (roles IT_OPERATIONS and
ENDPOINT_SECURITY). Approval uses the existing pattern: a different person
with `response:approve`.

1. `POST bitlocker/recovery-requests` {device_id, volume or protector_id,
   reason (≥ 10 characters), ticket (optional, `[A-Za-z0-9._#-]{1,64}`)}.
   Rate limit: 5 requests per requester per 24 h and 3 per device per 24 h
   (429 beyond). Audited.
2. `POST …/:id/approve` by someone else with `response:approve` (the
   requester gets 403); `…/reject`. Audited.
3. `POST …/:id/reveal` by the requester only, once, within 30 minutes of
   approval: the server unwraps the DEK, decrypts, returns the password with
   `Cache-Control: no-store`, records the view (who, when, IP) and audits
   it. A second reveal is 409. The console shows it masked by default,
   reveals it on a click, re-masks after 60 s and clears it from memory when
   the dialog closes.
4. After a view the server issues `ROTATE_BITLOCKER_KEY` when the tenant
   setting `rotate_after_view` is on (default on): the agent adds a new
   recovery password protector, escrows it (2.2), and only after the
   escrow is acknowledged deletes the viewed protector. A failed escrow
   leaves both protectors in place (the viewed one stays valid).

### 2.6 Enforcement: `ENABLE_BITLOCKER` (two-person, escrow first)

Turning on BitLocker is **not** a continuous config-module remediation.
Reasons: config remediations run locally on drift with no server round
trip, but encryption must never start before the server has confirmed the
escrow; starting encryption on drift could also run on a laptop with a
failing TPM or in the middle of a user's work. It is therefore a one-shot,
signed, high-impact command with the decision-gate approval (`NeedsApproval`,
`approval_ref` bound to the parameters, a second person with
`response:approve`), issued from the BitLocker page after the audit view
(2.7) showed the device out of compliance. The config catalogue keeps
`win.bitlocker.status` as report-only and gains nothing that encrypts.

The module, in order, stopping at the first failure:

1. The guard: `config_enforce` off (safe mode, kill switch, `config`
   breaker) refuses the command (`FeatConfigEnforce`).
2. The volume must be the OS volume, protection off, fully decrypted, and
   the TPM present and ready (otherwise `failed`, nothing changed).
3. `add-tpm` if no TPM protector; `add-recovery` if no recovery password.
4. Escrow every recovery password (2.2). **Encryption never starts unless
   every escrow was acknowledged with a matching fingerprint.** On failure
   the added protectors stay (harmless while the volume is decrypted) and
   the command fails with the escrow reason.
5. `encrypt` (XTS-AES 256, used space only). Reported as `accepted`; the
   module reports `bitlocker_status` as the conversion progresses and
   completes the command when the volume is protected (or failed).

What has **not** run: steps 3–5 on real hardware. The GitHub Windows runner
has no TPM and no BitLocker feature; the local pilot runs the fixture. The
pilot must try it on one test laptop before any rollout (lane report).

### 2.7 Compliance control and posture input

- Control `MGT-02.1` "Disk encrypted and recovery key escrowed", computed by
  the server per device from the latest `bitlocker_status` of the OS volume:
  `pass` = protection on **and** every recovery password protector the
  device reports is escrowed (a live row with that protector id), `fail`
  otherwise (reason: not encrypted, no recovery password, not escrowed,
  stale escrow), `unknown` without a report in 7 days, `not_applicable` for
  non-Windows. Shown on the BitLocker page and exported with the RPT-01
  compliance report (`GET bitlocker/compliance?format=csv`, formula-injection
  safe like the other exports).
- ZTA-02 posture: `GET bitlocker/posture-inputs` gives, per device,
  `disk_encrypted` and `recovery_key_escrowed` (the control above). The
  existing access rule `require.posture_pass` already fails a device whose
  critical posture rule EP-ENC-001-WIN (C: encrypted) fails. Making the
  access broker require "recovery key escrowed" too is left to the lane
  `zta`, which owns the access document and the gateway's decision (not
  edited here to avoid a conflict).

## 3. Ransomware guard (module `ransomguard`)

### 3.1 Signals

The guard observes events other modules emit (`module.EventObserver`), so it
adds no second ETW session:

| Signal | Source | Use |
| --- | --- | --- |
| `file_rename` (with old path), `file_modify`, `file_create`, `file_delete` + process | telemetry (Windows: ETW Kernel-File, about 1 s buffer flush) | Per-process-tree activity |
| close-write of a regular file + pid + an open descriptor | `ransomguard` itself on Linux: `fanotify` notification class (`FAN_CLASS_NOTIF`, `FAN_CLOSE_WRITE`, mount marks on policy `linux_watch_roots`). Never a permission event: nothing is held | Linux has no per-process file telemetry (inotify has no pid) |
| `process_start` / `process_exit` (pid, ppid, image, command line) | telemetry | The process tree; shadow-copy deletion |
| `detection` rule `prevent.ransomware.canary` with a process | prevent | A canary touched: trigger at once |

**Entropy sampling.** For a bounded number of written files the guard reads
the first 4 KiB (local paths only, never shares; regular files; the
descriptor from fanotify on Linux) and computes the Shannon entropy and the
file's leading bytes. A write counts as **encrypted-looking** when the
content no longer matches its extension: the extension is a known type
(text: `.txt .csv .md .log .xml .json .html .rtf .sql .ini`, documents with
a fixed signature: `.docx .xlsx .pptx .zip` → `PK\x03\x04`, `.pdf` → `%PDF`,
`.png`, `.jpg/.jpeg`, `.gif`, `.doc/.xls` → OLE) and the bytes are neither
that signature nor text, with entropy ≥ `entropy_threshold` (7.2 bits/byte).
Files of unknown type are never judged by entropy (a copied `.bin` is not
ransomware). Budgets: at most `max_samples_per_tree` (32) per tree per
window and 100 samples per second for the agent; under resource pressure
(`Budget().Allow()` false) sampling stops and renames alone count.

**Per-file suspicion** within `window` (default 10 s) for one process tree:

1. a rename whose extension changes to an extension that is not a known
   document type (`a.docx → a.docx.locked`, `a.txt → a.siqsim`);
2. a write whose sampled content is encrypted-looking (in-place
   encryption);
3. a create of an encrypted-looking file followed by the delete of a file
   with the same stem in the same folder (encrypt-copy-delete).

A tree is **ransomware** when `min_files` (default 10) distinct files are
suspicious within the window, or at once when it touches a canary. Deletes
alone never trigger.

**Shadow-copy and backup deletion** (`process_start`, matched on the image
name and the command-line words, case-insensitive): `vssadmin delete
shadows`, `vssadmin resize shadowstorage`, `wmic shadowcopy delete`,
PowerShell `Win32_ShadowCopy` with `Delete` / `Remove-CimInstance` /
`Remove-WmiObject`, `diskshadow` `delete shadows`, `wbadmin delete catalog |
systemstatebackup | backup`, `bcdedit /set … recoveryenabled no`, `bcdedit
… bootstatuspolicy ignoreallfailures`. The matcher is a fixed table of word
sequences, not an expression language.

### 3.2 Process tree

The guard keeps a bounded table (8,192 entries) of live processes from
`process_start` / `process_exit`, seeded from a process snapshot at start
(Windows Toolhelp32, Linux `/proc`). A tree is keyed by its **root**: from
the acting process, walk up while the parent has the same image (worker
copies) or is an interpreter (`cmd.exe`, `powershell.exe`, `pwsh.exe`,
`wscript.exe`, `cscript.exe`, `mshta.exe`, `rundll32.exe`, `sh`, `bash`,
`python*`), and stop below a protected ancestor: the agent, PID 0/1/4,
`explorer.exe`, `services.exe`, `svchost.exe`, `winlogon.exe`, `userinit.exe`,
`wininit.exe`, `lsass.exe`, `csrss.exe`, `smss.exe`, `systemd`, `init`,
login shells' session leaders, or a guard-protected process. For a
shadow-copy deletion the acting process (`vssadmin.exe`) is a child: its
tree root is found the same way, so the program that launched it is
stopped, not only the short-lived tool.

### 3.3 Response

When `mode` is `protect` (default `detect`) and nothing in 3.4 refuses:

1. **Stop the tree** through a new runtime capability,
   `module.LocalTerminate.TerminateTreeDetected(ctx, root, Detection)`,
   routed by the registry to the one `module.TerminateProvider` (`respond`).
   `respond` takes a fresh snapshot, verifies the root by pid **and** image
   path (and creation time on Windows), collects the descendants (a child's
   creation time must be after its parent's, so a reused parent pid is not
   followed), refuses critical system processes and the agent, and
   terminates root first, then descendants. Each kill is one automatic
   `response_action` (`TERMINATE_PROCESS`, `automatic: true`, `command_id`
   `auto-…`, `raw_event.tree_root`, `detected_by ransomguard`), like the
   decision-10 automatic quarantine.
2. **Quarantine the binary**: the root's image is hashed and moved through
   the existing `module.LocalQuarantine` (decision 10 path, restorable with
   `RESTORE_FILE`), when `quarantine_binary` is on (default on) and the
   image is not under a protected path, a system folder or Program Files.
3. **Critical detection** (`detection`, severity `critical`, rule
   `ransomguard.mass_encryption` | `ransomguard.shadow_copy_deletion` |
   `ransomguard.canary`, MITRE T1486 / T1490, tactic impact). `raw_event`:
   `tree_root` {pid, name, path}, `suspicious_files`, `renames`,
   `encrypted_writes`, `create_delete_pairs`, `extensions` (new extensions,
   at most 5), `sample` (paths, at most 10), `first_suspicious_at`,
   `detected_at`, `stopped_at`, `detect_ms` (first suspicious change to
   decision), `stop_ms` (first suspicious change to the tree stopped),
   `files_changed_before_stop`, `killed[]` {pid, name, outcome},
   `quarantine` {status, id}, `isolation` (`recommended` | `isolated` |
   `refused: <reason>` | `off`), `mode`, `action` `stopped` | `detect_only`
   | `refused`, `refusal` (guard rule). Response status `blocked` when the
   tree was stopped, `detected` otherwise.
4. **Isolation** (`isolate`): `off`; `recommend` (default: the detection
   carries `recommended_action ISOLATE_ENDPOINT` and the console offers the
   existing gated isolation, two people, eight gates); `auto`: only if the
   policy says so explicitly **and** the device is not protected, through a
   new capability `module.LocalIsolate.IsolateDetected(ctx, Detection)`
   routed to `respond`'s isolation (the agent permit to the control plane is
   kept, release is the usual reversal). Refused while isolation is off by
   the guard.

### 3.4 Guardrails (decision 16)

- New guard feature `ransomware_guard`. Safe mode, the kill switch
  `ransomware_guard` and a tripped `ransomguard` circuit breaker turn it
  off: the guard still **detects and alerts** (critical detection,
  `action detect_only`, `refusal` naming the rule) but kills, quarantines
  and isolates nothing.
- The breaker counts the module's enforcement (`detection` with
  `response_status blocked` from `ransomguard`) per minute like every other
  enforcing module; crashes count too.
- `guard.AllowAutoTerminate(names)`: refused while `ransomware_guard` or
  `process_block` is off, on a protected device (protected list or domain
  controller: detect only, never killed without a two-person override), and
  for protected processes (never in the tree that is killed).
  `AllowAutoQuarantine` already covers the binary; `AllowAutoIsolate`
  checks `isolation` and protected devices.
- Allow-lists: built-in entries for backup, compression and build tools,
  each an image name **with** the folder it must run from
  (`%ProgramFiles%\7-Zip\7z.exe`, `%SystemRoot%\System32\robocopy.exe`,
  `wbengine.exe`, `msbuild.exe` from a Visual Studio or .NET folder,
  `/usr/bin/tar`, `/usr/bin/rsync`, …; 3.6), plus policy `allow_processes`
  (absolute paths) and `allow_shadow_delete` (absolute paths of backup
  products that prune shadow copies). An allow-listed process is never
  counted. A canary touch is never allow-listed.

### 3.5 Policy section `ransomguard`

| Key | Default | Rule |
| --- | --- | --- |
| `enabled` | `false` | |
| `mode` | `detect` | `detect` (alert only) or `protect` (stop the tree) |
| `window` | `10s` | 2 s – 120 s |
| `min_files` | `10` | 3 – 500 distinct suspicious files in the window |
| `entropy_threshold` | `7.2` | 6.0 – 7.99 |
| `max_samples_per_tree` | `32` | 0 – 256 |
| `shadow_copy` | `true` | Detect shadow-copy and backup-catalogue deletion |
| `quarantine_binary` | `true` | |
| `isolate` | `recommend` | `off`, `recommend`, `auto` |
| `allow_processes` | `[]` | ≤ 256 absolute local paths |
| `allow_shadow_delete` | `[]` | ≤ 64 absolute local paths |
| `linux_watch_roots` | `["/home"]` | ≤ 32 absolute local paths (Linux sensor) |

Thresholds are configurable because the SME left them "[to agree]". The
tests measure them (3.7) and the lane report gives the numbers.

### 3.6 Compatibility suite (EPP-04.2)

`ransomguard` tests replay recorded event streams of: a 7-Zip archive of a
2,000-file tree, `tar czf`, a bulk `robocopy` / `cp -r` of 2,000 mixed files
(text, JPEG, ZIP, random `.bin`), `git clone` + `go build` / `msbuild` of
a project, Windows Backup (`wbengine` pruning shadow copies, allow-listed),
an editor saving many files, and a file-sync client renaming files on
download (`.tmp` → real extension, a known type: not suspicious). None may
trigger. The local pilot and the Windows runner also run a real bulk zip
and a real bulk copy with the guard in `protect` mode (3.7).

### 3.7 The safe simulator (`tools/ransomsim`, repository root)

`cd tools/ransomsim && go build -tags ransomsim .` — never built into a release
(the build tag; release scripts build only `./cmd/...`), refuses to run
unless `SIQ_RANSOMSIM_DISPOSABLE=yes` is set, and:

- creates a new temporary folder (`os.MkdirTemp`) and writes its own corpus
  there (default 400 files: text, CSV and small ZIP-signature documents);
- "encrypts" each file **in place** with AES-256-CTR under a fixed,
  documented key and a per-file IV stored in the file's first 16 bytes
  (reversible: `-decrypt <folder>` restores every file), then renames it to
  `<name>.siqsim`, at `-rate` files per second (default 200; `0` = as fast
  as it can);
- touches nothing outside that folder and deletes nothing outside it (it
  removes the folder at the end unless `-keep`);
- runs the shadow-copy pattern harmlessly: on Windows `vssadmin.exe delete
  shadows /shadow={00000000-0000-0000-0000-000000000000} /quiet` (a shadow
  id that cannot exist: nothing is deleted); elsewhere a stub it writes into
  its own folder, named `vssadmin`, that prints and exits;
- writes a JSON report: files changed, start and end time, whether it was
  killed (the report is written by a watcher process outside the killed
  tree), so the CI can compare it with the agent's detection.

CI: `TestRansomwareSimulationOnDisposableRunner` wires the real
telemetry, `respond` and `ransomguard` modules through `module.Registry`
and `agentrt.Host` (as the agent does), starts the simulator as a child of
the test process (its own tree root), and asserts: the tree is stopped,
`stop_ms` ≤ the test threshold (10 s), files changed < 200, the
shadow-copy pattern stopped; then `Compress-Archive`, `robocopy` and
`Copy-Item` of 2,000 files (Linux: `tar`, `cp -r`, a Python copy) with no
detection. It runs on the agent workflow's Windows job (ETW) and, as root,
on its Linux job (fanotify). The local pilot does the same on the Linux agent (fanotify
sensor, `/tmp` watch root) through the real control plane, and reads the
numbers back from the console API.

## 4. Contracts (each its own commit)

- Events, schema **2.12.0**: `bitlocker_status`, `bitlocker_escrow`. The
  guard uses the existing `detection` and automatic `response_action`.
- Commands, proto **40–42**: `ESCROW_BITLOCKER_KEY` {`volume`?,
  `addProtector`?}, `ROTATE_BITLOCKER_KEY` {`volume`, `protectorId`},
  `ENABLE_BITLOCKER` {`volume`, approval} (owner `bitlocker`).
- Proto messages `BitLockerEscrowRequest`, `BitLockerEscrowAck`; WIRE.md
  route.
- Policy sections `bitlocker`, `ransomguard`.
- Runtime capabilities `module.KeyEscrow`, `module.LocalTerminate`,
  `module.LocalIsolate` and their providers.
- Capability `bitlocker:recover`.
- Migrations (additive, forced row-level security): widen
  `agent_command_type_ck` and `response_action_type_ck`;
  `bitlocker_recovery_key`, `bitlocker_recovery_request`,
  `bitlocker_settings`; the `ransomware_guard` kill-switch feature. Volume
  status and guard detections are read from `security_event` (they are
  signal events, kept in PostgreSQL in pipeline mode), so no copy table.

## 5. Console

- **BitLocker** (new page): fleet encryption and escrow status, the
  MGT-02.1 control per device with CSV export, per-device volumes and
  protectors, "Escrow now", "Enable BitLocker" (two-person), recovery
  requests (request with reason and ticket, approve or reject, reveal once,
  masked).
- **Endpoint Security → Ransomware** (new section): guard mode and health
  per device, detections with the stopped tree, files changed and the
  measured detect and stop times, shadow-copy deletions, the policy editor
  (thresholds, allow-lists, isolate mode).

## 6. Honest limits

- No kernel driver: the guard reacts after telemetry reports a change
  (about 1 s on Windows), so some files change before the stop; the number
  depends on the encryptor's speed and is measured, not promised.
- Linux close-write sensing needs root (`CAP_SYS_ADMIN`); without it the
  guard reports `degraded` and detects only shadow-copy patterns and canary
  trips.
- BitLocker enable has not run on real hardware (2.6).

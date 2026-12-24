# Agent contracts reference

Version: event schema 2.12.0 (2.2.0 added `inventory_snapshot`; 2.3.0 added `access_connection` and `web_block`; 2.4.0 added the `device` payload and `device_disconnect`; 2.5.0 added `config_change` and `config_drift`; 2.6.0 added `firewall_block` and `firewall_status`; 2.7.0 added `experience_sample` and `experience_probe`; 2.8.0 added `assist_session_consent`, `assist_session_start` and `assist_session_end`; 2.9.0 added `container_inventory`, 2.10.0 added `dlp_match`; 2.11.0 added `app_control_event` and `app_control_status`; 2.12.0 added `bitlocker_status` and `bitlocker_escrow`) · proto `securityiq.agent.v1`

This file lists what the code enforces. If it disagrees with the code, the
code wins and this file is the bug.

## Modules

| Name | Lane | Purpose | Handles commands |
| --- | --- | --- | --- |
| `inventory` | prevent | Hardware, software, users, services; replaces osquery/Fleet snapshot queries; full software inventory snapshots for CVE matching (decision 14) | — |
| `telemetry` | windows / linux / macos | Streamed process, file, network, registry, logon events; FIM | — |
| `respond` | windows / linux / macos | Kill, block, quarantine, isolate, and their reversals | `TERMINATE_PROCESS`, `BLOCK_PROCESS`, `UNBLOCK_PROCESS`, `QUARANTINE_FILE`, `RESTORE_FILE`, `BLOCK_HASH`, `UNBLOCK_HASH`, `ISOLATE_ENDPOINT`, `RELEASE_ISOLATION` |
| `prevent` | prevent | On-access and scheduled scanning, YARA, ransomware canaries; on-demand quick and full scans (decision 15) | `SCAN_PATH`, `SCAN_DEVICE` |
| `patch` | patch | OS and third-party patching with maintenance windows; on-demand assessment (decision 15) | `INSTALL_PATCHES`, `ASSESS_PATCHES` |
| `software` | patch | Installed-software inventory with allow/deny drift (`policy_drift`); approved install and uninstall from the signed package catalogue | `INSTALL_SOFTWARE`, `UNINSTALL_SOFTWARE` |
| `collect` | collect | Approved queries (osquery replacement, no SQL) and forensic artefact bundles (Velociraptor replacement) | `RUN_APPROVED_QUERY`, `COLLECT_ARTEFACT` |
| `posture` | core | Existing rule-bundle evaluation from `internal/collect` + `internal/rules`; emits `policy_drift` on pass/fail flips | — |
| `access` | ztna | Private access (ZPA replacement, decision 14): loopback HTTP/CONNECT proxy with PAC, SOCKS5 and per-app forwards; each connection is one HTTP/2 stream to an access gateway over mTLS (`ZTNA-SWG-DESIGN.md`) | — |
| `webfilter` | ztna | Web filtering (ZIA replacement, decision 14): loopback DNS resolver with block and allow lists, signed categories, safe search and CNAME-cloaking checks; optional SNI-checking CONNECT proxy; no TLS interception | `APPLY_DNS_FILTER`, `REMOVE_DNS_FILTER` |
| `devicecontrol` | devctl | Device control (Falcon Device Control and Device Control Plus replacement, decision 14 batch F1): USB and removable-media inventory and events; per-class allow / audit / read-only / block with allow lists, encrypted models and expiring exceptions, enforced only by command, in user mode (`DEVICE-CONTROL.md`) | `APPLY_DEVICE_CONTROL`, `REMOVE_DEVICE_CONTROL`, `ALLOW_DEVICE_TEMPORARILY`, `REVOKE_DEVICE_EXCEPTION` |
| `config` | cfgenf | Configuration enforcement (decision 14, batch F3; `CONFIG-ENFORCEMENT.md`): applies, verifies (by re-running the posture check) and reverts items of the fixed remediation catalogue below; re-applies `enforce_continuous` items on drift, rate-limited; records the previous value before every change | `APPLY_CONFIG_BASELINE`, `REVERT_CONFIG` |
| `firewall` | hostfw | Managed host firewall (Falcon Firewall Management and ManageEngine firewall policy replacement, decision 14): ordered rules and rule groups from the `firewall` section, enforced only by command in SecurityIQ-owned objects (WFP provider and sublayer, nft table `inet securityiq_firewall`, pf anchor `com.apple/010.com.securityiq.firewall`); automatic rollback, audit mode, drift and blocked-connection events (`HOST-FIREWALL.md`) | `APPLY_FIREWALL_POLICY`, `REMOVE_FIREWALL_POLICY` |
| `experience` | dem | Digital experience monitoring (ZDX and Endpoint Central performance replacement, decision 14 batch D1; `EXPERIENCE.md`): device-health and network aggregates and synthetic https probes to policy-listed targets; read-only, runs no program | — |
| `netdetect` | netdata | Network threat detection on the endpoint (decision 15; `scope/netdata.md`): typed detectors (port scan, beaconing, indicator IPs and domains, unusual ports) over other modules' `network_connect` and `dns_query` events; emits `detection` with `rule.rule_id` `netdetect.<detector>`. No packet capture, no rule language, never changes the device; not a network IDS appliance | — |
| `dlp` | netdata | Endpoint data loss prevention (decision 15; `scope/netdata.md`): typed detectors (built-in classifiers, keyword lists, bounded RE2 expressions) over files copied to removable media (mount points from `devicecontrol`) and files in policy-listed watched folders; `dlp_match` with counts only. Audit by default; removable-media blocking (moving the copy into the agent quarantine) only while `APPLY_DLP_POLICY` holds for the exact section | `APPLY_DLP_POLICY`, `REMOVE_DLP_POLICY` |
| `assist` | rassist | Remote assistance, **view only** (ManageEngine Endpoint Central Remote Control replacement, decision 14 batch D2; `REMOTE-ASSISTANCE.md`): after the logged-in user accepts a consent prompt, periodic PNG tiles of the changed parts of the screen go outbound to a relay in the access gateway over TLS 1.3 HTTP/2 with a pinned certificate, with an always-on-top indicator and Stop button; no input, files or commands. Windows only (helper started in the user's session) | `START_ASSIST_SESSION`, `END_ASSIST_SESSION` |
| `containers` | vulnmgmt | Container image inventory for CVE matching (decision 15; Falcon Spotlight container images): reads the docker overlay2 and containers-storage image stores on Linux and the dpkg or apk database inside each image; contacts no daemon and runs nothing ("Container image inventory" below) | `COLLECT_CONTAINER_IMAGES` |
| `appcontrol` | appctl | Windows App Control for Business (decision 17, SME EPP-01; `APP-CONTROL.md`): deploys the SecurityIQ-owned base and supplemental App Control policies (multiple-policy format, fixed IDs) compiled by the server from typed rules, audit or enforce, only by command; converts on the device with Windows' own ConfigCI and deploys with `CiTool` or the CodeIntegrity WMI provider (runner allow-list); reports CodeIntegrity audit and block events; audit-only under safe mode, kill switch or breaker. Windows 10 1903+ / 11 / Server 2022+ except Home | `APPLY_APP_CONTROL_POLICY`, `REMOVE_APP_CONTROL_POLICY` |
| `bitlocker` | bitransom | BitLocker status and recovery-key escrow (decision 17, SME MGT-02.1; `BITLOCKER-RANSOMWARE.md` 2): reports every volume's protection, method and protectors (never a password) through the `Win32_EncryptableVolume` WMI provider with one embedded fixed script; escrows recovery passwords in a sealed message over mTLS (`module.KeyEscrow`); rotates a viewed password; turns BitLocker on (TPM + recovery password) only after the escrow is acknowledged, with two-person approval. Windows only (fixture backend with `-tags bitlockerfixture` for the local pilot) | `ESCROW_BITLOCKER_KEY`, `ROTATE_BITLOCKER_KEY`, `ENABLE_BITLOCKER` |
| `ransomguard` | bitransom | Ransomware guard (decision 17, SME EPP-04; `BITLOCKER-RANSOMWARE.md` 3): observes telemetry's attributed file and process events and prevent's canary detections (Linux: its own fanotify close-write sensor, notification class only), samples the first 4 KiB of a bounded number of written files, and raises a critical `detection` (`ransomguard.mass_encryption`, `.shadow_copy_deletion`, `.canary`) when one process tree encrypts or renames `min_files` files within `window`, or deletes shadow copies or backup catalogues; in `protect` mode stops the tree (`module.LocalTerminate`), quarantines its binary (`module.LocalQuarantine`) and isolates per policy (`module.LocalIsolate`), all behind the guard | — |
| `agent` | core | The agent itself (session control) | `REFRESH_POLICY` |

Each command type has exactly one owning module; the registry refuses a second.

A module may also implement `module.EventObserver` to receive other modules'
validated events of chosen types (no lane imports another). `prevent`
observes `file_create`, `file_modify`, `file_rename`, `file_delete` and
`fim_change` for on-access scanning and ransomware heuristics. Observers
never see their own events; a panicking observer is marked failed.

A module may implement `module.IsolationReporter`
(`IsolationStatus() *module.IsolationStatus`, `internal/module/isolation.go`)
to report network isolation in every heartbeat (WIRE.md "Heartbeat
isolation"). `respond` implements it from its persisted isolation record
(`isolation-intent.json` under its StateDir): `Isolated` is true exactly
while that record exists, i.e. an `ISOLATE_ENDPOINT` succeeded and no
`RELEASE_ISOLATION` has since; it survives restarts and is the record Start
re-applies. `Since` is the record's `isolated_at`; `Method` is the mechanism
that applied it since start: `wfp`, `netsh` (Windows fallback), `nft`
(Linux) or `pf` (macOS), empty when not isolated or when the re-apply
failed (respond's health is then degraded). A corrupt record reports
isolated with no since or method (never "not isolated"). Nil before Start:
the heartbeat then carries no report. `Registry.IsolationStatus` merges
reporters (any isolated wins; a panicking reporter counts as no report).

A module may implement `module.EnforcementSuspender`
(`SuspendEnforcement(suspend bool, reason string) error`, lane agentctl,
`AGENT-CONTROL-GUARDRAILS.md` B.3 and C.4) when its enforcement stays in
force between commands and its policy section alone cannot turn it off.
The agent's guard calls it for safe mode, a kill switch or a tripped
circuit breaker: suspended, the module blocks and changes nothing, lifts
what it enforces where it can, reports would-be actions as audit, and keeps
its applied records; resumed, it enforces those records again. It never
touches network isolation. Implemented by `devicecontrol`, `dlp` and
`firewall`. `Registry.SetDisabled` / `Registry.Disable` turn a module off by
policy (`agentctl.modules`: not started, or stopped; health `disabled`;
commands answered `unsupported`), and `Registry.OnPanic` tells the guard
which module's call panicked (crash circuit breaker).

## Optional Runtime capabilities

A module type-asserts its `module.Runtime` for these; each fails closed
(returns an error) when the agent has no backing service.

| Interface | Method | Used by | Backed by |
| --- | --- | --- | --- |
| `module.SoftwarePackages` | `FetchSoftwarePackage(ctx, softwareId)` | `software` | `agentrt.Host.Packages` → signed manifest + streamed package (WIRE.md "Software packages") |
| `module.ArtefactUploads` | `UploadArtefact(ctx, commandID, r io.ReaderAt, size, sha256) (ref, error)` | `collect` | `agentrt.Host.Uploads` → chunked upload (WIRE.md "Artefact upload") |
| `module.ControlPlaneEndpoints` | `ControlPlaneEndpoints(ctx) ([]netip.AddrPort, error)` | `respond` (isolation agent permit, SR2-03) | `agentrt.Host.ControlPlane` → `agentrt.ControlPlaneResolver` for the configured `server_url`: the URL's port (443 when absent); its IP literal, or the addresses the agent resolves for its host (system resolver, cached 5 min; unspecified and multicast addresses dropped). A failed lookup or no usable address is an error, never stale or empty. The agent's transport uses no proxy |
| `module.VerifiedArtefacts` | `ReadVerifiedArtefact(kind) (data []byte, version string, err error)` | `collect` (query catalogue), `prevent` (YARA and hash sets), `patch` (catalogue) — adoption is up to each lane | `agentrt.Host.Artefacts` → `agent.ReadVerifiedArtifact`: `<kind>/current` must equal a `<kind>/<version>` whose `.sig` verifies with the command-key ring (the enrolment key, or the keys a stored rotation allows now), on every call |
| `module.LocalQuarantine` | `QuarantineDetected(ctx, path, sha256, module.Detection) (quarantineID, error)` | `prevent` (automatic quarantine, decision 10) | `agentrt.Host.Quarantine` → `module.Registry.QuarantineDetected` → the one registered `module.QuarantineProvider` (`respond`), i.e. the `QUARANTINE_FILE` code path and store. The runtime stamps `Detection.Module` with the calling module; the provider cannot call itself. Refused (`module.ErrNoQuarantine`) when no provider is registered or it is failed, unsupported or disabled. `Detection.Validate`: name 1–128 of `[A-Za-z0-9_.:-]`, severity `high` or `critical`, `sha256` lowercase hex and required: the moved file must still hash to it, otherwise it is put back and the call fails (`module.ErrQuarantineChanged`). The returned id works with `RESTORE_FILE` |
| `module.GatewayDialer` | `DialGateway(ctx, module.GatewayTarget{Address, ServerName, CertificatePEM}) (*tls.Conn, error)` | `access` (decision 14), `assist` (the relay stream, batch D2) | `agentrt.Host.Gateways` → `agent.GatewayTLSConfig` + `DialGatewayTLS`: TLS 1.3 only, ALPN `h2` required (refused otherwise), the device's enrolment certificate chain and key as client certificate (re-read on every dial, so a renewal applies), `CertificatePEM` from signed policy as the **only** root and `ServerName` checked against it. No system roots, no control-plane CA, no `InsecureSkipVerify`. `module.ErrNoGatewayDialer` before enrolment. The module never sees the key |
| `module.IsolationView` | `CurrentIsolation() *module.IsolationStatus` | `access` (refuses tunnels while isolated) | `agentrt.Host.Isolation` → `module.Registry.IsolationStatus`, the merged report the heartbeat carries; nil when no module reports |
| `module.UserSignIn` | `StartUserSignIn(ctx, module.UserSignInStart{CodeChallenge, State, RedirectURI}) (module.UserSignInStarted{RequestID, SignInURL, ExpiresAt}, error)`, `RedeemUserSignIn(ctx, module.UserSignInRedeem{RequestID, Code, CodeVerifier}) (module.UserAccessTicket{Ticket, TicketID, User, MFA, ExpiresAt}, error)`, `EndUserSignIn(ctx, ticketID) error` | `access` (lane idp: loopback sign-in for private access, `IDENTITY.md` section 8) | `agentrt.Host.UserSignIn` → `agent.userSignIn`: signed mTLS calls `access-user/start`, `access-user/redeem`, `access-user/logout` (WIRE.md "User sign-in for private access"). `RedirectURI` must pass `module.ValidLoopbackRedirect` (`http://127.0.0.1:<port>/…` or `http://[::1]:<port>/…`, no query). `module.ErrNoUserSignIn` before enrolment. The ticket is a bearer secret for this device: memory only, never logged. `moduletest.Runtime.SignIn` fakes it (nil means `ErrNoUserSignIn`) |
| `module.KeyEscrow` | `EscrowRecoveryKey(ctx, module.EscrowRequest{CommandID, Volume, ProtectorID, KeyID, EphemeralPublicKey, Nonce, Ciphertext}) (module.EscrowAck{Stored, EscrowID, Fingerprint}, error)` | `bitlocker` (decision 17, `BITLOCKER-RANSOMWARE.md` 2.2) | `agentrt.Host.Escrow` → signed mTLS call `bitlocker/escrow` (WIRE.md "BitLocker key escrow"). The module seals the password with `internal/escrow` first: the runtime only forwards the sealed message. `module.ErrNoKeyEscrow` before enrolment. `moduletest.Runtime.Escrow` fakes it |
| `module.LocalTerminate` | `TerminateTreeDetected(ctx, module.ProcessRef{PID, Name, Path, StartTime}, module.Detection) ([]module.TreeKill, error)` | `ransomguard` (decision 17, SME EPP-04, `BITLOCKER-RANSOMWARE.md` 3.3) | `agentrt.Host.Terminate` → the guard (`AllowAutoTerminate`: `ransomware_guard` and `process_block` on, device not protected) → `module.Registry.TerminateTreeDetected` → the one `module.TerminateProvider` (`respond`): fresh snapshot, root verified by pid and image path (and start time where known), descendants by parent pid with start time after the parent's, critical processes, the agent and guard-protected processes refused; root first, then descendants. `Detection.ValidateAction`: name, severity `high` or `critical`. Each kill is an automatic `response_action` `TERMINATE_PROCESS`. `module.ErrNoTerminate` without a running provider |
| `module.LocalIsolate` | `IsolateDetected(ctx, module.Detection) error` | `ransomguard` (`isolate: auto` only) | `agentrt.Host.Isolate` → the guard (`AllowAutoIsolate`: `isolation` on, device not protected) → `module.Registry.IsolateDetected` → the one `module.IsolateProvider` (`respond`): the `ISOLATE_ENDPOINT` isolation (control-plane permit kept), one automatic `response_action` `ISOLATE_ENDPOINT`, released by the usual reversal. `module.ErrNoIsolate` without a provider |


A module may implement `module.ArtefactWatcher`
(`ArtefactInstalled(kind, version string)`, `internal/module/artefactwatch.go`):
the agent calls it, through `Registry.ArtefactInstalled`, right after it
installed and verified a new module-readable artefact, so the module re-reads
it at once instead of at its next poll. The call carries no data and must
not block; the module still reads the artefact through `VerifiedArtefacts`.
`prevent` (hash, YARA and indicator sets), `webfilter` (categories and
indicator sets) and `firewall` (indicator sets; never changes the device
without `APPLY_FIREWALL_POLICY`) implement it.

`ReadVerifiedArtefact` serves only `module.ReadableArtefactKinds`:
`ARTIFACT_KIND_RULE_BUNDLE`, `_YARA_SET`, `_PATCH_CATALOGUE`,
`_QUERY_CATALOGUE`, `_HASH_SET` (proto value 8), `_WEB_CATEGORIES`
(proto value 9, decision 14: webfilter category lists, format
`securityiq.web-categories/v1`, at most 50 MB; `ZTNA-SWG-DESIGN.md` 5.4) and
`_INDICATOR_SET` (proto value 10, lane ti: threat-intelligence indicators,
format `securityiq.indicator-set/v1`, at most 48 MiB; "Indicator set" below). Agent binaries and
software packages are refused. `module.ErrNoArtefact` means nothing of that
kind is installed (use built-in defaults); any other error means an
artefact exists but did not verify, and the module must refuse it, never
read the file itself. Modules never get the command key.
`moduletest.Runtime.Artefacts` serves fake artefacts in unit tests,
`moduletest.Runtime.ControlPlane` / `ControlPlaneErr` fake endpoints (empty
means an error), and `moduletest.Runtime.Quarantine` (a started `respond`
module or a fake `module.QuarantineProvider`; nil means
`module.ErrNoQuarantine`) serves `QuarantineDetected`,
`moduletest.Runtime.Gateway` serves `DialGateway` (nil means
`module.ErrNoGatewayDialer`) and `SetIsolation` sets what
`CurrentIsolation` returns. `internal/accesstest` makes test device and
gateway certificates.

`UploadArtefact` hashes `r` once and refuses a size or SHA-256 mismatch
before sending anything; it then sends 4 MiB chunks from the server's
`next`, retrying 5xx and network errors with backoff, never 4xx; a 409 is a
hard failure (`agent.ErrUploadConflict`). One upload per command id at a
time; it waits until the command's results have reached the server. Memory
use is one chunk whatever the size.

## Agent configuration keys

| Key (`config.json`) | Default | Meaning |
| --- | --- | --- |
| `max_software_package_bytes` | 2 GB | Largest `INSTALL_SOFTWARE` package (streamed to disk) |
| `max_artefact_upload_bytes` | 200 MiB | Largest artefact bundle `UploadArtefact` accepts; larger is refused before sending |

## Event types

| Type | Required payload | Typical module |
| --- | --- | --- |
| `process_start`, `process_exit`, `image_load` | `process` | telemetry |
| `file_create`, `file_modify`, `file_delete`, `file_rename`, `fim_change` | `file.file_path` | telemetry |
| `network_connect`, `network_listen`, `dns_query` | `network` | telemetry |
| `registry_set`, `registry_delete` | `registry.registry_key` | telemetry (Windows) |
| `logon`, `logoff` | — (`raw_event.outcome` = `success` \| `failure` by convention; a failed logon is `logon` with `failure`, severity low) | telemetry |
| `device_connect` | — (`device` validated when present; telemetry's macOS mount events carry none) | devicecontrol (one per device seen; `response_status` `allowed` \| `blocked` \| `detected`; `raw_event.action`, `reason`, `match`), telemetry (macOS mounts) |
| `device_blocked` | `device` | devicecontrol (`response_status` `blocked` (also for `read_only`), `detected` in audit mode, `failed` with `raw_event.error`; `raw_event.action` `block` \| `read_only`, `reason`, `mechanism`, `notification`) |
| `device_disconnect` | `device` | devicecontrol |
| `detection` | `rule` recommended | telemetry, prevent |
| `scan_result` | `file` recommended | prevent |
| `response_action` | `command_id` (automatic actions: `automatic: true` and `command_id` `auto-<id>`, see below) | respond |
| `patch_status` | — | patch |
| `policy_drift` | — | posture, software |
| `inventory_change` | — (`raw_event.table`, `change`, `key` by convention) | inventory, collect (scheduled query diffs, `raw_event.source: "collect"`) |
| `inventory_snapshot` | — (`raw_event` as in "Software inventory snapshot" below; severity `info`) | inventory |
| `access_connection` | `network` (the target: `domain` or `destination_ip`, `destination_port`, `protocol: tcp`) | access, accessgw (one per connection; `response_status` `allowed` \| `blocked`; `raw_event.decision`, `reason`, `app_id`, `gateway_id`, `rule_id`, `bytes_up`, `bytes_down`, `duration_ms`; the gateway adds `decided_by: "gateway"` and `client_device_id`) |
| `web_block` | `network` (`domain` the blocked name, `protocol` `dns` \| `tls`) | webfilter (`response_status` `blocked`; `raw_event.method` `dns` \| `sni` \| `connect`, `reason` `block_list` \| `category` \| `cname`, `category`, `qtype`; at most one per name and reason per minute) |
| `config_change` | `rule.rule_id` (the posture check the remediation fixes) | config (one per baseline item applied, verified or reverted: `raw_event.remediation_id`, `mode`, `outcome` `applied` \| `compliant` \| `audit_pass` \| `audit_fail` \| `failed` \| `not_applicable` \| `unsupported` \| `reverted` \| `nothing_to_revert`, `post_check` `pass` \| `fail` \| `error` \| `not_applicable`, `rolled_back`, `reason`, `command_id`, `trigger` `command` \| `drift`; `response_status` `allowed` or `failed`) |
| `config_drift` | `rule.rule_id` | config (a baseline item whose check stopped passing: `raw_event.remediation_id`, `mode`, `reapplied` true \| false, `outcome` of the re-apply, `reason` `enforce_once` \| `audit` \| `rate_limited` \| `unsafe` \| `failed`; severity of the check) |
| `firewall_block` | `network` (`direction`, `protocol`, remote and local address and port) | firewall (`response_status` `blocked`, or `detected` for a would-be block in audit mode; `rule.rule_id` the matching rule or `default_inbound`; `raw_event.mode` `enforce` \| `audit`, `source` `nflog` \| `simulated`; at most one per rule, direction, remote address and local port per minute, and `log_rate_per_second`) |
| `firewall_status` | — (`raw_event.state` `applied` \| `removed` \| `rolled_back` \| `drift` \| `refused` \| `failed` \| `suspended` \| `resumed` (lane agentctl: the guard removed the rule set, including the `ti-indicators` group, and kept the record, or re-applied it as recorded), `policy_sha256`, `mode`, `method`, `rules_total`, `rules_applied`, `rules_skipped`, `default_inbound`, `command_id`, `reason`, `drift`, `guard_until`; severity `high` for `drift`, `rolled_back` and `failed`) | firewall (on every change and hourly while applied; HOST-FIREWALL.md section 7) |
| `experience_sample` | — (`raw_event`: the device-health and network aggregate of one report interval, keys in `EXPERIENCE.md` sections 1.2 and 1.4; severity `info`; `user_name` never set) | experience (one per report interval; the server stores it as rollups, never in `security_event`) |
| `experience_probe` | — (`raw_event.results`: one entry per policy target, keys in `EXPERIENCE.md` section 1.5; `round_id`, `started_at`, `skipped_budget`; severity `info`) | experience (one per probe round) |
| `dlp_match` | `file.file_path` (the inspected file; `file_size`; `file_hash` only when blocked) | dlp (decision 15; one per inspected file with at least one detector at or above its `min_matches`. `raw_event`: `channel` `removable` \| `watched_folder`, `detectors` (detector id → match count), `total_matches`, `bytes_scanned`, `truncated`, `extractor` `text` \| `ooxml`, `action` `audit` \| `blocked` \| `block_failed`, `quarantine_id` (blocked), `error` (block_failed), `released_by_restore` (true when an armed block was skipped because `RESTORE_FILE` put exactly this file back here), `policy_sha256`, `mount_point` (removable). `response_status` `detected`, `quarantined` or `failed`. Never content, a matched value or a snippet) |
| `assist_session_consent`, `assist_session_start`, `assist_session_end` | `command_id` (the `START_ASSIST_SESSION` command; never `auto-`) | assist (remote assistance, view only; `REMOTE-ASSISTANCE.md`). All carry `raw_event.session_id`, `technician`, `relay_id`. Consent: `raw_event.outcome` `accepted` \| `declined` \| `timeout` \| `no_user` \| `error`. End: `raw_event.reason` `user_stop` \| `technician_end` \| `expired` \| `relay_closed` \| `policy_disabled` \| `agent_stop` \| `helper_exited` \| `error`, `duration_ms`, `frames`, `bytes`; `response_status` `allowed` (accepted, started, ended) or `blocked` (declined, timeout, no user) |
| `container_inventory` | — (`raw_event` as in "Container image inventory" below; severity `info`) | containers (in answer to `COLLECT_CONTAINER_IMAGES`; the server stores it for CVE matching, never in `security_event`) |
| `app_control_event` | `file.file_path` (the program App Control blocked or would have blocked, converted from the NT path) | appcontrol (decision 17, SME EPP-01, `APP-CONTROL.md` 5.7; one per CodeIntegrity 3076/3077/3033/3034 event of a SecurityIQ policy. `response_status` `detected` (audit, 3076) or `blocked` (enforce, 3077); `process` the requesting process; `file_hash` empty (App Control reports the Authenticode hash). `raw_event`: `event_id`, `mode`, `policy_id`, `policy_name`, `sha256_authenticode`, `sha1_authenticode`, `signers[]` {`publisher_cn`, `issuer_cn`, `issuer_tbs_sha256`}, `original_file_name`, `product_name`, `file_version`, `requested_signing_level`, `validated_signing_level`, `status`, `reason`; a rate summary carries `kind: summary`, `suppressed`) |
| `app_control_status` | — (`raw_event.state` `applied` \| `refused` \| `failed` \| `rolled_back` \| `removed` \| `suspended` \| `resumed` \| `activated` \| `lost`, `policy_sha256`, `policy_key`, `mode`, `method` `citool` \| `wmi` \| `fixture`, `restart_required`, `command_id`, `reason`; severity `high` for `failed`, `rolled_back` and `lost`) | appcontrol |
| `bitlocker_status` | `raw_event.volume` (drive letter `^[A-Z]:$`) | bitlocker (decision 17, SME MGT-02.1, `BITLOCKER-RANSOMWARE.md` 2.1; one per volume at start, every `report_interval`, on change and after each command. `raw_event`: `volume`, `volume_type` `os` \| `fixed` \| `removable`, `protection` `on` \| `off` \| `unknown`, `conversion` `decrypted` \| `encrypted` \| `encrypting` \| `decrypting` \| `paused` \| `unknown`, `encryption_percentage`, `encryption_method` (e.g. `XTS-AES 256`, `none`), `protectors[]` {`id` `{GUID}`, `type` `tpm` \| `tpm_pin` \| `tpm_startup_key` \| `tpm_pin_startup_key` \| `recovery_password` \| `external_key` \| `password` \| `public_key` \| `ad_account` \| `unknown`}, `recovery_password` (bool), `tpm` {`present`, `ready`}, `escrowed_protector_ids[]`, `source` `wmi` \| `fixture`, `error`. Never a password: `Validate` (and the server) refuse any `raw_event` string or key shaped like a recovery password, eight groups of six digits) |
| `bitlocker_escrow` | `raw_event.volume`, `command_id` (`ESCROW_BITLOCKER_KEY`, `ROTATE_BITLOCKER_KEY` or `ENABLE_BITLOCKER`) | bitlocker (one per recovery password protector escrowed or tried. `raw_event`: `volume`, `protector_id` `{GUID}`, `outcome` `escrowed` \| `failed` \| `rotated`, `escrow_id`, `added` (a protector was added first), `deleted_protector_id` (rotation), `reason`. Same recovery-password refusal) |
| `agent_health`, `agent_tamper` | — | core; telemetry also sends `agent_health` (60 s summary of shed counts) |

The runtime redacts secret-looking command-line arguments (`TOKEN=…`,
`--password …` and similar) in `process.command_line` and in `raw_event`
fields named like a command line, before validation. Posture snapshots are
redacted the same way.

The `device` payload (schema 2.4.0): `vendor_id` and `product_id` four
lowercase hex digits when known, `serial`, `device_class` (one of
`mass_storage`, `mtp`, `cd_dvd`, `bluetooth`, `printer`, `audio`, `video`,
`smart_card`, `network`, `hid`, `hub`, `other`), `bus` (`usb`, `bluetooth`,
`thunderbolt`, `pci`, `sata`, `scsi`, `other`), `name`, `instance_id`,
`mount_point`. The server keeps it in `metadata.agent.device`.

Every event needs `event_key` (use `events.NewID`), `event_type`, `severity`,
`occurred_at`, `device_id` and `module`. Hashes are lowercase hex SHA-256.
MITRE techniques look like `T1059` or `T1059.001`.

### Automatic response actions (decision 10)

A `response_action` the agent took by itself under policy, with no
command, has the top-level key `automatic: true` and `command_id`
`auto-<action id>` (`events.AutoCommandPrefix`; for a quarantine,
`auto-<quarantine id>`, or `auto-<event_key>` when it was refused and no
quarantine id exists). `Validate` refuses `automatic` on any other event
type, an automatic event without an `auto-` id, and an `auto-` id on a
non-automatic event, so it can never be confused with a server command.
The server maps only `security_event` columns, so `raw_event` repeats the
facts. An automatic quarantine carries:

| Field | Value |
| --- | --- |
| `severity` | the detection's severity (`high` or `critical`) |
| `response_status` | `quarantined` (`failed` when refused, with `raw_event.error`) |
| `file.file_path`, `file.file_hash`, `file.file_size` | the file; `file_hash` is the detected SHA-256 |
| `rule.rule_id` | the detection name |
| `raw_event.action` | `QUARANTINE_FILE` |
| `raw_event.automatic` | `true` |
| `raw_event.quarantine_id` | the id for `RESTORE_FILE` (success only) |
| `raw_event.detection` | the detection name |
| `raw_event.detection_severity` | `high` or `critical` |
| `raw_event.detected_by` | the detecting module (`prevent`) |
| `raw_event.detection_event_key` | the detection event's `event_key`, when known |
| `raw_event.sha256` | the detected SHA-256 |

Decision 17 (`BITLOCKER-RANSOMWARE.md` 3.3): `respond` also emits automatic
`response_action` events for the ransomware guard: `TERMINATE_PROCESS`, one
per process of a stopped tree (`process` the process; `response_status`
`blocked`, `none` when it had already exited, `failed` when refused or
failed with `raw_event.error`; `raw_event.outcome` `terminated` \| `gone` \|
`refused` \| `failed`, `tree_root` {`pid`, `name`, `path`},
`tree_root_process`, `detection`, `detection_severity`, `detected_by`
`ransomguard`, `detection_event_key`), and `ISOLATE_ENDPOINT` for an
automatic isolation (`response_status` `isolated`). Both carry `automatic:
true` and `command_id` `auto-<event_key>`.

### Event shedding

`Runtime.Emit` sheds **optional** event types first (`agentrt.Optional`):
`image_load`, `file_create`, `file_modify`, `file_delete`, `file_rename`,
`network_connect`, `network_listen`, `dns_query`, `registry_set` and
`registry_delete`. Every other type is **essential**.

- While the governor reports the agent over budget (2% CPU of the machine,
  150 MB), an optional event is dropped at once, before validation, and
  observers do not see it. Emit returns `agentrt.ErrShed`.
- Once the event queue (20,000 events) is half full, an optional event is
  still validated and passed to observers, such as prevent's on-access scan,
  but it is not queued. The other half of the queue is kept for essential
  events.
- An essential event is never shed. It is dropped only when the queue is
  full (`ErrQueueFull`).

Every shed event is counted in the heartbeat's `events_dropped`. A module
may shed more on its own: telemetry also drops logons under budget
pressure, and has its own rate limits.

## Command rules

- Signed by the control-plane command key (Ed25519, or ES256 as 64-byte
  `r||s`; decision 8) over `Command.SigningBytes()`, a length-prefixed
  encoding (not JSON) defined in `docs/agent/WIRE.md`.
- `command.Verifier.ServerKey` is a `sigkey.Verifier`: the agent passes its
  command-key ring, which after a signed key rotation accepts the old and
  the new key for 24 hours from `not_before`, then only the new key
  (WIRE.md "Command key rotation", SR-22). Policy, artefact and manifest
  signatures go through the same ring.
- `BLOCK_HASH` and `BLOCK_PROCESS` take an optional `expiresAt` (Unix
  seconds); the block lifts itself then (decision 1).
- A long-running command may return `accepted` and report its final status
  later through `Runtime.CompleteCommand` (decision 3).
- Lifetime at most 15 minutes; issued no more than 2 minutes in the future.
- Bound to one `device_id`; executed at most once (durable replay check).
- Response actions and reversals need `approval_ref` (the decision-gate
  evaluation id). `RUN_APPROVED_QUERY`, `SCAN_PATH`, `SCAN_DEVICE`, `REFRESH_POLICY`,
  `APPLY_DNS_FILTER`, `REMOVE_DNS_FILTER`, `APPLY_DEVICE_CONTROL`,
  `REMOVE_DEVICE_CONTROL`, `REVOKE_DEVICE_EXCEPTION`, `REVERT_CONFIG`,
  `APPLY_FIREWALL_POLICY`, `REMOVE_FIREWALL_POLICY`, `START_ASSIST_SESSION`,
  `END_ASSIST_SESSION`, `ASSESS_PATCHES`, `COLLECT_CONTAINER_IMAGES`,
  `APPLY_APP_CONTROL_POLICY`, `REMOVE_APP_CONTROL_POLICY`,
  `ESCROW_BITLOCKER_KEY` and `ROTATE_BITLOCKER_KEY`
  (read-only) do not (the control
  plane requires a second person for a firewall rollout to more than one
  device, and issues the two firewall commands only from a rollout).
  `ALLOW_DEVICE_TEMPORARILY` does (a gated agent operation: requested by one
  person, approved by another, single use), and so does `ENABLE_BITLOCKER`
  (decision 17: a gated agent operation, irreversible).
- BitLocker (decision 17, `BITLOCKER-RANSOMWARE.md` 2.2, 2.5, 2.6): every
  parameter is a catalogue id in a stricter shape the module and the server
  check again (`command.BitLockerVolumeRe`, `BitLockerProtectorRe`):
  `volume` the drive letter in lower case without the colon (`c`),
  `protectorId` a protector GUID in lower case without braces.
  `ESCROW_BITLOCKER_KEY` {`volume`?, `addProtector`? only `yes`} escrows
  every recovery password protector of the volume (every fixed and OS
  volume without `volume`); `addProtector: yes` adds one first when none
  exists, only if the `bitlocker` section's `allow_add_protector` is true.
  `ROTATE_BITLOCKER_KEY` {`volume`, `protectorId`} adds and escrows a new
  recovery password and deletes `protectorId` only after the escrow was
  acknowledged. `ENABLE_BITLOCKER` {`volume`} (approval) adds a TPM and a
  recovery password protector where missing, escrows, and starts
  encryption (XTS-AES 256, used space) only when every escrow was
  acknowledged; it answers `accepted` and completes when the volume is
  protected. The guard gates it as `config_enforce`.
- Device control (decision 14 F1): `APPLY_DEVICE_CONTROL.policySha256` is the
  SHA-256 of the exact signed `devicecontrol` section bytes to enforce; the
  module answers `accepted` until that section arrives (at most 30 minutes)
  and fails at once if it refused that section. `device` (kind
  `usb_device_id`) is `vvvv:pppp` or `vvvv:pppp:serial` (lowercase hex ids,
  serial `[A-Za-z0-9._-]{1,64}`). `ALLOW_DEVICE_TEMPORARILY.expiresAt` must
  be in the future and at most 7 days ahead; the agent lifts the exception
  at that time by its own clock, online or offline.
  `APPLY_CONFIG_BASELINE` needs it only when it enforces a high-impact
  remediation ("Configuration remediation catalogue"): the Verifier accepts
  it either way, the config module refuses such an item without one, and
  the server signs one only from an approved response action whose
  parameters are exactly the command's.
- `APPLY_CONFIG_BASELINE.items` has kind `config_items`
  (`command.KindConfigItems`, `command.ParseConfigItems`): `id=mode[,name:value]*`
  joined by `;`; 1–64 items, ≤ 4096 bytes, unique catalogue ids, mode
  `audit` \| `enforce_once` \| `enforce_continuous`, ≤ 8 parameters per item
  named `[a-z][a-z0-9_]{0,31}` with values of 1–9 decimal digits. The
  server mirror is `parseConfigItems` in `wire/catalogue.ts`.
- Remote assistance (decision 14 D2, `REMOTE-ASSISTANCE.md`):
  `START_ASSIST_SESSION` {`sessionId` catalog_id, `relayId` catalog_id,
  `technician` principal, `reason` display_text, `ticket` display_text
  (optional), `endsAt` unix_time} asks the logged-in user to share their
  screen, **view only**, with that technician through that relay (an access
  gateway listed in the signed `assist` section, certificate pinned) until
  `endsAt`. The user's consent on the device is the gate (no `approval_ref`;
  the control plane may require a second person before signing). The
  module answers `accepted` and completes when the session ends; a
  `sessionId` is used once. `END_ASSIST_SESSION` {`sessionId`} ends it.
  There is no parameter for input, files or commands. Kinds:
  `principal` (`command.KindPrincipal`): `local@domain`,
  `^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,190}$`; `display_text`
  (`command.KindDisplayText`, `command.CheckDisplayText`): 1–200 code
  points of letters, marks, numbers, dashes (Pd), spaces and
  `.,:;!?'"()[]/#&+-_@%*=`, at least one not a space; no control or format
  characters. The server mirror is `checkDisplayText` in `wire/catalogue.ts`.
- `ASSESS_PATCHES` (decision 15, scope lane itops) takes no parameter and
  needs no approval: it runs one patch assessment now (the same read-only
  provider search as the scheduled one) and installs nothing. The patch
  module answers `accepted`, emits `patch_status` with `kind: "assessment"`
  and `reason: "on_demand"` (or `assessment_failed`), and completes the
  command with `missing_total`, `eligible_total`, `by_severity`,
  `reboot_pending` and `provider` (decision 3; server deadline 1 hour). It
  is refused (`failed`, `reason: "busy"`) while an install or another
  on-demand assessment runs.
- `APPLY_FIREWALL_POLICY.policySha256` (kind `sha256`) is the SHA-256 of the
  exact `firewall` section bytes the command may enforce; the module
  refuses any other candidate (`HOST-FIREWALL.md` section 3).
- `SCAN_DEVICE.scope` (kind `catalog_id`) is `quick` or `full`
  (`command.ScanScopes`; the server mirror `SCAN_DEVICE_SCOPES` in
  `wire/catalogue.ts`). The roots come from the signed `prevent` section on
  the device: `quick` = `quick_schedule.paths` (or the platform drop
  locations) at `quick_schedule.max_depth`; `full` = `schedule.paths`, else
  every local fixed volume. prevent answers `accepted`, emits one
  `scan_result` summary per root (`trigger: on_demand`, `scan_kind` = the
  scope, `command_id`) and completes with the totals within
  `limits.max_duration` (server deadline 3 h). Decision 15,
  `docs/agent/scope/detect.md`.
- Agent control and guardrails (lane agentctl,
  `AGENT-CONTROL-GUARDRAILS.md`; owner: the core-registered `agentctl`
  module, `internal/guard`). None needs `approval_ref`:
  `SET_SAFE_MODE` {`state` catalog_id `on` \| `off` (`command.SafeModeStates`),
  `reason` display_text} turns monitoring-only safe mode on or off for the
  device (isolation kept; reversals always allowed);
  `RESET_CIRCUIT_BREAKER` {`module` catalog_id, a module name or `all`}
  returns a tripped module to enforcing; `ROLLBACK_AGENT_UPDATE` {`version`
  catalog_id, `sha256`} refuses that agent binary (staged copy removed and
  rejected; installed: the previous binary this device ran is restored by
  the updater) and never installs an older release; `SET_UNINSTALL_CODE`
  {`codeVerifier` sha256, `generation` catalog_id} stores the verifier of
  the device's offline break-glass uninstall code.
- App Control (decision 17, `APP-CONTROL.md` 5.2):
  `APPLY_APP_CONTROL_POLICY` {`policySha256` sha256, `mode` catalog_id
  `audit` \| `enforce` (`command.AppControlModes`; server mirror
  `APP_CONTROL_MODES`), `guardOverride` optional} applies the SecurityIQ
  App Control policy pair of the signed `appcontrol` section with that
  SHA-256; the module refuses a `mode` that differs from the section's and
  answers `accepted` for up to 5 minutes until the section arrives.
  `REMOVE_APP_CONTROL_POLICY` {} removes the pair (switching an enforcing
  policy to audit first). No `approval_ref`; the control plane issues both
  only from an App Control rollout, which needs a second person for enforce
  mode or more than five devices. The guard gates **enforce** only: safe
  mode, the `app_control` kill switch, a tripped `appcontrol` breaker and a
  protected device without `guardOverride` refuse `mode: enforce`; audit
  and removal are never gated.
- `guardOverride` (catalog_id, optional) on `TERMINATE_PROCESS`,
  `BLOCK_PROCESS`, `BLOCK_HASH`, `QUARANTINE_FILE`, `ISOLATE_ENDPOINT` and
  `APPLY_FIREWALL_POLICY` (`command.GuardOverrideParam`): the id of an
  approved two-person override of a protected-asset guardrail. The
  control plane adds it only after that approval; the agent's guard refuses
  those commands on a protected device without it. Modules ignore it.
- Parameters must be declared in the spec; undeclared parameters are rejected.
- Queries, artefacts and patches are referenced by catalogue id, never by
  SQL, path globs or URLs sent in the command.
- Path parameters (`SCAN_PATH.path`, `QUARANTINE_FILE.path`) have kind
  `local_abs_path` (`command.KindLocalPath`, which replaced `abs_path`):
  `pathsafe.Local`. Refused: UNC and device or namespace paths (anything
  starting `\\` or `//`, `\\?\`, `\\.\`, `\??\`, `\GLOBAL??\`, in any
  mix of `/` and `\`), relative, drive-relative
  and root-relative paths, any `..` component, NUL/CR/LF, a second `:` in
  a Windows path, a POSIX path on Windows (and a drive path elsewhere), and
  on Windows a drive letter mapped to a network share (security review
  SR-04). The control plane mirrors the same rules in `wire/catalogue.ts`.

## Path safety for policy paths

`internal/command/pathsafe` (core contract) is the one validator for paths
that come from the control plane:

| Function | Use |
| --- | --- |
| `pathsafe.LocalAbs(p) error` | Validate a path in a policy section (fleet documents may mix `C:\…` and `/…`). Refuses UNC, device and namespace paths (`\\`, `\??\`, `\GLOBAL??\` in any mix of slashes, so `/??\UNC\host\x` too), relative paths and `..`. |
| `pathsafe.ForOS(p, goos) error` | `LocalAbs` plus the absolute form of `goos` |
| `pathsafe.Local(p) error` | Before opening a path on this device: `ForOS(p, runtime.GOOS)` plus, on Windows, a local fixed or removable drive (`GetDriveTypeW`) |

On Windows `Local` accepts only local fixed or removable drives (the same
rule as the windows lane's interim `etw.CheckLocalVolume`). Errors wrap
`pathsafe.ErrNetwork`, `ErrRelative`, `ErrDotDot` or
`ErrChars`. Every module must validate policy paths with `LocalAbs` (prevent
`hash_sets`, `rule_sets`, `schedule.paths`, `exclusions` that are paths,
`canaries.extra_roots`; telemetry `fim.paths`; ransomguard
`allow_processes`, `allow_shadow_delete`, `linux_watch_roots`) and call
`Local` before use.

Not covered by `pathsafe`, kept in the prevent lane for now: patterns
compared as strings and never opened (exclusion globs: prevent's
`checkPatternSafe`), and the fixed-drive-only rule for canary folders
(stricter than `Local`, which also accepts removable drives).

## Policy sections

Policy is one signed document; each module reads only its own section, keyed
by module name. A missing or `null` section means the defaults below. An
invalid section is refused as a whole and reported in
`PolicyAck.module_errors`; the module keeps its previous policy.

`TestPolicyKeysDocumented` (`cmd/agent`) walks every module's policy struct
and fails if a key is missing from the table of its section below.

| Section | Owner | Unknown keys | Proposal |
| --- | --- | --- | --- |
| `posture` | core | ignored | — |
| `telemetry` | windows lane | ignored (older agents accept newer documents) | `windows-telemetry-policy.md` |
| `respond` | windows lane | ignored | `windows-respond-policy.md` |
| `prevent` | prevent lane | **refused** | `prevent-policy.md` |
| `inventory` | prevent lane | **refused** | `prevent-policy.md` |
| `patch` | patch lane | ignored | `patch-policy.md` |
| `software` | patch lane | ignored | `patch-policy.md` |
| `collect` | collect lane | **refused** | `collect-policy-and-catalogue.md` |
| `access` | ztna lane | ignored | `ztna-contracts.md` |
| `webfilter` | ztna lane | ignored | `ztna-contracts.md` |
| `devicecontrol` | devctl lane | **refused** | `devctl-contracts.md` |
| `config` | cfgenf lane | ignored | `cfgenf-contracts.md` |
| `firewall` | hostfw lane | **refused** | `hostfw-contracts.md` |
| `experience` | dem lane | **refused** | `dem-contracts.md` |
| `netdetect` | netdata lane | **refused** | `netdata-contracts.md` |
| `dlp` | netdata lane | **refused** | `netdata-contracts.md` |
| `assist` | rassist lane | **refused** | `rassist-contracts.md` |
| `agentctl` | agentctl lane | **refused** | `AGENT-CONTROL-GUARDRAILS.md` |
| `appcontrol` | appctl lane | **refused** | `APP-CONTROL.md` |
| `bitlocker` | bitransom lane | **refused** | `BITLOCKER-RANSOMWARE.md` |
| `ransomguard` | bitransom lane | **refused** | `BITLOCKER-RANSOMWARE.md` |

Durations are Go duration strings (`"30s"`, `"24h"`). "Clamped" means an out
of range value is moved into range; "refused" means the section is refused.

### `posture`

| Key | Default | Rule |
| --- | --- | --- |
| `interval_minutes` | 60 | Values below 5 are raised to 5. Sweeps are jittered. |

### `telemetry`

| Key | Default | Rule |
| --- | --- | --- |
| `enabled` | `true` | `false` stops the sensor and FIM; health `disabled` |
| `event_types` | `process_start`, `process_exit`, `network_connect`, `network_listen`, `dns_query`, `file_create`, `file_delete`, `file_rename`, `fim_change`, `logon`, `logoff` | Only telemetry types (`image_load`, `file_modify`, `registry_set`, `registry_delete` are opt-in); any other type is refused |
| `exclude_process_names` | `[]` | Bare executable names, case-insensitive, ≤ 255 chars, no `/` or `\` |
| `hash_processes` | `true` | Fill `process.process_sha256` on `process_start` |
| `poll_interval_seconds` | 2 | 1–300; polling fallbacks |
| `fim.paths` | `[]` | Absolute (POSIX, `C:\…` or UNC) on every OS, no `..`; each OS uses the entries absolute for it. FIM runs only if non-empty and `fim_change` is selected |
| `fim.interval_seconds` | 300 | 10–86400 |
| `fim.max_files` | 20000 | 1–200000; beyond it health is `degraded` and deletions are not reported |
| `fim.hash_max_bytes` | 32 MiB | 0–1 GiB; larger files are compared by size, mtime and mode |
| `rate_limit.events_per_second` | 200 | 1–5000; token bucket over all events |
| `rate_limit.burst` | 1000 | 1–50000; raised to at least `events_per_second` |
| `rate_limit.per_type_per_second` | `image_load: 50, file_create: 50` | Per telemetry type, 1–5000 |

Dropped events (rate limit, or budget shedding) are counted and set health
`degraded` for one minute; `process_start`, `process_exit` and `fim_change`
are never shed for budget.

**Linux:** besides the portable `fim_change` scanner, the sensor watches
`fim.paths` with inotify and emits typed `file_create` / `file_modify` /
`file_delete` / `file_rename` in real time (each subject to `event_types`).
There is no system-wide file telemetry on Linux (that needs fanotify or
eBPF). Watches are recursive and capped at 8192; over the cap health is
`degraded`. The two sources never emit the same type, so they do not
duplicate (`linux-telemetry-respond.md` item 2).

### `respond`

| Key | Default | Rule |
| --- | --- | --- |
| `allow_hosts` | `[]` | ≤ 64; IP, CIDR (not `/0`) or DNS name, resolved when `ISOLATE_ENDPOINT` runs. Empty, or any name that fails to resolve, refuses isolation |
| `enforce_blocklist` | `false` | Decision 1. When true, new processes matching a `BLOCK_PROCESS`/`BLOCK_HASH` entry are terminated (running ones swept when an entry is added). When false, BLOCK_* only records and reports the entry. Protected system processes, PIDs 0–4 and the agent itself are never killed |
| `quarantine_max_bytes` | 512 MiB | 1 B – 8 GiB; larger files are refused |
| `hash_max_bytes` | 256 MiB | 1 B – 4 GiB; larger process images are not hashed for `BLOCK_HASH` |
| `isolation.allow_dns` | `true` | While isolated, outbound DNS (UDP/TCP 53) to the host's configured resolvers (WFP) or any server (netsh fallback) |
| `isolation.allow_dhcp` | `true` | While isolated, DHCPv4 (68↔67) and DHCPv6 (546↔547), so a lease can renew |
| `isolation.allow_agent` | `false` | While isolated, outbound TCP from the agent's own executable running as SYSTEM, to the control plane's addresses and port only (SR2-03). The endpoints come from the runtime's `module.ControlPlaneEndpoints` (refreshed every 5 min); when it fails, no permit is added |
| `isolation.allow_hosts_any_process` | `false` | `false`: allow hosts reachable by the agent only, outbound (WFP: agent image AND SYSTEM; Linux: agent uid). `true`: every process, both directions (VPN gateway, IR host that connects in) |
| `isolation.dns_dhcp_any_process` | `false` | `false`: DNS only from SYSTEM / NETWORK SERVICE (Windows) or root / systemd-resolve (Linux); Windows DHCP only from SYSTEM / LOCAL SERVICE / NETWORK SERVICE. `true`: every process |

The `isolation` switches apply at the next `ISOLATE_ENDPOINT` or agent start
(re-apply), not to an isolation already in force. Windows WFP honours all
three; the netsh fallback honours `allow_dns` and `allow_dhcp`; Linux and
macOS ignore them today.

Block expiry: `expiresAt` on `BLOCK_HASH` / `BLOCK_PROCESS` (Unix seconds).
Expired entries stop matching at once, are removed from `blocklist.json`
within 15 seconds (and at start-up), and each lift emits a
`response_action` event (`response_status: allowed`,
`raw_event.trigger: "block_expired"`, `command_id` of the BLOCK command).

Isolation semantics (every OS): only loopback, DHCP, DNS to the host's
resolvers, and `allow_hosts` stay reachable. There is **no blanket
"established" allow**: an attacker's open connection is cut
(`linux-telemetry-respond.md` item 4). Isolation is persisted under the
module StateDir and re-applied at start-up (a `response_action` with the
original command id and `raw_event.trigger: "isolation_reapply"`); only
`RELEASE_ISOLATION` removes it.

### `prevent`

| Key | Default | Rule |
| --- | --- | --- |
| `enabled` | `true` | `false`: health `disabled`, `SCAN_PATH` fails, no loops run |
| `signing_public_keys` | none | 0–8 base64 keys: Ed25519 (32 bytes) or ECDSA P-256 DER (decision 8). Required when `hash_sets` or `rule_sets` lists a file. When set, pushed sets must also carry an envelope signature from one of them (publisher pinning) |
| `hash_sets` | none | ≤ 64 signed envelopes; absolute or relative to the module StateDir, no `..`. One bad file refuses the update |
| `rule_sets` | none | Same, for YARA-subset sets |
| `exclusions` | none | ≤ 256; entries with `* ? [` are globs on base name and full path, others path prefixes. Entries starting with `/`, `\` or a drive letter follow `pathsafe.LocalAbs`. `/proc`, `/sys`, `/dev` and the StateDir are always excluded |
| `limits.max_files` | 200000 | Per scan |
| `limits.max_depth` | 64 | |
| `limits.max_file_size_mb` | 256 | ≤ 4096; larger files are skipped |
| `limits.max_scan_mb` | 16 | ≤ 64; bytes each file's rules see (the whole file is hashed) |
| `limits.max_duration` | `2h` | |
| `limits.max_findings` | 500 | Per-file events per scan; counts stay exact |
| `limits.budget_wait` | `5m` | How long a scan waits for `Budget().Allow()` |
| `limits.follow_symlinks` | `false` | When true each directory is visited once by resolved path |
| `schedule.interval` | none (no schedule) | ≥ `1h` |
| `schedule.jitter` | 0 | ≤ interval |
| `schedule.paths` | — | 1–256 absolute paths, no `..`; required with `schedule` |
| `on_access.enabled` | `false` | Scan files reported by telemetry (`module.EventObserver`) |
| `on_access.queue_size` | 256 | 0–4096 (0 = default); overflow is dropped and counted |
| `canaries.enabled` | `true` | Decision 2. Off removes the agent's canaries and canary folders |
| `canaries.extra_roots` | none | ≤ 32 absolute volume roots; one agent-owned folder in each (`<root>\$SecurityIQ-Canary` on Windows, `<root>/.securityiq-canary` elsewhere) |
| `canaries.check_interval` | `30s` | ≥ `5s` |
| `canaries.dirs` | — | **Removed.** A non-empty list refuses the policy (decision 2) |
| `canaries.deploy` | — | **Deprecated, ignored.** Accepted so older documents still apply |
| `mass_modification.window` | `30s` | |
| `mass_modification.threshold` | 200 | ≥ 10 distinct files per process per window |
| `mass_modification.cooldown` | `5m` | |
| `quick_schedule.interval` | none (off) | ≥ `1h`; a shallow scan of drop locations |
| `quick_schedule.jitter` | 0 | ≤ interval |
| `quick_schedule.paths` | platform drop locations (Downloads, Desktop, temp, startup folders, LaunchAgents, cron.d) | ≤ 256; absolute and local (`pathsafe.LocalAbs` rules); globs expanded at run time |
| `quick_schedule.max_depth` | 4 | 0–64 |
| `archives.enabled` | `true` | `false` hashes archives as plain files (zip, gzip, tar, nested) |
| `archives.max_depth` | 3 | 0–8 nesting levels |
| `archives.max_members` | 1000 | ≤ 10000 across all levels |
| `archives.max_total_mb` | 256 | ≤ 1024 decompressed |
| `archives.max_member_mb` | 64 | ≤ 1024; larger members are skipped and counted |
| `archives.max_ratio` | 100 | 10–1000; exceeding it raises `SIQ.Heuristics.Archive.Bomb` (medium) and stops the expansion |
| `archives.max_time` | `30s` | ≤ `10m` per file |
| `archives.unscannable` | `report` | `report` or `ignore`. When part of an archive could not be inspected, `report` raises `SIQ.Heuristics.Archive.Incomplete` (low) and/or `SIQ.Heuristics.Archive.Encrypted` (low; medium when an encrypted member has an executable or script extension) and emits a `scan_result`. `ignore` raises neither and emits nothing, but the verdict is still `incomplete` and the file is never cached as clean. Any other value refuses the policy. |
| `allow_list.hashes` | none | ≤ 10000; lowercase hex SHA-256, SHA-1 or MD5 |
| `allow_list.paths` | none | ≤ 256; absolute, local, prefix or glob with two fixed levels before any wildcard. Rules, heuristics and archive expansion are skipped there; a block-listed hash still flags |
| `allow_list.ignore_rules` | none | ≤ 1000 rule names |
| `cache.enabled` | `true` | Clean-file cache for scheduled scans only (never on-access) |
| `cache.max_entries` | 200000 | ≤ 1000000 |
| `cache.max_age` | `168h` | `1h`–`720h` |
| `auto_quarantine.enabled` | `false` | Decision 10. `true`: a detection at or above `min_severity` is quarantined at once through `module.LocalQuarantine` (respond's `QUARANTINE_FILE` path and store), without a command |
| `auto_quarantine.min_severity` | `high` | `high` or `critical`; any other value refuses the policy. Only `hash` and `yara` findings of a `malicious` verdict count |
| `auto_quarantine.max_per_hour` | 20 | 0–1000 (0 = default). Attempts in any rolling hour; beyond it detections are reported with `auto_quarantine.status: "rate_limited"` and health is `degraded` until the window has room |
| `auto_quarantine.include_archives` | `false` | When the only qualifying findings are archive members, `true` quarantines the archive file itself; `false` reports only |

Detections carry `raw_event.recommended_action` (`{"type":
"QUARANTINE_FILE", "params": {path, sha256}}`) so the console can raise the
gated command.

Automatic quarantine (decision 10, `auto_quarantine.enabled`) runs before
the detection event is emitted, and the detection reports the outcome in
`raw_event.auto_quarantine`: `{"status": "quarantined", "quarantine_id":
"q…"}` (plus `"archive": true` for an archive), or `status` `skipped`,
`rate_limited`, `changed` or `failed` with a `reason`. The key is absent
when automatic quarantine is off. It is never attempted for a verdict
other than `malicious`, heuristic findings (incomplete or unscannable
content, archive bombs, `SIQ.Heuristics.Scan.Incomplete`), findings below
`min_severity`, files under `allow_list.paths` or with an allow-listed
hash, canaries or anything in an agent canary folder, or archive members
unless `include_archives`. The file is hashed again just before the call
(`changed` when it differs) and respond checks the moved file's hash once
more. respond emits the `response_action` described in "Automatic response
actions", whose `raw_event.detection_event_key` is the detection's
`event_key`; `RESTORE_FILE` with the `quarantine_id` restores it (approval
required as for any `RESTORE_FILE`).

Default canary folders: `X:\$SecurityIQ-Canary\` on every Windows fixed
drive (hidden + system), `/var/lib/securityiq/canary` on Linux and macOS.
Each has an owner marker `.securityiq-canary-owner`; a non-empty folder
without it is never used.

Signed set envelope (`format: "securityiq.prevent.artefact/v1"`, `kind`
`hash_set` or `yara_set`, `version`, `issued_at`, base64 `payload`,
`signature`): signed bytes are `securityiq-prevent-artefact-v1`, kind,
version, `issued_at` (RFC 3339 UTC) and the hex SHA-256 of the payload,
newline separated. Pushed sets arrive as `ARTIFACT_KIND_YARA_SET` and
`ARTIFACT_KIND_HASH_SET` and are read through `module.VerifiedArtefacts`
(which checks the command-key signature first); the module checks the
envelope structure and kind, and its signature when `signing_public_keys`
is set. It polls for a new version every 5 minutes. A runtime without the
capability, or a set that does not verify, refuses the engine update and
keeps the previous engine.

### `inventory`

| Key | Default | Rule |
| --- | --- | --- |
| `enabled` | `true` | |
| `interval` | `1h` | ≥ `15m` |
| `jitter` | `10m` | ≤ interval; also delays the first sweep |
| `max_changes` | 500 | 0–5000 (0 = 500) events per sweep, then one `truncated` event |
| `tables` | `installed_software`, `services`, `users`, `local_admins`, `listening_ports` | ≤ 64; replaces the default set |
| `tables.<name>.key` | — | At least one field identifying a row |
| `tables.<name>.ignore` | `[]` | Fields that never count as a change |
| `software_snapshot` | `true` | Send the full software inventory (`inventory_snapshot`) after each sweep when it changed |
| `snapshot_interval` | `24h` | ≥ `1h`; an unchanged inventory is sent again after this long |

The synthetic table `agent_canary_folders` (key `path`) is always diffed and
its rows reported on first sight, so canary folders are visible as agent
data (`user_data: "false"`).

A policy that arrives before the first sweep with a shorter `jitter` brings
the first sweep forward (it otherwise waits 30 s plus the default jitter).

#### Software inventory snapshot (`inventory_snapshot`, decision 14)

After each sweep, and once 30 s to 2.5 min after start (without waiting for
the first sweep's jitter), the module collects every installed package or
application, the OS build and, on Windows, the installed KBs, and sends them
when the list changed or the last snapshot is older than
`snapshot_interval` (the last digest is kept in the StateDir, so a restart
alone sends nothing). The server matches them against vulnerability data
(CVE matching, batch V1). Collection is read-only: `/etc/os-release` and
`/var/lib/dpkg/status` (read directly), `rpm -qa --qf` with a fixed format
on RPM distributions, the embedded `software_windows.ps1` (no input) on
Windows, and `Info.plist` files under `/Applications` and `~/Applications`
plus `SystemVersion.plist` on macOS. The invocations go through the patch
lane's runner (`internal/modules/patch/runner`).

One snapshot is split into parts so each `raw_event` stays under 48 KiB.
Every part carries:

| Key | Meaning |
| --- | --- |
| `inventory_snapshot` | `true` |
| `table` | `software` |
| `snapshot_id` | the same for every part (`events.NewID`) |
| `part`, `parts` | 1-based part number and the total; the server assembles a snapshot only when all parts arrived |
| `row_count` | rows in the whole snapshot |
| `collected_at` | RFC 3339 UTC |
| `digest` | hex SHA-256 over the OS facts and the sorted rows |
| `complete` | `false` when a collector failed (`errors` lists them); the server never treats a row missing from an incomplete snapshot as removed |
| `os` | `platform`, `name`, `distro_id`, `distro_like`, `version_id`, `codename`, `kernel`, `arch`; Windows also `build`, `ubr`, `display_version`, `edition`, `installation_type` (`version_id` is `10.0.<build>`); macOS `build` is the ProductBuildVersion |
| `rows` | the part's rows |

Row keys (strings; empty values are omitted; each value at most 512
characters):

| `source` | Keys |
| --- | --- |
| `dpkg` | `name` (binary package), `version` (with epoch), `arch`, `publisher` (Maintainer), `source_name`, `source_version` (the source package, which Debian and Ubuntu security data use), `purl` |
| `rpm` | `name`, `version` (`version-release`), `epoch` (absent when 0), `arch`, `publisher` (Vendor), `source_name` (from SOURCERPM), `purl` |
| `windows_registry` | `name` (DisplayName), `version` (DisplayVersion), `publisher`, `product_code` (MSI ProductCode, only for Windows Installer products), `scope` (`machine` or `user`), `arch` (`x64`, `x86`, empty for user hives), `install_date` |
| `windows_kb` | `name` (`KB<number>`), `install_date` |
| `macos_app` | `name`, `version` (CFBundleShortVersionString), `build` (CFBundleVersion), `bundle_id`, `path` |

### `patch`

| Key | Default | Rule |
| --- | --- | --- |
| `assess_interval_minutes` | 240 | Clamped to 30–10080; jittered ±20 %, budget-gated |
| `timezone` | device local | IANA name or `local`; unknown refuses the section |
| `maintenance_windows` | none | **No windows means every install is refused** |
| `maintenance_windows.days` | — | `mon`…`sun` (full names accepted) or `*`; names the day the window starts |
| `maintenance_windows.start` | — | `HH:MM`, 24-hour |
| `maintenance_windows.end` | — | `HH:MM`, may be `24:00`; `end` ≤ `start` runs past midnight; equal refuses |
| `auto_approve.classifications` | `["security","critical"]` | `security`, `critical`, `definition`, `rollup`, `update`, `feature`, `driver`, `upgrade`, `tool`, `other` |
| `auto_approve.min_severity` | `low` | `low`, `medium`, `high`, `critical` |
| `approved_ids` | `[]` | Catalogue ids or a prefix ending in `*` |
| `excluded_ids` | `[]` | Same syntax; never installed, wins over everything |
| `reboot` | `never` | `never` or `if_required_in_window`; anything else refuses |
| `dry_run` | `false` | Every provider simulates only; no reboot |
| `install_timeout_minutes` | 120 | Clamped to 10–480 |

Auto-approval never makes the agent install on its own (rule 7): it only
decides which ids `INSTALL_PATCHES` may install, and marks updates
`eligible` in `patch_status`. `INSTALL_PATCHES` returns `accepted` and
completes later through `CompleteCommand` (decision 3). Patch catalogue ids
(`kb<n>`, `wu-<UpdateID>`, `apt-<pkg>-<ver>`, `dnf-<nevra>`, `mac-<label>`)
and the `patch_status` payload are specified in `proposals/patch-policy.md`
§3–5.

### `software`

| Key | Default | Rule |
| --- | --- | --- |
| `interval_minutes` | 720 | Clamped to 60–10080; jittered ±20 %, budget-gated |
| `allow` | `[]` | Product-name globs, case-insensitive, `*` only wildcard; ≤ 256 chars each |
| `allow_publishers` | `[]` | Publisher globs |
| `deny` | `[]` | Product-name globs; deny wins over allow, and refuses `INSTALL_SOFTWARE` of a denied product |
| `require_signed_packages` | `true` | `INSTALL_SOFTWARE` refuses a package with no Authenticode signature. An invalid signature (tampered, revoked, untrusted root, revocation not checkable) is refused whatever this says |
| `allowed_publishers` | `[]` (**refuses every `INSTALL_SOFTWARE`**) | Each entry is one of: `cn:<exact CN>` (leaf signer subject CN, byte for byte, case-sensitive); `sha256:<64 hex>` (SHA-256 of the leaf signing certificate's DER); `ca-sha256:<64 hex>` (SHA-256 of an intermediate or root certificate in the chain WinVerifyTrust verified; never matches the leaf). A plain string with no prefix is an exact CN (compatibility). Hex is case-insensitive. CNs with control, invisible or combining characters, outer spaces or mixed scripts refuse the policy. ≤ 256 chars each |

When a manifest sets `product.publisher`, the package's verified signer CN
must equal it exactly. The ProductCode recorded for `UNINSTALL_SOFTWARE` is
read from the MSI and must equal the manifest's (SR-08).

With `allow` and `allow_publishers` both empty only `deny` applies. Drift
events: `policy_drift`, `rule.rule_id` `software.denied` (high) or
`software.unapproved` (medium), at most 50 per run then one
`software.summary`. `INSTALL_SOFTWARE` and `UNINSTALL_SOFTWARE` return
`accepted` and complete later (decision 3); packages come from the signed
manifest (WIRE.md "Software packages").

### `collect`

| Key | Default | Rule |
| --- | --- | --- |
| `enabled` | `true` | Off: health `disabled`, both commands rejected, no schedules |
| `scheduled` | `true` | Off: catalogue schedules do not run; on-demand still works |
| `bundle_keep` | 5 | 1–50 bundles kept on disk |
| `bundle_max_mb` | 50 | 1–200; cap on one bundle |
| `bundle_total_mb` | 200 | 1–2048 and ≥ `bundle_max_mb` |
| `max_events_per_run` | 500 | 1–5000 scheduled diff events per query run |

Query and artefact ids, outputs, and the signed query catalogue
(`ARTIFACT_KIND_QUERY_CATALOGUE`, format
`securityiq.query-catalogue/v1`: per-id `enabled`, `max_rows`, `interval`;
no SQL, path, program or argument field) are specified in
`proposals/collect-policy-and-catalogue.md` §2–4. `COLLECT_ARTEFACT`
returns `accepted`, completes with the bundle summary, then uploads the
bundle (WIRE.md "Artefact upload").

### `access`

| Key | Default | Rule |
| --- | --- | --- |
| `enabled` | `false` | Off (or no section): no listeners, health `disabled` |
| `http_listen` | `127.0.0.1:3128` | Loopback only (`127.0.0.1`, `::1`), else the section is refused. HTTP proxy: `CONNECT host:port`, absolute-URI `http://` requests, and `GET /proxy.pac` |
| `socks_listen` | `127.0.0.1:1080` | Loopback only. SOCKS5 CONNECT, no authentication, names passed unresolved |
| `pac_default` | `DIRECT` | What the PAC returns for non-app hosts: `;`-separated `DIRECT` or `PROXY`/`SOCKS`/`SOCKS5` on a loopback address (e.g. the webfilter SNI proxy) |
| `gateways` | `[]` | ≤ 16. Apps need at least one when enabled |
| `gateways.id` | — | `[a-z0-9][a-z0-9._-]{0,63}`, unique |
| `gateways.address` | — | `host:port` the device dials |
| `gateways.server_name` | — | Name or IP the gateway certificate must hold |
| `gateways.certificate_pem` | — | The gateway's own certificate, registered with the control plane; the **only** trust anchor for that gateway (`module.GatewayDialer`). Missing refuses the section |
| `apps` | `[]` | ≤ 512 |
| `apps.id` | — | Same shape as gateway ids, unique |
| `apps.name` | — | Display name |
| `apps.hosts` | — | 1–64: exact names, `*.suffix` (two labels or more after `*.`), IP addresses, CIDR blocks (not `/0`). Names match names only; IPs match IP and CIDR entries only |
| `apps.ports` | — | 1–64: numbers or `"a-b"` ranges |
| `apps.gateways` | all | Gateway ids that serve the app, tried in `gateways` order; failover only when a gateway is unreachable, never after a refusal |
| `forwards` | `[]` | ≤ 64 per-app loopback forwards |
| `forwards.listen` | — | Loopback address, unique, not a proxy port |
| `forwards.app` | — | An app id |
| `forwards.target` | — | `host:port` inside that app |
| `connect_timeout` | `20s` | 1s–2m: TLS to the gateway and its answer |

The apps here are a routing table, not an authorisation: the gateway
decides every connection from its own signed access policy. A target that
matches no app is refused locally (`not_an_app`), and every connection is
refused locally while `module.IsolationView` reports isolation
(`device_isolated`). One `access_connection` event per connection (refusals
deduplicated per target and reason for 10 s).

### `webfilter`

| Key | Default | Rule |
| --- | --- | --- |
| `enabled` | `false` | Off (or no section): no listener, health `disabled`; `APPLY_DNS_FILTER` then fails |
| `listen` | `127.0.0.1:53` | Loopback address and port (UDP and TCP). `APPLY_DNS_FILTER` on Windows and macOS needs port 53 |
| `upstreams` | none | 1–8 IP addresses with optional `:port` (default 53), tried in order. **Required when enabled**: the filter never guesses its resolvers. The listen address itself is refused |
| `upstream_timeout` | `2s` | 100ms–10s per upstream |
| `blocked_categories` | `[]` | ≤ 256 names `[a-z0-9][a-z0-9_-]{0,63}`, looked up in the signed `ARTIFACT_KIND_WEB_CATEGORIES` list. Without an installed list nothing is blocked by category (health says so) |
| `block_domains` | `[]` | ≤ 100,000 domains; each covers its subdomains (a leading `*.` is accepted and means the same) |
| `allow_domains` | `[]` | Same syntax; wins over block lists, categories, safe search and the CNAME check |
| `safe_search` | `false` | Google, Bing, YouTube and DuckDuckGo answered with a CNAME to their enforcement names (`ZTNA-SWG-DESIGN.md` 5.1) |
| `block_ipv4` | `0.0.0.0` | A answer for a blocked name (e.g. an internal block page) |
| `block_ipv6` | `::` | AAAA answer; other types get NODATA |
| `block_ttl` | 60 | 0–86400 seconds |
| `log_queries` | `blocked` | `none`, `blocked` or `all`: which queries emit `dns_query` (optional type, shed first) |
| `sni.enabled` | `false` | Run the SNI-checking CONNECT proxy (no TLS interception); point `access.pac_default` at it |
| `sni.listen` | `127.0.0.1:3129` | Loopback only |

A forwarded answer whose CNAME chain reaches a blocked name is replaced by
the block answer (`reason: cname`). When every upstream fails the client
gets `SERVFAIL` and health is `degraded` until an answer succeeds; blocked
names are answered locally whatever the upstreams do (also while
isolated). The category list is re-read every 5 minutes; one that fails
to verify or parse is refused, the previous stays (health `degraded`).
`web_block` at most once per name, method and reason per minute.

### `devicecontrol`

Policy alone never changes the device: `APPLY_DEVICE_CONTROL` names the
SHA-256 of the exact section bytes to enforce (`DEVICE-CONTROL.md` section
3). The control plane composes the base policy and the device group's
override before signing. A missing section means monitoring only.

| Key | Default | Rule |
| --- | --- | --- |
| `enabled` | `true` | `false`: no inventory or events; an applied disabled section enforces nothing |
| `mode` | `enforce` | `enforce` or `audit` (evaluate and report would-be blocks as `device_blocked` `detected`; change nothing) |
| `default_action` | `allow` | `allow`, `audit` or `block` for the removable data classes (`mass_storage`, `mtp`, `cd_dvd`, `bluetooth`, `other`) without a `classes` entry. `read_only` is refused here |
| `classes` | `{}` | Class → `allow`, `audit`, `read_only` (only `mass_storage`, `cd_dvd`) or `block`. `printer`, `audio`, `video`, `smart_card`, `network` follow only this map. `hid` and `hub` may only be `allow` or `audit`: anything else refuses the section |
| `allow_list` | `[]` | ≤ 2000 entries; always allowed (full access) |
| `allow_list.id` | — | `vvvv:pppp` or `vvvv:pppp:serial` (lowercase hex ids, serial `[A-Za-z0-9._-]{1,64}`); the serial form wins |
| `allow_list.note` | — | ≤ 200 characters |
| `encrypted_models` | `[]` | ≤ 2000 approved hardware-encrypted `mass_storage` models, always allowed |
| `encrypted_models.id` | — | `vvvv:pppp` |
| `encrypted_models.name` | — | ≤ 200 characters |
| `notify_text` | `""` | ≤ 500 characters. Windows shows it in its "installation prevented" dialog (`DeniedPolicy`); Linux and macOS put it in the event only |
| `max_exception_hours` | 24 | 1–168: the longest `ALLOW_DEVICE_TEMPORARILY` the applied policy accepts (the agent's hard cap is 7 days) |
| `poll_interval_seconds` | 2 | 1–60; five times slower while over the resource budget, never off |
| `linux_strict` | `false` | Linux: `authorized_default = 0` on the root hubs while enforcing, so a new device is held until evaluated (HID and hubs authorised at once). Restored to 1 when the agent stops. Off by default: a crashed agent leaves new USB devices unauthorised until it restarts |

Precedence per device: protected (any HID or hub function the backend
cannot separate, the system disk, a Bluetooth adapter on Linux and macOS)
→ unexpired exception → `allow_list` → `encrypted_models` → `classes` /
`default_action`.

### `config`

| Key | Default | Rule |
| --- | --- | --- |
| `enabled` | `true` | `false`: `APPLY_CONFIG_BASELINE` fails and drift is not checked (health `disabled`); `REVERT_CONFIG` still works |
| `drift_check_seconds` | 300 | Clamped to 15–86400; jittered ±10 %; each sweep checks every item of the last baseline and is skipped while over budget |
| `max_reapply_per_hour` | 4 | Clamped to 1–60; re-applies of one `enforce_continuous` item in any rolling hour. Beyond it: one `config_drift` with `reason: rate_limited` per window, health `degraded` |

The baseline itself is not policy: it arrives only in the signed
`APPLY_CONFIG_BASELINE` (the device's whole baseline; it replaces the
previous one). State is `config-state.json` under the module StateDir:
the intents (items, their command id and approval reference) and the
records (the value found before the first change of each remediation,
written and fsynced before the change; kept across re-applies, removed by a
successful revert). A corrupt state file makes the module `failed` and
every command fails without changing anything.

#### Configuration remediation catalogue

Closed and fixed in code (`internal/modules/config/catalogue.go`); each
entry is verified by its posture check (`rules/baseline.json`). Parameters
are bounded integers; defaults in parentheses. Item outcomes: `applied`,
`compliant` (check passes and the value already is the target),
`audit_pass`, `audit_fail`, `failed` (with `rolled_back` when the change
was undone because the check did not pass), `not_applicable`,
`unsupported` (id unknown to this agent), `reverted`, `nothing_to_revert`.
An item out of bounds, with an undeclared parameter, or a report-only item
in an enforce mode refuses the whole command; so does a **high** item in an
enforce mode without `approval_ref`.

| Remediation | Check | OS | Impact | Parameters | Change |
| --- | --- | --- | --- | --- | --- |
| `win.firewall.profiles` | EP-FW-002 | windows | low | — | Domain, Private and Public profiles on (`netsh advfirewall set <profile> state on`); refused when a profile blocks outbound by default |
| `win.smb1.disabled` | EP-CFG-W-SMB1 | windows | low | — | `LanmanServer\Parameters\SMB1 = 0` |
| `win.lsa.protection` | EP-CFG-W-LSA | windows | **high** | — | `Control\Lsa\RunAsPPL = 1` (reboot) |
| `win.screen_lock.timeout` | EP-CFG-W-LOCK | windows | low | `seconds` 60–900 (600) | `Policies\System\InactivityTimeoutSecs` |
| `win.defender.realtime` | EP-CFG-W-DEFENDER | windows | low | — | Removes `DisableRealtimeMonitoring` policy; not applicable without an active Defender |
| `win.rdp.nla` | EP-CFG-W-RDPNLA | windows | **high** | — | `RDP-Tcp\UserAuthentication = 1` |
| `win.guest.disabled` | EP-CFG-W-GUEST | windows | low | — | Disables the RID 501 account (not on domain controllers) |
| `win.account_policy.password` | EP-CFG-W-PWD | windows | low | `min_length` 8–14 (12), `history` 0–24 (10), `max_age_days` 0 or 30–365 (0) | `NetUserModalsSet` level 0 (not on domain controllers) |
| `win.account_policy.lockout` | EP-CFG-W-LOCKOUT | windows | **high** | `threshold` 5–50 (10), `duration_minutes` 15–1440 (15), `window_minutes` 15–1440 (15), window ≤ duration | `NetUserModalsSet` level 3 (not on domain controllers) |
| `win.audit_policy.baseline` | EP-CFG-W-AUDIT | windows | low | — | Success and failure for the 12 subcategories in `cfgfacts.AuditBaseline` (`AuditSetSystemPolicy`) |
| `win.bitlocker.status` | EP-ENC-001-WIN | windows | low | — | Report only (`audit`) |
| `linux.sshd.permit_root_login` | EP-CFG-L-SSHROOT | linux | **high** | — | Drop-in `00-securityiq-permitrootlogin.conf`, `sshd -t`, `systemctl try-reload-or-restart`; refused when root is the only admin with a shell |
| `linux.sshd.password_auth` | EP-CFG-L-SSHPWD | linux | **high** | — | Drop-in `00-securityiq-passwordauth.conf`, same checks; refused when no admin has an `authorized_keys` |
| `linux.unattended_upgrades` | EP-CFG-L-AUTOUPD | linux | low | — | `/etc/apt/apt.conf.d/90securityiq-unattended-upgrades`, or `systemctl enable --now dnf-automatic-install.timer` |
| `linux.auditd.enabled` | EP-CFG-L-AUDITD | linux | low | — | `systemctl enable --now auditd.service` |
| `linux.sysctl.send_redirects` | EP-CFG-L-SYSCTL-SR | linux | low | — | `net.ipv4.conf.all.send_redirects = 0` now and in `/etc/sysctl.d/90-securityiq-send-redirects.conf` |
| `linux.sysctl.accept_redirects` | EP-CFG-L-SYSCTL-AR | linux | low | — | `net.ipv4.conf.all.accept_redirects = 0` now and in `/etc/sysctl.d/90-securityiq-accept-redirects.conf` |
| `linux.sysctl.accept_source_route` | EP-CFG-L-SYSCTL-SRR | linux | low | — | `net.ipv4.conf.all.accept_source_route = 0` now and in `/etc/sysctl.d/90-securityiq-accept-source-route.conf` |
| `linux.sysctl.tcp_syncookies` | EP-CFG-L-SYSCTL-SYN | linux | low | — | `net.ipv4.tcp_syncookies = 1` now and in `/etc/sysctl.d/90-securityiq-tcp-syncookies.conf` |
| `linux.sysctl.icmp_echo_ignore_broadcasts` | EP-CFG-L-SYSCTL-ICMPB | linux | low | — | `net.ipv4.icmp_echo_ignore_broadcasts = 1` now and in `/etc/sysctl.d/90-securityiq-icmp-echo-ignore-broadcasts.conf` |
| `linux.sysctl.log_martians` | EP-CFG-L-SYSCTL-MART | linux | low | — | `net.ipv4.conf.all.log_martians = 1` now and in `/etc/sysctl.d/90-securityiq-log-martians.conf` |
| `linux.sysctl.kptr_restrict` | EP-CFG-L-SYSCTL-KPTR | linux | low | — | `kernel.kptr_restrict = 1` now and in `/etc/sysctl.d/90-securityiq-kptr-restrict.conf` |
| `linux.sysctl.dmesg_restrict` | EP-CFG-L-SYSCTL-DMESG | linux | low | — | `kernel.dmesg_restrict = 1` now and in `/etc/sysctl.d/90-securityiq-dmesg-restrict.conf` |
| `linux.sysctl.randomize_va_space` | EP-CFG-L-SYSCTL-ASLR | linux | low | — | `kernel.randomize_va_space = 2` now and in `/etc/sysctl.d/90-securityiq-randomize-va-space.conf` |
| `linux.sysctl.protected_hardlinks` | EP-CFG-L-SYSCTL-HLINK | linux | low | — | `fs.protected_hardlinks = 1` now and in `/etc/sysctl.d/90-securityiq-protected-hardlinks.conf` |
| `linux.sysctl.protected_symlinks` | EP-CFG-L-SYSCTL-SLINK | linux | low | — | `fs.protected_symlinks = 1` now and in `/etc/sysctl.d/90-securityiq-protected-symlinks.conf` |
| `mac.firewall.enabled` | EP-FW-002 | darwin | low | — | `socketfilterfw --setglobalstate on` |
| `mac.gatekeeper.enabled` | EP-CFG-M-GATEKEEPER | darwin | low | — | `spctl --global-enable` (`--master-enable` before macOS 15) |
| `mac.auto_updates` | EP-CFG-M-AUTOUPD | darwin | low | — | `com.apple.SoftwareUpdate` `AutomaticCheckEnabled`, `AutomaticDownload`, `CriticalUpdateInstall` = true |
| `mac.screen_lock` | EP-LOCK-006 | darwin | low | — | Report only (`audit`): needs a configuration profile |

### `firewall`

| Key | Default | Rule |
| --- | --- | --- |
| `enabled` | `false` | `false` (or no section): `APPLY_FIREWALL_POLICY` fails; the rule set in force, if any, stays until `REMOVE_FIREWALL_POLICY` |
| `mode` | `audit` | `enforce` or `audit`. Audit blocks nothing and reports would-be blocks (`firewall_block`, `response_status: detected`) |
| `default_inbound` | `allow` | `allow` or `block`: inbound traffic no rule matched. Outbound default is always allow |
| `rollback_window` | `5m` | 1m–60m. After every apply the module probes the control plane (TCP) every 10 s and rolls back if it is unreachable for `unreachable_grace`, or never reached, within the window |
| `unreachable_grace` | `90s` | 30s–10m and shorter than `rollback_window` |
| `log_blocked` | `true` | Emit `firewall_block` events (Linux: NFLOG group 7713; Windows and macOS: simulated in audit mode only) |
| `log_rate_per_second` | 5 | 1–100: kernel log limit per rule (Linux) and event cap per second |
| `groups` | `[]` | ≤ 64 named rule groups, evaluated in order before `rules` |
| `groups.id` | — | `[a-z0-9][a-z0-9._-]{0,63}`, unique |
| `groups.name` | `""` | ≤ 128 printable characters |
| `groups.enabled` | `true` | `false` keeps the group but enforces none of its rules |
| `groups.rules` | `[]` | The group's ordered rules (keys as `rules` below) |
| `groups.rules.id` | — | Required. `[a-z0-9][a-z0-9._-]{0,63}`, unique across the document (groups included); `default_inbound` is reserved |
| `groups.rules.name` | `""` | ≤ 128 printable characters |
| `groups.rules.enabled` | `true` | `false` keeps the rule in the document but does not enforce it |
| `groups.rules.direction` | — | Required. `inbound` or `outbound` |
| `groups.rules.action` | — | Required. `allow` or `block` |
| `groups.rules.protocol` | `any` | `any`, `tcp`, `udp`, `icmp` (IPv4) or `icmpv6` |
| `groups.rules.local_ports` | any | ≤ 32 entries: a number or `"a-b"` (1–65535); needs `tcp` or `udp` |
| `groups.rules.remote_ports` | any | Same |
| `groups.rules.remote_addresses` | any | ≤ 256 IPv4/IPv6 addresses or CIDR blocks; no zones, no `/0` (leave empty for any), no names |
| `groups.rules.application` | none | Narrows the rule to one program; needs `path` or `publisher` |
| `groups.rules.application.path` | — | Absolute local path (`pathsafe.LocalAbs`), ≤ 1024 characters. Windows only (WFP `ALE_APP_ID`; a missing executable skips the rule); skipped on Linux and macOS |
| `groups.rules.application.publisher` | — | Signer CN, ≤ 256 printable characters, no outer spaces. Validated, **not enforced** in this version: the rule is skipped and reported |
| `groups.rules.profiles` | all three | `domain`, `private`, `public` (Windows `CURRENT_PROFILE_ID`). Linux and macOS: a profile-limited `block` applies on every network, a profile-limited `allow` is skipped |
| `rules` | `[]` | Ordered rules after every group. At most 512 rules in the document in total |
| `rules.id` | — | Required. `[a-z0-9][a-z0-9._-]{0,63}`, unique across the document (groups included); `default_inbound` is reserved |
| `rules.name` | `""` | ≤ 128 printable characters |
| `rules.enabled` | `true` | `false` keeps the rule in the document but does not enforce it |
| `rules.direction` | — | Required. `inbound` or `outbound` |
| `rules.action` | — | Required. `allow` or `block` |
| `rules.protocol` | `any` | `any`, `tcp`, `udp`, `icmp` (IPv4) or `icmpv6` |
| `rules.local_ports` | any | ≤ 32 entries: a number or `"a-b"` (1–65535); needs `tcp` or `udp` |
| `rules.remote_ports` | any | Same |
| `rules.remote_addresses` | any | ≤ 256 IPv4/IPv6 addresses or CIDR blocks; no zones, no `/0` (leave empty for any), no names |
| `rules.application` | none | Narrows the rule to one program; needs `path` or `publisher` |
| `rules.application.path` | — | Absolute local path (`pathsafe.LocalAbs`), ≤ 1024 characters. Windows only (WFP `ALE_APP_ID`; a missing executable skips the rule); skipped on Linux and macOS |
| `rules.application.publisher` | — | Signer CN, ≤ 256 printable characters, no outer spaces. Validated, **not enforced** in this version: the rule is skipped and reported |
| `rules.profiles` | all three | `domain`, `private`, `public` (Windows `CURRENT_PROFILE_ID`). Linux and macOS: a profile-limited `block` applies on every network, a profile-limited `allow` is skipped |

First match wins. Every OS gets fixed core permits in front of the managed
rules: loopback, replies to permitted connections (stateful), DHCP and
DHCPv6 client traffic, ICMPv6 neighbour discovery, and outbound TCP to the
control-plane endpoints (`module.ControlPlaneEndpoints`). A policy with a
rule that could block the control-plane connection is refused, naming the
rule and the endpoint; so is any apply when the endpoints cannot be
resolved. The section only becomes the candidate: the device changes only
through `APPLY_FIREWALL_POLICY` (for this section's SHA-256),
`REMOVE_FIREWALL_POLICY`, the start-up re-apply of the record a command
applied, and the automatic rollback. Drift (the table, anchor or filters
removed or edited) is reported every 60 s as `firewall_status` `drift` and
never repaired without a command. Mechanisms, isolation precedence and
limits: `HOST-FIREWALL.md`.

### `experience`

Read-only: the section only says what to measure and which targets to
probe; nothing in it is executed (`EXPERIENCE.md` sections 2 and 3). A
missing section means disabled: nothing is collected.

| Key | Default | Rule |
| --- | --- | --- |
| `enabled` | `false` | `false` (or no section): no sampling, no probes, health `disabled` |
| `sample_interval` | `60s` | 15s–5m: how often counters are read |
| `report_interval` | `5m` | 1m–60m and ≥ `sample_interval`: one `experience_sample` per interval |
| `probe_interval` | `5m` | 1m–60m: one probe round and one `experience_probe` |
| `probe_timeout` | `10s` | 1s–30s for each target's whole request |
| `collect_network` | `true` | Gateway RTT and loss (ICMP echo), DNS time (one query to the first configured server), Wi-Fi signal and link rate |
| `collect_crashes` | `true` | Crash and hang counts per application name (no paths, no report contents) |
| `collect_boot` | `true` | Boot and logon durations, once per boot |
| `access_proxy` | `127.0.0.1:3128` | Loopback `host:port` (`127.0.0.1`, `::1`) of the access module's HTTP proxy; anything else refuses the section |
| `ca_certificates_pem` | `""` | Extra trust anchors for targets: PEM, 1–16 CA certificates, ≤ 64 KiB; added to the system roots. Verification cannot be turned off |
| `targets` | `[]` | ≤ 32 probe targets |
| `targets.id` | — | Required. `[a-z0-9][a-z0-9._-]{0,63}`, unique |
| `targets.name` | `""` | ≤ 128 printable characters |
| `targets.url` | — | Required. `https://` with a host, no user information, no fragment, ≤ 2048 characters |
| `targets.method` | `GET` | `GET` or `HEAD` |
| `targets.via_access` | `false` | Send the request through `access_proxy` (`CONNECT`, TLS still end to end): the path through the access gateway |
| `targets.expect_status` | `[]` | ≤ 16 codes 100–599; empty means 200–399 is ok |
| `targets.slow_ms` | 1000 | 50–60000: a time to first byte above it is `slow` |
| `targets.max_body_bytes` | 65536 | 0–1048576 bytes read, then the connection is closed |

Probes never use the environment's proxy settings, send a fixed
`User-Agent`, no cookies, credentials, custom headers or body, follow
redirects only to `https` on the same host and port (at most 3), and are
skipped while `Budget().Allow()` is false. A section whose targets differ
from the previous one runs a probe round at once.

### `netdetect`

Observation only (decision 15): the section says which typed detectors run
over other modules' `network_connect` and `dns_query` events. Nothing in it
is executed; there is no rule language. Memory is bounded (4096 tracked keys
per detector, least recently seen dropped). Each detection is one
`detection` event (`rule.rule_id` `netdetect.<detector>`, `raw_event.basis`
"endpoint connection metadata (no packet inspection)"), at most once per
detector and key per `cooldown`.

| Key | Default | Rule |
| --- | --- | --- |
| `enabled` | `false` | Off (or no section): nothing tracked, health `disabled` |
| `port_scan.enabled` | `true` | Port-scan behaviour (T1046): outbound to many ports of one host (`vertical`), many hosts on one port (`horizontal`), inbound from one host to many local ports (`inbound_ports`) |
| `port_scan.window` | `60s` | 10s-10m |
| `port_scan.distinct_ports` | 25 | 5-1000 distinct ports in the window |
| `port_scan.distinct_hosts` | 20 | 5-1000 distinct hosts in the window |
| `beaconing.enabled` | `true` | Regular repeated connections to one destination `ip:port` (T1071) |
| `beaconing.min_connections` | 8 | 4-64: the last N connections are measured |
| `beaconing.max_jitter_pct` | 10 | 1-50: mean absolute deviation of the intervals, in percent of the mean |
| `beaconing.min_interval` | `10s` | 1s-1h: shortest mean interval that counts |
| `beaconing.max_interval` | `1h` | 1s-24h and at least `min_interval` |
| `indicators.ips` | `[]` | ≤ 10,000 IP addresses or CIDR blocks (not `/0`): `netdetect.indicator_ip`, severity high |
| `indicators.domains` | `[]` | ≤ 10,000 domains (a leading `*.` is accepted; each covers its subdomains), matched against `dns_query` names and `network.domain`: `netdetect.indicator_domain`, severity high |
| `unusual_ports.enabled` | `false` | Outbound to a listed port (T1571), severity low |
| `unusual_ports.ports` | 23, 1337, 2323, 4444, 5555, 6667, 6697, 9001, 9050, 31337 when enabled and empty | ≤ 64 ports 1-65535 |
| `ignore_destinations` | `[]` | ≤ 256 IP addresses or CIDR blocks never tracked (e.g. scanners, backup servers) |
| `cooldown` | `10m` | 1m-24h per detector and key |

### `dlp`

Policy alone only audits (decision 15): the removable-media block is armed
only while `APPLY_DLP_POLICY` names this exact section's SHA-256 (record
`dlp-enforcement.json` under the module StateDir; a newer section disarms it
until its own `APPLY_DLP_POLICY`; `REMOVE_DLP_POLICY` deletes the record).
Removable roots come only from `devicecontrol` `device_connect` events of
class `mass_storage` with a `mount_point`; files already on the device when
it is first seen are recorded, not reported. A blocked copy is moved into
the agent quarantine through `module.LocalQuarantine` (restorable with
`RESTORE_FILE`), after the copy: there is no pre-write block in user mode.
Watched folders are never blocked. A file that `RESTORE_FILE` put back (the module observes respond's `response_action` for it: same path and SHA-256) is not blocked again; it is reported with `released_by_restore`. Text and OOXML (`docx`, `xlsx`, `pptx`,
macro variants) are read; anything with a NUL byte in its first 8 KiB is
skipped. Events carry counts only.

| Key | Default | Rule |
| --- | --- | --- |
| `enabled` | `false` | Off (or no section): nothing scanned, health `disabled` |
| `detectors` | `[]` | ≤ 64 typed detectors (none: health `degraded`) |
| `detectors.id` | — | `[a-z0-9][a-z0-9._-]{0,63}`, unique |
| `detectors.name` | `""` | ≤ 128 characters |
| `detectors.kind` | — | `builtin`, `keywords` or `regex` |
| `detectors.builtin` | — | `card_number` (13-19 digits, Luhn), `aadhaar` (12 digits, Verhoeff), `pan_india`, `iban` (mod-97, country length), `email`, `secret_key` (cloud access keys, tokens, private-key headers) |
| `detectors.keywords` | — | 1-256 keywords of 1-128 characters; occurrences are counted |
| `detectors.pattern` | — | One RE2 expression, ≤ 512 characters, compiled program ≤ 20,000 instructions; backreferences and lookaround do not exist in RE2 and are refused. Linear-time matching |
| `detectors.case_sensitive` | `false` | Keywords and pattern |
| `detectors.min_matches` | 1 | 1-1000: matches in one file before it is reported |
| `detectors.severity` | `medium` | `low`, `medium`, `high`, `critical` |
| `watched_folders` | `[]` | ≤ 32 absolute local paths (`pathsafe.LocalAbs`; `pathsafe.Local` before use) |
| `watch_interval` | `60s` | 10s-1h between walks of each watched folder (modification time and size decide what is new) |
| `extensions` | `txt csv tsv json xml md log yaml yml ini conf sql html htm rtf eml docx xlsx pptx` | ≤ 64 lowercase extensions without the dot |
| `max_file_bytes` | 10485760 | 1024-52428800: text beyond it is not read (`truncated`); an OOXML file over it is skipped |
| `max_files_per_minute` | 120 | 1-1200 |
| `max_depth` | 8 | 1-16 directory levels per walk |
| `max_files_per_sweep` | 10000 | 100-100000 files considered per walk |
| `removable_media.enabled` | `true` | Inspect files copied to removable media |
| `removable_media.action` | `audit` | `audit` or `block` (blocking needs `APPLY_DLP_POLICY`, above) |
### `assist`

Remote assistance, view only (decision 14, batch D2; `REMOTE-ASSISTANCE.md`).
Unknown keys are **refused**: in particular there is no key that enables
remote control, input, files or commands, and an attempt to add one refuses
the whole section.

| Key | Default | Rule |
| --- | --- | --- |
| `enabled` | `false` | `false`: `START_ASSIST_SESSION` fails ("disabled by policy"); turning it off ends a running session (`policy_disabled`) |
| `relays` | `[]` | ≤ 8 relays (access gateways running the assist relay); `START_ASSIST_SESSION.relayId` must name one. Each needs all four keys below |
| `relays.id` | — | `^[a-z0-9][a-z0-9._-]{0,63}$`, unique |
| `relays.address` | — | `host:port` the device dials (outbound only) |
| `relays.server_name` | — | DNS name or IP the relay's certificate must hold |
| `relays.certificate_pem` | — | The relay's own certificate: the **only** trust root for that connection (TLS 1.3, ALPN h2, `module.GatewayDialer`) |
| `max_fps` | 2 | Frames per second while streaming; 1–5, clamped |
| `consent_timeout_seconds` | 60 | 15–300, clamped; no answer in time is `timeout` (declined) |
| `max_session_minutes` | 60 | 1–240, clamped; a START whose `endsAt` is further away is refused |

Only one session runs at a time per device. Nothing is captured before the
user accepts. The module keeps the session ids it has used under its
StateDir (a START with a used `sessionId` fails).
### `appcontrol`

Written only by the server's App Control rollout (decision 17, SME EPP-01;
`APP-CONTROL.md` 5.1); admins edit typed rules, never this section. The
section is only a candidate: Windows changes only through
`APPLY_APP_CONTROL_POLICY` (this section's SHA-256 and its mode),
`REMOVE_APP_CONTROL_POLICY`, the rollback that is part of an apply, and the
guardrail suspension (the enforcing base replaced by its audit variant).

| Key | Default | Rule |
| --- | --- | --- |
| `enabled` | `false` | `false` (or no section): `APPLY_APP_CONTROL_POLICY` fails and the XML keys must be empty; a policy in force stays until `REMOVE_APP_CONTROL_POLICY` |
| `mode` | `audit` | `audit` or `enforce`; must match the base XML's `Enabled:Audit Mode` option and the command's `mode` |
| `policy_key` | `""` | Display; `[a-z0-9][a-z0-9._-]{0,63}` |
| `policy_version` | — | Required when enabled: `a.b.c.d` (each 0–65535), equal to both documents' `VersionEx` |
| `base_xml` | — | Required when enabled, ≤ 1 MiB: the SecurityIQ base policy (PolicyID `{B7E4C2A1-5D3F-4E8B-9A61-3C5D2E7F0A11}`), parsed strictly (schema subset of `APP-CONTROL.md` 3, unknown element or attribute refused) and checked: Microsoft roots `04`–`08` allowed in user mode, kernel scenario exactly the allow-all rule, the two SecurityIQ path rules, `Disabled:Script Enforcement`, `Enabled:Boot Audit On Failure`, no deny of a well-known root, a Microsoft publisher, a path or a wildcard |
| `supplemental_xml` | `""` | ≤ 2 MiB, or empty: the supplemental (PolicyID `{B7E4C2A1-5D3F-4E8B-9A61-3C5D2E7F0A12}`, BasePolicyID the base) with only publisher (TBS + CertPublisher), Authenticode SHA-256 or SHA-1 hash and admin-writable path allow rules; only the option `Enabled:Unsigned System Integrity Policy` |
| `event_rate_per_minute` | 120 | 10–1000: cap on `app_control_event` per minute; beyond it one `app_control_status` `rate_limited` summary per minute |

### `bitlocker`

Written by the server's BitLocker policy route (decision 17, SME MGT-02.1;
`BITLOCKER-RANSOMWARE.md` 2): admins set the switches, the server inserts
the escrow key. Strict: an unknown key refuses the section.

| Key | Default | Rule |
| --- | --- | --- |
| `enabled` | `false` | `false` (or no section): status is still reported; every command fails ("BitLocker escrow is off by policy") |
| `escrow_public_key` | — | Required when enabled: base64 DER SubjectPublicKeyInfo of a P-256 key (`escrow.ParsePublicKey`). Missing or not P-256: the module is `degraded` and escrow fails closed |
| `escrow_key_id` | — | Required when enabled: `[A-Za-z0-9._:-]{1,128}`, sent with every sealed message |
| `allow_add_protector` | `false` | `ESCROW_BITLOCKER_KEY` with `addProtector: yes` may add a recovery password protector only when true |
| `report_interval` | `6h` | Go duration, 15 m – 24 h: `bitlocker_status` of every volume at least this often (and on change) |

### `ransomguard`

Ransomware guard (decision 17, SME EPP-04; `BITLOCKER-RANSOMWARE.md` 3.5).
Strict. Thresholds are configurable because the SME left them "[to agree]".

| Key | Default | Rule |
| --- | --- | --- |
| `enabled` | `false` | |
| `mode` | `detect` | `detect` (critical detection only) or `protect` (also stop the process tree, quarantine the binary, isolate per `isolate`) |
| `window` | `10s` | 2 s – 120 s |
| `min_files` | `10` | 3 – 500 distinct suspicious files of one process tree in `window` |
| `entropy_threshold` | `7.2` | 6.0 – 7.99 bits per byte |
| `max_samples_per_tree` | `32` | 0 – 256 content samples (first 4 KiB) per tree per window |
| `shadow_copy` | `true` | Detect shadow-copy and backup-catalogue deletion command lines |
| `quarantine_binary` | `true` | Quarantine the tree root's image (decision-10 path) after the stop |
| `isolate` | `recommend` | `off`, `recommend` (the detection recommends `ISOLATE_ENDPOINT`), `auto` (`module.LocalIsolate`; never on a protected device) |
| `allow_processes` | `[]` | ≤ 256 absolute local paths never counted (SR-04 checks) |
| `allow_shadow_delete` | `[]` | ≤ 64 absolute local paths allowed to delete shadow copies |
| `linux_watch_roots` | `["/home"]` | ≤ 32 absolute local paths: mounts the Linux close-write sensor marks |

### `agentctl`

Agent control and guardrails (lane agentctl; `AGENT-CONTROL-GUARDRAILS.md`).
Read by the core-registered `agentctl` module (`internal/guard`) **before**
the other sections: its state decides the overlay below. Unknown keys and
out-of-range values are **refused** (nothing is clamped). It only ever
removes enforcement or refuses commands.

| Key | Default | Rule |
| --- | --- | --- |
| `safe_mode` | `false` | Monitoring only: every feature in `guard.SafeModeFeatures` is off (all but `isolation`). The device is in safe mode while this **or** a `SET_SAFE_MODE on` command says so |
| `kill_switches` | `[]` | Features turned off: `process_block`, `quarantine`, `isolation`, `firewall`, `device_control`, `dlp_block`, `config_enforce`, `web_filter`, `software_changes`, `app_control` (decision 17: the App Control policy runs in audit mode; only `APPLY_APP_CONTROL_POLICY` with `mode: enforce` is refused), `ransomware_guard` (decision 17: the ransomware guard detects and alerts but stops, quarantines and isolates nothing; `AllowAutoTerminate` also needs `process_block`, `AllowAutoIsolate` also `isolation`; safe mode turns it off too); anything else refuses the section. `ENABLE_BITLOCKER` belongs to `config_enforce` |
| `modules` | `{}` | Module name → `true` \| `false` (≤ 64). `false`: not started, or stopped at run time (health `disabled`, commands `unsupported`); back to `true` restarts the agent (planned restart, exit 75). `agent`, `agentctl`, `posture` cannot be `false`; `respond` is not stopped while the device is isolated |
| `protected.devices` | `[]` | ≤ 5000 device ids. On a listed device (or a Windows domain controller) `TERMINATE_PROCESS`, `BLOCK_PROCESS`, `BLOCK_HASH`, `QUARANTINE_FILE`, `ISOLATE_ENDPOINT`, `APPLY_FIREWALL_POLICY` and `APPLY_APP_CONTROL_POLICY` with `mode: enforce` are refused without `guardOverride` |
| `protected.processes` | `[]` | ≤ 256 bare executable names (case-insensitive): `TERMINATE_PROCESS` / `BLOCK_PROCESS` naming one are refused on every device |
| `protected.paths` | `[]` | ≤ 256 absolute paths (`pathsafe.LocalAbs`): `QUARANTINE_FILE` and automatic quarantine at or under one are refused |
| `circuit_breaker.enabled` | `true` | `false`: no module is tripped (crashes and rates still reported) |
| `circuit_breaker.max_enforcements_per_minute` | 60 | 5–1000: a module emitting more enforcement events (`response_status` `blocked`/`quarantined`, automatic `response_action`, drift `config_change` `applied`; `app_control_event` `blocked` for `appcontrol`; a `ransomguard` `detection` with `response_status` `blocked`, i.e. a tree it stopped) in one minute is tripped; a tripped `ransomguard` detects only; a tripped `appcontrol` runs its policy in audit mode |
| `circuit_breaker.max_crashes` | 3 | 1–20 panics (or failed starts) of one module within `crash_window`, persisted across restarts |
| `circuit_breaker.crash_window` | `1h` | `10m`–`24h` |
| `circuit_breaker.budget_window` | `5m` | `1m`–`1h`: CPU over twice the budget or memory over 150 MB for this long trips the enforcing module that emitted the most events meanwhile |
| `uninstall_protection.enabled` | `true` | `false`: `authorize-uninstall` allows removal without a token |
| `tamper.check_interval` | `1m` | `15s`–`1h`: config files, unit or service configuration, state folder |
| `tamper.report_debugger` | `true` | Report `debugger_attached` (Linux `TracerPid`, Windows `IsDebuggerPresent`), checked every 15 s |
| `watchdog.enabled` | `true` | The agent restarts the watchdog service when it is stopped (when running under a service manager) |

**Overlay.** For every feature that is off, the agent hands the other
modules their sections with these keys set (only ever less enforcement):
`process_block` → `respond.enforce_blocklist: false`; `quarantine` →
`prevent.auto_quarantine.enabled: false` (and `module.LocalQuarantine` is
refused); `config_enforce` → `config.enabled: false`. `firewall`,
`device_control` and `dlp_block` go through `module.EnforcementSuspender`.
A tripped module turns off only its own features: `respond` →
`process_block` (never `isolation`), `prevent` → `quarantine`,
`devicecontrol`, `firewall`, `dlp`, `config` → theirs. Refused commands are
answered `rejected` with `guardrail <rule>: …` (`safe_mode`,
`kill_switch`, `circuit_breaker:<module>`, `protected_device`,
`protected_process`, `protected_path`). Reversals, read-only commands and
the four agentctl commands are never refused.

#### Agent control events

No new event type (schema unchanged). The `agentctl` module emits
`agent_tamper` (essential, never shed) and `agent_health` with
`raw_event.kind`:

| Type | `kind` | Keys |
| --- | --- | --- |
| `agent_tamper` | `agent_killed` | `previous_started`, `previous_pid`, `previous_version` (the previous run did not stop cleanly) |
| `agent_tamper` | `service_stopped` | `unit`, `restarted`, `source` `watchdog` \| agent (stopped without a token outside a shutdown) |
| `agent_tamper` | `watchdog_stopped` | `unit`, `restarted` |
| `agent_tamper` | `service_config_changed` | Linux `path`, `sha256` or `immutable`; Windows `service`, `sddl`; macOS `path`, `mode` |
| `agent_tamper` | `unit_override` | `path`, `sha256` (a systemd drop-in SecurityIQ did not ship) |
| `agent_tamper` | `binary_changed` | `path`, `sha256`, `expected_sha256` or `previous_sha256` |
| `agent_tamper` | `config_changed` | `path`, `sha256`, `previous_sha256` (severity medium) |
| `agent_tamper` | `state_changed` | `path`, `mode`, `uid` |
| `agent_tamper` | `policy_rollback` | `stored_version`, `highest_applied` |
| `agent_tamper` | `clock_backwards` | `moved_back_seconds` or `last_recorded`, `now` (medium) |
| `agent_tamper` | `debugger_attached` | `detail` |
| `agent_tamper` | `uninstall_refused` | `reason`, `purpose`, `recent_failures` (medium; high once locked out) |
| `agent_health` | `guard_state` | `safe_mode`, `safe_mode_sources`, `kill_switches`, `features_off`, `tripped`, `suspended`, `disabled_modules`, `protected`, `uninstall_protection`, `offline_code_generation` (on change and hourly) |
| `agent_health` | `guardrail_refusal` | `command_id`, `command_type`, `rule`, `detail` |
| `agent_health` | `circuit_breaker` | `target_module`, `state` `tripped` \| `reset`, `reason` `enforcement_rate` \| `crash` \| `budget` \| `crash_loop`, the numbers (high when tripped) |
| `agent_health` | `safe_mode` | `state`, `command_id`, `reason`, `policy_safe_mode` |
| `agent_health` | `planned_stop` | `purpose`, `token_id`, `until`, `via` |
| `agent_health` | `restart_required`, `restarted`, `module_disabled`, `module_disable_refused`, `module_crash`, `budget_breach`, `update_rolled_back`, `binary_updated`, `stopping`, `suspend_failed` | as named |

Records written while the agent is down (watchdog, `authorize-uninstall`)
are queued in `<state>/guard/queue/` (at most 200) and emitted at the next
start or within the check interval, with `raw_event.source` and
`recorded_at`.

### Container image inventory (`container_inventory`, decision 15)

`COLLECT_CONTAINER_IMAGES {scanId}` (`scanId` the server's `cis-<24 hex>`
key) makes the `containers` module (Linux) read, from fixed locations only:

| Store | Files read |
| --- | --- |
| `docker` | `/var/lib/docker/image/overlay2/repositories.json`, `imagedb/content/sha256/<id>` (image config: `rootfs.diff_ids`, `created`), `layerdb/sha256/<chain id>/cache-id`, then `/var/lib/docker/overlay2/<cache-id>/diff/...` |
| `containers-storage` | `/var/lib/containers/storage/overlay-images/images.json`, `overlay-layers/layers.json` (`id`, `parent`), then `/var/lib/containers/storage/overlay/<layer id>/diff/...` |

Inside an image, the top-most layer holding each file wins:
`etc/os-release` (or `usr/lib/os-release`), and the package database:

- `var/lib/dpkg/status` is parsed (`installed` packages only);
- `lib/apk/db/installed` is parsed;
- `var/lib/rpm` is reported as `package_db: rpm` with
  `packages_available: false` (rpm keeps sqlite or Berkeley DB, which a
  standard-library agent does not parse).

A whiteout of a database file in a higher layer hides it. Nothing is
executed, no daemon socket is opened, files are read with size caps
(dpkg status 32 MiB, others 4 MiB, at most 200 images, 20,000 packages per
image), and `Budget().Allow()` is checked between images. A store that is
absent is reported, not an error; a containerd-only image store is
reported as `not_supported`.

Events (severity `info`, at most 300 packages per part):

| `raw_event.kind` | Keys |
| --- | --- |
| `image` | `scan_id`, `image_id` (64 lowercase hex), `part`, `parts` (1..200), `store`, `repo_tags`, `created`, `os` (`id`, `version_id`, `pretty_name`), `package_db` (`dpkg` \| `apk` \| `rpm` \| `none`), `packages_available`, `reason`, `packages` (`name`, `version`, `source_name`, `source_version`, `arch`) |
| `summary` | `scan_id`, `images` (ids reported), `complete` (every store read and no image skipped), `truncated`, `stores` (`store`, `state` `read` \| `absent` \| `unreadable` \| `not_supported`, `detail`), `errors` |

The command result is `succeeded` with `output.images` and
`output.complete`, or `failed` when no store could be read.

## Command support by OS

Each command has exactly one owning module on every OS (`Handles()` does
not depend on the OS). "no" means the owner claims the command there but
answers `failed` with the reason; nothing is attempted.
`TestCommandSupportByOS` (`cmd/agent`) keeps this table, the Go table in
that test and the registry in step: it checks the registry and
`Supported()` for the OS the test runs on, and the other columns
statically.

| Command | Module | Windows | Linux | macOS |
| --- | --- | --- | --- | --- |
| `TERMINATE_PROCESS` | respond | yes | yes | yes |
| `BLOCK_PROCESS`, `UNBLOCK_PROCESS`, `BLOCK_HASH`, `UNBLOCK_HASH` | respond | yes | yes | yes (killed after start) |
| `QUARANTINE_FILE`, `RESTORE_FILE` | respond | yes | yes | yes |
| `ISOLATE_ENDPOINT`, `RELEASE_ISOLATION` | respond | yes (WFP, netsh fallback) | yes (nftables) | yes (pf) |
| `SCAN_PATH` | prevent | yes | yes | yes |
| `SCAN_DEVICE` | prevent | yes (every local fixed drive for `full`) | yes | yes |
| `INSTALL_PATCHES` | patch | yes (Windows Update Agent) | yes (apt, dnf) | yes (softwareupdate) |
| `ASSESS_PATCHES` | patch | yes (Windows Update Agent search) | yes (apt, dnf) | yes (softwareupdate --list) |
| `INSTALL_SOFTWARE`, `UNINSTALL_SOFTWARE` | software | yes (MSI only) | no: no fixed-argument installer implemented yet | no: same |
| `RUN_APPROVED_QUERY`, `COLLECT_ARTEFACT` | collect | yes | yes | yes |
| `REFRESH_POLICY` | agent | yes | yes | yes |
| `APPLY_DNS_FILTER`, `REMOVE_DNS_FILTER` | webfilter | yes (NRPT registry rule) | yes (systemd-resolved drop-in; `failed` without systemd-resolved) | yes (`networksetup` per network service) |
| `APPLY_DEVICE_CONTROL`, `REMOVE_DEVICE_CONTROL`, `ALLOW_DEVICE_TEMPORARILY`, `REVOKE_DEVICE_EXCEPTION` | devicecontrol | yes (device-installation and removable-storage policies, device node disable) | yes (USB sysfs `authorized`, `BLKROSET`, read-only remount) | yes, monitoring plus eject or read-only remount of a mounted disk **after** mount; other classes cannot be blocked (no Endpoint Security extension) |
| `APPLY_CONFIG_BASELINE`, `REVERT_CONFIG` | config | yes (registry, netsh, NetUserModalsSet, AuditSetSystemPolicy) | yes (files under /etc, /proc/sys, systemctl) | yes (socketfilterfw, spctl, defaults) |
| `APPLY_FIREWALL_POLICY`, `REMOVE_FIREWALL_POLICY` | firewall | yes (WFP provider and sublayer; not run on a VM) | yes (nftables table) | yes (pf anchor; not run on a Mac) |
| `APPLY_DLP_POLICY`, `REMOVE_DLP_POLICY` | dlp | yes (user mode; not run on a VM) | yes | yes (not run on a Mac) |
| `START_ASSIST_SESSION`, `END_ASSIST_SESSION` | assist | yes (helper in the user's session, GDI capture) | no: no desktop capture without libraries (`REMOTE-ASSISTANCE.md` 8.3) | no: needs Screen Recording permission and a user-session agent (8.2) |
| `COLLECT_CONTAINER_IMAGES` | containers | no: Linux container stores only | yes (docker overlay2, containers-storage overlay) | no: Linux container stores only |
| `SET_SAFE_MODE`, `RESET_CIRCUIT_BREAKER`, `ROLLBACK_AGENT_UPDATE`, `SET_UNINSTALL_CODE` | agentctl | yes | yes | yes |
| `ESCROW_BITLOCKER_KEY`, `ROTATE_BITLOCKER_KEY`, `ENABLE_BITLOCKER` | bitlocker | yes (BitLocker WMI provider through one fixed script; not run on hardware with a TPM: the CI runner has none) | no: BitLocker only | no: BitLocker only |
| `APPLY_APP_CONTROL_POLICY`, `REMOVE_APP_CONTROL_POLICY` | appcontrol | yes (Windows 10 1903+, 11, Server 2022+, not Home: ConfigCI to convert, CiTool or the CodeIntegrity WMI provider to deploy; run on a CI runner only) | no: Windows App Control only | no: Windows App Control only |

Within a supported command some catalogue ids are platform specific (for
example query `dns_cache` exists only on Windows); those answer
`unsupported`. `patch` and `software` also need a provider binary on the
host (apt-get or dnf, dpkg or rpm); without one the module reports
`unsupported` and the registry answers `unsupported`.

## Indicator set (`ARTIFACT_KIND_INDICATOR_SET`, lane ti)

Pushed and signed like every pushed kind (the command key signs the
`securityiq-artifact-v1` bytes, which include the kind: the signing domain);
read only through `module.VerifiedArtefacts`. Parsed once per version by
`internal/tiset` and shared by `prevent`, `webfilter` and `firewall`
(`docs/agent/THREAT-INTEL.md` 3). No policy section changes: the per-layer
switches travel in the signed header, per tenant.

Body (UTF-8 text, `\n` line ends):

| Line | Content |
| --- | --- |
| 1 | `securityiq.indicator-set/v1` |
| 2 | header JSON: `version`, `issued_at` (RFC 3339), `layers.{hash,domain,ip}.{mode,min_confidence}` (`off`/`audit`/`block`, 0-100), `counts` (per line type). Unknown keys refused |
| 3… | `<type> <value> <score>` for `sha256`, `sha1`, `md5`, `domain`, `ip` (address or CIDR; IPv4 ≥ /8, IPv6 ≥ /16); `<allow-type> <value>` for `allow-sha256`, `allow-sha1`, `allow-md5`, `allow-domain`, `allow-ip` |

Fail closed: any malformed line, a count that does not match, or a cap
exceeded (500,000 SHA-256; 100,000 SHA-1; 100,000 MD5; 200,000 domains;
100,000 IPs; 10,000 allow entries per type) refuses the set and the
previous one stays. Allow entries win over indicators in every layer.

| Layer | Module | Block | Audit | Event |
| --- | --- | --- | --- | --- |
| `hash` | `prevent` | malicious finding `SIQ.ThreatIntel.Hash` (critical), quarantined through the decision-10 path with all its safeguards and its `max_per_hour` cap, whether or not `auto_quarantine.enabled` | finding (high), never quarantined | `detection` / `scan_result`, `raw_event.threat_intel: {set_version, score, mode}` |
| `domain` | `webfilter` (when enabled) | block answer | answered normally | `web_block`, `raw_event.reason: threat_intel`; audit has `response_status: detected` |
| `ip` | `firewall` | rule group `ti-indicators` (≤ 8,192 addresses), added only by `APPLY_FIREWALL_POLICY`, kept in the applied record; addresses covering a control-plane endpoint dropped | each `network_connect` to an indicator address, no device change | `firewall_block`, `rule.rule_id: ti-indicator`, `raw_event.threat_intel` |

Health details carry `indicators:<version>` so the console can show what
each device holds; the heartbeat's update status reports the install.


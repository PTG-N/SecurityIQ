# Scope lane `itops`: ManageEngine Endpoint Central replacement endpoints

Decision 15. Rows with `lane=itops` in `endpoints.tsv` (63 build, 16 exists).
Everything below reads SecurityIQ's own data: agent heartbeats, posture
snapshots (`posture_snapshot.tables`), the software inventory snapshot
(`vuln_device_inventory`), `patch_status` events (`security_event`),
inventory history (`change_event`), agent commands and response actions. No
adapter, proxy or open-source tool is involved.

Server code: `services/security-api/src/modules/itops/` (one Nest module,
several controllers). Console: `apps/security-web/src/app/it-ops/`. CI:
`deploy/local-pilot/ci/scope-itops.mjs`.

## New agent capability

| What | Why | Where |
| --- | --- | --- |
| Command `ASSESS_PATCHES` (no parameters, no approval, read-only) | "Scan endpoint for pending updates" needs an on-demand assessment; the patch module only assessed on its schedule. It answers `accepted`, runs one assessment (`patch_status` with `reason: "on_demand"`) and completes with the counts. Refused while an install runs. Contract change in its own commit (Go catalogue, proto value 29, CONTRACTS.md, server mirror, CHECK migration). | `internal/command`, `internal/modules/patch` |
| Posture table `hardware` | Asset inventory needs manufacturer, model, serial, CPU, cores and memory; `system_info` had only OS facts. Read-only: Windows one fixed CIM query (no input), Linux `/sys/class/dmi/id` and `/proc`, macOS `sysctl`. Sent in the posture snapshot like every other table. | `internal/collect` |

Users and local administrators need no new table: the posture snapshot
already carries `logged_in_users` and `local_admins` on all three platforms.

## New tables (one additive migration, forced RLS on each)

`itops_patch_catalogue` (patches added by hand, required-baseline flag),
`itops_patch_rollout` (waves of devices, state, current wave),
`itops_maintenance_window` (proposed / approved / revoked),
`itops_eol_product` + `itops_eol_sync` (software end-of-life feed),
`itops_software_policy` (approved / unauthorized declarations),
`itops_software_catalog` (deployable catalogue entries over signed packages),
`itops_sensor_rollout` (pilot install requests), `itops_agent_job` (read-only
agent jobs), `itops_assessment` (last IT hygiene assessment run).

## Endpoints

Capabilities are the existing ones: reads `endpoint:read` (reports
`report:read`), writes `endpoint:write` or `endpoint:agent_manage`,
gated proposals `response:recommend`, approvals `response:approve`.

### IT hygiene (`/api/v1/it-hygiene`)

| Endpoint | Data source |
| --- | --- |
| `GET assets` | `device_agent` + latest `agent_heartbeat` (agent, modules) + latest `posture_snapshot` (`system_info`, `hardware`, `disk_encryption`) + `endpoint` (risk, owner) + `vuln_finding` counts |
| `GET assets/:deviceId` | as above for one device, plus its software (from `vuln_device_inventory`) with lifecycle status and policy verdicts |
| `GET software` | `vuln_device_inventory.rows` aggregated by product, version and publisher; device counts; EOL and policy status |
| `GET users` | `posture_snapshot.tables.logged_in_users` and `local_admins` (latest per device); `?kind=logged_in\|local_admin` |
| `GET overview` | KPIs computed from the above: devices, reporting, stale, hardware known, encryption off, EOL software, unauthorized software, local admins, pending patches |
| `GET lifecycle`, `POST lifecycle/sync` | `itops_eol_product`; sync imports a `securityiq.eol/v1` document (inline JSON, or a bundle file from `ITOPS_EOL_BUNDLE_DIR` whose `.sha256` must match). No internet call is made unless `ITOPS_EOL_FEED_URL` is set |
| `GET policies`, `POST policies`, `POST policies/:id/deactivate`, `POST policies/baseline` | `itops_software_policy`. A policy is a product-name glob (`*` only, as the agent's `software` section) with `approved` or `unauthorized`. The baseline is a fixed, built-in list of unauthorized-software categories (remote-access tools, P2P clients, crypto miners) mapped to CIS Control 2.3 / NIST CM-7(5); it is data, not a script. Violations are computed from inventory. Enforcement on the device stays with the `software` policy section (`deny`), published by the operator |
| `POST assess` | Recomputes the hygiene view (EOL matching, policy violations, stale devices) and stores the summary in `itops_assessment`; returns it |

### Endpoint posture and patch (`/api/v1/endpoint-posture`)

| Endpoint | Data source |
| --- | --- |
| `GET dashboard` | latest posture per device: `rule_result` pass/fail, `endpoint.identityConfidence`, latest `patch_status` assessment |
| `GET endpoints/:deviceId` | snapshot: posture summary, failing rules, patch assessment, agent health |
| `GET endpoints/:deviceId/history` | `posture_snapshot` + `rule_result` per collection time (score = passed / evaluated) |
| `GET fleet-coverage` | enrolled (`device_agent`), checked in within 15 min / 24 h / 7 d (`agent_heartbeat`), seen but not enrolled (`network_scan_host`, `endpoint` without agent) |
| `POST endpoints/:deviceId/scan` | issues `ASSESS_PATCHES` through `AgentCommandService.issueOperatorCommand` (`endpoint:agent_manage`) |
| `GET patches` | union of every device's latest `patch_status` assessment (`raw_event.updates`) and `itops_patch_catalogue`; missing-device counts |
| `POST patches` | add a catalogue id (patch catalogue id syntax, `patch-policy.md` §3) with title, classification, severity |
| `GET endpoints/:deviceId/patches` | that device's latest assessment and last install results (`agent_command` INSTALL_PATCHES) |
| `GET endpoints/:deviceId/patch-recommendations` | missing updates ranked: required baseline first, then severity, eligibility and advisories |
| `POST deploy` | proposes one `INSTALL_PATCHES` response action per device (`ResponseService.propose`); approval and execution stay in the existing two-person flow and eight gates |
| `POST patches/:id/deploy-plan` | dry run: devices missing it, their patch module health, maintenance window, open installs; nothing is written |
| `POST patches/:id/deploy-bulk` | same as `deploy` for every eligible device in the plan; optional `waves` creates a staged rollout |
| `PUT patches/:id/required-baseline` | flag on `itops_patch_catalogue` (inserted if it came from an assessment) |
| `GET rollouts`, `POST rollouts/:id/release`, `POST rollouts/:id/halt` | `itops_patch_rollout`. Wave 1 is proposed at creation; `release` proposes the next wave only when every action of the current wave has finished and no more than the rollout's failure threshold failed. `halt` stops further waves and withdraws every not-yet-executed action of the rollout (status `rejected`, approvals cleared, so the gates and the dispatcher refuse it). Commands already sent run to completion: a package manager is never killed mid-install |

### Maintenance windows (`/api/v1/response/maintenance-windows`)

Records in `itops_maintenance_window` {name, device group or fleet default,
days, start, end, timezone}. Proposed by one person (`endpoint:write`),
approved by another (`response:approve`, never the proposer). Approval and
revocation **publish a new signed agent policy** for that group whose `patch`
section carries every approved window of the group (the rest of the policy is
copied unchanged), so the agent's patch module enforces them: no window means
every install is refused. Windows of one group must share a timezone.

### Software deployment (`/api/v1/software-deployment`)

| Endpoint | Data source |
| --- | --- |
| `GET catalog`, `POST catalog`, `POST catalog/:id/deactivate` | `itops_software_catalog` entries over packages in `agent_software_package` (the signed manifests uploaded through Agent Fleet). An entry names a `softwareId`; it is deployable only when at least one signed package exists and the entry is active |
| `POST plan` | dry run per device: package for its platform, software module healthy and declaring `INSTALL_SOFTWARE`, policy `allowed_publishers` set, product already installed (inventory), denied by a policy |
| `POST deploy` | one `INSTALL_SOFTWARE` response action per eligible device; existing gates and approval |
| `GET deployments`, `GET deployments/funnel` | `response_action` of `INSTALL_SOFTWARE`/`UNINSTALL_SOFTWARE` with the agent command result; funnel counts proposed, approved, executing, succeeded, failed |
| `GET providers` | readiness per platform: signed packages, devices with a healthy `software` module, `allowed_publishers` in the targeted policy, command key available |

### Endpoint management (`/api/v1/endpoint-management`)

| Endpoint | Data source |
| --- | --- |
| `GET deployment/capabilities` | what SecurityIQ can deploy: agent, software packages, patches, config baselines, firewall, with live counts |
| `GET deployment/package` | the agent enrolment package: published agent releases (`agent_artifact_release`), the enrolment endpoint, the active fleet tokens (names, expiry, never the secret) and the install command per platform. A token is created in Agent Fleet, never here |
| `GET deployment/tools`, `GET deployment/tools/:tool/package` | SecurityIQ's own components: `agent`, `scanner` (network scanner node), `accessgw` (access gateway). Each lists its published release, signature state and how it is installed |
| `GET endpoints-owners` | `endpoint.owner_principal_id` joined to `identity_principal`; filter by device or owner |
| `POST refresh-lifecycle` | recomputes each agent's lifecycle state (active, stale, offline, never reported, revoked) from heartbeats and returns the counts; writes nothing to the device |
| `POST sync` | creates or updates `endpoint` rows from `device_agent` + latest heartbeat and posture (hostname, platform, OS), so the inventory and the agent fleet agree; audited |
| `POST endpoints/:deviceId/owner` (exists) | verified: writes `endpoint.owner_principal_id` |

### Sensor rollout (`/api/v1/sensor-rollout`)

There is no remote code execution, so SecurityIQ cannot push the agent onto
a device that has no agent. Honest design:

- `GET candidates`: devices seen by the network scanner (`network_scan_host`)
  or the directory (`identity_principal`-owned `endpoint` rows) with no
  enrolled `device_agent`.
- `GET prerequisites`: an agent release is published and signed, a fleet
  enrolment token is active and unexpired, the command key is available, the
  enrolment endpoint is configured.
- `GET scope` / `POST pilot`: a pilot is a list of candidates. Each install
  request is a **tracked ticket** (`itops_sensor_rollout`, state
  `requested`), with the enrolment package details for the desktop team or
  the existing software distribution (GPO, MDM, image). It becomes `installed`
  automatically when a device with that hostname enrols, and `failed` after
  the deadline (default 7 days) if none did. Nothing is sent to the device.
- `POST pilot/:deviceId/retry`: a failed request is re-opened with a new
  deadline.
- `GET status`: counts and rows.

### Other endpoints

| Endpoint | Data source |
| --- | --- |
| `GET endpoints/config-baselines` | `config_assignment`, `config_baseline` and the latest `config_change` per item (config module) |
| `GET endpoints/firewall-status` | the firewall module's per-device status (`firewall_status` events vs the rollout's expected hash) |
| `GET endpoint-security/endpoints/:deviceId/usb-history` | `device_connect`, `device_blocked`, `device_disconnect` events of that device |
| `GET endpoints/:deviceId/software` | `vuln_device_inventory.rows` for the device with lifecycle and policy verdicts |
| `GET endpoints/:deviceId/360` | agent, heartbeat modules, hardware, OS, owner, posture score, failing rules, patches, software count, vulnerabilities, alerts, config, firewall, USB, users |
| `GET reporting/coverage` | estate (all known `endpoint` + scanner hosts) vs enrolled agents vs each module healthy |
| `GET integrations/coverage` | the incumbent-to-SecurityIQ map (`coverage/capability-map.ts`) per incumbent function, with live module coverage |

### Agent jobs (`/api/v1/agent-jobs`)

Typed, read-only jobs mapped onto the `collect` module's `RUN_APPROVED_QUERY`
(no approval, catalogue ids only, never SQL). The job catalogue is the fixed
list of query ids (`proposals/collect-policy-and-catalogue.md` §2) with their
platforms. A job is a row in `itops_agent_job` bound to one signed command.

| Endpoint | Behaviour |
| --- | --- |
| `GET catalogue` | the query ids, title, platforms, default row cap |
| `POST /api/v1/endpoints/:deviceId/agent-jobs` | queue one job (`endpoint:live_query`); issues the command now (it expires after 15 min if the device stays offline) |
| `GET /api/v1/endpoints/:deviceId/agent-jobs` | the device's job history |
| `GET :jobKey` | status and rows from the command result |
| `POST :jobKey/cancel` | only while the command is still `queued` (not yet delivered): the command is closed as `expired` with "cancelled by operator", atomically |

The two per-device routes are listed under the `detect` lane in
`endpoints.tsv`; the coordinator assigned the agent-jobs set to this lane.
The detect lane must not register them a second time.

## Exists rows (verified, not rebuilt)

`endpoint-management/{overview,endpoints,endpoints/:deviceId,anomalies,facets,policy,policy/coverage,reports,reports/:key}`,
`endpoints/fleet-compliance`, `reporting/{audit-integrity,risk-posture,scorecard}`,
`admin/audit`, `admin/audit/verify`, and the owner assignment. Each is called
by the CI script and checked for agent-derived fields (agent status from
`device_agent`, rule results from the agent's posture).

## Changes outside the lane's folders

- `modules/response/response.service.ts`: `approve()` and `execute()` refuse
  a `rejected` action, so a halted rollout's withdrawn action cannot be
  revived by a second approval. Gates unchanged.
- `internal/collect`: the `hardware` table (and `sysctl` in the macOS probe
  allow list); `internal/modules/patch`: the `ASSESS_PATCHES` handler.
- `app.module.ts` (ItOpsModule before IdentityModule), `wire/readiness.ts`
  (two migration markers), `.github/workflows/api.yml` (itops in the
  Postgres spec step), `e2e.mjs` (scope call; the old "sync is 404" check
  now checks the rebuilt sync), `no-open-source.test.mjs` (the two rebuilt
  routes allowed), `Shell.tsx` (one navigation entry).

## Honest limits

- Hardware on Windows comes from one CIM query; on Linux the serial needs
  root (`product_serial` is 0400). Nothing is guessed when a value is missing.
- End-of-life data is only as good as the imported document; with none
  imported every product is `unknown`, never `supported`.
- The unauthorized-software baseline flags; blocking happens on the device
  only after the operator puts the names in the `software` section's `deny`
  list (the agent then also refuses to install them).
- Sensor rollout tracks installs; it does not perform them.
- Staged rollouts propose actions; each still needs a second person's
  approval and the eight gates before anything reaches a device. Halting
  withdraws actions not yet executed; a command already sent finishes.
- Approving a maintenance window for a group that has no policy of its own
  creates one, copied from the fleet default; later default changes do not
  reach that group until its policy is republished.
- Software installs run on Windows only (MSI); the plan and provider
  readiness say so for Linux and macOS.

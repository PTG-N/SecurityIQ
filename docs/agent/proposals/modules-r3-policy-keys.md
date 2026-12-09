# Proposal (modules lane, round 3): policy keys for decisions 1–4

Status: applied by the core lane (9 Dec 2026); was proposed — for the core lane to copy into `docs/agent/CONTRACTS.md`
("Policy sections"). No new section is added; these are keys inside
existing sections. Approved by decisions 1 and 2
(`docs/agent/decisions/2026-12-09-decisions-1-4-8-9.md`).

## `respond`

| Key | Default | Meaning |
| --- | --- | --- |
| `enforce_blocklist` | `false` | Decision 1. When true for the device's group, new processes matching a `BLOCK_PROCESS`/`BLOCK_HASH` entry are terminated (and running ones swept when an entry is added). When false, BLOCK_* only records and reports the entry. Protected system processes, PIDs 0–4 and the agent itself are never killed. |

(`allow_hosts`, `quarantine_max_bytes`, `hash_max_bytes` are unchanged; see
`windows-respond-policy.md`.)

Command parameter (already in the catalogue): `expiresAt` on `BLOCK_HASH` /
`BLOCK_PROCESS`. Expired entries stop matching at once, are removed from
`blocklist.json` within 15 seconds (and at start-up), and each lift emits a
`response_action` event (`response_status: allowed`,
`raw_event.trigger: "block_expired"`, `command_id` of the BLOCK command).

## `prevent.canaries`

| Key | Default | Meaning |
| --- | --- | --- |
| `canaries.enabled` | `true` | Decision 2. Off removes the agent's canaries and canary folders. |
| `canaries.extra_roots` | none | Up to 32 absolute volume roots; one agent-owned folder is created in each (`<root>\$SecurityIQ-Canary` on Windows, `<root>/.securityiq-canary` elsewhere). |
| `canaries.check_interval` | `30s` | Unchanged; ≥ 5s. |
| `canaries.dirs` | — | **Removed.** Canaries are no longer placed in user folders; a non-empty list refuses the policy. |
| `canaries.deploy` | — | **Deprecated, ignored.** Accepted so older documents still apply. |

Default folders: `X:\$SecurityIQ-Canary\` on every Windows fixed drive
(hidden + system attributes), `/var/lib/securityiq/canary` on Linux and
macOS. Each folder has an owner marker `.securityiq-canary-owner`; a
non-empty folder without it is never used.

## `inventory`

No new key. A synthetic table `agent_canary_folders` (key `path`) is always
diffed and its rows are reported on first sight, so canary folders are
visible as agent data (`user_data: "false"`).

## `patch`, `software`

No new key. `INSTALL_PATCHES`, `INSTALL_SOFTWARE` and `UNINSTALL_SOFTWARE`
return `accepted` and complete later through `CompleteCommand` (decision 3).
`software.deny` also refuses `INSTALL_SOFTWARE` of a denied product.

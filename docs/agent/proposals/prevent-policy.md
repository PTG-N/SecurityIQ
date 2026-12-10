# Proposal: `prevent` and `inventory` policy sections

**Status (core round 6, 9 Dec 2026):** APPLIED WITH CHANGES. Both schemas are in CONTRACTS.md (`prevent`, `inventory`), checked against `prevent/policy.go` and `inventory/inventory.go`. Canaries follow decision 2, which replaced the canary options below (`canaries.dirs` removed, `deploy` ignored, `enabled` and `extra_roots` added). Hash-set kind: added as `ARTIFACT_KIND_HASH_SET = 8` (6 is now the software package). REJECTED: copying verified downloads into `<prevent StateDir>/artefacts/` — modules read pushed artefacts through `module.VerifiedArtefacts` instead (`ReadVerifiedArtefact(module.ArtefactHashSet)` / `ArtefactYaraSet`), which re-verifies the command-key signature on each read; the module may still check its own envelope. Next: prevent lane reads pushed sets that way; control-plane lane adds kind 8 to `ARTIFACT_KINDS` (`artifact-ref.ts`).

Round 4 added `quick_schedule`, `archives`, `allow_list` and `cache`, ES256
signing keys, and SHA-1/MD5 and `ignore_rules` in hash sets. They are listed in
`prevent-clamav-parity.md` ("New policy keys").

Both sections are decoded with unknown fields rejected, so a typo in the
console fails the policy update instead of being silently ignored. On any
error the module keeps its previous policy and reports the error in
`PolicyAck.module_errors`.

## `prevent`

```json
{
  "enabled": true,
  "signing_public_keys": ["<base64 Ed25519 public key>", "<next key during rotation>"],
  "hash_sets": ["artefacts/hash-set.json"],
  "rule_sets": ["artefacts/yara-starter.json"],
  "exclusions": ["/var/lib/docker", "*.iso", "C:\\pagefile.sys"],
  "limits": {
    "max_files": 200000,
    "max_depth": 64,
    "max_file_size_mb": 256,
    "max_scan_mb": 16,
    "max_duration": "2h",
    "max_findings": 500,
    "budget_wait": "5m",
    "follow_symlinks": false
  },
  "schedule": { "interval": "24h", "jitter": "2h", "paths": ["/home", "/tmp"] },
  "on_access": { "enabled": true, "queue_size": 256 },
  "canaries": { "dirs": ["/home/alice/Documents"], "deploy": false, "check_interval": "30s" },
  "mass_modification": { "window": "30s", "threshold": 200, "cooldown": "5m" }
}
```

| Field | Default | Rules |
| --- | --- | --- |
| `enabled` | `true` | `false` → health `disabled`, `SCAN_PATH` fails, no loops run |
| `signing_public_keys` | none | 1–8 base64 Ed25519 keys; required if any set is listed. **No key → no set is loaded → every scan is refused** (fail closed) |
| `hash_sets`, `rule_sets` | none | up to 64 each; absolute, or relative to the module StateDir; no `..`. Each file is a signed artefact envelope (below). One bad file refuses the whole update |
| `exclusions` | none | ≤ 256. Entries with `* ? [` are globs matched against base name and full path; others are path prefixes. `/proc`, `/sys`, `/dev` (Linux) are always excluded, and so is the module's StateDir |
| `limits.max_files` | 200000 | per scan, counts scanned + skipped + errored |
| `limits.max_depth` | 64 | directories deeper are skipped |
| `limits.max_file_size_mb` | 256 | ceiling 4096; larger files are skipped (not hashed) |
| `limits.max_scan_mb` | 16 | ceiling 64; bytes of each file the rules see; the whole file is still hashed |
| `limits.max_duration` | `2h` | scan stops with `stop_reason` |
| `limits.max_findings` | 500 | per-file events per scan; counts stay exact |
| `limits.budget_wait` | `5m` | how long a scan waits for `Budget().Allow()` before stopping |
| `limits.follow_symlinks` | `false` | when true, each directory is visited once by resolved path (loop-safe) |
| `schedule` | none | `interval` ≥ 1h, `jitter` ≤ interval, 1–256 absolute `paths`. Last run is kept in StateDir so restarts do not rescan |
| `on_access.enabled` | `false` | scan files reported by `OnFileEvent` (see `prevent-on-access-hook.md`) |
| `on_access.queue_size` | 256 | ceiling 4096; overflow is dropped and counted (health `degraded`) |
| `canaries.dirs` | none | absolute directories to watch |
| `canaries.deploy` | `false` | allow the module to **write** canary files into `dirs` — see the rule 7 note below |
| `canaries.check_interval` | `30s` | ≥ 5s; canaries are also checked immediately when a file event touches one |
| `mass_modification.*` | `30s` / 200 / `5m` | threshold ≥ 10 distinct files per process per window |

### Signed artefact envelope

```json
{
  "format": "securityiq.prevent.artefact/v1",
  "kind": "hash_set | yara_set",
  "version": "2026.12.08.1",
  "issued_at": "2026-12-08T10:00:00Z",
  "payload": "<base64 bytes>",
  "signature": "<base64 Ed25519 signature>"
}
```

Signed bytes (newline separated): `securityiq-prevent-artefact-v1`, kind,
version, `issued_at` in RFC 3339 UTC, lowercase hex SHA-256 of the payload.
The domain tag stops a command or policy signature being replayed as an
artefact. `prevent.SignArtefact` is the reference implementation for the
publishing pipeline (release / control-plane lanes); the agent never holds a
private key.

`hash_set` payload:

```json
{ "block": [{ "sha256": "<64 hex>", "name": "Family.Variant", "severity": "critical" }],
  "allow": [{ "sha256": "<64 hex>", "name": "Signed installer" }] }
```

Block severity must be `high` or `critical` (default `critical`). Allow wins
over block. `yara_set` payload: rule source text in the supported subset
(package doc of `internal/modules/prevent`).

The proto has `ARTIFACT_KIND_YARA_SET` but no hash-set kind. **Proposed:**
add `ARTIFACT_KIND_HASH_SET = 6` and have the core artefact fetcher write
verified downloads to `<prevent StateDir>/artefacts/<kind>-<version>.json`,
referenced from policy by relative path. The module re-verifies every file
itself, so a compromised download path cannot inject rules.

### Rule 7 and canary deployment

CLAUDE.md rule 7 forbids mutating device state outside a command handler
except under StateDir. Placing canaries in user directories is such a
mutation. The module therefore ships with `canaries.deploy` defaulting to
`false`, and with it off only watches canaries that already exist in its
manifest. **Decision needed from the architect** (to be recorded in
`docs/agent/decisions/`), one of:

1. Approve a narrow exception: the prevent module may create, and remove
   on retirement, its own canary files in policy-listed directories. It
   never touches any other file and removes a canary only if it is still
   byte-identical to what it wrote. (Implemented, behind `deploy`.)
2. Add a `DEPLOY_CANARIES` command (catalogue id list of directories,
   `NeedsApproval: true`) so placement goes through the decision gate.

## `inventory`

```json
{
  "enabled": true,
  "interval": "1h",
  "jitter": "10m",
  "max_changes": 500,
  "tables": {
    "services": { "key": ["name"], "ignore": ["active"] },
    "local_admins": { "key": ["username", "source"] }
  }
}
```

| Field | Default | Rules |
| --- | --- | --- |
| `interval` | `1h` | ≥ 15m; each sweep waits `interval + rand(0, jitter)` |
| `jitter` | `10m` | ≤ interval; also delays the first sweep |
| `max_changes` | 500 | 1–5000 events per sweep, then one `truncated` event |
| `tables` | `installed_software`, `services`, `users`, `local_admins`, `listening_ports` | replaces the default set; each table needs `key` fields; `ignore` fields never count as a change |

`installed_software` and `users` are not produced by `internal/collect`
today; the core lane owns that package. They are diffed as soon as a
collector emits them (rows keyed by `name` and `username`).

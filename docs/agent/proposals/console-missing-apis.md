# Proposal (console lane): admin routes the Agent Fleet console needs

**For:** control-plane lane (`services/security-api/src/modules/agent-control/`).
**Status (control-plane round 12, 11 Dec 2026):** IMPLEMENTED in `agent-fleet.controller.ts` / `agent-fleet.service.ts` with these shapes (§1–§7). Additive extras: list responses also carry `limit`, `offset`, `next_offset`; §2 adds `auto_quarantine_24h`; §6 is paged (`limit` ≤ 500) and adds `total`; §3's 404 and §6's 404 use the API's problem+json (`title`, not `message`). Also new: `GET fleet/devices/:deviceId`, `GET policies/target?device_group=`, `GET policy-groups`, `GET quarantines`, `GET devices/:deviceId/quarantines`, `POST devices/:deviceId/quarantines/:quarantineId/restore`.

**Status:** proposed 11 Dec 2026. The console (`apps/security-web/src/app/agent-fleet/`)
already calls these routes with exactly the shapes below and shows an
"API pending" panel while the server answers `404 Cannot GET …`. Types:
`apps/security-web/src/lib/fleet-core.ts` (marked PENDING). Nothing else in
the console changes when they ship.

All routes live under `/api/v1/agent-control/admin`, run in the tenant
transaction (`ctx.manager`, forced RLS) and are read-only unless stated.
None returns a secret, a token, a token hash, a private key or a command
signature.

The device **state** used by §1, §2 and §6 is computed on the server, one
definition for every view:

| State | Rule |
| --- | --- |
| `revoked` | `device_agent.status = 'revoked'` (no other state is reported) |
| `online` | not revoked, `status <> 'silent'` and `agent_heartbeat.received_at` within `AGENT_RESPOND_HEARTBEAT_MAX_AGE_SECONDS` (default 300 s: the age past which a response action is refused) |
| `stale` | not revoked and not online |
| `isolated` | `agent_heartbeat.isolated = true` (in addition to online/stale) |
| `reenrolment_needed` | the device's command-key state has `needs_reenrolment = true` (`DEVICE_KEY_STATE_SQL`) |

The console computes the same rule client-side for one device from
`GET devices/:deviceId` (`deviceStates` in `fleet-core.ts`).

---

## 1. `GET devices` — device list with health

**Capability:** `endpoint:read`.
**Query:** `q` (case-insensitive substring of hostname or device id, ≤ 200
chars), `state` (one of the states above), `device_group` (exact),
`limit` (1–500, default 50), `offset` (≥ 0).
**Order:** hostname, then device id.

```json
{
  "items": [{
    "device_id": "…", "hostname": "qg-lt-0142", "platform": "windows", "os_version": "10.0.22631",
    "agent_version": "0.9.0", "device_group": "pilot-windows", "status": "active",
    "last_heartbeat_at": "2026-12-11T09:59:00Z", "isolated": false,
    "needs_reenrolment": false, "reports_current_key": true,
    "module_health": [{ "module": "telemetry", "state": "ok", "detail": "", "since": "…" }],
    "states": ["online"]
  }],
  "total": 37,
  "stale_after_seconds": 300
}
```

`os_version` from `endpoint.os_version` (null if absent). `reports_current_key`:
the reported key SHA-256 equals the tenant's current key (the active
rotation's new key, else the current key); null when the device never
reported one. `total` counts all matches before `limit`/`offset`.

## 2. `GET fleet/overview` — aggregate for the overview page

**Capability:** `endpoint:read`.

```json
{
  "generated_at": "2026-12-11T10:00:00Z",
  "stale_after_seconds": 300,
  "total": 37,
  "states": { "online": 33, "stale": 3, "isolated": 1, "revoked": 1, "reenrolment_needed": 0 },
  "modules": [{ "module": "prevent", "states": { "ok": 30, "degraded": 2, "disabled": 1 } }],
  "agent_versions": [{ "version": "0.9.0", "devices": 35 }, { "version": "0.8.2", "devices": 2 }]
}
```

`states` counts devices per state (a device can be counted in `online` or
`stale` and also `isolated` / `reenrolment_needed`). `modules` and
`agent_versions` exclude revoked devices; `modules` counts the latest
`agent_heartbeat.module_health` entries; versions sorted highest first.

## 3. `GET policies/:version` — one published policy with its contents

**Capability:** `endpoint:read`. 404 for an unknown version.

```json
{ "version": "7", "device_group": "pilot-linux", "sections": ["posture", "telemetry"],
  "created_by": "…", "created_at": "…",
  "content": { "posture": { "interval_minutes": 30 }, "telemetry": { "enabled": true } } }
```

`content` is each stored section parsed as JSON (the exact signed text is
not needed by the console). Today `GET policies` returns only section names,
so operators cannot see what a group is running.

## 4. `GET artifacts` — published releases

**Capability:** `endpoint:read`. **Query:** optional `kind`.

```json
{ "items": [{ "kind": "ARTIFACT_KIND_RULE_BUNDLE", "version": "2026.12.11.1", "platform": "any", "arch": "any",
  "sha256": "…", "size": 18342, "created_by": "…", "created_at": "…" }] }
```

Every row of `agent_artifact_release` for the tenant, newest first. The
console derives "current version per kind" from it and warns before a
publish that would be refused (the server's 409 remains the authority).

## 5. `GET software-packages` — the tenant's software catalogue

**Capability:** `endpoint:read`.

```json
{ "items": [{ "software_id": "7zip-24.08", "platform": "windows", "arch": "any", "format": "msi",
  "sha256": "…", "size": 1592832, "product": { "name": "7-Zip", "version": "24.08", "publisher": "Igor Pavlov" },
  "msi_product_code": "{…}", "created_by": "…", "created_at": "…" }] }
```

The rows of `agent_software_package` for the tenant (SR-08 visibility).

## 6. `GET command-key/rotations/active/devices` — devices pending the new key

**Capability:** `endpoint:read`. 404 `{"message":"No rotation in progress."}`
is fine when none is active (the console only calls it while one is).

```json
{ "items": [{ "device_id": "…", "hostname": "…", "reported_sha256": "…old…",
  "last_heartbeat_at": "…", "needs_reenrolment": false }] }
```

Active, non-revoked devices whose reported key is not the rotation's new
key (the complement of `progress.reportingNewKey`), so an operator can
bring them online before the 24-hour grace period ends.

## 7. Field added to `GET devices/:deviceId/commands`: `response_action_key`

Each item gains `response_action_key` (`response_action.action_key` for
`response_action_id`, else null). `POST devices/:deviceId/reversals` takes
the key, but the list only carries the id. Until then the console joins
with `GET /api/v1/response/actions` (needs `case:read`) and otherwise asks
the operator to type the key. Additive; no other field changes.

## Not proposed

- A tenant-wide evidence list: per device (`GET devices/:deviceId/artefacts`)
  is enough with §1 as the device picker.
- Any write route. Every action the console offers already exists.

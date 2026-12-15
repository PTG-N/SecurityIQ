# Proposal: contract changes for device control

Lane: devctl · Status: applied in batch F1 by the devctl lane, authorised for
core-style contract commits in this batch (decision 14, as batch Z) ·
Design: `docs/agent/DEVICE-CONTROL.md`

Each item lands in its own commit with its proto change, docs and tests.

## 1. Device payload and `device_disconnect` (schema 2.4.0)

- `internal/events/event.go`: `Device` struct (`device` JSON object:
  `vendor_id`, `product_id`, `serial`, `device_class`, `bus`, `name`,
  `instance_id`, `mount_point`), `Event.Device`, and
  `DeviceDisconnect Type = "device_disconnect"`.
- Validation: `device_blocked` and `device_disconnect` require `device`;
  `device_connect` does not (macOS mount events from telemetry carry none)
  but a present `device` is validated. `vendor_id` / `product_id` are four
  lowercase hex digits when set, `device_class` is one of the closed set,
  `bus` is `usb`, `bluetooth`, `thunderbolt`, `pci`, `sata`, `scsi` or
  `other`.
- The device types are **essential** (never shed).
- Proto: `message Device`, `Event.device = 17`.
- Server: `wire/events.ts` (`EVENT_TYPES`, `EVENT_SCHEMA_VERSION`, the
  validation, `metadata.agent.device` in the row mapping).

## 2. Commands

| Command | Params | Approval | Reversed by |
| --- | --- | --- | --- |
| `APPLY_DEVICE_CONTROL` | `policySha256` (sha256, required) | no | `REMOVE_DEVICE_CONTROL` |
| `REMOVE_DEVICE_CONTROL` | — | no | — |
| `ALLOW_DEVICE_TEMPORARILY` | `device` (usb_device_id, required), `expiresAt` (unix_time, required) | **yes** (agent operation, gated) | `REVOKE_DEVICE_EXCEPTION` |
| `REVOKE_DEVICE_EXCEPTION` | `device` (usb_device_id, required) | no | — |

- New parameter kind `usb_device_id`:
  `^[0-9a-f]{4}:[0-9a-f]{4}(:[A-Za-z0-9._-]{1,64})?$`.
- Owner: `devicecontrol`. Proto values 19–22. `agent_command_type_ck`
  widened by a new migration. Server action catalogue: one new
  `agent_operation` entry, `ALLOW_DEVICE_TEMPORARILY`, in the gated
  operations (module `devicecontrol`).
- `APPLY_DEVICE_CONTROL` may answer `accepted` and complete within 30 min
  (long-running deadline 1 h on the server).

## 3. Policy section `devicecontrol`

Documented in CONTRACTS.md; unknown keys are **refused** (a typo in a
blocking policy must not silently allow or block).

# Proposal: `inventory_change` event type

Lane: prevent · Status: applied by the core lane on 9 Dec 2026 · Needs: core lane (`internal/events`,
`docs/agent/CONTRACTS.md`), control-plane lane (ingest
mapping).

## Problem

The `inventory` module reports rows that were added, removed or changed
between two sweeps (installed software, services, users, local admins,
listening ports). No existing `events.Type` fits: `policy_drift` means a
configuration departed from policy, and the posture lane already uses it
for that. Mixing the two makes hunting and correlation queries ambiguous.

## Interim behaviour (shipped)

Changes are emitted as `policy_drift` with:

- `raw_event.inventory_change = true` — the discriminator;
- `raw_event.table`, `change` (`added` | `removed` | `changed` |
  `truncated`), `key`, `before`, `after`, `changed_fields`, `sweep_id`;
- `rule.rule_id = inventory.<table>.<change>`;
- `user_name` set for `local_admins` / `users` rows;
- severity: new local admin or user `medium`, new listening port or
  service `low`, everything else `info`.

## Proposed change

1. `internal/events/event.go`: add `InventoryChange Type = "inventory_change"`
   to the constants and `knownTypes`; no payload requirement in `Validate`
   (the row lives in `raw_event`). Bump `SchemaVersion` to `2.1.0`.
2. `agent.proto`: no change; `event_type` is already a string field.
3. `docs/agent/CONTRACTS.md` event table:
   `inventory_change | — (raw_event.table/change/key required by convention) | inventory`.
4. Control plane: map `inventory_change` to the asset-inventory history
   rather than to detections.

When the type lands, the inventory module switches its single
`events.PolicyDrift` reference to `events.InventoryChange` and keeps every
raw field, so server-side parsers need no other change.

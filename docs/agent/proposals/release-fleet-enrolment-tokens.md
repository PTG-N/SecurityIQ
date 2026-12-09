# Proposal (release lane): fleet enrolment tokens for MDM rollouts

**For:** control-plane lane (`services/security-api/src/modules/agent-control/`,
new migration). **Status:** applied by the control-plane lane (round 3) as
**decision 9**, with these differences: the limit is `max_devices` (distinct
devices; a device re-enrolling with the same token takes no new slot), the
expiry is mandatory (default 30 days, max 90, longer refused), tokens may name
a `device_group`, there is no `allowed_platforms`, and every use is a row in
`agent_enrolment_token_use` (device id, group, command key hash) as well as an
audit entry. Admin API: `POST/GET /api/v1/agent-control/admin/enrolment-tokens`,
`GET …/:id/uses`, `POST …/:id/revoke`. Migration `1735880000000-AgentFleetEnrolmentTokens`.

## Problem

`agent_enrolment_token` rows are single use: `AgentEnrolmentService.enrol`
burns the token in the enrolment transaction (`UPDATE agent_enrolment_token
… used_at`). That is right for a hand install, but the MDMs the rollout
depends on deliver **one value to every device in scope**:

| Channel | Per-device values? |
|---|---|
| GPO startup script | Yes, by staging `tokens\<COMPUTERNAME>.token` per computer (supported by `scripts/deploy/gpo/`) |
| Intune Win32 app | No: one content package for the whole assignment |
| Intune macOS platform script | No: one script body |
| Jamf Policy Script Parameters | No: one value per Policy |
| Linux config management | Usually yes (templated per host) |

So with today's server an Intune or Jamf rollout enrols exactly one device
per package or Policy. The v1 workaround (one shared `AGENT_ENROLMENT_SECRET`
per tenant) is the leak the v2 design removed, so it must not come back.

## Proposal

Add an opt-in *fleet* token kind, additive only (CLAUDE.md rule 8):

- New nullable columns on `agent_enrolment_token`: `max_uses integer`
  (NULL = 1, today's behaviour), `use_count integer NOT NULL DEFAULT 0`,
  `allowed_platforms text[]` (NULL = any), `label` already exists.
- `POST /api/v1/agent-control/admin/enrolment-tokens` accepts `max_uses`
  (1–5,000) and `allowed_platforms`; `ttl_hours` stays capped by
  `enrolmentTokenMaxTtlHours`. Creating a token with `max_uses > 1` needs the
  same admin capability plus an audit entry naming the MDM scope in `label`.
- Burn becomes one statement that cannot over-issue:
  `UPDATE agent_enrolment_token SET use_count = use_count + 1,
   used_at = CASE WHEN use_count + 1 >= COALESCE(max_uses, 1) THEN now() ELSE used_at END,
   used_by_device_id = $4, updated_at = now()
   WHERE tenant_id = $1 AND token_hash = $2 AND used_at IS NULL AND revoked_at IS NULL
     AND expires_at > now() AND (allowed_platforms IS NULL OR $3 = ANY(allowed_platforms))
   RETURNING id` (`$4` the device id; for a fleet token `used_by_device_id` is the last device, the full list is in the audit log).
- Every device enrolled by a fleet token is recorded with the token id
  (already in the audit details as `tokenId`), so revoking the token after a
  leak lists exactly which devices to review. A revoked fleet token stops
  new enrolments; it does not unenrol devices.
- Console: show remaining uses and a "revoke" button next to each fleet token.

Short TTLs (hours, one rollout wave) and `max_uses` close to the wave size
keep the blast radius of a leaked package small; the device key, not the
token, remains the device's identity after enrolment.

## Packaging impact

None: the installers already take the token from a file or the environment
and pass it to the agent unchanged. Only the deployment docs change (create
one fleet token per wave instead of one per device).

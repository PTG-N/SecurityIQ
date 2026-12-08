# Proposal (control-plane lane): v1 posture reports for agent-control devices

**Status:** applied by the core lane on 8 Dec 2026 (integration); type-check and e2e spec still to run in CI. 
(transition)"). Not applied by this lane: `src/modules/ingest/` is outside the
control-plane lane's files.
**Touches:** `services/security-api/src/modules/ingest/ingest.service.ts` only.

## Problem

The agent's `posture` module still posts full reports to the v1 endpoint
`POST /api/v1/agent/report`. `IngestService.ingestOne()` and
`deviceStatus()` resolve the tenant with `defaultTenant()` (slug `default`).
A device enrolled through `agent-control` lives in the tenant its enrolment
token named, recorded in `agent_device_route` (migration
`1735870000000-AgentControl`) and in that tenant's `device_agent` row. When
that is not the default tenant, its posture lands in the wrong tenant (or,
under RLS, `device_agent.last_heartbeat_at` is never updated). When it IS the
default tenant, today's code already works unchanged — same device id, same
`device_agent` row.

## Change (additive)

Add one private method and call it in the two places that now call
`this.defaultTenant(manager)` for a reporting device (`ingestOne`,
`deviceStatus`). `enrol` (v1) stays on the default tenant.

```ts
/**
 * Tenant for a reporting device (transition, docs/agent/WIRE.md "Posture
 * reports"). Devices enrolled through agent-control are routed by
 * agent_device_route (no RLS by design); v1-enrolled devices have no route
 * and keep the default tenant exactly as before.
 */
private async tenantForDevice(manager: EntityManager, deviceId: string): Promise<Tenant> {
  if (typeof deviceId === 'string' && /^DEV-[0-9A-F]{16}$/.test(deviceId)) {
    const rows = await manager.query('SELECT tenant_id FROM agent_device_route WHERE device_id = $1', [deviceId]);
    const routed = rows?.[0]?.tenant_id;
    if (routed) {
      const tenant = await manager.findOne(Tenant, { where: { id: routed } });
      if (tenant) return tenant;
    }
  }
  return this.defaultTenant(manager);
}
```

```diff
-      const tenant = await this.defaultTenant(manager);   // ingestOne
+      const tenant = await this.tenantForDevice(manager, report.device_id);
-      const tenant = await this.defaultTenant(manager);   // deviceStatus
+      const tenant = await this.tenantForDevice(manager, deviceId);
```

`deviceStatus` already verifies the request signature against the
`device_agent` public key, which agent-control enrolment writes in the same
hex form as v1 — so status works for both kinds of device once the tenant is
right.

## Not changed (noted for the owner)

`POST /api/v1/agent/report` still does not verify the body signature the
agent sends (the existing "demo posture" decision in migration
`1735810000000`). With the raw-body proposal (`control-plane-raw-body.md`)
applied to `/api/v1/agent/` as well, the report path could verify it against
`device_agent.public_key` and set `posture_snapshot.ingest_verified`.

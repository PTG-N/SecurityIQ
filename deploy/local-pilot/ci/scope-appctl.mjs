// Lane appctl: Windows App Control (decision 17, SME EPP-01;
// docs/agent/APP-CONTROL.md) in the local pilot.
//
// 1. Every route of api/v1/agent-control/admin/app-control answers with its
//    documented shape (fails on 404, 5xx or a wrong shape), and RBAC holds.
// 2. With the real Linux agent and the App Control fixture backend
//    (appctl-e2e.mjs): typed policy, audit rollout, device status, audit
//    events, suggested rules accepted, enforce rollout with a second
//    person, block events, removal.
//
// Called from e2e.mjs with one call, while the agent still runs with the
// fixture environment (before scope-agentctl moves it under systemd).
import { appControlE2E } from './appctl-e2e.mjs';

const ROUTES = [
  ['policies', (d) => Array.isArray(d.items)],
  ['rollouts', (d) => Array.isArray(d.items)],
  ['devices', (d) => Array.isArray(d.items) && d.items.every((x) => typeof x.device_id === 'string' && typeof x.state === 'string'
    && typeof x.audits_24h === 'number' && typeof x.blocks_24h === 'number')],
  ['events', (d) => Array.isArray(d.items)],
  ['events?mode=audit', (d) => Array.isArray(d.items)],
  ['suggestions', (d) => Array.isArray(d.items) && typeof d.days === 'number' && typeof d.audit_events === 'number'],
];

export async function scopeAppctl(ctx) {
  const { call, prove, fail, admin, approver, ADMIN } = ctx;
  const AC = `${ADMIN}/app-control`;
  for (const [path, shape] of ROUTES) {
    const { data } = await call('GET', `${AC}/${path}`, { token: admin, ok: [200] });
    if (!shape(data)) fail(`GET app-control/${path}: unexpected shape ${JSON.stringify(data).slice(0, 300)}`);
  }
  // Typed rules only; XML from the API is refused.
  await call('PUT', `${AC}/policies/ci-xml`, { token: admin, json: { document: { mode: 'audit', base_xml: '<SiPolicy/>' } }, ok: [400] });
  await call('PUT', `${AC}/policies/ci-path`, { token: admin, json: { document: { allow: { paths: [{ id: 'u', path: '%OSDRIVE%\\Users\\Public\\*' }] } } }, ok: [400] });
  // RBAC: the approver (CISO) reads but cannot edit policies or request rollouts.
  await call('PUT', `${AC}/policies/ci-rbac`, { token: approver, json: { document: { mode: 'audit' } }, ok: [403] });
  await call('POST', `${AC}/rollouts`, { token: approver, json: { action: 'remove' }, ok: [403] });
  await call('GET', `${AC}/policies/does-not-exist/compiled`, { token: admin, ok: [404] });
  prove(`app control: ${ROUTES.length} GET routes answer with their shape; XML and user-writable paths refused; approver cannot edit (403)`);
  await appControlE2E(ctx);
}

// Lane agentctl: agent control and guardrails in the local pilot
// (docs/agent/AGENT-CONTROL-GUARDRAILS.md, docs/agent/scope/agentctl.md).
//
// 1. Every GET route of api/v1/agent-guard answers 200 with its documented
//    shape (fails on 404, 5xx or a wrong shape).
// 2. With the real Linux agent (agentctl-e2e.mjs): safe mode, circuit
//    breaker on the device-control fixture, protected device, systemd units
//    with the watchdog (kill -> restart), tamper -> alert, a staged update
//    rolled back on injected bad health, uninstall token refused/allowed.
//
// Called from e2e.mjs with one call, before the revoke step.
import { agentctlE2E } from './agentctl-e2e.mjs';

const ROUTES = [
  ['settings', (d) => d.settings && d.hard_limits && typeof d.offline_codes?.available === 'boolean'],
  ['decisions', (d) => Array.isArray(d.items) && typeof d.total === 'number'],
  ['protected-assets', (d) => Array.isArray(d.items) && Array.isArray(d.protected_tags) && Array.isArray(d.protected_devices)],
  ['requests', (d) => Array.isArray(d.items) && typeof d.total === 'number'],
  ['kill-switches', (d) => Array.isArray(d.items) && d.items.length === 10 && d.items.every((k) => typeof k.engaged === 'boolean')],
  ['safe-mode', (d) => Array.isArray(d.items)],
  ['modules', (d) => Array.isArray(d.toggles) && Array.isArray(d.devices)],
  ['breakers', (d) => Array.isArray(d.items) && typeof d.tripped === 'number'],
  ['tamper', (d) => Array.isArray(d.items) && typeof d.days === 'number'],
  ['rollouts', (d) => Array.isArray(d.items) && Array.isArray(d.pins)],
  ['pins', (d) => Array.isArray(d.items)],
];

export async function scopeAgentctl(ctx) {
  const { call, prove, fail, admin, approver, dev, API } = ctx;
  const G = `${API}/api/v1/agent-guard`;
  for (const [path, shape] of ROUTES) {
    const { status, data } = await call('GET', `${G}/${path}`, { token: admin, ok: [200] });
    if (!shape(data)) fail(`GET agent-guard/${path}: unexpected shape ${JSON.stringify(data).slice(0, 300)}`);
    if (status !== 200) fail(`GET agent-guard/${path}: HTTP ${status}`);
  }
  const { data: dg } = await call('GET', `${G}/devices/${encodeURIComponent(dev)}/guard`, { token: admin });
  if (dg.device_id !== dev || !Array.isArray(dg.modules) || !dg.server) fail(`device guard view: ${JSON.stringify(dg).slice(0, 300)}`);
  // RBAC: the approver (CISO) reads but cannot change settings; approving needs response:approve.
  await call('PUT', `${G}/settings`, { token: approver, json: { silence_alert_minutes: 20 }, ok: [403] });
  await call('POST', `${G}/requests`, { token: approver, json: { kind: 'kill_switch', feature: 'firewall', engage: true, reason: 'x' }, ok: [403] });
  prove(`agent-guard routes: ${ROUTES.length + 1} GET routes answer 200 with their documented shape; writes need endpoint:agent_manage (403 for the approver role)`);
  await agentctlE2E({ ...ctx, G });
}

// Windows App Control end to end (decision 17, SME EPP-01;
// docs/agent/APP-CONTROL.md section 9), called from scope-appctl.mjs against
// the real Linux agent built with -tags appctlfixture: the agent's
// appcontrol module runs with its file-backed fixture backend
// (SECURITYIQ_APPCTL_FIXTURE = SIQ_APPCTL_DIR) instead of Windows. The
// policy XML the server compiles is parsed strictly and re-written by the
// real module; CodeIntegrity events are rendered <Event> documents this
// script writes where the fixture reads them.
//
// Proves, through the admin APIs the console uses: a typed audit policy
// rolled out to the device (one person), applied in audit mode, device
// status from the heartbeat and app_control_status; an audit event shown as
// "would have been blocked"; a publisher rule suggested from it and
// accepted into a new policy version; an enforce rollout that waits for a
// second person, then applies; a block event; removal back to no policy.
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

const TESTDATA = 'agent/securityiq-agent/internal/modules/appcontrol/testdata';
const BASE_ID = '{B7E4C2A1-5D3F-4E8B-9A61-3C5D2E7F0A11}';
const SUPP_ID = '{B7E4C2A1-5D3F-4E8B-9A61-3C5D2E7F0A12}';

export async function appControlE2E(h) {
  const { call, until, prove, log, fail, admin, approver, dev, ADMIN, waitCommand, OUT } = h;
  const AC = `${ADMIN}/app-control`;
  const dir = process.env.SIQ_APPCTL_DIR;
  if (!dir) fail('SIQ_APPCTL_DIR is not set: the agent must run with the App Control fixture');
  const evDir = join(dir, 'codeintegrity');
  mkdirSync(evDir, { recursive: true });
  const active = () => {
    const p = join(dir, 'active.json');
    return existsSync(p) ? JSON.parse(readFileSync(p, 'utf8')).active ?? {} : {};
  };
  let record = 100;
  const writeEvent = (name, from) => {
    record += 1;
    const xml = readFileSync(join(TESTDATA, name), 'utf8').replace(`<EventRecordID>${from}</EventRecordID>`, `<EventRecordID>${record}</EventRecordID>`);
    writeFileSync(join(evDir, `${record}.xml`), xml);
  };
  const deviceRow = async () => {
    const { data } = await call('GET', `${AC}/devices?device=${encodeURIComponent(dev)}`, { token: admin });
    return (data.items ?? []).find((x) => x.device_id === dev) ?? null;
  };
  const rollout = async (body, token = admin) => (await call('POST', `${AC}/rollouts`, { token, json: { device_group: 'local-pilot', reason: 'local pilot CI', ...body } })).data;
  const issuedTo = (r) => (r.dispatch_summary?.issued ?? []).find((x) => x.device_id === dev)?.command_id
    ?? fail(`rollout did not issue a command to ${dev}: ${JSON.stringify(r.dispatch_summary)}`);

  // Coverage map: EPP-01 is an honest partial row.
  const { data: cov } = await call('GET', `${h.API}/api/v1/coverage`, { token: admin });
  const row = (cov.mappings ?? []).find((m) => /App Control/.test(m.module ?? ''));
  if (row?.status !== 'partial' || !/appcontrol/.test((row.agentModules ?? []).join(','))) fail(`coverage map App Control row: ${JSON.stringify(row)}`);

  // 1. A typed audit policy, one device: dispatched at once.
  const doc = { mode: 'audit', allow: { hashes: [{ id: 'finance-tool', sha256: '12'.repeat(32), file_name: 'tool.exe' }],
    paths: [{ id: 'pf-acme', path: '%OSDRIVE%\\Program Files\\Acme\\*' }] },
  deny: { hashes: [{ id: 'old-putty', sha256: '34'.repeat(32), file_name: 'putty.exe' }] } };
  const { data: saved } = await call('PUT', `${AC}/policies/pilot-laptops`, { token: admin, json: { name: 'Pilot laptops', document: doc } });
  log(`app control policy saved: version ${saved.version}, VersionEx ${saved.policy_version}, sha256 ${saved.section_sha256.slice(0, 12)}`);
  const { data: compiled } = await call('GET', `${AC}/policies/pilot-laptops/compiled`, { token: admin });
  if (!compiled.base_xml.includes(`<PolicyID>${BASE_ID}</PolicyID>`) || !compiled.base_xml.includes('Enabled:Audit Mode')
    || !compiled.supplemental_xml.includes(`<PolicyID>${SUPP_ID}</PolicyID>`)) fail('compiled XML lacks the SecurityIQ IDs or audit mode');
  const r1 = await rollout({ action: 'apply', policy_key: 'pilot-laptops' });
  if (r1.status !== 'dispatched' || r1.needs_approval) fail(`audit rollout to one device not dispatched at once: ${JSON.stringify(r1)}`);
  const c1 = await waitCommand(admin, dev, issuedTo(r1), 240);
  const a1 = active();
  if (!a1[BASE_ID]?.audit || a1[SUPP_ID]?.type !== 'Supplemental Policy') fail(`fixture after the audit apply: ${JSON.stringify(Object.keys(a1))}`);
  const d1 = await until('device status in sync, audit', 120, async () => {
    const d = await deviceRow();
    return d && d.state === 'in_sync' && d.mode === 'audit' && d.health?.state === 'healthy' ? d : null;
  });
  prove(`app control: typed audit policy compiled, rolled out to one device without approval, applied by the agent (${c1.result?.detail ?? 'succeeded'}); `
    + `device status in_sync, mode audit, module ${d1.health.state} (${d1.health.detail})`);

  // 2. An audit event (3076 + its 3089 signer) → "would have been blocked".
  writeEvent('ci-3076.xml', 1001);
  writeEvent('ci-3089.xml', 1003);
  const audit = await until('the audit event', 90, async () => {
    const { data } = await call('GET', `${AC}/events?mode=audit&device=${encodeURIComponent(dev)}`, { token: admin });
    return (data.items ?? []).find((e) => e.outcome === 'would_have_been_blocked' && /contoso-tool\.exe$/.test(e.file_path ?? '')) ?? null;
  });
  if (audit.raw_event?.signers?.[0]?.publisher_cn !== 'Contoso Tools Ltd') fail(`audit event without its signer: ${JSON.stringify(audit.raw_event)}`);
  prove(`app control: CodeIntegrity 3076 reported as "would have been blocked" for ${audit.file_path} with its signer (3089)`);

  // 3. Suggested publisher rule, accepted into a new policy version.
  const { data: sug } = await call('GET', `${AC}/suggestions?policy_key=pilot-laptops`, { token: admin });
  const pub = (sug.items ?? []).find((s) => s.kind === 'publisher' && s.rule.publisher_cn === 'Contoso Tools Ltd');
  if (!pub) fail(`no publisher suggestion: ${JSON.stringify(sug).slice(0, 400)}`);
  await call('POST', `${AC}/policies/pilot-laptops/suggestions/accept`, { token: approver, json: { keys: [pub.key] }, ok: [403] });
  const { data: v2 } = await call('POST', `${AC}/policies/pilot-laptops/suggestions/accept`, { token: admin, json: { keys: [pub.key] } });
  if (v2.version !== saved.version + 1 || v2.rule_counts.allow_publishers !== 1) fail(`accepting the suggestion: ${JSON.stringify(v2)}`);
  prove(`app control: suggestion "${pub.rule.publisher_cn} / ${pub.rule.file_name}" (issuer TBS from 3089) accepted by config:write into version ${v2.version}`);

  // 4. Enforce: waits for a second person even for one device.
  const enfDoc = { ...doc, mode: 'enforce' };
  const { data: cur } = await call('GET', `${AC}/policies/pilot-laptops`, { token: admin });
  enfDoc.allow = cur.document.allow;
  await call('PUT', `${AC}/policies/pilot-laptops`, { token: admin, json: { name: 'Pilot laptops', document: enfDoc } });
  const r2 = await rollout({ action: 'apply', policy_key: 'pilot-laptops' });
  if (r2.status !== 'pending_approval' || !r2.needs_approval || r2.mode !== 'enforce') fail(`enforce rollout did not wait for approval: ${JSON.stringify(r2)}`);
  await call('POST', `${AC}/rollouts/${r2.id}/approve`, { token: admin, json: {}, ok: [403] });
  const { data: r2a } = await call('POST', `${AC}/rollouts/${r2.id}/approve`, { token: approver, json: { note: 'CI change' } });
  await waitCommand(admin, dev, issuedTo(r2a), 240);
  if (active()[BASE_ID]?.audit !== false) fail('fixture base policy is still in audit after the enforce apply');
  await until('device status in sync, enforce', 120, async () => {
    const d = await deviceRow();
    return d && d.state === 'in_sync' && d.mode === 'enforce' ? d : null;
  });
  writeEvent('ci-3077.xml', 1002);
  const block = await until('the block event', 90, async () => {
    const { data } = await call('GET', `${AC}/events?mode=enforce&device=${encodeURIComponent(dev)}`, { token: admin });
    return (data.items ?? []).find((e) => e.outcome === 'blocked') ?? null;
  });
  const d2 = await until('blocks counted', 60, async () => { const d = await deviceRow(); return d && d.blocks_24h >= 1 ? d : null; });
  prove(`app control: enforce rollout refused self-approval (403), approved by a second person, applied; 3077 reported as blocked (${block.file_path}); `
    + `device shows ${d2.audits_24h} audit(s) and ${d2.blocks_24h} block(s) in 24 h`);

  // 5. Remove: back to no SecurityIQ policy.
  const r3 = await rollout({ action: 'remove' });
  if (r3.status !== 'dispatched') fail(`remove rollout for one device: ${JSON.stringify(r3)}`);
  const c3 = await waitCommand(admin, dev, issuedTo(r3), 240);
  if (Object.keys(active()).length !== 0) fail(`policies left after removal: ${JSON.stringify(Object.keys(active()))}`);
  if (!/switched to audit first/.test(c3.result?.detail ?? '')) fail(`removal did not relax enforcement first: ${JSON.stringify(c3.result)}`);
  const d3 = await until('device status after removal', 120, async () => {
    const d = await deviceRow();
    return d && d.last_state === 'removed' && d.state === 'in_sync' ? d : null;
  });
  const { data: rollouts } = await call('GET', `${AC}/rollouts`, { token: admin });
  writeFileSync(join(OUT, 'app-control.json'), JSON.stringify({ device: d3, rollouts: rollouts.items?.slice(0, 5), audit, block }, null, 2));
  prove(`app control: remove rollout switched to audit first, then removed both SecurityIQ policies (${c3.result?.detail}); device last state removed`);
}

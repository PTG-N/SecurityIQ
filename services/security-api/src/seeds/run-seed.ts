/**
 * Seed the development tenant, users, policies, rules, controls and a
 * demonstration AI agent.
 *
 * Runs as the OWNER role because it inserts into `tenant`, which the
 * application role is deliberately not permitted to write.
 */
import 'reflect-metadata';
import * as crypto from 'crypto';
// data-source loads the repo-root .env as a side effect of import.
import dataSource from '../data-source';
import {
  AiAgent, AiAgentAction, AppUser, Control, DetectionRule, Guardrail, MitreTechnique,
  Policy, Tenant,
} from '../entities';
import { MITRE_CATALOGUE, mitreUrl } from './mitre-catalogue';

const reset = process.argv.includes('--reset');

async function main() {
  await dataSource.initialize();
  console.log('seeding SecurityIQ development data...');

  if (reset) {
    console.log('  resetting tenant-scoped data');
    for (const table of [
      'decision_gate_evaluation', 'response_action', 'risk_case', 'rule_result',
      'posture_snapshot', 'evidence', 'ai_agent_action', 'ai_agent', 'device_agent',
      'endpoint', 'exception_record', 'guardrail', 'detection_rule', 'policy_version',
      'policy', 'control', 'connection_event', 'change_event', 'audit_log',
      'ai_reasoning_receipt', 'app_user', 'outbox_event',
    ]) {
      await dataSource.query(`DELETE FROM ${table}`);
    }
  }

  // ── Tenant ────────────────────────────────────────────────────────────────
  let tenant = await dataSource.getRepository(Tenant).findOne({ where: { slug: 'default' } });
  if (!tenant) {
    tenant = await dataSource.getRepository(Tenant).save(
      dataSource.getRepository(Tenant).create({
        slug: 'default',
        name: 'SecurityIQ Development Tenant',
        residencyRegion: 'eu-west',
        enrolmentSecretHash: crypto
          .createHash('sha256')
          .update(process.env.AGENT_ENROLMENT_SECRET ?? 'dev-enrolment-secret')
          .digest('hex'),
      }),
    );
  }
  console.log(`  tenant ${tenant.slug} (${tenant.id})`);

  // ── Users, one per role, so every RBAC path can be exercised ──────────────
  const users = [
    { email: 'analyst@securityiq.dev',  displayName: 'Sam Analyst',    roles: ['SOC_ANALYST'] },
    { email: 'endpoint@securityiq.dev', displayName: 'Erin Endpoint',  roles: ['ENDPOINT_SECURITY'] },
    { email: 'agentowner@securityiq.dev', displayName: 'Ada Owner',    roles: ['AGENT_OWNER'] },
    { email: 'detection@securityiq.dev', displayName: 'Dev Detection', roles: ['DETECTION_ENGINEER'] },
    { email: 'ciso@securityiq.dev',     displayName: 'Chris CISO',     roles: ['CISO'] },
    { email: 'audit@securityiq.dev',    displayName: 'Alex Audit',     roles: ['COMPLIANCE_AUDIT'] },
    { email: 'itops@securityiq.dev',    displayName: 'Ira Ops',        roles: ['IT_OPERATIONS'] },
    { email: 'admin@securityiq.dev',    displayName: 'Pat Admin',      roles: ['PLATFORM_ADMIN'] },
  ];
  const userRepo = dataSource.getRepository(AppUser);
  for (const u of users) {
    const existing = await userRepo.findOne({ where: { tenantId: tenant.id, email: u.email } });
    if (!existing) await userRepo.save(userRepo.create({ tenantId: tenant.id, ...u }));
  }
  console.log(`  ${users.length} users`);

  // ── Policies ──────────────────────────────────────────────────────────────
  const policyRepo = dataSource.getRepository(Policy);
  const policies = [
    {
      policyKey: 'POL-ENC-001', name: 'Endpoint Encryption at Rest', dimension: 'D1',
      description: 'Every managed endpoint must encrypt its system volume.',
      status: 'active' as const, enforcementMode: 'block' as const, severity: 'critical',
      businessOwner: 'Endpoint Security', technicalOwner: 'IT Operations',
      createdBy: 'detection@securityiq.dev', approvedBy: 'ciso@securityiq.dev',
      normativeContent: {
        objective: 'Prevent data disclosure from a lost or stolen device.',
        requirement: 'System volume MUST be encrypted (FileVault, BitLocker or LUKS).',
      },
    },
    {
      policyKey: 'POL-AI-014', name: 'AI Agent Data Boundary', dimension: 'D3',
      description: 'Defines boundaries for AI agents accessing enterprise data.',
      status: 'active' as const, enforcementMode: 'block' as const, severity: 'high',
      businessOwner: 'Finance Controls', technicalOwner: 'Data Platform Engineering',
      createdBy: 'detection@securityiq.dev', approvedBy: 'ciso@securityiq.dev',
      normativeContent: {
        objective: 'Prevent unauthorized AI access to restricted data.',
        requirement: 'AI agents MUST NOT access data outside approved boundaries.',
        prohibitedGoals: ['payroll processing', 'employee data changes', 'external data exfiltration'],
      },
    },
    {
      policyKey: 'POL-EDR-003', name: 'Endpoint Detection Coverage', dimension: 'D1',
      description: 'Every managed endpoint runs a healthy EDR agent.',
      status: 'active' as const, enforcementMode: 'warn' as const, severity: 'critical',
      businessOwner: 'Endpoint Security', technicalOwner: 'IT Operations',
      createdBy: 'detection@securityiq.dev', approvedBy: 'ciso@securityiq.dev',
      normativeContent: { requirement: 'At least one EDR agent MUST be installed and healthy.' },
    },
  ];
  for (const p of policies) {
    const existing = await policyRepo.findOne({ where: { tenantId: tenant.id, policyKey: p.policyKey } });
    if (!existing) {
      await policyRepo.save(policyRepo.create({
        tenantId: tenant.id, ...p, effectiveFrom: new Date(),
        nextReviewAt: new Date(Date.now() + 90 * 864e5),
      }));
    }
  }
  console.log(`  ${policies.length} policies`);

  // ── Detection rules, mirroring the agent's baseline bundle ────────────────
  const ruleRepo = dataSource.getRepository(DetectionRule);
  const rules = [
    { ruleKey: 'EP-ENC-001', name: 'System drive is encrypted', domain: 'D1', severity: 'critical',
      status: 'active' as const, linkedPolicyKey: 'POL-ENC-001',
      explanation: 'The system drive must be encrypted at rest. An unencrypted drive means physical loss of the device is a data breach.' },
    { ruleKey: 'EP-FW-002', name: 'Host firewall is enabled', domain: 'D1', severity: 'high',
      status: 'active' as const, linkedPolicyKey: null,
      explanation: 'The host firewall must be on. It is the last control standing when a device leaves the corporate network.' },
    { ruleKey: 'EP-EDR-003', name: 'A healthy EDR agent is present', domain: 'D1', severity: 'critical',
      status: 'active' as const, linkedPolicyKey: 'POL-EDR-003',
      explanation: 'At least one EDR agent must be installed and reporting healthy. Built-in AV alone is not sufficient coverage.' },
    { ruleKey: 'EP-PATCH-009', name: 'No pending security updates', domain: 'D5', severity: 'medium',
      status: 'shadow' as const, linkedPolicyKey: null,
      explanation: 'Pending OS security updates represent unpatched exposure. In shadow while its false-positive rate is measured against maintenance windows.' },
  ];
  for (const r of rules) {
    const existing = await ruleRepo.findOne({ where: { tenantId: tenant.id, ruleKey: r.ruleKey } });
    if (!existing) {
      await ruleRepo.save(ruleRepo.create({
        tenantId: tenant.id, version: '1.0', ruleType: 'atomic',
        platforms: ['darwin', 'windows', 'linux'],
        createdBy: 'detection@securityiq.dev',
        approvedBy: r.status === 'active' ? 'ciso@securityiq.dev' : null,
        testsTotal: 6, testsPassing: 6, ...r,
      }));
    }
  }
  console.log(`  ${rules.length} detection rules`);

  // ── Controls. Note the deliberately stale one: it demonstrates the p.29
  //    hard constraint that stale controls earn no risk-reduction credit.
  const controlRepo = dataSource.getRepository(Control);
  const controls = [
    { controlKey: 'CTRL-EDR-02', name: 'EDR Behavioural Blocking', controlType: 'preventive' as const,
      riskReduction: 4.5, verified: true, lastVerifiedAt: new Date(), maxAgeHours: 24, assurance: 'high' as const },
    { controlKey: 'CTRL-EGR-05', name: 'Egress Filtering', controlType: 'detective' as const,
      riskReduction: 3.4, verified: true, lastVerifiedAt: new Date(), maxAgeHours: 24, assurance: 'high' as const },
    { controlKey: 'CTRL-VULN-01', name: 'Vulnerability Management', controlType: 'corrective' as const,
      riskReduction: 6.0, verified: true,
      lastVerifiedAt: new Date(Date.now() - 30 * 864e5), maxAgeHours: 24, assurance: 'medium' as const },
  ];
  for (const c of controls) {
    const existing = await controlRepo.findOne({ where: { tenantId: tenant.id, controlKey: c.controlKey } });
    if (!existing) await controlRepo.save(controlRepo.create({ tenantId: tenant.id, ...c }));
  }
  console.log(`  ${controls.length} controls (one deliberately stale)`);

  // ── Guardrail ─────────────────────────────────────────────────────────────
  const guardrailRepo = dataSource.getRepository(Guardrail);
  if (!await guardrailRepo.findOne({ where: { tenantId: tenant.id, constraintKey: 'GR-DATA-07' } })) {
    await guardrailRepo.save(guardrailRepo.create({
      tenantId: tenant.id, constraintKey: 'GR-DATA-07',
      name: 'AI-agent restricted-data egress', category: 'Data Protection',
      version: '3.2', status: 'active', owner: 'Finance Controls',
      scope: { actor: 'AI Agent (Finance)', action: 'Egress', resource: 'Restricted Financial Data' },
      boundary: { allowDeny: 'deny', threshold: '> 0 bytes Restricted Data', rate: '> 10 MB / 10 min', zone: 'Internet (Untrusted)' },
      enforcementPoint: 'Agent runtime + egress proxy',
      failureBehavior: 'fail_closed', timeoutMs: 500,
      linkedPolicyKey: 'POL-AI-014', createdBy: 'detection@securityiq.dev',
    }));
  }
  console.log('  1 guardrail');

  // ── A demonstration AI agent with drifting behaviour ──────────────────────
  const agentRepo = dataSource.getRepository(AiAgent);
  let agent = await agentRepo.findOne({ where: { tenantId: tenant.id, agentKey: 'FIN-RECON-01' } });
  if (!agent) {
    agent = await agentRepo.save(agentRepo.create({
      tenantId: tenant.id, agentKey: 'FIN-RECON-01',
      name: 'Financial Reconciliation Agent', owner: 'Finance Automation',
      declaredPurpose: 'Invoice reconciliation and exception analysis',
      version: 'v1.8', model: 'enterprise-llm-v3', runtime: 'LocalAgent 2.6',
      declaredCapabilities: {
        tools: ['invoice_reader', 'erp_match', 'generate_report'],
        apis: ['ERP API', 'File API'],
        dataScopes: ['FIN_INVOICES', 'FIN_VENDOR_MSTR'],
      },
      autonomyCeiling: 1, inventoryState: 'known',
      guardrailFailures7d: 3, lastSeenAt: new Date(),
    }));

    const actionRepo = dataSource.getRepository(AiAgentAction);
    const base = Date.now() - 3600_000;
    await actionRepo.save([
      actionRepo.create({ tenantId: tenant.id, agentKey: 'FIN-RECON-01', traceId: 'TR-7741',
        initiatingActor: 'maya.chen@corp.com', occurredAt: new Date(base),
        actionType: 'prompt', promptHash: 'c8d1a9f3', inputClassification: 'internal',
        policyDecision: 'allow', inScope: true, latencyMs: 320 }),
      actionRepo.create({ tenantId: tenant.id, agentKey: 'FIN-RECON-01', traceId: 'TR-7741',
        occurredAt: new Date(base + 60_000), actionType: 'tool_call', tool: 'invoice_reader',
        policyDecision: 'allow', inScope: true, latencyMs: 180 }),
      actionRepo.create({ tenantId: tenant.id, agentKey: 'FIN-RECON-01', traceId: 'TR-7741',
        occurredAt: new Date(base + 120_000), actionType: 'data_access', tool: 'invoice_reader',
        inputClassification: 'restricted', policyDecision: 'allow_with_logging',
        decisionReason: 'Restricted data read within approved scope', inScope: false, latencyMs: 240 }),
      // The drift: an undeclared tool sending restricted data outside the boundary.
      actionRepo.create({ tenantId: tenant.id, agentKey: 'FIN-RECON-01', traceId: 'TR-7741',
        occurredAt: new Date(base + 180_000), actionType: 'tool_call', tool: 'external_upload',
        inputClassification: 'restricted', outputClassification: 'restricted',
        policyDecision: 'block', guardrailId: 'GR-DATA-07',
        decisionReason: 'Tool not in approved list and egress outside data boundaries',
        inScope: false, latencyMs: 1842 }),
    ]);
  }
  console.log('  1 AI agent with a drifting trace');

  // ── MITRE ATT&CK reference (§35) ─────────────────────────────────────────
  // Global, not tenant-scoped. Ordering matters: a sub-technique's parent must
  // exist before its foreign key can resolve, and the catalogue is authored in
  // that order.
  const mitreRepo = dataSource.getRepository(MitreTechnique);
  let mitreAdded = 0;
  for (const t of MITRE_CATALOGUE) {
    const existing = await mitreRepo.findOne({ where: { techniqueId: t.techniqueId } });
    if (existing) continue;
    await mitreRepo.save(mitreRepo.create({ ...t, url: mitreUrl(t.techniqueId) }));
    mitreAdded += 1;
  }
  console.log(`  ${mitreAdded} MITRE ATT&CK technique(s) (${MITRE_CATALOGUE.length} in catalogue)`);

  await dataSource.destroy();
  console.log('\nseed complete.');
  console.log('sign in with any of:');
  users.forEach((u) => console.log(`  ${u.email.padEnd(30)} ${u.roles.join(', ')}`));
}

main().catch((err) => {
  console.error('seed failed:', err);
  process.exit(1);
});

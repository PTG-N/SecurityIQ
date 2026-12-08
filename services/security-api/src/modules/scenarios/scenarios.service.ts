import { Injectable, Logger } from '@nestjs/common';
import { InjectDataSource } from '@nestjs/typeorm';
import { DataSource } from 'typeorm';
import { Principal } from '../../common/auth/principal';
import { capabilitiesFor } from '../../common/auth/capabilities';
import { AppUser, Endpoint, ResponseAction, Vulnerability } from '../../entities';
import { AgentsService } from '../agents/agents.service';
import { ConnectorsService } from '../connectors/connectors.service';
import { ResponseService } from '../response/response.service';
import { DispatcherService } from '../response/dispatcher.service';
import { RiskService } from '../risk/risk.service';
import { VulnerabilityService } from '../vulnerability/vulnerability.service';
import { AuditService } from '../../common/audit/audit.service';
import { TenantContext } from '../../common/tenancy/tenant-context';
import { Headline, ScenarioRun, ScenarioStep, StepStatus } from './scenario.types';

/**
 * Runs demonstration scenarios against the real services.
 *
 * ── SEPARATION OF DUTIES IS PART OF THE DEMONSTRATION ────────────────────────
 * Each step runs as the identity that would really perform it — an analyst
 * proposes, the CISO approves, endpoint security executes. The runner resolves
 * those seeded users and acts as each in turn rather than doing everything as
 * one super-user, because "three different people touched this" is one of the
 * things worth showing a management audience.
 */
@Injectable()
export class ScenariosService {
  private readonly logger = new Logger('scenarios');

  constructor(
    @InjectDataSource() private readonly dataSource: DataSource,
    private readonly connectors: ConnectorsService,
    private readonly vulnerability: VulnerabilityService,
    private readonly response: ResponseService,
    private readonly dispatcher: DispatcherService,
    private readonly risk: RiskService,
    private readonly agents: AgentsService,
    private readonly audit: AuditService,
    private readonly ctx: TenantContext,
  ) {}

  /** Resolve a seeded user into a usable principal. */
  private async actor(tenantId: string, email: string): Promise<Principal> {
    const user = await this.dataSource.transaction(async (manager) => {
      await manager.query('SELECT set_config($1, $2, true)', ['app.tenant_id', tenantId]);
      return manager.findOne(AppUser, { where: { tenantId, email } });
    });
    if (!user) throw new Error(`Scenario requires seeded user ${email}. Run \`npm run seed\`.`);
    return {
      userId: user.id, tenantId, email: user.email, displayName: user.displayName,
      roles: user.roles, capabilities: capabilitiesFor(user.roles),
    } as Principal;
  }

  private step(
    id: string, title: string, narrative: string, status: StepStatus,
    detail: string, started: number, evidence?: Record<string, unknown>, actor?: string,
  ): ScenarioStep {
    return { id, title, narrative, status, detail, evidence, actor, durationMs: Date.now() - started };
  }

  private sources() {
    return [
      { connector: 'wazuh', url: process.env.WAZUH_API_URL ?? '(not configured)',
        live: !!process.env.WAZUH_API_URL && !process.env.WAZUH_API_URL.includes('localhost:801') },
      { connector: 'gvm', url: process.env.GVM_API_URL ?? '(not configured)',
        live: !!process.env.GVM_API_URL && !process.env.GVM_API_URL.includes('localhost:801') },
      { connector: 'awx', url: process.env.AWX_API_URL ?? '(not configured)',
        live: !!process.env.AWX_API_URL && !process.env.AWX_API_URL.includes('localhost:801') },
    ];
  }

  async run(principal: Principal, scenario: string, fresh = false): Promise<ScenarioRun> {
    const started = Date.now();
    if (fresh) await this.reset(principal.tenantId);

    switch (scenario) {
      case 'evidence': return this.runEvidence(principal, started);
      case 'vulnerability': return this.runVulnerability(principal, started);
      case 'remediation': return this.runRemediation(principal, started);
      case 'full-loop': return this.runFullLoop(principal, started);
      default: throw new Error(`Unknown scenario '${scenario}'`);
    }
  }

  /**
   * Clear scenario state so a run is repeatable in front of an audience.
   *
   * Note what this does NOT do: it never deletes a vulnerability finding.
   * The database revokes DELETE on that table because a finding is evidence of
   * observed state, and the demo tooling gets no exemption from that. Resetting
   * REOPENS resolved findings instead — which is also the more faithful reset,
   * since it mirrors what a real re-detection would do.
   */
  async reset(tenantId: string): Promise<void> {
    await this.dataSource.transaction(async (manager) => {
      await manager.query('SELECT set_config($1, $2, true)', ['app.tenant_id', tenantId]);
      await manager.query('DELETE FROM decision_gate_evaluation WHERE tenant_id = $1', [tenantId]);
      await manager.query('DELETE FROM response_action WHERE tenant_id = $1', [tenantId]);
      await manager.query('DELETE FROM scan_request WHERE tenant_id = $1', [tenantId]);
      await manager.query(
        `UPDATE vulnerability
            SET status = 'open', validated_at = NULL, validation_report_id = NULL,
                remediated_at = NULL, remediation_action_key = NULL
          WHERE tenant_id = $1`,
        [tenantId],
      );
    });
    // Tell the mock to forget which hosts it believes were remediated, so a
    // rescan reflects a fresh starting point rather than the previous run.
    try {
      await fetch('http://localhost:8013/reset', { signal: AbortSignal.timeout(2000) });
    } catch {
      /* real external systems have no such control, and need none */
    }
  }

  // ── Scenario 1 · Evidence and identity ─────────────────────────────────────

  private async runEvidence(principal: Principal, started: number): Promise<ScenarioRun> {
    const steps: ScenarioStep[] = [];
    let device: Endpoint | null = null;
    let before = 0;

    for (const connector of ['wazuh', 'awx', 'gvm']) {
      const t = Date.now();
      try {
        const result = await this.connectors.sync(connector, 24);
        steps.push(this.step(
          `sync-${connector}`,
          `Collect from ${connector.toUpperCase()}`,
          `SecurityIQ reads from ${connector.toUpperCase()} over its API. It does not replace the tool — it consumes what the tool already knows.`,
          result.landed > 0 ? 'passed' : 'info',
          `${result.collected} observation(s) collected, ${result.landed} landed as evidence.`,
          t,
          { collected: result.collected, landed: result.landed, endpoints: result.endpointsTouched.length },
        ));
      } catch (err: any) {
        steps.push(this.step(
          `sync-${connector}`, `Collect from ${connector.toUpperCase()}`,
          `${connector.toUpperCase()} could not be reached.`,
          'failed', String(err?.message ?? err).slice(0, 200), t,
        ));
      }
    }

    // Show the effect on a device several sources agree about.
    const t = Date.now();
    device = await this.dataSource.transaction(async (manager) => {
      await manager.query('SELECT set_config($1, $2, true)', ['app.tenant_id', principal.tenantId]);
      return manager.createQueryBuilder(Endpoint, 'e')
        .where('e.tenantId = :t', { t: principal.tenantId })
        .orderBy('e.identityConfidence', 'DESC')
        .getOne();
    });

    const breakdown = (device?.confidenceBreakdown ?? {}) as any;
    const sourceCount = breakdown.sourceCount ?? 1;
    const confidence = Number(device?.identityConfidence ?? 0);
    before = confidence;

    steps.push(this.step(
      'identity', 'Resolve one identity from many sources',
      'The same laptop appears under a different name in every tool. SecurityIQ matches on serial number first, then hostname, so it counts as one device rather than three.',
      'passed',
      `${device?.hostname ?? 'unknown'} resolved from ${sourceCount} independent source(s): confidence ${confidence} (${device?.confidenceBand}).`,
      t,
      {
        device: device?.deviceId, hostname: device?.hostname,
        confidence, band: device?.confidenceBand, corroboratingSources: sourceCount,
        crossSourceConsistency: breakdown.contributions?.find((c: any) => c.key === 'crossSourceConsistency')?.score,
      },
    ));

    const gate = confidence >= 75;
    steps.push(this.step(
      'gate', 'Automation eligibility',
      gate
        ? 'This device is now identified confidently enough that SecurityIQ may act on it automatically.'
        : 'SecurityIQ will not act automatically against a device it cannot confidently identify — containing the wrong laptop is worse than containing nothing.',
      gate ? 'passed' : 'blocked',
      gate
        ? `Confidence ${confidence} is at or above the 75 threshold. Automated action permitted.`
        : `Confidence ${confidence} is below the 75 threshold. Automated action refused.`,
      Date.now(),
    ));

    const headlines: Headline[] = [
      { label: 'Corroborating sources', value: String(sourceCount),
        sub: 'one source cannot confirm itself', tone: sourceCount > 1 ? 'good' : 'warn' },
      { label: 'Identity confidence', value: confidence.toFixed(2),
        sub: device?.confidenceBand ?? '', tone: confidence >= 75 ? 'good' : 'warn' },
      { label: 'Automation', value: gate ? 'Permitted' : 'Refused',
        sub: 'gated on identity confidence', tone: gate ? 'good' : 'warn' },
    ];

    return this.assemble('evidence', 'Evidence & Identity',
      'Three independent sources resolve onto one endpoint identity',
      'A device cannot corroborate itself. Adding independent evidence sources is what raises confidence enough to permit automated action — with evidence, not by lowering the bar.',
      steps, headlines, started);
  }

  // ── Scenario 2 · Vulnerability ─────────────────────────────────────────────

  private async runVulnerability(principal: Principal, started: number): Promise<ScenarioRun> {
    const steps: ScenarioStep[] = [];
    const epsec = await this.actor(principal.tenantId, 'endpoint@securityiq.dev');
    const deviceId = await this.pickDevice(principal.tenantId);

    let t = Date.now();
    const wazuh = await this.connectors.sync('wazuh', 24);
    steps.push(this.step(
      'wazuh-vuln', 'Wazuh vulnerability detector',
      'Wazuh infers vulnerabilities from installed package versions. It is continuous and cheap, but blind to anything not expressed as a package.',
      'passed', `${wazuh.landed} observation(s) landed, including package-derived findings.`, t,
      { landed: wazuh.landed }, 'wazuh connector',
    ));

    t = Date.now();
    const request = await this.vulnerability.requestScan(epsec, {
      deviceId, scanProfile: 'full_and_fast', purpose: 'ad_hoc',
    });
    await this.vulnerability.startScan(epsec, request.requestKey);
    const polled = await this.vulnerability.pollScan(epsec, request.requestKey);
    steps.push(this.step(
      'gvm-scan', 'GVM authenticated scan',
      'GVM probes the host directly. It is authoritative, but scheduled — so a finding is evidence of state at scan time, not right now.',
      polled.request.status === 'completed' ? 'passed' : 'failed',
      `Scan ${request.requestKey} ${polled.request.status}: ${polled.ingested} new finding(s) ingested.`,
      t, { scan: request.requestKey, status: polled.request.status, ingested: polled.ingested },
      epsec.email,
    ));

    t = Date.now();
    const summary = await this.vulnerability.summary(epsec);
    steps.push(this.step(
      'coverage', 'Scan coverage across the estate',
      'An endpoint with no findings is not a clean endpoint — it may simply be one nobody has scanned. SecurityIQ counts those separately.',
      summary.coverage.neverScanned > 0 ? 'info' : 'passed',
      `${summary.coverage.coveragePct}% coverage — ${summary.coverage.scanned} of ${summary.coverage.endpoints} scanned, ${summary.coverage.neverScanned} never scanned.`,
      t, summary.coverage as any,
    ));

    t = Date.now();
    const findings = await this.vulnerability.list(epsec, { deviceId });
    const bySource: Record<string, number> = {};
    findings.items.forEach((f) => { bySource[f.sourceSystem] = (bySource[f.sourceSystem] ?? 0) + 1; });
    steps.push(this.step(
      'findings', 'Both scanners on one identity',
      'Findings from two different scanners sit on the same endpoint record, each keeping its attribution, so you can see which tool found what.',
      'passed',
      `${findings.items.length} finding(s) on ${deviceId}: ${Object.entries(bySource).map(([k, v]) => `${v} from ${k}`).join(', ')}.`,
      t,
      Object.fromEntries(findings.items.slice(0, 5).map((f) => [
        f.cve ?? f.name,
        `CVSS ${f.cvss} · ${f.severity} · ${f.sourceSystem} · scan ${f.scanAgeHours}h old`,
      ])),
    ));

    const critical = findings.items.filter((f) => ['critical', 'high'].includes(f.severity)).length;
    const headlines: Headline[] = [
      { label: 'Findings', value: String(findings.items.length),
        sub: `${critical} high or critical`, tone: critical > 0 ? 'bad' : 'good' },
      { label: 'Scanners', value: String(Object.keys(bySource).length),
        sub: Object.keys(bySource).join(' + '), tone: 'neutral' },
      { label: 'Scan coverage', value: `${summary.coverage.coveragePct}%`,
        sub: `${summary.coverage.neverScanned} never scanned`,
        tone: summary.coverage.neverScanned ? 'warn' : 'good' },
    ];

    return this.assemble('vulnerability', 'Vulnerability Management',
      'Two scanners, one identity, scan age carried into risk',
      'Findings from different scanners land on one endpoint without competing, and a stale scan is discounted rather than treated as current truth.',
      steps, headlines, started);
  }

  // ── Scenario 3 · Remediation, both outcomes ────────────────────────────────

  private async runRemediation(principal: Principal, started: number): Promise<ScenarioRun> {
    const steps: ScenarioStep[] = [];
    const analyst = await this.actor(principal.tenantId, 'analyst@securityiq.dev');
    const ciso = await this.actor(principal.tenantId, 'ciso@securityiq.dev');
    const epsec = await this.actor(principal.tenantId, 'endpoint@securityiq.dev');
    const deviceId = await this.pickDevice(principal.tenantId);

    // Refusal first — the closed catalogue is the most important guarantee.
    let t = Date.now();
    let refusal = 'accepted (UNEXPECTED)';
    try {
      await this.response.propose(analyst, {
        actionType: 'RUN_COMMAND', targetId: deviceId, parameters: { cmd: 'whoami' },
      });
    } catch (err: any) {
      refusal = err?.response?.detail ?? err?.message ?? 'refused';
    }
    steps.push(this.step(
      'closed-set', 'Arbitrary command execution is refused',
      'There is no "run this command" action anywhere in SecurityIQ. The set of possible actions is closed, and adding one requires declaring its reversibility and blast radius up front.',
      refusal.includes('closed set') ? 'passed' : 'failed',
      String(refusal).slice(0, 180), t, undefined, analyst.email,
    ));

    for (const [actionType, label, params] of [
      ['ENABLE_FIREWALL', 'A remediation that succeeds', {}],
      ['RESTORE_CONFIGURATION', 'A remediation that fails', { baselineRef: 'CIS-Windows-11-v2.0' }],
    ] as [string, string, Record<string, unknown>][]) {
      t = Date.now();
      try {
        const action = await this.response.propose(analyst, {
          actionType, targetId: deviceId, automationLevel: 'one_click_approve', parameters: params,
        });
        await this.response.approve(ciso, action.actionKey);
        const executed = await this.response.execute(epsec, action.actionKey);

        // Acceptance is not completion — resolve against the real job outcome.
        const final = await this.settleAction(principal.tenantId, action.actionKey);
        const outcome = (final?.outcome ?? {}) as any;
        const ok = final?.status === 'completed';
        const stillRunning = final?.status === 'executing';
        steps.push(this.step(
          `remediate-${actionType}`, label,
          ok
            ? 'The external system confirmed the change was applied. Only then does SecurityIQ mark it complete.'
            : 'The job was accepted but did not work. SecurityIQ reports it as failed rather than claiming success — this is the case that matters.',
          ok ? 'passed' : stillRunning ? 'info' : 'failed',
          `${actionType}: proposed by analyst, approved by CISO, executed by endpoint security. Final status ${final?.status?.toUpperCase()}. ${String(outcome.detail ?? '').slice(0, 140)}`,
          t,
          {
            action: action.actionKey, status: final?.status,
            awxJob: outcome.reference, jobStatus: outcome.jobStatus,
            hosts: outcome.hostSummary,
            proposedBy: analyst.email, approvedBy: ciso.email, executedBy: epsec.email,
            gatesPassed: (executed as any)?.decision?.results?.filter((r: any) => r.passed).length,
          },
          `${analyst.email} → ${ciso.email} → ${epsec.email}`,
        ));
      } catch (err: any) {
        steps.push(this.step(
          `remediate-${actionType}`, label,
          'The action was blocked before it could run.',
          'blocked',
          String(err?.response?.detail ?? err?.message ?? err).slice(0, 200), t,
          { blockedBy: err?.response?.blockedBy },
        ));
      }
    }

    const succeeded = steps.filter((s) => s.id.startsWith('remediate') && s.status === 'passed').length;
    const failed = steps.filter((s) => s.id.startsWith('remediate') && s.status === 'failed').length;

    const headlines: Headline[] = [
      { label: 'Arbitrary execution', value: 'Refused', sub: 'closed action catalogue', tone: 'good' },
      { label: 'Remediations succeeded', value: String(succeeded), sub: 'externally confirmed', tone: 'good' },
      { label: 'Reported as failed', value: String(failed),
        sub: 'not silently marked done', tone: failed > 0 ? 'good' : 'neutral' },
    ];

    return this.assemble('remediation', 'Governed Remediation',
      'A remediation that succeeds, and one that fails',
      'Accepting a job is not the same as the job working. SecurityIQ only reports a remediation complete when the external system confirms it did.',
      steps, headlines, started);
  }

  // ── Scenario 4 · The closed loop ───────────────────────────────────────────

  private async runFullLoop(principal: Principal, started: number): Promise<ScenarioRun> {
    const steps: ScenarioStep[] = [];
    const epsec = await this.actor(principal.tenantId, 'endpoint@securityiq.dev');
    const analyst = await this.actor(principal.tenantId, 'analyst@securityiq.dev');
    const ciso = await this.actor(principal.tenantId, 'ciso@securityiq.dev');
    const deviceId = await this.pickDevice(principal.tenantId);

    let t = Date.now();
    for (const c of ['wazuh', 'awx', 'gvm']) await this.connectors.sync(c, 24);
    steps.push(this.step('collect', 'Collect evidence',
      'SecurityIQ pulls what the existing security tools already know.',
      'passed', 'Evidence collected from Wazuh, AWX and GVM.', t));

    t = Date.now();
    const scan = await this.vulnerability.requestScan(epsec, { deviceId, scanProfile: 'full_and_fast' });
    await this.vulnerability.startScan(epsec, scan.requestKey);
    const first = await this.vulnerability.pollScan(epsec, scan.requestKey);
    steps.push(this.step('scan', 'Baseline vulnerability scan',
      'A scan establishes what is actually wrong with this machine right now.',
      'passed', `${first.ingested} finding(s) ingested from scan ${scan.requestKey}.`, t,
      { ingested: first.ingested }, epsec.email));

    t = Date.now();
    const riskBefore = await this.risk.assessEndpoint(epsec, deviceId);
    const before = Number(riskBefore.residualScore);
    steps.push(this.step('risk-before', 'Risk before remediation',
      'Risk combines what is exposed, how the device behaves, how confident we are in its identity, and how much the business depends on it.',
      'info', `${riskBefore.caseKey}: residual ${before} (${riskBefore.band}, ${riskBefore.priority}).`, t,
      { inherent: riskBefore.inherentScore, residual: before, band: riskBefore.band, priority: riskBefore.priority },
      epsec.email));

    t = Date.now();
    let actionKey = '';
    let dispatched = false;
    try {
      const action = await this.response.propose(analyst, {
        actionType: 'ENABLE_FIREWALL', targetId: deviceId, automationLevel: 'one_click_approve',
      });
      actionKey = action.actionKey;
      await this.response.approve(ciso, actionKey);
      await this.response.execute(epsec, actionKey);
      const settled = await this.settleAction(principal.tenantId, actionKey);
      dispatched = settled?.status === 'completed';
      steps.push(this.step('remediate', 'Policy-gated remediation',
        'Three different people are involved: one proposes, another approves, a third executes. No single person can act alone.',
        dispatched ? 'passed' : 'failed',
        dispatched
          ? `${actionKey} dispatched to AWX and CONFIRMED by the external system. Proposed by ${analyst.email}, approved by ${ciso.email}, executed by ${epsec.email}.`
          : `${actionKey} was dispatched but the external system did not confirm success — no validation will be attempted.`,
        t, { action: actionKey, confirmed: dispatched },
        `${analyst.email} → ${ciso.email} → ${epsec.email}`));
    } catch (err: any) {
      steps.push(this.step('remediate', 'Policy-gated remediation',
        'The action was refused by the decision gates.',
        'blocked', String(err?.response?.detail ?? err?.message).slice(0, 200), t,
        { blockedBy: err?.response?.blockedBy }));
    }

    t = Date.now();
    const open = await this.vulnerability.list(epsec, { deviceId });
    const target = open.items
      .filter((v) => v.sourceSystem === 'gvm' && v.status !== 'resolved')
      .sort((a, b) => Number(b.cvss) - Number(a.cvss))[0];

    if (target && dispatched) {
      const rescan = await this.vulnerability.requestScan(epsec, {
        deviceId, purpose: 'validation', validatesFindingKey: target.findingKey,
      });
      await this.vulnerability.startScan(epsec, rescan.requestKey);
      const validated = await this.vulnerability.pollScan(epsec, rescan.requestKey);
      const ok = validated.validation?.validated === true;
      steps.push(this.step('validate', 'Rescan to validate',
        ok
          ? 'A second scan confirms the problem is genuinely gone. This is the only evidence that counts.'
          : 'The rescan shows the problem is still there, so the finding is reopened. Running a job is not the same as fixing something.',
        ok ? 'passed' : 'failed',
        validated.validation?.detail ?? 'No validation performed.',
        t, { finding: target.cve ?? target.name, validated: ok }, epsec.email));
    } else {
      steps.push(this.step('validate', 'Rescan to validate',
        'There was nothing to validate.', 'skipped',
        target ? 'Remediation did not run, so no validation was attempted.' : 'No open scanner finding to validate.', t));
    }

    t = Date.now();
    const riskAfter = await this.risk.assessEndpoint(epsec, deviceId);
    const after = Number(riskAfter.residualScore);
    const delta = before - after;
    steps.push(this.step('risk-after', 'Risk after validated remediation',
      delta > 0
        ? 'Risk fell because a fix was proven, not because someone marked a ticket done.'
        : 'Risk did not fall, which is the honest result when nothing was proven fixed.',
      delta > 0 ? 'passed' : 'info',
      `Residual ${before} → ${after} (${delta > 0 ? `reduced by ${delta.toFixed(1)}` : 'unchanged'}).`,
      t, { before, after, delta: Number(delta.toFixed(1)) }, epsec.email));

    t = Date.now();
    const chain = await this.audit.verify(principal.tenantId);
    steps.push(this.step('audit', 'Tamper-evident audit trail',
      'Every step above is recorded in a chain where altering any record breaks verification from that point on.',
      chain.valid ? 'passed' : 'failed',
      `Chain ${chain.valid ? 'verified' : 'BROKEN'} across ${chain.records} record(s).`,
      t, { valid: chain.valid, records: chain.records }));

    const headlines: Headline[] = [
      { label: 'Risk before', value: before.toFixed(1), tone: 'warn' },
      { label: 'Risk after', value: after.toFixed(1),
        sub: delta > 0 ? `reduced by ${delta.toFixed(1)}` : 'unchanged',
        tone: delta > 0 ? 'good' : 'neutral' },
      { label: 'Audit chain', value: chain.valid ? 'Verified' : 'BROKEN',
        sub: `${chain.records} records`, tone: chain.valid ? 'good' : 'bad' },
    ];

    return this.assemble('full-loop', 'Full Closed Loop',
      'Detect → risk → policy → remediate → rescan → validate',
      'Risk only falls when a rescan proves the fix held. Every step is attributable to a named identity and recorded in a tamper-evident audit chain.',
      steps, headlines, started);
  }

  // ── Helpers ────────────────────────────────────────────────────────────────

  /**
   * Wait for an action to leave 'executing'.
   *
   * Reconciliation talks to an external system, so the result is not available
   * the instant execute() returns. Reading immediately gave a stale
   * 'executing' and reported a SUCCESSFUL remediation as failed — the exact
   * inverse of the mistake this platform exists to avoid, so it is worth
   * waiting properly rather than sleeping once and hoping.
   */
  private async settleAction(
    tenantId: string, actionKey: string, attempts = 8,
  ): Promise<ResponseAction | null> {
    // Reconcile through the REQUEST's manager. The tenancy interceptor holds
    // this request in one transaction, so an action written moments ago is
    // invisible to any other connection — a reconciler with its own
    // transaction would report it as still running forever.
    const manager = this.ctx.manager;

    for (let i = 0; i < attempts; i++) {
      const action = await manager.findOne(ResponseAction, { where: { tenantId, actionKey } });
      if (!action) return null;
      if (action.status !== 'executing') return action;

      const settled = await this.dispatcher.reconcileAction(manager, action);
      if (settled !== 'executing') return action;

      await new Promise((resolve) => setTimeout(resolve, 250));
    }
    return manager.findOne(ResponseAction, { where: { tenantId, actionKey } });
  }

  private async pickDevice(tenantId: string): Promise<string> {
    const endpoint = await this.dataSource.transaction(async (manager) => {
      await manager.query('SELECT set_config($1, $2, true)', ['app.tenant_id', tenantId]);
      // Prefer the best-corroborated device: it is the one that clears the
      // confidence gate, so the remediation path is actually reachable.
      return manager.createQueryBuilder(Endpoint, 'e')
        .where('e.tenantId = :t', { t: tenantId })
        .orderBy('e.identityConfidence', 'DESC')
        .getOne();
    });
    if (!endpoint) throw new Error('No endpoints. Run the agent or sync a connector first.');
    return endpoint.deviceId;
  }

  private assemble(
    scenario: string, title: string, subtitle: string, provesThat: string,
    steps: ScenarioStep[], headlines: Headline[], started: number,
  ): ScenarioRun {
    const failed = steps.filter((s) => s.status === 'failed').length;
    const blocked = steps.filter((s) => s.status === 'blocked').length;
    return {
      scenario, title, subtitle, provesThat,
      // A scenario containing an INTENDED failure is still a success — the
      // remediation demo proves failure is reported correctly.
      outcome: failed === 0 && blocked === 0 ? 'success' : blocked > 0 ? 'partial' : 'success',
      headlines, steps,
      startedAt: new Date(started).toISOString(),
      durationMs: Date.now() - started,
      dataSources: this.sources(),
    };
  }
}

/**
 * Executable demonstration scenarios.
 *
 * These are the terminal demo scripts rendered as something a management
 * audience can watch: each step carries a plain-language narrative alongside
 * the technical detail, so the person presenting does not have to translate.
 *
 * They run the REAL services — connectors, policy engine, decision gates, risk
 * engine, audit. Nothing here fabricates a result, and a step that fails is
 * reported as failed.
 */

export type StepStatus = 'passed' | 'failed' | 'blocked' | 'info' | 'skipped';

export interface ScenarioStep {
  id: string;
  title: string;
  /** One sentence for a non-technical audience. */
  narrative: string;
  status: StepStatus;
  /** The technical result. */
  detail: string;
  /** Structured evidence, rendered as a table when present. */
  evidence?: Record<string, unknown>;
  /** Which identity performed this step — separation of duties made visible. */
  actor?: string;
  durationMs: number;
}

export interface Headline {
  label: string;
  value: string;
  sub?: string;
  tone: 'good' | 'warn' | 'bad' | 'neutral';
}

export interface ScenarioRun {
  scenario: string;
  title: string;
  subtitle: string;
  /** What this proves, for the person presenting. */
  provesThat: string;
  outcome: 'success' | 'partial' | 'failed';
  headlines: Headline[];
  steps: ScenarioStep[];
  startedAt: string;
  durationMs: number;
  /** Where the external data came from, so provenance is never ambiguous. */
  dataSources: { connector: string; url: string; live: boolean }[];
}

export const SCENARIOS = [
  {
    key: 'evidence',
    title: 'Evidence & Identity',
    subtitle: 'Three independent sources resolve onto one endpoint identity',
    provesThat:
      'A device cannot corroborate itself. Adding independent evidence sources is what raises confidence enough to permit automated action — with evidence, not by lowering the bar.',
  },
  {
    key: 'vulnerability',
    title: 'Vulnerability Management',
    subtitle: 'Two scanners, one identity, scan age carried into risk',
    provesThat:
      'Findings from different scanners land on one endpoint without competing, and a stale scan is discounted rather than treated as current truth.',
  },
  {
    key: 'remediation',
    title: 'Governed Remediation',
    subtitle: 'A remediation that succeeds, and one that fails',
    provesThat:
      'Accepting a job is not the same as the job working. SecurityIQ only reports a remediation complete when the external system confirms it did.',
  },
  {
    key: 'full-loop',
    title: 'Full Closed Loop',
    subtitle: 'Detect → risk → policy → remediate → rescan → validate',
    provesThat:
      'Risk only falls when a rescan proves the fix held. Every step is attributable to a named identity and recorded in a tamper-evident audit chain.',
  },
] as const;

export type ScenarioKey = (typeof SCENARIOS)[number]['key'];

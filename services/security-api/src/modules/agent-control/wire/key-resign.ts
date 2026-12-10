/**
 * Re-signing after a command-key switch (security review SR-22, WIRE.md
 * "What the server does after the switch"). THE ONE PLACE the decisions are
 * made; AgentKeyResignService stores the job in `agent_key_resign`
 * (migration 1735970000000) and the Go interop (__selfcheck__/
 * interop-key-resign.ts) drives the real agent through the same functions.
 *
 * Things the agent stored before the switch carry OLD-key signatures: the
 * policy in force and every pushed artefact it installed (or, for the agent
 * binary, staged). They stop verifying when the 24-hour grace period ends.
 * So when a device first reports the NEW key's `command_key_sha256`:
 *
 * 1. a job is queued once per device and rotation (`resignDueAt` spreads
 *    the start over the grace period so 10,000 devices switching in the
 *    same minute do not all re-download at once);
 * 2. at the first poll after its due time the job is planned (`planResign`)
 *    from what the device holds: the policy version it applied and, per
 *    pushed kind, the version it last reported `applied` (or `downloaded`
 *    for a staged agent binary) together with that release's SHA-256;
 * 3. each poll (`resignMessages`) sends what is still pending, with
 *    bounded repeats: the same policy version re-signed by the new key (the
 *    agent replaces the stored signature and sends NO acknowledgement, see
 *    policy.Store.Accept; so it is sent twice, RESIGN_POLICY_RESEND_MS
 *    apart), and an `UpdateNotice` for each held artefact with the same
 *    version and SHA-256 (the agent re-downloads it, sees the same bytes and
 *    stores the new signature: update.go `resign`);
 * 4. `applyResignStatus` confirms an artefact from the agent's UpdateStatus:
 *    `applied` for that version (but not "the server sent no signature by
 *    the current command key"), or a newer version applied (superseded);
 * 5. the job finishes when every part is terminal, or is abandoned when the
 *    grace period ends first. Both are audited by the service.
 *
 * Idempotent: the job key is (tenant, device, rotation); a re-sent policy or
 * notice is harmless to the agent (same version, same bytes).
 *
 * Dependency-free (node:crypto only).
 */
import { createHash } from 'node:crypto';
import { PUSHED_ARTIFACT_KINDS } from '../artifacts/artifact-ref';
import { compareArtifactVersions, parseArtifactVersion } from './artifact-version';
import type { ReleaseRow, WireUpdateNotice } from './artifact-version';

/** Default spread of job start times (AGENT_KEY_RESIGN_SPREAD_SECONDS). */
export const RESIGN_DEFAULT_SPREAD_SECONDS = 6 * 60 * 60;
/** Every job starts at least this long before the grace period ends, so bounded repeats still fit. */
export const RESIGN_MARGIN_SECONDS = 4 * 60 * 60;
/** The re-signed policy is sent this many times (the agent never acknowledges a re-signature). */
export const RESIGN_POLICY_SENDS = 2;
export const RESIGN_POLICY_RESEND_MS = 30 * 60_000;
/** An artefact notice without a confirming status is repeated, at most this many sends in all. */
export const RESIGN_ARTIFACT_SENDS = 4;
export const RESIGN_ARTIFACT_RESEND_MS = 10 * 60_000;
/** Default per-tenant deliveries per minute per server instance (AGENT_KEY_RESIGN_PER_MINUTE). */
export const RESIGN_DEFAULT_PER_MINUTE = 120;
/** What the agent says when it re-downloaded but got no signature by its current key. */
const NOT_RESIGNED_RE = /sent no signature by the current command key/;

/** Per pushed kind, the version the device holds (agent_heartbeat.artifacts_held). */
export type HeldArtifacts = Record<string, { version: string; at: string } | undefined>;

export interface UpdateStatusIn { kind?: unknown; version?: unknown; state?: unknown; detail?: unknown }

/**
 * Track what the device holds from its UpdateStatus reports: `applied` (and
 * `downloaded`, the agent binary's staged state) of a dotted-numeric version
 * not lower than the one held. A failed install never changes it.
 */
export function heldFromStatus(prev: HeldArtifacts | null | undefined, updates: UpdateStatusIn[], now: Date): HeldArtifacts {
  const held: HeldArtifacts = { ...(prev ?? {}) };
  for (const u of updates) {
    const kind = typeof u.kind === 'string' ? u.kind : '';
    const version = typeof u.version === 'string' ? u.version.slice(0, 64) : '';
    const state = typeof u.state === 'string' ? u.state : '';
    if (!(PUSHED_ARTIFACT_KINDS as readonly string[]).includes(kind)) continue;
    if (state !== 'applied' && !(state === 'downloaded' && kind === 'ARTIFACT_KIND_AGENT_BINARY')) continue;
    const v = parseArtifactVersion(version);
    if (!v) continue;
    const cur = held[kind]?.version ? parseArtifactVersion(String(held[kind]!.version)) : null;
    if (cur && compareArtifactVersions(v, cur) < 0) continue;
    held[kind] = { version, at: now.toISOString() };
  }
  return held;
}

/** Fraction in [0, 1) from the device and rotation: stable across replicas and retries. */
export function resignSpreadFraction(rotationId: string, deviceId: string): number {
  const h = createHash('sha256').update(`securityiq-key-resign-v1\n${rotationId}\n${deviceId}`).digest();
  return h.readUInt32BE(0) / 2 ** 32;
}

/**
 * When the job may start: `switchedAt` plus the device's share of
 * min(spread, time left in the grace period - RESIGN_MARGIN_SECONDS). A
 * device that switches late starts at once.
 */
export function resignDueAt(rotationId: string, deviceId: string, switchedAt: Date, graceEndsAt: Date, spreadSeconds: number): Date {
  const left = (graceEndsAt.getTime() - switchedAt.getTime()) / 1000 - RESIGN_MARGIN_SECONDS;
  const window = Math.max(0, Math.min(spreadSeconds, left));
  return new Date(switchedAt.getTime() + Math.floor(resignSpreadFraction(rotationId, deviceId) * window) * 1000);
}

export type ResignPolicyState = 'pending' | 'sent' | 'superseded' | 'none';
export type ResignArtifactState = 'pending' | 'done' | 'superseded' | 'unavailable' | 'unconfirmed' | 'skipped';

export interface ResignPolicyPart { version: string | null; state: ResignPolicyState; sends: number; sentAt: string | null }
export interface ResignArtifactPart {
  version: string; sha256: string; state: ResignArtifactState; sends: number; sentAt: string | null; detail?: string;
}
/** agent_key_resign.plan */
export interface ResignPlan { policy: ResignPolicyPart; artifacts: Record<string, ResignArtifactPart>; plannedAt: string }

const sameVersion = (a: string, b: string) => {
  const x = parseArtifactVersion(a);
  const y = parseArtifactVersion(b);
  return !!x && !!y && compareArtifactVersions(x, y) === 0;
};

/**
 * What to re-sign for one device. `builds`: the tenant's builds of each held
 * version (any platform); the one announced is the device platform's
 * arch-`any` build, else `any-any`, exactly as selectUpdateNotices picks it,
 * so the SHA-256 names the body the device holds. A staged agent binary
 * whose version the agent already runs (`agentVersion`) is skipped: the
 * wrapper applied it, nothing re-verifies it.
 */
export function planResign(input: {
  held: HeldArtifacts | null | undefined; policyVersionApplied: string | null | undefined; agentVersion?: string | null;
  platform: string; builds: ReleaseRow[]; now: Date;
}): ResignPlan {
  const artifacts: Record<string, ResignArtifactPart> = {};
  for (const kind of PUSHED_ARTIFACT_KINDS) {
    const h = input.held?.[kind];
    if (!h?.version) continue;
    if (kind === 'ARTIFACT_KIND_AGENT_BINARY' && input.agentVersion && sameVersion(input.agentVersion, h.version)) {
      artifacts[kind] = { version: h.version, sha256: '', state: 'skipped', sends: 0, sentAt: null, detail: 'the agent already runs this version' };
      continue;
    }
    const mine = input.builds.filter((b) => b.kind === kind && b.version === h.version && b.arch === 'any');
    const build = mine.find((b) => b.platform === input.platform) ?? mine.find((b) => b.platform === 'any');
    artifacts[kind] = build
      ? { version: h.version, sha256: build.sha256, state: 'pending', sends: 0, sentAt: null }
      : { version: h.version, sha256: '', state: 'unavailable', sends: 0, sentAt: null, detail: 'no release of this version for the device platform' };
  }
  const pv = input.policyVersionApplied && /^\d{1,18}$/.test(input.policyVersionApplied) ? input.policyVersionApplied : null;
  return {
    policy: { version: pv, state: pv ? 'pending' : 'none', sends: 0, sentAt: null },
    artifacts,
    plannedAt: input.now.toISOString(),
  };
}

export interface ResignDelivery {
  /** The policy version to send re-signed by the device's (new) key, or null. */
  policyVersion: string | null;
  notices: WireUpdateNotice[];
  plan: ResignPlan;
}

/**
 * The messages for this poll, and the plan with the sends recorded.
 * `skipPolicy`: the normal path already sends a (newer) policy in this
 * response. `skipKinds`: kinds the normal path announces (a newer version).
 * `policyVersionApplied`: what the device reports now (a newer applied
 * version supersedes the re-sign). `noticeNotBefore`: the notice's
 * not_before (default `now`).
 */
export function resignMessages(plan: ResignPlan, now: Date, opts: {
  skipPolicy?: boolean; skipKinds?: Iterable<string>; policyVersionApplied?: string | null; noticeNotBefore?: Date;
} = {}): ResignDelivery {
  const next: ResignPlan = { ...plan, policy: { ...plan.policy }, artifacts: Object.fromEntries(Object.entries(plan.artifacts).map(([k, v]) => [k, { ...v }])) };
  const skipKinds = new Set(opts.skipKinds ?? []);
  let policyVersion: string | null = null;
  const p = next.policy;
  if (p.state === 'pending' && p.version && opts.policyVersionApplied && /^\d{1,18}$/.test(opts.policyVersionApplied)
    && BigInt(opts.policyVersionApplied) > BigInt(p.version)) {
    p.state = 'superseded';
  }
  if (p.state === 'pending' && !opts.skipPolicy) {
    const due = !p.sentAt || now.getTime() - Date.parse(p.sentAt) >= RESIGN_POLICY_RESEND_MS;
    if (due) {
      policyVersion = p.version;
      p.sends += 1;
      p.sentAt = now.toISOString();
      if (p.sends >= RESIGN_POLICY_SENDS) p.state = 'sent';
    }
  }
  const notices: WireUpdateNotice[] = [];
  for (const [kind, a] of Object.entries(next.artifacts)) {
    if (a.state !== 'pending' || skipKinds.has(kind)) continue;
    const due = !a.sentAt || now.getTime() - Date.parse(a.sentAt) >= RESIGN_ARTIFACT_RESEND_MS;
    if (!due) continue;
    if (a.sends >= RESIGN_ARTIFACT_SENDS) {
      a.state = 'unconfirmed';
      a.detail = a.detail ?? `no confirming status after ${a.sends} notices`;
      continue;
    }
    a.sends += 1;
    a.sentAt = now.toISOString();
    notices.push({
      kind, version: a.version, ring: 'broad',
      sha256: Buffer.from(a.sha256, 'hex').toString('base64'),
      not_before: (opts.noticeNotBefore ?? now).toISOString(),
    });
  }
  return { policyVersion, notices, plan: next };
}

/** Confirm artefacts from the agent's UpdateStatus entries. Returns null when nothing changed. */
export function applyResignStatus(plan: ResignPlan, updates: UpdateStatusIn[]): ResignPlan | null {
  let changed = false;
  const next: ResignPlan = { ...plan, artifacts: Object.fromEntries(Object.entries(plan.artifacts).map(([k, v]) => [k, { ...v }])) };
  for (const u of updates) {
    const kind = typeof u.kind === 'string' ? u.kind : '';
    const a = next.artifacts[kind];
    if (!a || a.state !== 'pending' || a.sends === 0) continue;
    const version = typeof u.version === 'string' ? u.version : '';
    const state = typeof u.state === 'string' ? u.state : '';
    const detail = typeof u.detail === 'string' ? u.detail.slice(0, 256) : '';
    const v = parseArtifactVersion(version);
    const mine = parseArtifactVersion(a.version);
    if (!v || !mine) continue;
    const cmp = compareArtifactVersions(v, mine);
    if (cmp === 0 && state === 'applied' && !NOT_RESIGNED_RE.test(detail)) {
      a.state = 'done';
      a.detail = detail || 'applied';
      changed = true;
    } else if (cmp > 0 && (state === 'applied' || state === 'downloaded')) {
      a.state = 'superseded';
      a.detail = `version ${version} ${state}`;
      changed = true;
    } else if (cmp === 0) {
      a.detail = `${state}: ${detail}`.slice(0, 256);
      changed = true;
    }
  }
  return changed ? next : null;
}

/** Every part is terminal: the job can finish. */
export function resignFinished(plan: ResignPlan): boolean {
  return plan.policy.state !== 'pending' && Object.values(plan.artifacts).every((a) => a.state !== 'pending');
}

/** One line for the audit trail and the console. */
export function resignSummary(plan: ResignPlan | null): Record<string, unknown> {
  if (!plan) return { planned: false };
  return {
    policy: plan.policy.version ? { version: plan.policy.version, state: plan.policy.state, sends: plan.policy.sends } : null,
    artifacts: Object.fromEntries(Object.entries(plan.artifacts).map(([k, a]) => [k, { version: a.version, state: a.state, sends: a.sends, ...(a.detail ? { detail: a.detail } : {}) }])),
  };
}

/**
 * Per-tenant token bucket (per server instance): at most `perMinute`
 * deliveries start each minute, on top of the spread. A poll over budget
 * simply carries no re-sign messages; the job stays queued for the next.
 */
export class ResignBudget {
  private readonly buckets = new Map<string, { tokens: number; at: number }>();
  private readonly perMinute: number;
  private readonly maxTenants: number;
  constructor(perMinute: number = RESIGN_DEFAULT_PER_MINUTE, maxTenants = 10_000) {
    this.perMinute = perMinute;
    this.maxTenants = maxTenants;
  }

  take(tenantId: string, now: Date): boolean {
    const t = now.getTime();
    let b = this.buckets.get(tenantId);
    if (!b) {
      if (this.buckets.size >= this.maxTenants) this.buckets.delete(this.buckets.keys().next().value as string);
      b = { tokens: this.perMinute, at: t };
      this.buckets.set(tenantId, b);
    }
    b.tokens = Math.min(this.perMinute, b.tokens + ((t - b.at) / 60_000) * this.perMinute);
    b.at = t;
    if (b.tokens < 1) return false;
    b.tokens -= 1;
    return true;
  }
}

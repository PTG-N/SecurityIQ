/**
 * SR-07 rollback protection, server side. The agent installs a pushed
 * artefact only if its version is NEWER than the highest version of that
 * kind it ever installed (internal/agent/update.go checkNewer), comparing
 * dotted numeric versions. So the control plane:
 *
 * - accepts only versions the agent can order (`parseArtifactVersion`, the
 *   port of Go parseArtifactVersion; plus the agent's versionRe);
 * - publishes, per tenant and kind, only versions strictly greater than
 *   every version it published before (`checkRelease`), with one exception:
 *   further builds of the CURRENT highest version for other platforms or
 *   architectures, spelled identically, whose platform/arch does not overlap
 *   a build already published (a device must never see two different bodies
 *   under one version: the agent would refuse the second as "already
 *   installed with different content");
 * - announces to a device the highest release that serves its platform
 *   (`selectUpdateNotices`).
 *
 * The database enforces the same rule in a trigger under an advisory lock
 * (migration 1735950000000-AgentArtifactRelease). Dependency-free.
 */
import { PUSHED_ARTIFACT_KINDS } from '../artifacts/artifact-ref';
import type { PushedArtifactKind } from '../artifacts/artifact-ref';

/** Go versionRe in internal/agent/update.go. */
export const AGENT_VERSION_RE = /^[0-9A-Za-z][0-9A-Za-z._-]{0,63}$/;

/**
 * Go parseArtifactVersion: strings.TrimPrefix(v, "v"), split on '.', 1–8
 * parts, each 1–18 characters and strconv.ParseUint(p, 10, 64) (decimal
 * digits only; 18 digits always fit). Null when the agent would refuse it.
 */
export function parseArtifactVersion(v: string): bigint[] | null {
  const parts = (v.startsWith('v') ? v.slice(1) : v).split('.');
  if (parts.length === 0 || parts.length > 8) return null;
  const out: bigint[] = [];
  for (const p of parts) {
    if (!/^[0-9]{1,18}$/.test(p)) return null;
    out.push(BigInt(p));
  }
  return out;
}

/** Go compareArtifactVersions: -1, 0 or 1; missing parts count as 0. */
export function compareArtifactVersions(a: bigint[], b: bigint[]): number {
  for (let i = 0; i < a.length || i < b.length; i++) {
    const x = i < a.length ? a[i] : BigInt(0);
    const y = i < b.length ? b[i] : BigInt(0);
    if (x !== y) return x < y ? -1 : 1;
  }
  return 0;
}

/** Why a version string can never be published; null when it can. */
export function checkPublishableVersion(v: string): string | null {
  if (!AGENT_VERSION_RE.test(v)) return 'version must match ^[0-9A-Za-z][0-9A-Za-z._-]{0,63}$';
  if (!parseArtifactVersion(v)) {
    return 'version must be dotted numeric (e.g. 2026.12.10.1, up to 8 parts of at most 18 digits, optional leading "v"): '
      + 'the agent refuses any other scheme because a downgrade could not be detected';
  }
  return null;
}

export interface ReleaseBuild {
  version: string;
  platform: string; // windows | darwin | linux | any
  arch: string; // amd64 | arm64 | any
}

const overlaps = (a: ReleaseBuild, b: ReleaseBuild) =>
  (a.platform === b.platform || a.platform === 'any' || b.platform === 'any')
  && (a.arch === b.arch || a.arch === 'any' || b.arch === 'any');

/** The highest version among builds (numerically), or null. */
export function highestVersion(builds: ReleaseBuild[]): string | null {
  let best: string | null = null;
  let bestV: bigint[] | null = null;
  for (const b of builds) {
    const v = parseArtifactVersion(b.version);
    if (v && (!bestV || compareArtifactVersions(v, bestV) > 0)) {
      best = b.version;
      bestV = v;
    }
  }
  return best;
}

/**
 * The publish rule: `candidate` against every build of the same tenant and
 * kind already published. Null when allowed, else the refusal (HTTP 409).
 */
export function checkRelease(existing: ReleaseBuild[], candidate: ReleaseBuild): string | null {
  const bad = checkPublishableVersion(candidate.version);
  if (bad) return bad;
  const v = parseArtifactVersion(candidate.version) as bigint[];
  const highest = highestVersion(existing);
  if (highest === null) return null;
  const cmp = compareArtifactVersions(v, parseArtifactVersion(highest) as bigint[]);
  if (cmp > 0) return null;
  if (cmp < 0) {
    return `version ${candidate.version} is lower than ${highest}, already published for this kind; `
      + 'agents refuse a downgrade (SR-07), so publish a higher version';
  }
  if (candidate.version !== highest) {
    return `version ${candidate.version} equals the published ${highest} numerically; agents would treat it as the same version`;
  }
  const clash = existing.find((b) => b.version === candidate.version && overlaps(b, candidate));
  if (clash) {
    return `version ${candidate.version} is already published for ${clash.platform}-${clash.arch}; `
      + 'a version is immutable once published, so publish a higher version';
  }
  return null;
}

/** A published build with its digest, as the registry returns it. */
export interface ReleaseRow extends ReleaseBuild {
  kind: string;
  sha256: string; // lowercase hex
  size: number;
}

/** proto UpdateNotice in proto JSON (bytes as base64). */
export interface WireUpdateNotice {
  kind: string;
  version: string;
  ring: string;
  sha256: string;
  not_before: string;
}

/** What the device last reported per kind (AgentHeartbeat.updateStatus). */
export type ReportedUpdates = Record<string, { version?: string; state?: string } | undefined>;
/** When the server last announced which version per kind (AgentHeartbeat.updateNotices). */
export type SentNotices = Record<string, { version: string; at: string } | undefined>;

/** A notice is announced again after this long without a status for it. */
export const UPDATE_NOTICE_RESEND_MS = 10 * 60_000;

/**
 * The notices for one device: per pushed kind, the highest release whose
 * build serves the device's platform without knowing its architecture
 * (arch `any`: the wire carries no device arch, and the notice must name the
 * SHA-256 of exactly the body the agent will be served). Platform-specific
 * builds win over `any-any`. Skipped when the device already reported that
 * version or a newer one (in any state: a failed install is not retried in a
 * loop; publish a higher version), or the notice went out recently.
 */
export function selectUpdateNotices(
  rows: ReleaseRow[], platform: string, reported: ReportedUpdates, sent: SentNotices, now: Date,
): WireUpdateNotice[] {
  const out: WireUpdateNotice[] = [];
  for (const kind of PUSHED_ARTIFACT_KINDS as readonly PushedArtifactKind[]) {
    const candidates = rows.filter((r) => r.kind === kind && r.arch === 'any' && (r.platform === platform || r.platform === 'any'));
    const top = highestVersion(candidates);
    if (!top) continue;
    const build = candidates.find((r) => r.version === top && r.platform === platform)
      ?? candidates.find((r) => r.version === top && r.platform === 'any');
    if (!build) continue;
    const topV = parseArtifactVersion(top) as bigint[];
    const rep = reported[kind]?.version ? parseArtifactVersion(String(reported[kind]?.version)) : null;
    if (rep && compareArtifactVersions(rep, topV) >= 0) continue;
    const last = sent[kind];
    if (last && last.version === top && now.getTime() - Date.parse(last.at) < UPDATE_NOTICE_RESEND_MS) continue;
    out.push({
      kind, version: top, ring: 'broad',
      sha256: Buffer.from(build.sha256, 'hex').toString('base64'),
      not_before: now.toISOString(),
    });
  }
  return out;
}

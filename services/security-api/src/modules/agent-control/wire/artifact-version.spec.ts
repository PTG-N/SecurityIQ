import { existsSync, readFileSync } from 'fs';
import { dirname, join } from 'path';
import {
  UPDATE_NOTICE_RESEND_MS, checkPublishableVersion, checkRelease, compareArtifactVersions, parseArtifactVersion, selectUpdateNotices,
} from './artifact-version';
import type { ReleaseRow } from './artifact-version';

const cmp = (a: string, b: string) => compareArtifactVersions(parseArtifactVersion(a)!, parseArtifactVersion(b)!);

function repoFile(rel: string): string | null {
  let dir = __dirname;
  for (let i = 0; i < 10; i++) {
    if (existsSync(join(dir, 'proto')) && existsSync(join(dir, 'agent'))) return join(dir, rel);
    dir = dirname(dir);
  }
  return null;
}

describe('artefact versions: the agent rollback rule (update.go)', () => {
  it('parses what Go parseArtifactVersion parses, and nothing else', () => {
    expect(parseArtifactVersion('2026.12.09.1')).toEqual([BigInt(2026), BigInt(12), BigInt(9), BigInt(1)]);
    expect(parseArtifactVersion('v1.4.0')).toEqual([BigInt(1), BigInt(4), BigInt(0)]);
    expect(parseArtifactVersion('7')).toEqual([BigInt(7)]);
    expect(parseArtifactVersion('999999999999999999')).toEqual([BigInt('999999999999999999')]);
    for (const bad of ['', 'v', '1.', '.1', '1..2', '1.2-rc1', '+1', '-1', '1.a', 'vv1', '1.2.3.4.5.6.7.8.9', '1234567890123456789', ' 1', '0x10', '1_0']) {
      expect([bad, parseArtifactVersion(bad)]).toEqual([bad, null]);
    }
  });

  it('compares numerically with missing parts as 0', () => {
    expect(cmp('1.10', '1.9')).toBe(1);
    expect(cmp('1.0', '1')).toBe(0);
    expect(cmp('v2', '2.0.0')).toBe(0);
    expect(cmp('2026.12.09.1', '2026.12.10')).toBe(-1);
    expect(cmp('1.0.1', '1')).toBe(1);
  });

  const goSrc = repoFile('agent/securityiq-agent/internal/agent/update.go');
  (goSrc && existsSync(goSrc) ? it : it.skip)('update.go still uses the rules ported here', () => {
    const src = readFileSync(goSrc as string, 'utf8');
    expect(src).toContain('strings.Split(strings.TrimPrefix(v, "v"), ".")');
    expect(src).toContain('len(parts) == 0 || len(parts) > 8');
    expect(src).toContain('p == "" || len(p) > 18');
    expect(src).toContain('strconv.ParseUint(p, 10, 64)');
    expect(src).toContain('regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z._-]{0,63}$`)');
  });

  it('only publishable versions: dotted numeric and the agent versionRe', () => {
    expect(checkPublishableVersion('2026.12.10.1')).toBeNull();
    expect(checkPublishableVersion('latest')).toMatch(/dotted numeric/);
    expect(checkPublishableVersion('1.2+build')).toMatch(/must match/);
  });
});

describe('publish rule: monotonic per tenant and kind (SR-07)', () => {
  const b = (version: string, platform = 'any', arch = 'any') => ({ version, platform, arch });

  it('accepts the first release and every strictly higher one', () => {
    expect(checkRelease([], b('1'))).toBeNull();
    expect(checkRelease([b('1'), b('2026.12.09.1')], b('2026.12.09.2'))).toBeNull();
    expect(checkRelease([b('1.9')], b('1.10'))).toBeNull();
  });

  it.each([
    [[b('2')], b('1'), /lower than 2/],
    [[b('1.10')], b('1.9'), /lower than 1.10/],
    [[b('2')], b('2'), /already published for any-any/],
    [[b('2')], b('2.0'), /equals the published 2 numerically/],
    [[b('2')], b('v2'), /equals the published 2 numerically/],
    [[b('3', 'linux')], b('3', 'any'), /already published for linux-any/],
    [[b('3', 'linux', 'amd64')], b('3', 'linux'), /already published for linux-amd64/],
    [[b('3', 'linux'), b('4', 'windows')], b('3', 'darwin'), /lower than 4/],
    [[], b('latest'), /dotted numeric/],
  ])('refuses %j then %j', (existing, candidate, re) => {
    expect(checkRelease(existing as any, candidate as any)).toMatch(re as RegExp);
  });

  it('allows further, non-overlapping builds of the current highest version', () => {
    expect(checkRelease([b('3', 'linux')], b('3', 'windows'))).toBeNull();
    expect(checkRelease([b('3', 'linux', 'amd64')], b('3', 'linux', 'arm64'))).toBeNull();
  });
});

describe('update notices', () => {
  const sha = 'ab'.repeat(32);
  const row = (kind: string, version: string, platform = 'any', arch = 'any', s = sha): ReleaseRow => ({ kind, version, platform, arch, sha256: s, size: 10 });
  const now = new Date('2026-12-10T10:00:00Z');

  it('announces per kind the highest arch-any release for the platform, platform build first, sha256 in base64', () => {
    const rows = [
      row('ARTIFACT_KIND_HASH_SET', '2'), row('ARTIFACT_KIND_HASH_SET', '3', 'any', 'any', 'cd'.repeat(32)),
      row('ARTIFACT_KIND_HASH_SET', '3', 'linux', 'any', 'ef'.repeat(32)),
      row('ARTIFACT_KIND_RULE_BUNDLE', '5', 'windows'),
      row('ARTIFACT_KIND_AGENT_BINARY', '9', 'linux', 'amd64'),
    ];
    const n = selectUpdateNotices(rows, 'linux', {}, {}, now);
    expect(n).toEqual([{ kind: 'ARTIFACT_KIND_HASH_SET', version: '3', ring: 'broad', sha256: Buffer.from('ef'.repeat(32), 'hex').toString('base64'), not_before: now.toISOString() }]);
    expect(selectUpdateNotices(rows, 'windows', {}, {}, now).map((x) => [x.kind, x.version])).toEqual([['ARTIFACT_KIND_RULE_BUNDLE', '5'], ['ARTIFACT_KIND_HASH_SET', '3']]);
  });

  it('skips a kind the device reported at that version or newer (any state), and recent sends', () => {
    const rows = [row('ARTIFACT_KIND_HASH_SET', '3')];
    expect(selectUpdateNotices(rows, 'linux', { ARTIFACT_KIND_HASH_SET: { version: '3.0', state: 'applied' } }, {}, now)).toEqual([]);
    expect(selectUpdateNotices(rows, 'linux', { ARTIFACT_KIND_HASH_SET: { version: '3', state: 'failed' } }, {}, now)).toEqual([]);
    expect(selectUpdateNotices(rows, 'linux', { ARTIFACT_KIND_HASH_SET: { version: '2', state: 'applied' } }, {}, now)).toHaveLength(1);
    const sent = { ARTIFACT_KIND_HASH_SET: { version: '3', at: new Date(now.getTime() - 1000).toISOString() } };
    expect(selectUpdateNotices(rows, 'linux', {}, sent, now)).toEqual([]);
    expect(selectUpdateNotices(rows, 'linux', {}, sent, new Date(now.getTime() + UPDATE_NOTICE_RESEND_MS))).toHaveLength(1);
  });
});

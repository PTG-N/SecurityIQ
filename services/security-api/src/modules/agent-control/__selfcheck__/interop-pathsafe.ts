/**
 * SR-04 cross-check: the TypeScript port (wire/pathsafe.ts) against the REAL
 * Go `pathsafe.LocalAbs` and `pathsafe.ForOS`.
 *
 * `interop/pathsafe_vectors_test.go.tmpl` runs inside a copy of the agent
 * module: it extracts every string literal of `pathsafe_test.go` with
 * go/parser (the core lane's own vectors, never retyped here), adds the extra
 * paths below, and prints Go's refusal class for each (LocalAbs; ForOS for
 * windows, linux, darwin). Every verdict must equal the port's, and the
 * agent's own vectors must be present.
 */
import { strict as assert } from 'node:assert';
import { execFileSync } from 'node:child_process';
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { forOS, localAbs } from '../wire/pathsafe';
import { checkKind } from '../wire/catalogue';

/** Paths beyond the Go test's own: prefixes, separators, drive forms, ':' and '..' placement. */
export const EXTRA_PATH_VECTORS: string[] = (() => {
  const base = [
    '', '/', '\\', '//', '\\\\', '\\/', '/\\', '///x', '\\\\\\x', '/??/x', '\\??\\x', '\\??', '/??', '\\\\?', '\\\\.',
    '\\\\?\\C:\\x', '\\\\.\\C:\\x', '\\\\?\\GLOBALROOT\\Device\\x', '\\\\localhost\\c$\\x', '\\\\127.0.0.1\\c$', '//./pipe/x', '//?/C:/x',
    'C:', 'C:\\', 'C:/', 'c:\\', 'Z:/x', '1:\\x', '@:\\x', '[:\\x', '`:\\x', '{:\\x', 'é:\\x', 'CC:\\x', ' C:\\x', 'C:\\\\x', 'C://x',
    'C:\\x:', 'C:\\x::$DATA', 'C:/x/y:z', 'C:x\\y', 'C:..\\x', 'C:\\..', 'C:\\..\\', 'C:\\x\\..\\y', 'C:/x/../y', 'C:\\x\\...', 'C:\\x\\..y', 'C:\\x\\y..',
    '/x:y', '/tmp/a:b', '/..', '/../', '/a/..', '/a/../', '/a/./b', '/a/.../b', '/a/..b', '/a\\..\\b', '/a\\b', '/a/b\\..', '/ ..', '/.. ',
    'x', './x', '../x', '..', '.', '~', '~/x', '$HOME/x', '%TEMP%\\x', 'file:///etc/passwd', 'http://x/y', 'smb://host/share',
    '/tmp/x\u0000', '/tmp/x\r', '/tmp/x\ny', 'C:\\x\ty', '/tmp/x\t', '/tmp/\u00e9vil', 'C:\\Users\\\u00e9\\x.exe', '/tmp/\u202ex',
    '\\Windows', '\\x', '/usr/bin/x', '/home/a/.ssh/x..y', 'D:\\', 'C:\\Program Files (x86)\\x.exe', 'C:\\x\\y.', 'C:\\CON', 'C:\\x\\NUL',
  ];
  const out = new Set(base);
  // Every network prefix with a tail, and with the other separator.
  for (const pre of ['\\\\', '//', '\\/', '/\\', '\\??\\', '/??/']) for (const tail of ['', 'x', 'host\\share', 'host/share']) out.add(pre + tail);
  // Core round 7 (TestNTPrefixesEverySlashVariant): every slash spelling of
  // the UNC, device and NT namespace prefixes, generated the same way (the
  // literal extraction sees only the bases), plus case and near-miss names.
  const slashVariants = (p: string): string[] => {
    let out = [''];
    for (const ch of p) out = out.flatMap((s) => (ch === '\\' || ch === '/' ? [`${s}\\`, `${s}/`] : [s + ch]));
    return out;
  };
  for (const b of [
    '\\\\host\\share\\x', '\\\\?\\C:\\x', '\\\\?\\UNC\\host\\share\\x', '\\\\.\\pipe\\x', '\\\\.\\C:\\x',
    '\\??\\C:\\x', '\\??\\UNC\\host\\share\\x', '\\GLOBAL??\\C:\\x', '\\global??\\UNC\\host\\x', '\\??', '\\GLOBAL??',
    '\\GlObAl??\\x', '\\GLOBAL?\\x', '\\GLOBAL???\\x', '\\GLOBALx??\\x', '\\???\\x', '\\??x', '\\GLOBAL??x',
  ]) for (const v of slashVariants(b)) out.add(v);
  for (const p of ['/??\\UNC\\host\\x', '/tmp/??', 'C:\\a\\??x', '/GLOBAL', '/x/GLOBAL??/y', '/???', '/GLOBAL??', '/global??/x',
    '/GLOBAL\u0130??/x', '/\u0121LOBAL??/x', '/\uff27LOBAL??/x', '/??\u00e9', '/\u212a??']) out.add(p);
  // Drive letters at the edges of the ASCII ranges.
  for (const c of ['A', 'a', 'Z', 'z', '@', '[', '`', '{', '0', '9']) for (const sep of ['\\', '/']) out.add(`${c}:${sep}x`);
  return [...out];
})();

interface GoVerdict { path: string; from_test: boolean; local_abs: string | null; for_os: Record<string, string | null> }

export function pathsafeCrossCheck(mod: string, work: string, tmpl: string, ok: (m: string) => void): void {
  writeFileSync(join(mod, 'internal/command/pathsafe/zz_interop_vectors_test.go'), readFileSync(tmpl));
  const extra = join(work, 'pathsafe-extra.json');
  const out = join(work, 'pathsafe-verdicts.json');
  writeFileSync(extra, JSON.stringify(EXTRA_PATH_VECTORS));
  let log: string;
  try {
    log = execFileSync('go', ['test', '-count=1', '-v', '-run', '^TestInteropVectors$', './internal/command/pathsafe/'], {
      cwd: mod, encoding: 'utf8',
      env: { ...process.env, GOTOOLCHAIN: 'local', GOFLAGS: '-mod=mod', INTEROP_PATHS: extra, INTEROP_PATHSAFE_OUT: out },
    });
  } catch (err: any) {
    throw new Error(`go test TestInteropVectors failed:\n${err?.stdout ?? ''}\n${err?.stderr ?? ''}`);
  }
  if (!/--- PASS: TestInteropVectors/.test(log)) throw new Error(log);
  const verdicts: GoVerdict[] = JSON.parse(readFileSync(out, 'utf8'));
  const fromTest = verdicts.filter((v) => v.from_test);
  // The agent's own vectors (pathsafe_test.go) must be among them.
  for (const p of ['\\\\attacker\\share', '\\\\?\\UNC\\attacker\\share', '\\\\.\\pipe\\x', '\\??\\C:\\x', '/??/C:/x', 'C:x', 'C:\\x:stream', '/tmp/../etc/shadow', '/tmp/x\u0000y']) {
    assert.ok(fromTest.some((v) => v.path === p), `pathsafe_test.go vector ${JSON.stringify(p)} extracted`);
  }
  const mismatches: string[] = [];
  let refusedByGo = 0;
  for (const v of verdicts) {
    if (v.local_abs?.startsWith('other:')) mismatches.push(`${JSON.stringify(v.path)}: Go error outside the four classes: ${v.local_abs}`);
    if (localAbs(v.path) !== v.local_abs) mismatches.push(`${JSON.stringify(v.path)}: LocalAbs go=${v.local_abs} ts=${localAbs(v.path)}`);
    for (const goos of ['windows', 'linux', 'darwin']) {
      if (forOS(v.path, goos) !== v.for_os[goos]) mismatches.push(`${JSON.stringify(v.path)}: ForOS(${goos}) go=${v.for_os[goos]} ts=${forOS(v.path, goos)}`);
    }
    // The command catalogue's local_abs_path kind refuses exactly what Go refuses.
    if ((checkKind('local_abs_path', v.path) === null) !== (v.local_abs === null)) mismatches.push(`${JSON.stringify(v.path)}: checkKind disagrees with LocalAbs`);
    if (v.local_abs) refusedByGo++;
  }
  assert.deepEqual(mismatches, [], 'TS pathsafe port disagrees with Go');
  const unc = verdicts.filter((v) => /^(\\\\|\/\/|\\\/|\/\\)/.test(v.path));
  assert.ok(unc.length > 10 && unc.every((v) => v.local_abs === 'network'), 'every UNC-shaped vector is refused as network');
  ok(`go+ts: SR-04 pathsafe port: ${verdicts.length} paths (${fromTest.length} literals of pathsafe_test.go + ${verdicts.length - fromTest.length} extra; ${refusedByGo} refused) give identical verdicts in Go LocalAbs/ForOS(windows, linux, darwin) and wire/pathsafe.ts; checkKind('local_abs_path') agrees`);
}

/**
 * Alpine (apk) package version comparison (decision 15, container images),
 * following apk-tools' version rules:
 *
 *   <number>(.<number>)*[<letter>](_<suffix>[<number>])*[~<hash>][-r<number>]
 *
 * - numbers compare numerically, component by component; more components
 *   win when the shared prefix is equal (1.2 < 1.2.1);
 * - then the optional single letter (none < a < b);
 * - then each suffix in turn: _alpha < _beta < _pre < _rc < (none) <
 *   _cvs < _svn < _git < _hg < _p, and the suffix's number;
 * - then the package release -rN.
 *
 * Throws on a version it cannot parse, so the caller never matches on a
 * guess.
 */
const SUFFIX_RANK: Record<string, number> = { alpha: -4, beta: -3, pre: -2, rc: -1, cvs: 1, svn: 2, git: 3, hg: 4, p: 5 };
const RE = /^(\d+(?:\.\d+)*)([a-z]?)((?:_(?:alpha|beta|pre|rc|cvs|svn|git|hg|p)\d*)*)(?:~[0-9a-f]+)?(?:-r(\d+))?$/;

export interface ApkVersion { nums: string[]; letter: string; suffixes: { rank: number; n: number }[]; release: number }

export function parseApkVersion(v: string): ApkVersion | null {
  if (typeof v !== 'string' || v.length > 128) return null;
  const m = RE.exec(v.trim());
  if (!m) return null;
  const suffixes = [...m[3].matchAll(/_(alpha|beta|pre|rc|cvs|svn|git|hg|p)(\d*)/g)].map((x) => ({ rank: SUFFIX_RANK[x[1]], n: x[2] ? Number(x[2]) : 0 }));
  return { nums: m[1].split('.'), letter: m[2], suffixes, release: m[4] ? Number(m[4]) : 0 };
}

function cmpNumStr(a: string, b: string): number {
  const x = a.replace(/^0+(?=\d)/, '');
  const y = b.replace(/^0+(?=\d)/, '');
  if (x.length !== y.length) return x.length < y.length ? -1 : 1;
  return x < y ? -1 : x > y ? 1 : 0;
}

export function compareApk(a: string, b: string): number {
  const x = parseApkVersion(a);
  const y = parseApkVersion(b);
  if (!x || !y) throw new Error(`not an apk version: ${!x ? a : b}`);
  const n = Math.max(x.nums.length, y.nums.length);
  for (let i = 0; i < n; i++) {
    if (i >= x.nums.length) return -1;
    if (i >= y.nums.length) return 1;
    const c = cmpNumStr(x.nums[i], y.nums[i]);
    if (c) return c;
  }
  if (x.letter !== y.letter) return x.letter < y.letter ? -1 : 1;
  const s = Math.max(x.suffixes.length, y.suffixes.length);
  for (let i = 0; i < s; i++) {
    const p = x.suffixes[i] ?? { rank: 0, n: 0 };
    const q = y.suffixes[i] ?? { rank: 0, n: 0 };
    if (p.rank !== q.rank) return p.rank < q.rank ? -1 : 1;
    if (p.n !== q.n) return p.n < q.n ? -1 : 1;
  }
  return x.release === y.release ? 0 : x.release < y.release ? -1 : 1;
}

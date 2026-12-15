/**
 * CVSS helpers: the v3.0/v3.1 base score from a vector (FIRST specification
 * §7.1 with the v3.1 Roundup), and the qualitative severity of a score.
 * CVSS v4.0 scores are taken from the feed as published; no v4 calculator.
 */
const W = {
  AV: { N: 0.85, A: 0.62, L: 0.55, P: 0.2 },
  AC: { L: 0.77, H: 0.44 },
  UI: { N: 0.85, R: 0.62 },
  CIA: { H: 0.56, L: 0.22, N: 0 },
} as const;

function roundup(x: number): number {
  const i = Math.round(x * 100000);
  if (i % 10000 === 0) return i / 100000;
  return (Math.floor(i / 10000) + 1) / 10;
}

/** Base score of a `CVSS:3.x/...` vector, or null when it is not one. */
export function cvss3BaseScore(vector: string): number | null {
  if (typeof vector !== 'string' || !/^CVSS:3\.[01]\//.test(vector)) return null;
  const m: Record<string, string> = {};
  for (const part of vector.split('/').slice(1)) {
    const [k, v] = part.split(':');
    if (k && v) m[k] = v;
  }
  const av = (W.AV as any)[m.AV];
  const ac = (W.AC as any)[m.AC];
  const ui = (W.UI as any)[m.UI];
  const c = (W.CIA as any)[m.C];
  const i = (W.CIA as any)[m.I];
  const a = (W.CIA as any)[m.A];
  const s = m.S;
  if ([av, ac, ui, c, i, a].some((x) => x === undefined) || (s !== 'U' && s !== 'C')) return null;
  const pr = ({ N: 0.85, L: s === 'C' ? 0.68 : 0.62, H: s === 'C' ? 0.5 : 0.27 } as any)[m.PR];
  if (pr === undefined) return null;
  const iss = 1 - (1 - c) * (1 - i) * (1 - a);
  const impact = s === 'U' ? 6.42 * iss : 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15);
  const exploitability = 8.22 * av * ac * pr * ui;
  if (impact <= 0) return 0;
  return s === 'U' ? roundup(Math.min(impact + exploitability, 10)) : roundup(Math.min(1.08 * (impact + exploitability), 10));
}

export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'none' | 'unknown';

export function severityOfScore(score: number | null | undefined): Severity {
  if (score === null || score === undefined || Number.isNaN(Number(score))) return 'unknown';
  const s = Number(score);
  if (s >= 9) return 'critical';
  if (s >= 7) return 'high';
  if (s >= 4) return 'medium';
  if (s > 0) return 'low';
  return 'none';
}

/** Map a vendor label (Ubuntu priority, MSRC rating, RH impact) onto our scale. */
export function severityOfLabel(label: string | null | undefined): Severity {
  const l = String(label ?? '').trim().toLowerCase();
  if (['critical'].includes(l)) return 'critical';
  if (['high', 'important'].includes(l)) return 'high';
  if (['medium', 'moderate'].includes(l)) return 'medium';
  if (['low', 'negligible'].includes(l)) return 'low';
  return 'unknown';
}

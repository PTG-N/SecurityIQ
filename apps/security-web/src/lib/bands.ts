/**
 * Band presentation.
 *
 * The five score scales in SecurityIQ are NOT interchangeable — identity
 * confidence 90 is good, composite risk 90 is a catastrophe. Colour is assigned
 * per scale so a high number never reads as "good" or "bad" by reflex.
 */
type Tone = 'good' | 'info' | 'warn' | 'high' | 'crit' | 'muted';

const TONE_CLASS: Record<Tone, string> = {
  good: 'bg-emerald-50 text-emerald-700 border border-emerald-200',
  info: 'bg-sky-50 text-sky-700 border border-sky-200',
  warn: 'bg-amber-50 text-amber-800 border border-amber-200',
  high: 'bg-orange-50 text-orange-800 border border-orange-200',
  crit: 'bg-red-50 text-red-700 border border-red-200',
  muted: 'bg-slate-100 text-slate-600 border border-slate-200',
};

// Identity confidence: HIGH IS GOOD.
const IDENTITY: Record<string, Tone> = {
  TRUSTED: 'good', HIGH: 'info', PROVISIONAL: 'warn', WEAK: 'high', UNRESOLVED: 'crit',
};

// Risk scales: HIGH IS BAD.
const RISK: Record<string, Tone> = {
  LOW: 'good', GUARDED: 'info', ELEVATED: 'warn', HIGH: 'high', CRITICAL: 'crit',
  OBSERVE: 'good', REVIEW: 'info', INVESTIGATE: 'warn',
  CONTAIN_WITH_APPROVAL: 'high', IMMEDIATE_CONTROLLED_RESPONSE: 'crit',
  NORMAL: 'good', RESTRICT: 'warn', SUSPEND_PENDING_REVIEW: 'high', REVOKE_CONTAIN: 'crit',
  EXPECTED: 'good', RESTRICT_PATH: 'high', ISOLATE_CONTAIN: 'crit',
};

const STATE: Record<string, Tone> = {
  pass: 'good', fail: 'crit', error: 'warn', not_applicable: 'muted',
  P1: 'crit', P2: 'high', P3: 'warn', P4: 'muted',
  critical: 'crit', high: 'high', medium: 'warn', low: 'muted',
  known: 'good', constrained: 'high', shadow: 'crit', unowned: 'warn', inactive: 'muted',
};

export function bandClass(band?: string, scale: 'identity' | 'risk' | 'state' = 'risk'): string {
  if (!band) return TONE_CLASS.muted;
  const map = scale === 'identity' ? IDENTITY : scale === 'state' ? STATE : RISK;
  return TONE_CLASS[map[band] ?? 'muted'];
}

export function formatBand(band?: string): string {
  if (!band) return '—';
  return band.replace(/_/g, ' ');
}

/**
 * Staged patch rollouts (decision 15): devices split into waves; each
 * device's install is an ordinary INSTALL_PATCHES response action, so the
 * two-person approval and the eight decision gates still decide. A wave is
 * released only when the current one has finished within its failure
 * budget. Dependency-free.
 */
export const MAX_WAVES = 10;
export const MAX_ROLLOUT_DEVICES = 2000;

/** Split devices into `waves` waves; the first has `pilot` devices when given. */
export function splitWaves(devices: string[], waves: number, pilot?: number): string[][] {
  const list = [...new Set(devices)];
  const n = Math.max(1, Math.min(MAX_WAVES, Math.floor(waves) || 1, list.length || 1));
  if (!list.length) return [];
  const out: string[][] = [];
  let rest = list;
  if (pilot && pilot > 0 && n > 1) {
    out.push(rest.slice(0, Math.min(pilot, rest.length - 1)));
    rest = rest.slice(out[0].length);
  }
  const remaining = n - out.length;
  const size = Math.ceil(rest.length / remaining);
  for (let i = 0; i < rest.length; i += size) out.push(rest.slice(i, i + size));
  return out.filter((w) => w.length > 0);
}

const DONE_OK = new Set(['completed']);
const DONE_BAD = new Set(['failed', 'rejected', 'rolled_back']);

export interface WaveTally { total: number; succeeded: number; failed: number; pending: number }

/** Count a wave's response-action statuses. A missing action counts as pending. */
export function tally(statuses: Array<string | null | undefined>): WaveTally {
  const t: WaveTally = { total: statuses.length, succeeded: 0, failed: 0, pending: 0 };
  for (const s of statuses) {
    if (s && DONE_OK.has(s)) t.succeeded++;
    else if (s && DONE_BAD.has(s)) t.failed++;
    else t.pending++;
  }
  return t;
}

/** May the next wave be released? */
export function releaseDecision(state: string, current: number, totalWaves: number, t: WaveTally, maxFailures: number): { ok: boolean; reason: string } {
  if (state !== 'running') return { ok: false, reason: `the rollout is ${state}` };
  if (current >= totalWaves) return { ok: false, reason: 'every wave has been released' };
  if (t.pending > 0) return { ok: false, reason: `${t.pending} install(s) of wave ${current} have not finished (approve and execute them, or wait for the agents)` };
  if (t.failed > maxFailures) return { ok: false, reason: `${t.failed} install(s) of wave ${current} failed; at most ${maxFailures} may fail before the next wave` };
  return { ok: true, reason: `wave ${current} finished: ${t.succeeded} succeeded, ${t.failed} failed` };
}

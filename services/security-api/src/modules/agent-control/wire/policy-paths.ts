/**
 * SR-04 for signed policy: paths in policy sections are agent-bound too, so
 * the server refuses a UNC, device or namespace path (and the other
 * pathsafe.LocalAbs refusals) before it signs a policy. Modules re-check with
 * pathsafe.LocalAbs and pathsafe.Local (docs/agent/CONTRACTS.md "Path safety
 * for policy paths"); this only stops a bad document earlier, with a clear
 * error for the operator, instead of a refused policy on every device.
 *
 * Which keys are paths comes from CONTRACTS.md:
 * - absolute, local (LocalAbs): telemetry `fim.paths`; prevent
 *   `schedule.paths`, `quick_schedule.paths`, `canaries.extra_roots`,
 *   `allow_list.paths`; ransomguard `allow_processes`, `allow_shadow_delete`,
 *   `linux_watch_roots` (decision 17);
 * - absolute or relative to the module StateDir, or a glob (`hash_sets`,
 *   `rule_sets`, `exclusions`): never a network/device prefix, NUL/CR/LF or
 *   a `..` component, and no ':' unless it is an absolute drive path; an
 *   absolute entry must pass LocalAbs.
 *
 * Keys this file does not know are left to the module, which owns its
 * schema. Dependency-free.
 */
import { PATH_REFUSAL_MESSAGES, localAbs } from './pathsafe';
import type { PathRefusal } from './pathsafe';

type Rule = 'local_abs' | 'relative_ok';

const PATH_KEYS: Record<string, Array<{ key: string[]; rule: Rule }>> = {
  telemetry: [{ key: ['fim', 'paths'], rule: 'local_abs' }],
  prevent: [
    { key: ['schedule', 'paths'], rule: 'local_abs' },
    { key: ['quick_schedule', 'paths'], rule: 'local_abs' },
    { key: ['canaries', 'extra_roots'], rule: 'local_abs' },
    { key: ['allow_list', 'paths'], rule: 'local_abs' },
    { key: ['hash_sets'], rule: 'relative_ok' },
    { key: ['rule_sets'], rule: 'relative_ok' },
    { key: ['exclusions'], rule: 'relative_ok' },
  ],
  // Decision 17 (docs/agent/BITLOCKER-RANSOMWARE.md 3.5).
  ransomguard: [
    { key: ['allow_processes'], rule: 'local_abs' },
    { key: ['allow_shadow_delete'], rule: 'local_abs' },
    { key: ['linux_watch_roots'], rule: 'local_abs' },
  ],
};

/** An entry that may be relative or a glob: refused only for what can never be safe. */
function relativeOk(p: string): PathRefusal | null {
  const abs = localAbs(p);
  if (abs !== 'relative') return abs; // absolute (or network/chars/..): the full rules
  if (p === '') return 'relative';
  // ':' in a relative entry is a drive-relative path (`C:x`) or a stream.
  if (/[\x00\r\n:]/.test(p)) return 'chars';
  if (p.split(/[/\\]/).some((part) => part === '..')) return 'dotdot';
  return null;
}

/** Errors for the agent-bound paths of one section's JSON value; [] when fine. */
export function checkPolicySectionPaths(section: string, value: unknown): string[] {
  const rules = PATH_KEYS[section];
  if (!rules || typeof value !== 'object' || value === null || Array.isArray(value)) return [];
  const errors: string[] = [];
  for (const { key, rule } of rules) {
    let v: any = value;
    for (const k of key) v = v && typeof v === 'object' && !Array.isArray(v) ? v[k] : undefined;
    if (v === undefined || v === null) continue;
    const name = `${section}.${key.join('.')}`;
    if (!Array.isArray(v)) {
      errors.push(`${name} must be an array of paths`);
      continue;
    }
    v.forEach((p: unknown, i: number) => {
      if (typeof p !== 'string') {
        errors.push(`${name}[${i}] must be a string`);
        return;
      }
      const r = rule === 'local_abs' ? localAbs(p) : relativeOk(p);
      if (r) errors.push(`${name}[${i}] ${JSON.stringify(p.slice(0, 200))}: ${PATH_REFUSAL_MESSAGES[r]}`);
    });
  }
  return errors;
}

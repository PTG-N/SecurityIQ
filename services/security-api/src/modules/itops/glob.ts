/**
 * Product-name globs, the same syntax as the agent's `software` policy
 * section (CONTRACTS.md): case-insensitive, `*` is the only wildcard, at
 * most 256 characters, no control characters. Dependency-free.
 */
export const MAX_GLOB = 256;

export function checkGlob(glob: unknown): string | null {
  if (typeof glob !== 'string' || glob.trim() === '') return 'must be a non-empty product-name pattern';
  if (glob.length > MAX_GLOB) return `at most ${MAX_GLOB} characters`;
  // eslint-disable-next-line no-control-regex
  if (/[\x00-\x1f\x7f]/.test(glob)) return 'control characters are not allowed';
  if (/[?[\]{}]/.test(glob)) return '`*` is the only wildcard';
  if (/^\*+$/.test(glob)) return 'a pattern that matches every product is not allowed';
  return null;
}

/** Case-insensitive match where `*` matches any run of characters. */
export function globMatch(glob: string, text: string): boolean {
  const g = glob.toLowerCase();
  const t = (text ?? '').toLowerCase();
  const parts = g.split('*');
  if (parts.length === 1) return g === t;
  let pos = 0;
  for (let i = 0; i < parts.length; i++) {
    const p = parts[i];
    if (i === 0) {
      if (!t.startsWith(p)) return false;
      pos = p.length;
    } else if (i === parts.length - 1) {
      if (p === '') return true;
      return t.length - p.length >= pos && t.endsWith(p);
    } else {
      const at = t.indexOf(p, pos);
      if (at < 0) return false;
      pos = at + p.length;
    }
  }
  return true;
}

/**
 * Conservative version comparison for third-party applications (Windows
 * DisplayVersion, macOS CFBundleShortVersionString, NVD CPE bounds).
 *
 * Only the leading dotted-numeric part is compared ("121.0.1" of
 * "121.0.1 (x64)", "23.01" of "23.01.00.0"), with missing parts counted as
 * zero. Anything without a leading number is NOT comparable and returns
 * null, so the caller can refuse to match instead of guessing.
 */
export function numericParts(v: string): number[] | null {
  if (typeof v !== 'string') return null;
  const m = v.trim().replace(/^v(?=\d)/i, '').match(/^\d+(?:[._]\d+)*/);
  if (!m) return null;
  const parts = m[0].split(/[._]/).map((p) => Number(p));
  if (parts.some((p) => !Number.isSafeInteger(p))) return null;
  return parts;
}

/** <0, 0, >0, or null when either side is not comparable. */
export function compareGeneric(a: string, b: string): number | null {
  const x = numericParts(a);
  const y = numericParts(b);
  if (!x || !y) return null;
  const n = Math.max(x.length, y.length);
  for (let i = 0; i < n; i++) {
    const d = (x[i] ?? 0) - (y[i] ?? 0);
    if (d) return d > 0 ? 1 : -1;
  }
  return 0;
}

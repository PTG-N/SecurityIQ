/**
 * SR-20: hostnames an agent reports are stored, logged and shown in the
 * console, so only host-name characters are accepted: letters, digits,
 * '-', '_' (NetBIOS names) and '.', starting with a letter or digit, at most
 * 253 characters, no label over 63. No spaces, CR/LF, control or markup
 * characters. Dependency-free.
 */
const HOSTNAME_RE = /^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,252})$/;

export function validHostname(v: unknown): v is string {
  return typeof v === 'string' && HOSTNAME_RE.test(v) && v.split('.').every((l) => l.length > 0 && l.length <= 63);
}

/** For log lines: a value that failed validation, made inert (no control characters, bounded). */
export function logSafe(v: unknown, max = 80): string {
  return JSON.stringify(String(v ?? '').slice(0, max));
}

/**
 * TypeScript port of the agent's path rules
 * (agent/securityiq-agent/internal/command/pathsafe, security review SR-04).
 *
 * The control plane applies these to every agent-bound path BEFORE signing a
 * command or a policy, so a UNC, device or namespace path never leaves the
 * server: on Windows a SYSTEM process that opens `\\host\share` authenticates
 * to that host with the machine account.
 *
 * `localAbs` is `pathsafe.LocalAbs` and `forOS` is `pathsafe.ForOS`, rule for
 * rule and in the same order, returning the same refusal class as the Go
 * error (`errors.Is` target). The `__selfcheck__/interop.ts` cross-check runs
 * every string literal of `pathsafe_test.go` plus extra vectors through the
 * real Go functions and this port and requires identical verdicts.
 *
 * `pathsafe.Local` adds, on Windows, a GetDriveTypeW check (local fixed or
 * removable drive) that only the device can make; the agent re-checks.
 *
 * Dependency-free (plain TS) so the self-checks run it without node_modules.
 */

/** The Go sentinel errors: ErrNetwork, ErrRelative, ErrDotDot, ErrChars. */
export type PathRefusal = 'network' | 'relative' | 'dotdot' | 'chars';

export const PATH_REFUSAL_MESSAGES: Record<PathRefusal, string> = {
  network: 'network (UNC), device or namespace paths are not allowed',
  relative: 'must be an absolute path',
  dotdot: "path must not contain '..'",
  chars: 'path contains a forbidden character',
};

/** Go isDriveAbs: `X:\` or `X:/` with an ASCII letter X. */
export function isDriveAbs(p: string): boolean {
  if (p.length < 3 || p[1] !== ':' || (p[2] !== '\\' && p[2] !== '/')) return false;
  const c = p.charCodeAt(0) | 0x20;
  return c >= 0x61 && c <= 0x7a;
}

/** ASCII-only case fold (Go strings.EqualFold on these ASCII prefixes). */
function asciiLower(s: string): string {
  return s.replace(/[A-Z]/g, (c) => String.fromCharCode(c.charCodeAt(0) | 0x20));
}

const NT_NAMESPACES = ['\\??', '\\global??'];

/**
 * Go isNetworkOrNamespace (core round 7): a UNC, device or NT namespace
 * prefix in any mix of slashes: `\\`, `\??\` or `\GLOBAL??\` once every `/`
 * is read as `\` (also the bare `\??` and `\GLOBAL??`), case-insensitive.
 */
export function isNetworkOrNamespace(p: string): boolean {
  const n = p.replace(/\//g, '\\');
  if (n.startsWith('\\\\')) return true;
  for (const ns of NT_NAMESPACES) {
    // A match needs ASCII characters, so UTF-16 units and Go bytes agree.
    if (n.length >= ns.length && asciiLower(n.slice(0, ns.length)) === ns
      && (n.length === ns.length || n[ns.length] === '\\')) return true;
  }
  return false;
}

/**
 * pathsafe.LocalAbs: a local absolute path in Windows drive form (`C:\x`,
 * `C:/x`) or POSIX form (`/x`), whatever the OS. Null when accepted.
 */
export function localAbs(p: string): PathRefusal | null {
  if (p === '') return 'relative';
  if (/[\x00\r\n]/.test(p)) return 'chars';
  if (isNetworkOrNamespace(p)) return 'network';
  if (isDriveAbs(p)) {
    if (p.slice(2).includes(':')) return 'chars';
  } else if (!p.startsWith('/')) {
    return 'relative';
  }
  // strings.FieldsFunc on '/' and '\\': empty fields are dropped, which
  // cannot matter for the '..' test.
  if (p.split(/[/\\]/).some((part) => part === '..')) return 'dotdot';
  return null;
}

/** The GOOS values an agent ships for. */
export type AgentOS = 'windows' | 'linux' | 'darwin';

/** pathsafe.ForOS: localAbs plus the absolute form `goos` itself uses. */
export function forOS(p: string, goos: string): PathRefusal | null {
  const base = localAbs(p);
  if (base) return base;
  if (goos === 'windows') return isDriveAbs(p) ? null : 'relative';
  if (!p.startsWith('/')) return 'relative';
  if (p.includes('\\')) return 'chars';
  return null;
}

/** A message for an API answer; null when accepted. */
export function checkLocalAbsPath(p: string, goos?: string): string | null {
  const r = goos ? forOS(p, goos) : localAbs(p);
  return r ? PATH_REFUSAL_MESSAGES[r] : null;
}

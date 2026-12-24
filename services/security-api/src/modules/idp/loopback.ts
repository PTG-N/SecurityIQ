/**
 * The control plane's check of a device's loopback redirect URI (lane idp,
 * IDENTITY.md 8.3). Mirrors Go module.ValidLoopbackRedirect.
 */
export function isLoopbackRedirect(u: string): boolean {
  if (typeof u !== 'string' || u.length > 256) return false;
  let p: URL;
  try {
    p = new URL(u);
  } catch {
    return false;
  }
  if (p.protocol !== 'http:' || p.username || p.password || p.search || p.hash) return false;
  if (p.hostname !== '127.0.0.1' && p.hostname !== '[::1]') return false;
  const port = Number(p.port);
  if (!Number.isInteger(port) || port < 1 || port > 65535 || p.port === '') return false;
  if (u.includes('?') || u.includes('#')) return false;
  return p.pathname.startsWith('/') && p.pathname.length > 1;
}

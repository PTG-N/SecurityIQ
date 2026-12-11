/**
 * LOCAL PILOT / DEVELOPMENT ONLY: assumed identity attributes.
 *
 * The agent can report hostname, platform, OS version, serial and MDM, but
 * never the owner, business unit or network zone: in production those come
 * from the CMDB / HR sources. Without them a test VM (no MDM, often no
 * serial) scores about 73 identity confidence, below the 75 the decision
 * gates need to isolate or collect from it, so the local pilot stack could
 * never exercise its response actions.
 *
 * AGENT_DEV_ASSUMED_IDENTITY=<label> fills ONLY those three attributes, and
 * only where they are empty, with "<label> (assumed)". It is inert when
 * NODE_ENV=production (and loadAgentControlConfig refuses to start with it
 * set there); the readiness check reports it as an error whenever it is set.
 * The gates themselves are unchanged. Dependency-free.
 */
export const DEV_ASSUMED_IDENTITY_ENV = 'AGENT_DEV_ASSUMED_IDENTITY';

export const ASSUMED_IDENTITY_ATTRIBUTES = ['primaryOwner', 'businessUnit', 'networkZone'] as const;

/** The label to use, or null when the switch is off (always off in production). */
export function devAssumedIdentityLabel(env: Record<string, string | undefined> = process.env): string | null {
  if (env.NODE_ENV === 'production') return null;
  const raw = (env[DEV_ASSUMED_IDENTITY_ENV] ?? '').trim();
  if (!raw) return null;
  return raw.replace(/[^A-Za-z0-9 ._-]/g, '').slice(0, 40) || null;
}

/**
 * attributes with the assumed values filled in where empty, and which keys
 * were filled (recorded with the posture evidence so nobody mistakes them for
 * observed facts).
 */
export function withAssumedIdentity(
  attributes: Record<string, any>, env: Record<string, string | undefined> = process.env,
): { attributes: Record<string, any>; assumed: string[] } {
  const label = devAssumedIdentityLabel(env);
  if (!label) return { attributes, assumed: [] };
  const out = { ...attributes };
  const assumed: string[] = [];
  for (const k of ASSUMED_IDENTITY_ATTRIBUTES) {
    if (out[k] === null || out[k] === undefined || out[k] === '') {
      out[k] = `${label} (assumed)`;
      assumed.push(k);
    }
  }
  return { attributes: out, assumed };
}

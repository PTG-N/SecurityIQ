/**
 * Minimal OpenID Connect relying party (lane idp, IDENTITY.md 3, 3.1):
 * discovery, JWKS, authorization code + PKCE (S256), and ID token
 * validation with Node's crypto only. No new dependency.
 */
import { createHash, createPublicKey, randomBytes, verify as cryptoVerify, KeyObject, constants } from 'node:crypto';
import { OidcSettings } from './identity.config';

export class OidcError extends Error {
  constructor(public readonly code: string, message: string) {
    super(message);
  }
}

export interface ProviderMetadata {
  issuer: string;
  authorization_endpoint: string;
  token_endpoint: string;
  jwks_uri: string;
  end_session_endpoint?: string;
}

export type Fetch = (url: string, init?: { method?: string; headers?: Record<string, string>; body?: string; signal?: AbortSignal }) =>
  Promise<{ ok: boolean; status: number; json(): Promise<any>; text(): Promise<string> }>;

export function b64url(buf: Buffer): string {
  return buf.toString('base64url');
}

export function randomToken(bytes = 32): string {
  return b64url(randomBytes(bytes));
}

export function sha256Hex(s: string): string {
  return createHash('sha256').update(s).digest('hex');
}

export function pkceChallenge(verifier: string): string {
  return b64url(createHash('sha256').update(verifier).digest());
}

const CACHE_MS = 60 * 60 * 1000;
const SKEW_S = 300;

export class OidcClient {
  private meta: { at: number; value: ProviderMetadata } | null = null;
  private keys: { at: number; byKid: Map<string, KeyObject>; all: KeyObject[] } | null = null;

  constructor(private readonly cfg: OidcSettings, private readonly fetcher: Fetch = (globalThis.fetch as any), private readonly clock = () => Date.now()) {}

  get settings(): OidcSettings { return this.cfg; }

  private async getJson(url: string): Promise<any> {
    const ctl = new AbortController();
    const t = setTimeout(() => ctl.abort(), 10_000);
    try {
      const r = await this.fetcher(url, { signal: ctl.signal, headers: { accept: 'application/json' } });
      if (!r.ok) throw new OidcError('provider_unreachable', `GET ${url}: HTTP ${r.status}`);
      return await r.json();
    } catch (err) {
      if (err instanceof OidcError) throw err;
      throw new OidcError('provider_unreachable', `GET ${url}: ${(err as Error).message}`);
    } finally {
      clearTimeout(t);
    }
  }

  async metadata(): Promise<ProviderMetadata> {
    if (this.meta && this.clock() - this.meta.at < CACHE_MS) return this.meta.value;
    const m = await this.getJson(`${this.cfg.issuer}/.well-known/openid-configuration`);
    if (!m || m.issuer !== this.cfg.issuer) {
      throw new OidcError('provider_misconfigured', `discovery issuer ${m?.issuer} is not ${this.cfg.issuer}`);
    }
    for (const k of ['authorization_endpoint', 'token_endpoint', 'jwks_uri']) {
      if (typeof m[k] !== 'string' || !/^https?:\/\//.test(m[k])) throw new OidcError('provider_misconfigured', `discovery has no ${k}`);
    }
    this.meta = { at: this.clock(), value: m };
    return m;
  }

  private async loadKeys(force: boolean) {
    if (!force && this.keys && this.clock() - this.keys.at < CACHE_MS) return this.keys;
    const m = await this.metadata();
    const jwks = await this.getJson(m.jwks_uri);
    const byKid = new Map<string, KeyObject>();
    const all: KeyObject[] = [];
    for (const jwk of Array.isArray(jwks?.keys) ? jwks.keys : []) {
      if (jwk?.use && jwk.use !== 'sig') continue;
      if (jwk?.kty !== 'RSA' && jwk?.kty !== 'EC') continue;
      try {
        const key = createPublicKey({ key: jwk, format: 'jwk' });
        all.push(key);
        if (typeof jwk.kid === 'string') byKid.set(jwk.kid, key);
      } catch {
        // an unusable key is skipped, never trusted
      }
    }
    this.keys = { at: this.clock(), byKid, all };
    return this.keys;
  }

  /** The authorization request URL. */
  async authorizeUrl(p: { state: string; nonce: string; verifier: string; claims?: unknown; prompt?: string }): Promise<string> {
    const m = await this.metadata();
    const u = new URL(m.authorization_endpoint);
    u.searchParams.set('response_type', 'code');
    u.searchParams.set('client_id', this.cfg.clientId);
    u.searchParams.set('redirect_uri', this.cfg.redirectUri);
    u.searchParams.set('scope', this.cfg.scopes.join(' '));
    u.searchParams.set('state', p.state);
    u.searchParams.set('nonce', p.nonce);
    u.searchParams.set('code_challenge', pkceChallenge(p.verifier));
    u.searchParams.set('code_challenge_method', 'S256');
    if (p.claims) u.searchParams.set('claims', JSON.stringify(p.claims));
    if (p.prompt) u.searchParams.set('prompt', p.prompt);
    return u.toString();
  }

  /** Exchange a code for tokens (client_secret_post); returns the raw ID token. */
  async exchange(code: string, verifier: string): Promise<string> {
    const m = await this.metadata();
    const body = new URLSearchParams({
      grant_type: 'authorization_code', code, redirect_uri: this.cfg.redirectUri, code_verifier: verifier,
      client_id: this.cfg.clientId, client_secret: this.cfg.clientSecret,
    });
    const ctl = new AbortController();
    const t = setTimeout(() => ctl.abort(), 10_000);
    let r;
    try {
      r = await this.fetcher(m.token_endpoint, {
        method: 'POST', signal: ctl.signal,
        headers: { 'content-type': 'application/x-www-form-urlencoded', accept: 'application/json' }, body: body.toString(),
      });
    } catch (err) {
      throw new OidcError('provider_unreachable', `token endpoint: ${(err as Error).message}`);
    } finally {
      clearTimeout(t);
    }
    let j: any = null;
    try { j = await r.json(); } catch { j = null; }
    if (!r.ok) throw new OidcError('token_exchange_failed', `token endpoint HTTP ${r.status}: ${String(j?.error ?? '').slice(0, 80)}`);
    if (typeof j?.id_token !== 'string') throw new OidcError('token_exchange_failed', 'no id_token in the token response');
    return j.id_token;
  }

  /** Validate an ID token (IDENTITY.md 3.1); returns its claims. */
  async verifyIdToken(idToken: string, nonce: string): Promise<Record<string, any>> {
    const parts = idToken.split('.');
    if (parts.length !== 3) throw new OidcError('invalid_token', 'not a JWS compact token');
    let header: any;
    let claims: any;
    try {
      header = JSON.parse(Buffer.from(parts[0], 'base64url').toString('utf8'));
      claims = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));
    } catch {
      throw new OidcError('invalid_token', 'unreadable token');
    }
    const alg = String(header?.alg ?? '');
    if (!this.cfg.allowedAlgs.includes(alg)) throw new OidcError('invalid_token', `algorithm ${alg || 'none'} is not allowed`);
    const signed = Buffer.from(`${parts[0]}.${parts[1]}`);
    const sig = Buffer.from(parts[2], 'base64url');
    const check = (key: KeyObject): boolean => {
      try {
        if (alg === 'RS256') return key.asymmetricKeyType === 'rsa' && cryptoVerify('sha256', signed, key, sig);
        if (alg === 'PS256') {
          return key.asymmetricKeyType === 'rsa'
            && cryptoVerify('sha256', signed, { key, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: 32 }, sig);
        }
        if (alg === 'ES256') return key.asymmetricKeyType === 'ec' && cryptoVerify('sha256', signed, { key, dsaEncoding: 'ieee-p1363' }, sig);
      } catch {
        return false;
      }
      return false;
    };
    const kid = typeof header.kid === 'string' ? header.kid : null;
    let keys = await this.loadKeys(false);
    let candidates = kid ? (keys.byKid.get(kid) ? [keys.byKid.get(kid)!] : []) : keys.all;
    if (kid && !candidates.length) {
      keys = await this.loadKeys(true); // key rotation: refetch once
      candidates = keys.byKid.get(kid) ? [keys.byKid.get(kid)!] : [];
    }
    if (!candidates.some(check)) throw new OidcError('invalid_token', 'signature does not verify with the provider keys');

    const now = Math.floor(this.clock() / 1000);
    if (claims.iss !== this.cfg.issuer) throw new OidcError('invalid_token', 'wrong issuer');
    const aud = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
    if (!aud.includes(this.cfg.clientId)) throw new OidcError('invalid_token', 'wrong audience');
    if (aud.length > 1 && claims.azp !== undefined && claims.azp !== this.cfg.clientId) throw new OidcError('invalid_token', 'wrong azp');
    if (typeof claims.exp !== 'number' || claims.exp <= now - SKEW_S / 5) throw new OidcError('invalid_token', 'expired');
    if (typeof claims.iat === 'number' && claims.iat > now + SKEW_S) throw new OidcError('invalid_token', 'issued in the future');
    if (typeof claims.nbf === 'number' && claims.nbf > now + SKEW_S) throw new OidcError('invalid_token', 'not yet valid');
    if (typeof claims.nonce !== 'string' || claims.nonce !== nonce) throw new OidcError('invalid_token', 'nonce mismatch');
    if (this.cfg.expectedTid && claims.tid !== this.cfg.expectedTid) throw new OidcError('invalid_token', 'token from another directory (tid)');
    if (typeof claims.sub !== 'string' || !claims.sub) throw new OidcError('invalid_token', 'no subject');
    return claims;
  }

  async endSessionUrl(idTokenHint?: string): Promise<string | null> {
    try {
      const m = await this.metadata();
      if (!m.end_session_endpoint) return null;
      const u = new URL(m.end_session_endpoint);
      u.searchParams.set('client_id', this.cfg.clientId);
      if (this.cfg.postLogoutRedirectUri) u.searchParams.set('post_logout_redirect_uri', this.cfg.postLogoutRedirectUri);
      if (idTokenHint) u.searchParams.set('id_token_hint', idTokenHint);
      return u.toString();
    } catch {
      return null;
    }
  }
}

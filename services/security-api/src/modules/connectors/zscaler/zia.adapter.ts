import {
  PageResult, ZscalerClient, ZscalerClientOptions,
} from './zscaler-client';

/**
 * ZIA product adapter — foundation only (Zscaler Part 1 §5).
 *
 * Part 1 is explicit that advanced ZIA capability belongs to Part 2, so this
 * implements exactly what the foundation needs: authenticate, prove
 * reachability, and read the three inventories the canonical model has tables
 * for (users, locations, applications).
 *
 * No web-log retrieval, no policy evaluation, no DLP, no sandbox. Those are
 * Part 2, and stubbing them now would produce the placeholder surface §18
 * warns against.
 *
 * AUTHENTICATION uses ZIA's documented session scheme: an obfuscated API key
 * derived from a timestamp, exchanged for a session cookie that is then sent on
 * subsequent calls. This is the published integration contract for API clients;
 * nothing here reproduces Zscaler's internal implementation.
 */

export interface ZiaConfig {
  baseUrl: string;
  username: string;
  password: string;
  apiKey: string;
  cloud?: string;
  timeoutMs?: number;
}

export interface ZiaSession {
  cookie: string;
  expiresAt: number;
}

/** Sessions are dropped early so a call never races the server's expiry. */
const SESSION_TTL_MS = 20 * 60 * 1000;
const SESSION_SAFETY_MS = 60 * 1000;

export class ZiaAdapter extends ZscalerClient {
  private session: ZiaSession | null = null;

  constructor(private readonly zia: ZiaConfig) {
    const options: ZscalerClientOptions = {
      baseUrl: zia.baseUrl,
      product: 'ZIA',
      apiVersion: 'v1',
      timeoutMs: zia.timeoutMs ?? 15_000,
    };
    super(options);
  }

  /**
   * ZIA's documented key obfuscation.
   *
   * The timestamp is the authoritative input: the server recomputes this from
   * the timestamp we send, so clock skew shows up as an auth failure rather
   * than a network error — which is precisely why auth failures are reported
   * as their own health state.
   */
  static obfuscateApiKey(apiKey: string, timestamp: string): string {
    const n = timestamp.slice(-6);
    const r = String(Number(n) >> 1).padStart(6, '0');

    let key = '';
    for (let i = 0; i < n.length; i += 1) {
      key += apiKey.charAt(Number(n.charAt(i)));
    }
    for (let i = 0; i < r.length; i += 1) {
      key += apiKey.charAt(Number(r.charAt(i)) + 2);
    }
    return key;
  }

  protected async authenticate(): Promise<Record<string, string>> {
    if (this.session && this.session.expiresAt > Date.now() + SESSION_SAFETY_MS) {
      return { Cookie: this.session.cookie };
    }

    const timestamp = String(Date.now());
    const obfuscated = ZiaAdapter.obfuscateApiKey(this.zia.apiKey, timestamp);

    const res = await fetch(`${this.zia.baseUrl.replace(/\/$/, '')}/authenticatedSession`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
      body: JSON.stringify({
        apiKey: obfuscated,
        username: this.zia.username,
        password: this.zia.password,
        timestamp,
      }),
    });

    if (!res.ok) {
      // Deliberately does not echo the response body — an auth endpoint's error
      // payload is exactly where a credential is most likely to be reflected.
      throw new Error(`session establishment returned ${res.status}`);
    }

    const cookie = res.headers.get('set-cookie');
    if (!cookie) throw new Error('session established but no cookie was returned');

    this.session = {
      cookie: cookie.split(';')[0],
      expiresAt: Date.now() + SESSION_TTL_MS,
    };
    return { Cookie: this.session.cookie };
  }

  protected invalidateAuth(): void {
    this.session = null;
  }

  /** Cheap reachability probe for the health check (§16). */
  async probe(): Promise<string> {
    const status = await this.request<{ orgId?: number; orgName?: string }>('/status');
    return status?.orgName
      ? `Connected to ${status.orgName}`
      : 'Connected; session established';
  }

  // ── Inventory reads (§7, §9, §10) ─────────────────────────────────────────

  async *users(pageSize = 100): AsyncGenerator<ZiaUser[], void, undefined> {
    yield* this.paginate<ZiaUser>(async (page) => {
      const items = await this.request<ZiaUser[]>(
        `/users?page=${page}&pageSize=${pageSize}`,
      ) ?? [];
      return this.pageOf(items, page, pageSize);
    });
  }

  async *locations(pageSize = 100): AsyncGenerator<ZiaLocation[], void, undefined> {
    yield* this.paginate<ZiaLocation>(async (page) => {
      const items = await this.request<ZiaLocation[]>(
        `/locations?page=${page}&pageSize=${pageSize}`,
      ) ?? [];
      return this.pageOf(items, page, pageSize);
    });
  }

  async *applications(pageSize = 100): AsyncGenerator<ZiaApplication[], void, undefined> {
    yield* this.paginate<ZiaApplication>(async (page) => {
      const items = await this.request<ZiaApplication[]>(
        `/cloudApplications/lite?page=${page}&pageSize=${pageSize}`,
      ) ?? [];
      return this.pageOf(items, page, pageSize);
    });
  }

  /**
   * ZIA signals the end of a collection by returning a short page rather than
   * a cursor, so a full page means "ask for another" and anything less means
   * this was the last.
   */
  private pageOf<T>(items: T[], page: number, pageSize: number): PageResult<T> {
    return items.length < pageSize
      ? { items }
      : { items, nextPage: page + 1 };
  }
}

// ── Source shapes, kept minimal and local ───────────────────────────────────
// Only the fields the canonical model actually consumes. Mirroring the vendor's
// full payload here would leak vendor structure through the application, which
// §1 exists to prevent — `rawEvent`/`metadata` carry anything else.

export interface ZiaUser {
  id: number;
  name: string;
  email?: string;
  department?: { id: number; name: string };
  groups?: { id: number; name: string }[];
  adminUser?: boolean;
}

export interface ZiaLocation {
  id: number;
  name: string;
  country?: string;
  tz?: string;
  ipAddresses?: string[];
  parentId?: number;
}

export interface ZiaApplication {
  id?: number;
  val?: number;
  name?: string;
  nameL10nTag?: boolean;
}

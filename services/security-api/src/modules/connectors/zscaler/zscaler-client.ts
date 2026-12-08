import { Logger } from '@nestjs/common';

/**
 * Reusable Zscaler API client (Zscaler Part 1 §4).
 *
 * This is an API CLIENT for talking to a Zscaler tenant. It contains no Zscaler
 * code, branding or internal architecture — only the request semantics any
 * caller of a documented HTTP API must implement.
 *
 * Zscaler products do not share an authentication scheme: ZIA uses an obfuscated
 * API key plus a session cookie, ZPA uses OAuth2 client credentials, ZDX uses a
 * signed key exchange. §4 says not to assume they are identical, so auth is an
 * abstract method and each product adapter supplies its own.
 *
 * Four behaviours that matter operationally:
 *
 *   AUTH IS DISTINGUISHED FROM UNREACHABLE. A 401/403 is not a network problem
 *   and must not be reported as one — the operator fix is completely different.
 *
 *   429 IS OBEYED, NOT RETRIED BLINDLY. Retry-After is honoured when present.
 *   Hammering a rate-limited security API is how an integration gets an org
 *   throttled or blocked.
 *
 *   ONLY IDEMPOTENT VERBS RETRY. Retrying a POST after a timeout can duplicate
 *   whatever it created; the client cannot know, so it does not guess.
 *
 *   SECRETS NEVER REACH A LOG. §4 and §14 both require this, so redaction lives
 *   in the client rather than depending on every caller remembering.
 */

export class ZscalerAuthError extends Error {
  readonly kind = 'auth';
  constructor(message: string, readonly status: number) {
    super(message);
    this.name = 'ZscalerAuthError';
  }
}

export class ZscalerRateLimitError extends Error {
  readonly kind = 'rate_limit';
  constructor(message: string, readonly retryAfterMs: number) {
    super(message);
    this.name = 'ZscalerRateLimitError';
  }
}

export class ZscalerApiError extends Error {
  readonly kind = 'api';
  constructor(message: string, readonly status: number) {
    super(message);
    this.name = 'ZscalerApiError';
  }
}

export interface ZscalerClientOptions {
  baseUrl: string;
  /** ZIA | ZPA | ZDX — used for logging and health attribution. */
  product: string;
  apiVersion?: string;
  timeoutMs?: number;
  maxRetries?: number;
  /** Ceiling on honoured Retry-After, so a hostile header cannot hang a sync. */
  maxBackoffMs?: number;
}

export interface PageResult<T> {
  items: T[];
  /** Absent when the caller has reached the end. */
  nextPage?: number;
}

/**
 * Anything that looks like a credential, in any casing.
 *
 * The scheme alternative (`Bearer <token>`) must come BEFORE the bare-token
 * alternative. Without it `Authorization: Bearer xyz` matched only as far as
 * "Bearer" — the value stopped at the first space — and the token itself
 * survived into the log. Caught by test, not by review.
 */
const SECRET_PATTERN =
  /("?(?:api[_-]?key|apikey|password|secret|token|client[_-]?secret|authorization|cookie|jsessionid)"?\s*[:=]\s*)("[^"]*"|'[^']*'|(?:Bearer|Basic|Token|Digest)\s+\S+|[^,\s&}]+)/gi;

/** Redact before anything reaches a log or an error message. */
export function redactSecrets(input: string): string {
  return input.replace(SECRET_PATTERN, (_m, key) => `${key}"[REDACTED]"`);
}

export abstract class ZscalerClient {
  protected readonly logger: Logger;
  private readonly timeoutMs: number;
  private readonly maxRetries: number;
  private readonly maxBackoffMs: number;

  /** Wall-clock of the last call that actually succeeded (§16). */
  lastSuccessAt: Date | null = null;
  lastLatencyMs: number | null = null;
  lastError: string | null = null;

  constructor(protected readonly options: ZscalerClientOptions) {
    this.logger = new Logger(`zscaler:${options.product.toLowerCase()}`);
    this.timeoutMs = options.timeoutMs ?? 15_000;
    this.maxRetries = options.maxRetries ?? 3;
    this.maxBackoffMs = options.maxBackoffMs ?? 30_000;
  }

  /**
   * Product-specific authentication.
   *
   * Returns the headers to attach. Implementations are responsible for caching
   * their own token or session and refreshing it when it expires.
   */
  protected abstract authenticate(): Promise<Record<string, string>>;

  /** Called when the API rejects our credentials, so a cached token is dropped. */
  protected abstract invalidateAuth(): void;

  /**
   * One request, with retry, backoff and rate-limit handling.
   *
   * Retries only GET and HEAD. A timed-out POST may well have been applied on
   * the far side; replaying it is how duplicates are created.
   */
  protected async request<T>(
    path: string,
    init: RequestInit = {},
    attempt = 0,
  ): Promise<T> {
    const method = (init.method ?? 'GET').toUpperCase();
    const idempotent = method === 'GET' || method === 'HEAD';
    const url = `${this.options.baseUrl.replace(/\/$/, '')}${path}`;
    const started = Date.now();

    let authHeaders: Record<string, string>;
    try {
      authHeaders = await this.authenticate();
    } catch (err) {
      this.lastError = redactSecrets(String(err));
      throw new ZscalerAuthError(`Authentication failed: ${this.lastError}`, 401);
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);

    try {
      const res = await fetch(url, {
        ...init,
        signal: controller.signal,
        headers: { Accept: 'application/json', ...authHeaders, ...(init.headers ?? {}) },
      });

      this.lastLatencyMs = Date.now() - started;

      // ── Credentials rejected ────────────────────────────────────────────
      if (res.status === 401 || res.status === 403) {
        this.invalidateAuth();
        // One retry only: a stale cached session is worth re-establishing once,
        // but wrong credentials retried in a loop can lock the account out.
        if (attempt === 0 && idempotent) {
          return this.request<T>(path, init, attempt + 1);
        }
        this.lastError = `${res.status} ${res.statusText}`;
        throw new ZscalerAuthError(
          `Zscaler ${this.options.product} rejected our credentials (${res.status})`,
          res.status,
        );
      }

      // ── Rate limited ────────────────────────────────────────────────────
      if (res.status === 429) {
        const retryAfterMs = this.parseRetryAfter(res.headers.get('Retry-After'), attempt);
        if (attempt < this.maxRetries && idempotent) {
          this.logger.warn(
            `rate limited on ${method} ${path}; waiting ${retryAfterMs}ms (attempt ${attempt + 1}/${this.maxRetries})`,
          );
          await sleep(retryAfterMs);
          return this.request<T>(path, init, attempt + 1);
        }
        this.lastError = 'rate limited';
        throw new ZscalerRateLimitError(
          `Zscaler ${this.options.product} rate limit not cleared after ${attempt} retries`,
          retryAfterMs,
        );
      }

      // ── Server-side failure: worth retrying ─────────────────────────────
      if (res.status >= 500 && attempt < this.maxRetries && idempotent) {
        const backoff = this.backoffFor(attempt);
        this.logger.warn(`${res.status} on ${method} ${path}; retrying in ${backoff}ms`);
        await sleep(backoff);
        return this.request<T>(path, init, attempt + 1);
      }

      if (!res.ok) {
        const body = redactSecrets((await res.text().catch(() => '')).slice(0, 300));
        this.lastError = `${res.status} ${res.statusText}`;
        throw new ZscalerApiError(
          `Zscaler ${this.options.product} ${method} ${path} returned ${res.status}: ${body}`,
          res.status,
        );
      }

      this.lastSuccessAt = new Date();
      this.lastError = null;

      // A 204 carries no body; parsing it would throw on success.
      if (res.status === 204) return undefined as T;
      const text = await res.text();
      if (!text) return undefined as T;

      try {
        return JSON.parse(text) as T;
      } catch {
        throw new ZscalerApiError(
          `Zscaler ${this.options.product} returned a non-JSON body for ${path}`,
          res.status,
        );
      }
    } catch (err: any) {
      if (err instanceof ZscalerAuthError
        || err instanceof ZscalerRateLimitError
        || err instanceof ZscalerApiError) {
        throw err;
      }

      // Abort means our own timeout fired.
      if (err?.name === 'AbortError') {
        if (attempt < this.maxRetries && idempotent) {
          const backoff = this.backoffFor(attempt);
          await sleep(backoff);
          return this.request<T>(path, init, attempt + 1);
        }
        this.lastError = `timeout after ${this.timeoutMs}ms`;
        throw new ZscalerApiError(
          `Zscaler ${this.options.product} timed out after ${this.timeoutMs}ms on ${path}`,
          408,
        );
      }

      this.lastError = redactSecrets(String(err?.message ?? err));
      throw new ZscalerApiError(
        `Zscaler ${this.options.product} request failed: ${this.lastError}`,
        0,
      );
    } finally {
      clearTimeout(timer);
    }
  }

  /**
   * Walk a paginated collection (§17).
   *
   * Bounded by `maxPages`. An unbounded loop against a paginated API is how a
   * sync turns into an outage — either ours or the vendor's.
   */
  protected async *paginate<T>(
    fetchPage: (page: number) => Promise<PageResult<T>>,
    maxPages = 100,
  ): AsyncGenerator<T[], void, undefined> {
    let page = 1;
    let pages = 0;

    while (pages < maxPages) {
      const result = await fetchPage(page);
      if (result.items.length === 0) return;
      yield result.items;
      pages += 1;
      if (result.nextPage === undefined) return;
      page = result.nextPage;
    }

    this.logger.warn(
      `pagination stopped at the ${maxPages}-page ceiling; results are incomplete`,
    );
  }

  /** Honour Retry-After when sane, otherwise exponential backoff. */
  private parseRetryAfter(header: string | null, attempt: number): number {
    if (header) {
      const seconds = Number(header);
      if (Number.isFinite(seconds) && seconds >= 0) {
        return Math.min(seconds * 1000, this.maxBackoffMs);
      }
      const date = Date.parse(header);
      if (!Number.isNaN(date)) {
        return Math.min(Math.max(date - Date.now(), 0), this.maxBackoffMs);
      }
    }
    return this.backoffFor(attempt);
  }

  /** Exponential backoff with jitter, so parallel syncs do not resonate. */
  private backoffFor(attempt: number): number {
    const base = Math.min(1000 * 2 ** attempt, this.maxBackoffMs);
    return Math.floor(base / 2 + Math.random() * (base / 2));
  }
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

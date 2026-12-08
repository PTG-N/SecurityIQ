import { ZiaAdapter } from './zia.adapter';
import { ZscalerConnector } from './zscaler.connector';
import {
  ZscalerApiError, ZscalerAuthError, ZscalerClient, ZscalerRateLimitError, redactSecrets,
} from './zscaler-client';

/**
 * Zscaler client tests (Zscaler Part 1 §19).
 *
 * Mocks only — there is no Zscaler tenant to talk to, and §19 says to use mocks
 * for tests regardless. Nothing here asserts that the integration WORKS against
 * a real org; it asserts that the request semantics are right, which is a
 * different and weaker claim, made deliberately.
 */

/** A minimal client that exposes `request` and a fixed auth header. */
class TestClient extends ZscalerClient {
  authCalls = 0;
  invalidations = 0;

  constructor(overrides: Partial<ConstructorParameters<typeof ZscalerClient>[0]> = {}) {
    super({ baseUrl: 'https://zsapi.test', product: 'TEST', maxRetries: 2, ...overrides });
  }

  protected async authenticate(): Promise<Record<string, string>> {
    this.authCalls += 1;
    return { Cookie: 'JSESSIONID=abc' };
  }

  protected invalidateAuth(): void {
    this.invalidations += 1;
  }

  call<T>(path: string, init?: RequestInit) {
    return this.request<T>(path, init);
  }

  pages<T>(fetchPage: (p: number) => Promise<{ items: T[]; nextPage?: number }>, max = 10) {
    return this.paginate<T>(fetchPage, max);
  }
}

function response(status: number, body: unknown = {}, headers: Record<string, string> = {}) {
  return {
    ok: status >= 200 && status < 300,
    status,
    statusText: String(status),
    headers: { get: (k: string) => headers[k] ?? headers[k.toLowerCase()] ?? null },
    text: async () => (typeof body === 'string' ? body : JSON.stringify(body)),
  } as unknown as Response;
}

describe('secret redaction (§4, §14)', () => {
  it('redacts every credential-shaped field', () => {
    const raw = '{"username":"svc","password":"hunter2","apiKey":"AAA","token":"eyJ0"}';
    const out = redactSecrets(raw);
    expect(out).not.toContain('hunter2');
    expect(out).not.toContain('AAA');
    expect(out).not.toContain('eyJ0');
    expect(out).toContain('svc');
  });

  it('redacts regardless of casing or separator', () => {
    expect(redactSecrets('Api-Key = SECRETVAL')).not.toContain('SECRETVAL');
    expect(redactSecrets('client_secret: topsecret')).not.toContain('topsecret');
    expect(redactSecrets('Authorization: Bearer xyz123')).not.toContain('xyz123');
  });
});

describe('ZIA key obfuscation', () => {
  it('is deterministic for a given timestamp', () => {
    const key = 'abcdefghijklmnop';
    const a = ZiaAdapter.obfuscateApiKey(key, '1735820000000');
    const b = ZiaAdapter.obfuscateApiKey(key, '1735820000000');
    expect(a).toBe(b);
    expect(a.length).toBe(12);
  });

  it('changes when the timestamp changes', () => {
    const key = 'abcdefghijklmnop';
    expect(ZiaAdapter.obfuscateApiKey(key, '1735820000000'))
      .not.toBe(ZiaAdapter.obfuscateApiKey(key, '1735820999999'));
  });
});

describe('request semantics (§4)', () => {
  let fetchMock: jest.SpyInstance;
  afterEach(() => fetchMock?.mockRestore());

  it('returns parsed JSON on success', async () => {
    fetchMock = jest.spyOn(global, 'fetch' as any)
      .mockResolvedValue(response(200, { orgName: 'Acme' }));
    const client = new TestClient();
    await expect(client.call('/status')).resolves.toEqual({ orgName: 'Acme' });
    expect(client.lastSuccessAt).toBeInstanceOf(Date);
  });

  it('raises an AUTH error, not a network error, on 401', async () => {
    fetchMock = jest.spyOn(global, 'fetch' as any).mockResolvedValue(response(401));
    const client = new TestClient();
    // Auth failure and unreachable demand different operator responses, so the
    // client must never collapse one into the other.
    await expect(client.call('/status')).rejects.toBeInstanceOf(ZscalerAuthError);
    expect(client.invalidations).toBeGreaterThan(0);
  });

  it('retries a 401 exactly once before giving up', async () => {
    fetchMock = jest.spyOn(global, 'fetch' as any).mockResolvedValue(response(403));
    const client = new TestClient();
    await expect(client.call('/status')).rejects.toBeInstanceOf(ZscalerAuthError);
    // One original + one retry. More would risk locking the account out.
    expect(fetchMock).toHaveBeenCalledTimes(2);
  });

  it('honours Retry-After on 429 and then succeeds', async () => {
    fetchMock = jest.spyOn(global, 'fetch' as any)
      .mockResolvedValueOnce(response(429, {}, { 'Retry-After': '0' }))
      .mockResolvedValueOnce(response(200, { ok: true }));
    const client = new TestClient();
    await expect(client.call('/users')).resolves.toEqual({ ok: true });
    expect(fetchMock).toHaveBeenCalledTimes(2);
  });

  it('gives up with a rate-limit error when 429 never clears', async () => {
    fetchMock = jest.spyOn(global, 'fetch' as any)
      .mockResolvedValue(response(429, {}, { 'Retry-After': '0' }));
    const client = new TestClient({ maxRetries: 2 });
    await expect(client.call('/users')).rejects.toBeInstanceOf(ZscalerRateLimitError);
  });

  it('retries 5xx on GET', async () => {
    fetchMock = jest.spyOn(global, 'fetch' as any)
      .mockResolvedValueOnce(response(503))
      .mockResolvedValueOnce(response(200, { ok: true }));
    const client = new TestClient();
    await expect(client.call('/users')).resolves.toEqual({ ok: true });
  });

  it('does NOT retry a POST', async () => {
    fetchMock = jest.spyOn(global, 'fetch' as any).mockResolvedValue(response(503));
    const client = new TestClient();
    // Replaying a non-idempotent call can duplicate whatever it created.
    await expect(client.call('/things', { method: 'POST' }))
      .rejects.toBeInstanceOf(ZscalerApiError);
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it('handles a 204 without trying to parse a body', async () => {
    fetchMock = jest.spyOn(global, 'fetch' as any).mockResolvedValue(response(204, ''));
    const client = new TestClient();
    await expect(client.call('/thing')).resolves.toBeUndefined();
  });

  it('keeps secrets out of error messages', async () => {
    fetchMock = jest.spyOn(global, 'fetch' as any)
      .mockResolvedValue(response(400, '{"apiKey":"LEAKED","error":"bad"}'));
    const client = new TestClient();
    await expect(client.call('/x')).rejects.toThrow(/REDACTED/);
    await expect(client.call('/x')).rejects.not.toThrow(/LEAKED/);
  });
});

describe('pagination (§17)', () => {
  it('stops when a short page arrives', async () => {
    const client = new TestClient();
    const seen: number[] = [];
    for await (const batch of client.pages(async (page) => {
      seen.push(page);
      return page < 3 ? { items: [page], nextPage: page + 1 } : { items: [page] };
    })) {
      expect(batch.length).toBe(1);
    }
    expect(seen).toEqual([1, 2, 3]);
  });

  it('stops immediately on an empty page', async () => {
    const client = new TestClient();
    const batches: unknown[] = [];
    for await (const b of client.pages(async () => ({ items: [] }))) batches.push(b);
    expect(batches).toEqual([]);
  });

  it('refuses to loop past the page ceiling', async () => {
    const client = new TestClient();
    let calls = 0;
    // A page that always says "there is another" would otherwise never end.
    for await (const _ of client.pages(async (p) => {
      calls += 1;
      return { items: [p], nextPage: p + 1 };
    }, 5)) { /* drain */ }
    expect(calls).toBe(5);
  });
});

describe('health states (§16)', () => {
  it('reports NOT_CONFIGURED with the missing keys named', async () => {
    const connector = new ZscalerConnector({});
    const report = await connector.detailedHealth();
    expect(report.health).toBe('NOT_CONFIGURED');
    expect(report.detail).toContain('ZSCALER_ZIA_API_URL');
    // §18 — absence of configuration must never render as a statistic.
    expect(report.apiLatencyMs).toBeNull();
    expect(report.lastSuccessAt).toBeNull();
  });

  it('is not configured when only some credentials are present', async () => {
    const connector = new ZscalerConnector({
      ZSCALER_ZIA_API_URL: 'https://zsapi.test',
      ZSCALER_ZIA_USERNAME: 'svc',
      // password and api key deliberately absent
    });
    const report = await connector.detailedHealth();
    expect(report.health).toBe('NOT_CONFIGURED');
  });

  it('maps NOT_CONFIGURED onto the shared connector view', async () => {
    const status = await new ZscalerConnector({}).health();
    expect(status.health).toBe('not_configured');
    expect(status.configured).toBe(false);
  });

  it('collects nothing in Part 1 rather than inventing observations', async () => {
    await expect(new ZscalerConnector({}).collect(new Date())).resolves.toEqual([]);
  });
});

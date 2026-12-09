import { PassThrough } from 'stream';
import { readBoundedBody } from './raw-body';
import { TokenBucketLimiter } from './rate-limit';

function req(headers: Record<string, string> = {}) {
  return Object.assign(new PassThrough(), { headers });
}

describe('readBoundedBody (raw chunk bodies)', () => {
  it('reads the whole body', async () => {
    const r = req({ 'content-length': '5' });
    const p = readBoundedBody(r, 10);
    r.end(Buffer.from('hello'));
    expect((await p).toString()).toBe('hello');
  });

  it('refuses a declared length over the cap before reading (413) and a malformed one (400)', async () => {
    await expect(readBoundedBody(req({ 'content-length': '11' }), 10)).rejects.toMatchObject({ status: 413 });
    await expect(readBoundedBody(req({ 'content-length': 'x' }), 10)).rejects.toMatchObject({ status: 400 });
  });

  it('refuses a body that grows past the cap without a length (413)', async () => {
    const r = req();
    const p = readBoundedBody(r, 10);
    r.write(Buffer.alloc(6));
    r.write(Buffer.alloc(6));
    await expect(p).rejects.toMatchObject({ status: 413 });
  });

  it('refuses a stalled body (408)', async () => {
    const r = req();
    const p = readBoundedBody(r, 10, 30);
    r.write(Buffer.alloc(2));
    await expect(p).rejects.toMatchObject({ status: 408 });
  });
});

describe('TokenBucketLimiter.retryAfterSeconds', () => {
  it('is the whole seconds until the next token, at least 1', () => {
    const l = new TokenBucketLimiter({ ratePerSecond: 0.25, burst: 1 });
    expect(l.take('d', 0)).toBe(true);
    expect(l.take('d', 0)).toBe(false);
    expect(l.retryAfterSeconds('d', 0)).toBe(4);
    expect(l.retryAfterSeconds('d', 3000)).toBe(1);
    expect(l.retryAfterSeconds('unknown', 0)).toBe(1);
  });
});

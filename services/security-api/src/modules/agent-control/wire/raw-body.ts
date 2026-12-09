/**
 * Read a raw (non-JSON) request body into memory with a hard cap, for routes
 * whose request signature covers raw bytes (artefact upload chunks: Ed25519
 * over the chunk, docs/agent/WIRE.md). Ed25519 verification needs the whole
 * message, so the cap is the largest such body: one 4 MiB chunk.
 *
 * A Content-Length over the cap is refused before a byte is read; a body
 * that grows past it (chunked encoding) is refused and the request
 * destroyed; a body that stops arriving for `idleMs` is refused.
 */
import type { Readable } from 'node:stream';

export class RawBodyError extends Error {
  readonly status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

export function readBoundedBody(
  req: Readable & { headers?: Record<string, unknown> }, maxBytes: number, idleMs = 60_000,
): Promise<Buffer> {
  const declared = req.headers?.['content-length'];
  if (declared !== undefined) {
    if (typeof declared !== 'string' || !/^[0-9]{1,16}$/.test(declared)) return Promise.reject(new RawBodyError(400, 'invalid Content-Length'));
    if (Number(declared) > maxBytes) return Promise.reject(new RawBodyError(413, `body larger than ${maxBytes} bytes`));
  }
  if (req.readableEnded) return Promise.reject(new RawBodyError(400, 'request body already consumed'));
  return new Promise<Buffer>((resolve, reject) => {
    const parts: Buffer[] = [];
    let size = 0;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const done = (err: Error | null) => {
      if (timer) clearTimeout(timer);
      req.off('data', onData);
      req.off('end', onEnd);
      req.off('error', onError);
      req.off('aborted', onAborted);
      if (err) reject(err);
      else resolve(Buffer.concat(parts, size));
    };
    const arm = () => {
      if (timer) clearTimeout(timer);
      timer = setTimeout(() => { done(new RawBodyError(408, 'request body stalled')); req.destroy(); }, idleMs);
    };
    const onData = (c: Buffer | string) => {
      const b = typeof c === 'string' ? Buffer.from(c) : c;
      size += b.length;
      if (size > maxBytes) {
        done(new RawBodyError(413, `body larger than ${maxBytes} bytes`));
        req.destroy();
        return;
      }
      parts.push(b);
      arm();
    };
    const onEnd = () => done(null);
    const onError = (e: Error) => done(new RawBodyError(400, `request body: ${e.message}`));
    const onAborted = () => done(new RawBodyError(400, 'request aborted'));
    req.on('data', onData);
    req.on('end', onEnd);
    req.on('error', onError);
    req.on('aborted', onAborted);
    arm();
    req.resume?.();
  });
}

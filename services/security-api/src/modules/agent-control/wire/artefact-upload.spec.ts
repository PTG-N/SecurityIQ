import { createHash } from 'crypto';
import {
  ARTEFACT_BUNDLE_FORMAT, ARTEFACT_CHUNK_BYTES, DEFAULT_ARTEFACT_UPLOAD_MAX_BYTES, UploadCommand, checkChunk, checkUploadCommand,
  chunkCount, chunkWindowEnd, commandDeadline, expectedChunkLength, finalResultSha256, parseChunkHeaders, parseChunkIndex,
  parseCompleteBody,
} from './artefact-upload';

const MiB = 1024 * 1024;
const sha = (b: Buffer | string) => createHash('sha256').update(b).digest('hex');
const DEV = 'DEV-0123456789ABCDEF';

function cmd(over: Partial<UploadCommand> = {}): UploadCommand {
  return {
    id: '11111111-1111-4111-8111-111111111111', deviceId: DEV, type: 'COLLECT_ARTEFACT', status: 'accepted',
    issuedAt: new Date('2026-12-09T10:00:00Z'), expiresAt: new Date('2026-12-09T10:05:00Z'),
    finalDeadlineAt: new Date('2026-12-09T12:00:00Z'), result: null, responseActionId: null, ...over,
  };
}

describe('artefact upload rules (WIRE.md "Artefact upload")', () => {
  it('chunks are 4 MiB; a bundle has ceil(size / 4 MiB) of them; the last carries the rest', () => {
    expect(ARTEFACT_CHUNK_BYTES).toBe(4 * MiB);
    expect(DEFAULT_ARTEFACT_UPLOAD_MAX_BYTES).toBe(200 * MiB);
    expect(chunkCount(1)).toBe(1);
    expect(chunkCount(4 * MiB)).toBe(1);
    expect(chunkCount(4 * MiB + 1)).toBe(2);
    expect(chunkCount(200 * MiB)).toBe(50);
    expect(expectedChunkLength(0, 10 * MiB + 5)).toBe(4 * MiB);
    expect(expectedChunkLength(2, 10 * MiB + 5)).toBe(2 * MiB + 5);
    expect(expectedChunkLength(3, 10 * MiB + 5)).toBe(-1);
  });

  it('parses the three headers, lower-cases hashes, refuses anything malformed', () => {
    const ok = { 'x-securityiq-upload-total-size': '10', 'x-securityiq-upload-sha256': 'AB'.repeat(32), 'x-securityiq-chunk-sha256': 'cd'.repeat(32) };
    expect(parseChunkHeaders(ok)).toEqual({ totalSize: 10, sha256: 'ab'.repeat(32), chunkSha256: 'cd'.repeat(32) });
    for (const [k, v] of [
      ['x-securityiq-upload-total-size', '0'], ['x-securityiq-upload-total-size', '-1'], ['x-securityiq-upload-total-size', '1e3'],
      ['x-securityiq-upload-total-size', undefined], ['x-securityiq-upload-sha256', 'ab'], ['x-securityiq-chunk-sha256', 'zz'.repeat(32)],
    ] as Array<[string, string | undefined]>) {
      expect(parseChunkHeaders({ ...ok, [k]: v })).toMatchObject({ status: 400 });
    }
  });

  it('chunk index is a plain decimal from 0', () => {
    expect(parseChunkIndex('0')).toBe(0);
    expect(parseChunkIndex('49')).toBe(49);
    for (const v of ['-1', '01', '1.0', '', 'x', undefined]) expect(parseChunkIndex(v)).toBeNull();
  });

  it('checkChunk: size cap 413, index beyond ceil(size/4MiB) 400, exact length 400, chunk hash 400', () => {
    const body = Buffer.alloc(100, 7);
    const h = { totalSize: 100, sha256: sha(body), chunkSha256: sha(body) };
    expect(checkChunk(0, h, body, 1000)).toBeNull();
    expect(checkChunk(0, h, body, 99)).toMatchObject({ status: 413 });
    expect(checkChunk(1, h, body, 1000)).toMatchObject({ status: 400 });
    expect(checkChunk(0, { ...h, totalSize: 101 }, body, 1000)).toMatchObject({ status: 400 });
    expect(checkChunk(0, { ...h, chunkSha256: sha('x') }, body, 1000)).toMatchObject({ status: 400 });
    // A non-final chunk must be exactly 4 MiB.
    const short = Buffer.alloc(MiB);
    expect(checkChunk(0, { totalSize: 5 * MiB, sha256: sha('x'), chunkSha256: sha(short) }, short, 200 * MiB)).toMatchObject({ status: 400 });
  });

  it('the command must be this device\'s COLLECT_ARTEFACT, accepted or succeeded', () => {
    const now = new Date('2026-12-09T11:00:00Z');
    expect(checkUploadCommand(cmd(), DEV, now)).toBeNull();
    expect(checkUploadCommand(cmd({ status: 'succeeded' }), DEV, now)).toBeNull();
    expect(checkUploadCommand(null, DEV, now)).toMatchObject({ status: 404 });
    expect(checkUploadCommand(cmd({ deviceId: 'DEV-FFFFFFFFFFFFFFFF' }), DEV, now)).toMatchObject({ status: 404 });
    expect(checkUploadCommand(cmd({ type: 'SCAN_PATH' }), DEV, now)).toMatchObject({ status: 404 });
    for (const status of ['queued', 'delivered', 'failed', 'rejected', 'expired', 'unsupported']) {
      expect(checkUploadCommand(cmd({ status }), DEV, now)).toMatchObject({ status: 409 });
    }
  });

  it('chunks are accepted until the command deadline plus 15 minutes (2 h after issue when never accepted)', () => {
    const c = cmd();
    expect(chunkWindowEnd(c).toISOString()).toBe('2026-12-09T12:15:00.000Z');
    expect(checkUploadCommand(c, DEV, new Date('2026-12-09T12:15:00Z'), { forChunk: true })).toBeNull();
    expect(checkUploadCommand(c, DEV, new Date('2026-12-09T12:15:01Z'), { forChunk: true })).toMatchObject({ status: 410 });
    // Without forChunk (complete, status) the window does not apply.
    expect(checkUploadCommand(c, DEV, new Date('2026-12-09T13:00:00Z'))).toBeNull();
    const direct = cmd({ status: 'succeeded', finalDeadlineAt: null });
    expect(commandDeadline(direct).toISOString()).toBe('2026-12-09T12:00:00.000Z');
  });

  it('finalResultSha256 reads output.sha256 only from a final (succeeded) result', () => {
    expect(finalResultSha256(cmd({ status: 'succeeded', result: { output: { sha256: 'AB'.repeat(32) } } }))).toBe('ab'.repeat(32));
    expect(finalResultSha256(cmd({ status: 'accepted', result: { output: { sha256: 'ab'.repeat(32) } } }))).toBeNull();
    expect(finalResultSha256(cmd({ status: 'succeeded', result: { output: { truncated: true } } }))).toBeNull();
    expect(finalResultSha256(cmd({ status: 'succeeded', result: null }))).toBeNull();
    expect(finalResultSha256(cmd({ status: 'succeeded', result: { output: { sha256: 5 } } }))).toBe('5');
  });

  it('complete body: chunks, size, sha256, format exactly; chunks = ceil(size/4MiB)', () => {
    const ok = { chunks: 3, size: 8 * MiB + 1, sha256: 'AB'.repeat(32), format: ARTEFACT_BUNDLE_FORMAT };
    expect(parseCompleteBody(ok)).toEqual({ ...ok, sha256: 'ab'.repeat(32) });
    expect(parseCompleteBody({ ...ok, chunks: 2 })).toMatchObject({ status: 400 });
    expect(parseCompleteBody({ ...ok, format: 'zip' })).toMatchObject({ status: 400 });
    expect(parseCompleteBody({ ...ok, size: '9' })).toMatchObject({ status: 400 });
    expect(parseCompleteBody({ ...ok, sha256: 'ab' })).toMatchObject({ status: 400 });
    expect(parseCompleteBody(null)).toMatchObject({ status: 400 });
    expect(parseCompleteBody([])).toMatchObject({ status: 400 });
  });
});

/**
 * Minimal Azure Blob Storage REST client: the six calls the agent-control
 * stores need, streamed, over Node's http/https (no Azure SDK: neither
 * `@azure/storage-blob` nor `@azure/identity` is a dependency of the API, and
 * a new runtime dependency needs the architect's approval).
 *
 * - Put Block / Put Block List: every write. A blob is committed by one Put
 *   Block List, optionally with `If-None-Match: *` (create only: the blob
 *   store's equivalent of the filesystem store's no-clobber hard link).
 * - Get Blob (streamed, optional `If-Match`), Get Blob Properties (HEAD),
 *   Delete Blob, List Blobs (prefix; deleting an upload's chunks).
 *
 * Authentication:
 * - Microsoft Entra ID token for `https://storage.azure.com` from managed
 *   identity (IMDS, or App Service's identity endpoint) or workload
 *   identity, through the same `AzureCredential` the Key Vault providers use;
 *   `clientId` selects a user-assigned identity. The identity needs
 *   "Storage Blob Data Contributor" on the container only.
 * - Shared key: local testing only. Refused when NODE_ENV=production, both by
 *   the config loader and by this constructor.
 *
 * Errors carry the operation, HTTP status and the service's error code; never
 * a token, a key, a URL or a blob name, so nothing internal reaches a caller
 * even if an error escapes to a response.
 *
 * Plain TypeScript, Node standard library only (loads under
 * `--experimental-strip-types`, and the fake-server spec runs it as is).
 */
import { createHash, createHmac } from 'node:crypto';
import * as http from 'node:http';
import * as https from 'node:https';
import type { IncomingMessage } from 'node:http';
import type { Readable } from 'node:stream';
import { AzureCredential } from '../keys/azure-key-vault';
import type { AccessTokenSource } from '../keys/azure-key-vault';

export const BLOB_API_VERSION = '2021-08-06';
export const STORAGE_RESOURCE = 'https://storage.azure.com';
/** Largest Put Block body this client sends (Azure allows 4000 MiB; we stage 8 MiB). */
export const BLOB_STAGE_BYTES = 8 * 1024 * 1024;
const REQUEST_TIMEOUT_MS = 60_000;
const ERROR_BODY_MAX = 16 * 1024;

export type BlobAuth = 'managed-identity' | 'shared-key';

export interface AzureBlobOptions {
  /** https://<account>.blob.core.windows.net (http only outside production, for the fake server). */
  accountUrl: string;
  container: string;
  auth: BlobAuth;
  /** User-assigned managed identity client id (empty: system-assigned or AZURE_CLIENT_ID). */
  clientId?: string;
  /** Shared key auth only (never in production). */
  accountName?: string;
  accountKey?: string;
  production: boolean;
  /** Token source override (specs). Default: AzureCredential for STORAGE_RESOURCE. */
  tokens?: AccessTokenSource;
}

export interface BlobProperties {
  size: number;
  etag: string;
  /** x-ms-meta-* with the prefix removed, keys lower-case. */
  metadata: Record<string, string>;
}

export interface OpenedBlob {
  stream: Readable;
  size: number;
  etag: string;
}

/** A refusal or failure from Blob Storage. `code` is the x-ms-error-code. */
export class AzureBlobError extends Error {
  readonly status: number;
  readonly code: string;
  constructor(op: string, status: number, code: string) {
    super(`Azure Blob ${op} failed: HTTP ${status}${code ? ` ${code}` : ''}`);
    this.status = status;
    this.code = code;
  }
}

/** A create-only commit found the blob already there. */
export const blobExists = (e: unknown): boolean =>
  e instanceof AzureBlobError && (e.status === 409 || e.status === 412) && e.code !== 'InvalidBlockList';

const BLOB_NAME_RE = /^[0-9A-Za-z._/-]{1,1024}$/;
const CONTAINER_RE = /^[a-z0-9](?:[a-z0-9-]{1,61}[a-z0-9])$/;

/** Fixed-length block id (Azure requires equal lengths within one blob). */
export function blockId(label: string): string {
  return Buffer.from(label.padEnd(64, '.').slice(0, 64), 'utf8').toString('base64');
}

export class AzureBlobClient {
  readonly container: string;
  private readonly base: URL;
  private readonly auth: BlobAuth;
  private readonly tokens?: AccessTokenSource;
  private readonly accountName: string;
  private readonly accountKey?: Buffer;

  constructor(o: AzureBlobOptions) {
    let base: URL;
    try {
      base = new URL(o.accountUrl);
    } catch {
      throw new Error('AGENT_AZURE_BLOB_ACCOUNT_URL is not a URL');
    }
    if (base.protocol !== 'https:' && (o.production || base.protocol !== 'http:')) {
      throw new Error('AGENT_AZURE_BLOB_ACCOUNT_URL must be https:// (http:// is accepted only outside production, for a local emulator)');
    }
    if (!CONTAINER_RE.test(o.container)) throw new Error(`'${o.container}' is not a valid blob container name`);
    this.base = base;
    this.container = o.container;
    this.auth = o.auth;
    if (o.auth === 'shared-key') {
      // Fail closed: a storage account key in a production API process is a
      // standing credential to every container of the account.
      if (o.production) throw new Error('Shared-key auth for Azure Blob is refused when NODE_ENV=production; use managed identity');
      if (!o.accountName || !o.accountKey) throw new Error('Shared-key auth needs AGENT_AZURE_BLOB_ACCOUNT_NAME and AGENT_AZURE_BLOB_ACCOUNT_KEY');
      this.accountName = o.accountName;
      this.accountKey = Buffer.from(o.accountKey, 'base64');
    } else if (o.auth === 'managed-identity') {
      this.accountName = '';
      this.tokens = o.tokens ?? new AzureCredential({
        resource: STORAGE_RESOURCE,
        env: o.clientId ? { ...process.env, AZURE_CLIENT_ID: o.clientId } : process.env,
      });
    } else {
      throw new Error(`unknown Azure Blob auth '${String(o.auth)}'`);
    }
  }

  // ── Operations ──────────────────────────────────────────────────────────

  /** Put Block: stage `bytes` as block `id` of `name` (uncommitted until Put Block List). */
  async putBlock(name: string, id: string, bytes: Buffer): Promise<void> {
    const res = await this.send('PUT', name, { comp: 'block', blockid: id }, {
      'Content-Length': String(bytes.length),
      'Content-Type': 'application/octet-stream',
    }, bytes);
    await this.expect('Put Block', res, [201]);
  }

  /**
   * Put Block List: commit `ids` (in order, from the uncommitted list) as
   * `name`. `createOnly` adds `If-None-Match: *` (refused when the blob
   * exists; see blobExists). Returns the new ETag.
   */
  async putBlockList(name: string, ids: string[], opts: { createOnly?: boolean; metadata?: Record<string, string>; contentType?: string } = {}): Promise<string> {
    const xml = Buffer.from(`<?xml version="1.0" encoding="utf-8"?><BlockList>${ids.map((id) => `<Uncommitted>${id}</Uncommitted>`).join('')}</BlockList>`, 'utf8');
    const headers: Record<string, string | undefined> = {
      'Content-Length': String(xml.length),
      'Content-Type': 'application/xml',
      'x-ms-blob-content-type': opts.contentType ?? 'application/octet-stream',
      'If-None-Match': opts.createOnly ? '*' : undefined,
    };
    for (const [k, v] of Object.entries(opts.metadata ?? {})) {
      if (!/^[a-z][a-z0-9]{0,62}$/.test(k) || !/^[\x20-\x7e]{0,1024}$/.test(v)) throw new Error('invalid blob metadata');
      headers[`x-ms-meta-${k}`] = v;
    }
    const res = await this.send('PUT', name, { comp: 'blocklist' }, headers, xml);
    await this.expect('Put Block List', res, [201]);
    return String(res.headers.etag ?? '');
  }

  /** Get Blob Properties (HEAD); null when the blob does not exist. */
  async properties(name: string): Promise<BlobProperties | null> {
    const res = await this.send('HEAD', name, {}, {});
    res.resume();
    if (res.statusCode === 404) return null;
    if (res.statusCode !== 200) throw new AzureBlobError('Get Blob Properties', res.statusCode ?? 0, String(res.headers['x-ms-error-code'] ?? ''));
    return { size: contentLength(res), etag: String(res.headers.etag ?? ''), metadata: metadataOf(res) };
  }

  /**
   * Get Blob, streamed. Null when the blob does not exist or (with
   * `ifMatch`) has changed since. The caller must consume or destroy the stream.
   */
  async open(name: string, opts: { ifMatch?: string } = {}): Promise<OpenedBlob | null> {
    const res = await this.send('GET', name, {}, { 'If-Match': opts.ifMatch });
    if (res.statusCode === 404 || res.statusCode === 412) {
      res.resume();
      return null;
    }
    if (res.statusCode !== 200) {
      await this.expect('Get Blob', res, [200]);
    }
    return { stream: res, size: contentLength(res), etag: String(res.headers.etag ?? '') };
  }

  /** Get Blob into memory, refusing (null) a blob larger than `maxBytes`. */
  async read(name: string, maxBytes: number, opts: { ifMatch?: string } = {}): Promise<Buffer | null> {
    const opened = await this.open(name, opts);
    if (!opened) return null;
    if (opened.size > maxBytes) {
      opened.stream.destroy();
      return null;
    }
    const parts: Buffer[] = [];
    let size = 0;
    for await (const c of opened.stream) {
      size += (c as Buffer).length;
      if (size > maxBytes) {
        opened.stream.destroy();
        return null;
      }
      parts.push(c as Buffer);
    }
    if (size !== opened.size) throw new AzureBlobError('Get Blob', 502, 'ShortBody');
    return Buffer.concat(parts, size);
  }

  /** Delete Blob (and its snapshots). Deleting what is not there is not an error. */
  async delete(name: string): Promise<void> {
    const res = await this.send('DELETE', name, {}, { 'x-ms-delete-snapshots': 'include' });
    if (res.statusCode === 404) {
      res.resume();
      return;
    }
    await this.expect('Delete Blob', res, [202]);
  }

  /** List Blobs under `prefix` (names only, every page). */
  async list(prefix: string, maxResults = 5000): Promise<string[]> {
    checkName(prefix, true);
    const names: string[] = [];
    let marker = '';
    for (let page = 0; page < 10_000; page++) {
      const q: Record<string, string> = { restype: 'container', comp: 'list', prefix, maxresults: String(maxResults) };
      if (marker) q.marker = marker;
      const res = await this.send('GET', null, q, {});
      if (res.statusCode !== 200) await this.expect('List Blobs', res, [200]);
      const xml = (await readCapped(res, 16 * 1024 * 1024)).toString('utf8');
      for (const m of xml.matchAll(/<Blob>[\s\S]*?<Name>([^<]*)<\/Name>/g)) names.push(xmlUnescape(m[1]));
      marker = xmlUnescape(/<NextMarker>([^<]*)<\/NextMarker>/.exec(xml)?.[1] ?? '');
      if (!marker) return names;
    }
    throw new AzureBlobError('List Blobs', 508, 'TooManyPages');
  }

  // ── Transport ───────────────────────────────────────────────────────────

  private async send(
    method: string, name: string | null, query: Record<string, string>,
    headers: Record<string, string | undefined>, body?: Buffer,
  ): Promise<IncomingMessage> {
    if (name !== null) checkName(name, false);
    const path = `${this.base.pathname.replace(/\/+$/, '')}/${this.container}${name !== null ? `/${name.split('/').map(encodeURIComponent).join('/')}` : ''}`;
    const qs = Object.entries(query).map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`).join('&');
    const h: Record<string, string> = {};
    for (const [k, v] of Object.entries(headers)) if (v !== undefined) h[k] = v;
    h['x-ms-version'] = BLOB_API_VERSION;
    h['x-ms-date'] = new Date().toUTCString();
    if (body === undefined && (method === 'PUT' || method === 'POST')) h['Content-Length'] = '0';
    if (this.auth === 'managed-identity') {
      h.Authorization = `Bearer ${await (this.tokens as AccessTokenSource).getToken()}`;
    } else {
      h.Authorization = `SharedKey ${this.accountName}:${sharedKeySignature(this.accountKey as Buffer, this.accountName, method, path, query, h)}`;
    }
    const lib = this.base.protocol === 'https:' ? https : http;
    return new Promise<IncomingMessage>((resolve, reject) => {
      const req = lib.request({
        protocol: this.base.protocol, hostname: this.base.hostname, port: this.base.port || undefined,
        method, path: qs ? `${path}?${qs}` : path, headers: h, timeout: REQUEST_TIMEOUT_MS,
      }, resolve);
      req.on('timeout', () => req.destroy(new AzureBlobError(method, 504, 'Timeout')));
      req.on('error', (e) => reject(e instanceof AzureBlobError ? e : new AzureBlobError(method, 502, (e as NodeJS.ErrnoException).code ?? 'NetworkError')));
      req.end(body);
    });
  }

  private async expect(op: string, res: IncomingMessage, ok: number[]): Promise<void> {
    if (ok.includes(res.statusCode ?? 0)) {
      res.resume();
      return;
    }
    let code = String(res.headers['x-ms-error-code'] ?? '');
    if (!code) {
      const text = (await readCapped(res, ERROR_BODY_MAX).catch(() => Buffer.alloc(0))).toString('utf8');
      code = /<Code>([A-Za-z]{1,64})<\/Code>/.exec(text)?.[1] ?? '';
    } else {
      res.resume();
    }
    throw new AzureBlobError(op, res.statusCode ?? 0, /^[A-Za-z]{1,64}$/.test(code) ? code : '');
  }
}

/** Blob names are built from validated ids only; this re-checks them (no empty, `.` or `..` segment). */
function checkName(name: string, prefix: boolean): void {
  if (prefix && name === '') return;
  const body = prefix && name.endsWith('/') ? name.slice(0, -1) : name;
  if (!BLOB_NAME_RE.test(body) || body.split('/').some((p) => p === '' || p === '.' || p === '..')) throw new Error('invalid blob name');
}

function contentLength(res: IncomingMessage): number {
  const n = Number(res.headers['content-length']);
  if (!Number.isSafeInteger(n) || n < 0) throw new AzureBlobError('Get Blob', 502, 'NoContentLength');
  return n;
}

function metadataOf(res: IncomingMessage): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(res.headers)) {
    if (k.startsWith('x-ms-meta-') && typeof v === 'string') out[k.slice('x-ms-meta-'.length).toLowerCase()] = v;
  }
  return out;
}

async function readCapped(res: Readable, max: number): Promise<Buffer> {
  const parts: Buffer[] = [];
  let size = 0;
  for await (const c of res) {
    size += (c as Buffer).length;
    if (size > max) {
      res.destroy();
      throw new AzureBlobError('read', 502, 'ResponseTooLarge');
    }
    parts.push(c as Buffer);
  }
  return Buffer.concat(parts, size);
}

function xmlUnescape(s: string): string {
  return s.replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&apos;/g, "'").replace(/&amp;/g, '&');
}

/**
 * Shared Key signature (Blob service, version 2009-09-19 and later).
 * `path` is the request path as sent (already URL-encoded). Exported for the
 * fake server in the spec, which checks it.
 */
export function sharedKeySignature(
  key: Buffer, account: string, method: string, path: string, query: Record<string, string>, headers: Record<string, string>,
): string {
  const lower: Record<string, string> = {};
  for (const [k, v] of Object.entries(headers)) lower[k.toLowerCase()] = String(v);
  const len = lower['content-length'];
  const canonHeaders = Object.keys(lower).filter((k) => k.startsWith('x-ms-')).sort()
    .map((k) => `${k}:${lower[k].replace(/\s+/g, ' ').trim()}\n`).join('');
  const canonQuery = Object.keys(query).map((k) => k.toLowerCase()).sort()
    .map((k) => `\n${k}:${Object.entries(query).filter(([q]) => q.toLowerCase() === k).map(([, v]) => v).sort().join(',')}`).join('');
  const stringToSign = [
    method, lower['content-encoding'] ?? '', lower['content-language'] ?? '', len && len !== '0' ? len : '',
    lower['content-md5'] ?? '', lower['content-type'] ?? '', '', lower['if-modified-since'] ?? '', lower['if-match'] ?? '',
    lower['if-none-match'] ?? '', lower['if-unmodified-since'] ?? '', lower.range ?? '',
  ].join('\n') + '\n' + canonHeaders + `/${account}${path}` + canonQuery;
  return createHmac('sha256', key).update(stringToSign, 'utf8').digest('base64');
}

/** SHA-256 hex of a buffer. */
export const sha256Hex = (b: Buffer): string => createHash('sha256').update(b).digest('hex');

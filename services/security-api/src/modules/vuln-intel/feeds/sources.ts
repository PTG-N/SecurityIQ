/**
 * Where feed files come from: the public sources (online) or an offline
 * bundle (air-gapped servers). Either way the importer receives FeedFiles
 * whose bytes were verified as far as the source allows:
 *
 * | Feed | Online source | Integrity check |
 * | --- | --- | --- |
 * | osv  | osv-vulnerabilities.storage.googleapis.com/<Ecosystem>/all.zip | MD5 from the `x-goog-hash` header (Cloud Storage object hash) |
 * | nvd  | nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-<year|modified>.json.gz | SHA-256 of the JSON from the matching `.meta` file |
 * | msrc | api.msrc.microsoft.com/cvrf/v3.0/cvrf/<yyyy-Mmm> | none published (SHA-256 recorded) |
 * | kev  | www.cisa.gov/.../known_exploited_vulnerabilities.json | none published (SHA-256 recorded) |
 * | epss | FIRST EPSS daily CSV (VULN_EPSS_URL) | none published (SHA-256 recorded) |
 *
 * A bundle is a directory or a .zip holding `manifest.json`
 * (`format: "securityiq.vuln-bundle/v1"`) that lists every file with its
 * feed and SHA-256; every file must match, or the import fails (fail closed).
 */
import { createHash } from 'node:crypto';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { isAbsolute, join, normalize, resolve, sep } from 'node:path';
import { gunzipSync } from 'node:zlib';
import { parseMsrcUpdates } from './msrc';
import { parseNvdMeta } from './nvd';
import { readZip } from './zip';

export type Feed = 'osv' | 'nvd' | 'msrc' | 'kev' | 'epss';
export const FEEDS: Feed[] = ['osv', 'nvd', 'msrc', 'kev', 'epss'];

export interface FeedFile {
  feed: Feed;
  /** Stable name: osv/Ubuntu/all.zip, nvd/nvdcve-2.0-2024.json.gz, msrc/2024-Jan.json, kev/known_exploited_vulnerabilities.json */
  name: string;
  data: Buffer;
  sha256: string;
  /** How the bytes were checked. */
  verified: 'source-sha256' | 'source-md5' | 'bundle-manifest' | 'none';
  /** full: the file replaces everything previously imported under the same feed_file. */
  scope: 'full' | 'delta';
  sourceUrl?: string;
}

export const BUNDLE_FORMAT = 'securityiq.vuln-bundle/v1';
export const MAX_FILE_BYTES = 2 * 1024 * 1024 * 1024 - 1;

export const sha256 = (b: Buffer) => createHash('sha256').update(b).digest('hex');

// ── Offline bundles ─────────────────────────────────────────────────────────

export interface BundleManifestFile {
  path: string;
  feed: Feed;
  sha256: string;
  scope?: 'full' | 'delta';
  source_url?: string;
  source_verified?: string;
}

export interface BundleManifest {
  format: string;
  created_at?: string;
  description?: string;
  files: BundleManifestFile[];
}

const SAFE_REL = /^(?!\/)(?!.*(^|\/)\.\.?(\/|$))[A-Za-z0-9._ +\/-]{1,256}$/;

export function validateManifest(m: any): BundleManifest {
  if (!m || m.format !== BUNDLE_FORMAT) throw new Error(`bundle manifest format must be ${BUNDLE_FORMAT}`);
  if (!Array.isArray(m.files) || m.files.length === 0 || m.files.length > 10000) throw new Error('bundle manifest lists no files');
  const seen = new Set<string>();
  for (const f of m.files) {
    if (typeof f?.path !== 'string' || !SAFE_REL.test(f.path)) throw new Error(`bundle file path ${JSON.stringify(f?.path)} is not a safe relative path`);
    if (!FEEDS.includes(f.feed)) throw new Error(`bundle file ${f.path}: unknown feed ${JSON.stringify(f.feed)}`);
    if (typeof f.sha256 !== 'string' || !/^[0-9a-f]{64}$/.test(f.sha256)) throw new Error(`bundle file ${f.path}: sha256 must be 64 lowercase hex`);
    if (f.scope !== undefined && f.scope !== 'full' && f.scope !== 'delta') throw new Error(`bundle file ${f.path}: scope must be full or delta`);
    if (seen.has(f.path)) throw new Error(`bundle file ${f.path} is listed twice`);
    seen.add(f.path);
  }
  return m as BundleManifest;
}

/** Read a bundle (directory or .zip). Every listed file is checked against the manifest. */
export function readBundle(path: string): { manifest: BundleManifest; files: FeedFile[]; bundleSha256: string | null } {
  const st = statSync(path);
  let get: (rel: string) => Buffer;
  let bundleSha256: string | null = null;
  if (st.isDirectory()) {
    const root = resolve(path);
    get = (rel) => {
      const full = resolve(root, normalize(rel));
      if (!full.startsWith(root + sep)) throw new Error(`bundle file ${rel} escapes the bundle`);
      const s = statSync(full);
      if (!s.isFile() || s.size > MAX_FILE_BYTES) throw new Error(`bundle file ${rel} is not a regular file of allowed size`);
      return readFileSync(full);
    };
  } else if (st.isFile()) {
    const buf = readFileSync(path);
    bundleSha256 = sha256(buf);
    const entries = new Map(readZip(buf).map((e) => [e.name.replace(/^\.\//, ''), e]));
    get = (rel) => {
      const e = entries.get(rel);
      if (!e) throw new Error(`bundle file ${rel} is missing`);
      return e.data();
    };
  } else throw new Error('bundle is neither a directory nor a file');
  let manifest: BundleManifest;
  try {
    manifest = validateManifest(JSON.parse(get('manifest.json').toString('utf8')));
  } catch (err) {
    throw new Error(`bundle manifest: ${(err as Error).message}`);
  }
  const files = manifest.files.map((f) => {
    const data = get(f.path);
    const got = sha256(data);
    if (got !== f.sha256) throw new Error(`bundle file ${f.path}: SHA-256 ${got} does not match the manifest`);
    return {
      feed: f.feed, name: `${f.feed}/${f.path.replace(/^[^/]+\//, '')}`, data, sha256: got,
      verified: 'bundle-manifest' as const, scope: f.scope ?? 'delta', sourceUrl: f.source_url,
    };
  });
  return { manifest, files, bundleSha256 };
}

/** Bundle names an admin may pick: entries of the bundle directory, no paths. */
export function listBundles(dir: string | undefined): { name: string; kind: 'directory' | 'zip'; size: number; modified: string }[] {
  if (!dir) return [];
  let names: string[];
  try { names = readdirSync(dir); } catch { return []; }
  const out: { name: string; kind: 'directory' | 'zip'; size: number; modified: string }[] = [];
  for (const n of names.sort()) {
    if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(n)) continue;
    try {
      const s = statSync(join(dir, n));
      if (s.isDirectory()) out.push({ name: n, kind: 'directory', size: 0, modified: s.mtime.toISOString() });
      else if (s.isFile() && n.endsWith('.zip')) out.push({ name: n, kind: 'zip', size: s.size, modified: s.mtime.toISOString() });
    } catch { /* vanished */ }
  }
  return out;
}

export function bundlePath(dir: string | undefined, name: string): string {
  if (!dir) throw new Error('VULN_FEED_BUNDLE_DIR is not set: offline bundles are not enabled on this server');
  if (typeof name !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(name) || name.includes('..') || isAbsolute(name)) {
    throw new Error('bundle name must be a plain file or folder name in the bundle directory');
  }
  return join(dir, name);
}

// ── Online sources ───────────────────────────────────────────────────────────

export interface Fetcher {
  (url: string, init?: { headers?: Record<string, string> }): Promise<{ status: number; headers: { get(name: string): string | null }; body: Buffer }>;
}

// Alpine (decision 15): container images built on Alpine are matched with the apk comparator.
export const DEFAULT_OSV_ECOSYSTEMS = ['Debian', 'Ubuntu', 'Red Hat', 'AlmaLinux', 'Rocky Linux', 'Alpine'];
export const URLS = {
  osv: (eco: string) => `https://osv-vulnerabilities.storage.googleapis.com/${encodeURIComponent(eco)}/all.zip`,
  nvd: (name: string) => `https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-${name}.json.gz`,
  nvdMeta: (name: string) => `https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-${name}.meta`,
  msrcUpdates: 'https://api.msrc.microsoft.com/cvrf/v3.0/updates',
  msrcDoc: (id: string) => `https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/${encodeURIComponent(id)}`,
  kev: 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json',
  /** FIRST EPSS daily scores; override with VULN_EPSS_URL (the publisher has moved the file before). */
  epss: () => process.env.VULN_EPSS_URL || 'https://epss.empiricalsecurity.com/epss_scores-current.csv.gz',
};

async function get(fetcher: Fetcher, url: string, headers?: Record<string, string>) {
  const res = await fetcher(url, { headers });
  if (res.status !== 200) throw new Error(`GET ${url}: HTTP ${res.status}`);
  if (res.body.length > MAX_FILE_BYTES) throw new Error(`GET ${url}: response too large`);
  return res;
}

/** MD5 from a Cloud Storage `x-goog-hash: crc32c=...,md5=<base64>` header. */
export function googMd5(header: string | null): string | null {
  const m = String(header ?? '').match(/(?:^|,)\s*md5=([A-Za-z0-9+/=]+)/);
  return m ? Buffer.from(m[1], 'base64').toString('hex') : null;
}

export async function fetchOsv(fetcher: Fetcher, ecosystems: string[]): Promise<FeedFile[]> {
  const out: FeedFile[] = [];
  for (const eco of ecosystems) {
    const url = URLS.osv(eco);
    const res = await get(fetcher, url);
    const want = googMd5(res.headers.get('x-goog-hash'));
    let verified: FeedFile['verified'] = 'none';
    if (want) {
      const got = createHash('md5').update(res.body).digest('hex');
      if (got !== want) throw new Error(`${url}: MD5 ${got} does not match x-goog-hash ${want}`);
      verified = 'source-md5';
    }
    out.push({ feed: 'osv', name: `osv/${eco}/all.zip`, data: res.body, sha256: sha256(res.body), verified, scope: 'full', sourceUrl: url });
  }
  return out;
}

export async function fetchNvd(fetcher: Fetcher, names: string[]): Promise<FeedFile[]> {
  const out: FeedFile[] = [];
  for (const name of names) {
    const meta = parseNvdMeta((await get(fetcher, URLS.nvdMeta(name))).body.toString('utf8'));
    if (!meta.sha256) throw new Error(`${URLS.nvdMeta(name)}: no sha256`);
    const gz = (await get(fetcher, URLS.nvd(name))).body;
    const json = gunzipSync(gz, { maxOutputLength: MAX_FILE_BYTES });
    const got = sha256(json);
    if (got !== meta.sha256) throw new Error(`${URLS.nvd(name)}: SHA-256 ${got} does not match the .meta file (${meta.sha256})`);
    out.push({ feed: 'nvd', name: `nvd/nvdcve-2.0-${name}.json`, data: json, sha256: got, verified: 'source-sha256', scope: 'delta', sourceUrl: URLS.nvd(name) });
  }
  return out;
}

export async function fetchMsrc(fetcher: Fetcher, since: Date): Promise<FeedFile[]> {
  const updates = parseMsrcUpdates(JSON.parse((await get(fetcher, URLS.msrcUpdates, { Accept: 'application/json' })).body.toString('utf8')));
  const out: FeedFile[] = [];
  for (const u of updates) {
    if (u.releasedAt && Date.parse(u.releasedAt) < since.getTime()) continue;
    const url = URLS.msrcDoc(u.id);
    const body = (await get(fetcher, url, { Accept: 'application/json' })).body;
    out.push({ feed: 'msrc', name: `msrc/${u.id}.json`, data: body, sha256: sha256(body), verified: 'none', scope: 'delta', sourceUrl: url });
  }
  return out;
}

export async function fetchKev(fetcher: Fetcher): Promise<FeedFile[]> {
  const body = (await get(fetcher, URLS.kev)).body;
  return [{ feed: 'kev', name: 'kev/known_exploited_vulnerabilities.json', data: body, sha256: sha256(body), verified: 'none', scope: 'full', sourceUrl: URLS.kev }];
}

export async function fetchEpss(fetcher: Fetcher): Promise<FeedFile[]> {
  const url = URLS.epss();
  const body = (await get(fetcher, url)).body;
  return [{ feed: 'epss', name: 'epss/epss_scores-current.csv.gz', data: body, sha256: sha256(body), verified: 'none', scope: 'full', sourceUrl: url }];
}

/** The default fetcher: global fetch, through HTTPS_PROXY when one is set. */
export function defaultFetcher(): Fetcher {
  return async (url, init) => {
    const proxied = process.env.HTTPS_PROXY || process.env.https_proxy;
    let res: any;
    if (proxied) {
      // eslint-disable-next-line @typescript-eslint/no-var-requires
      const undici = require('undici');
      res = await undici.fetch(url, { headers: init?.headers, dispatcher: new undici.EnvHttpProxyAgent(), signal: AbortSignal.timeout(15 * 60_000) });
    } else {
      res = await fetch(url, { headers: init?.headers, signal: AbortSignal.timeout(15 * 60_000) });
    }
    const body = Buffer.from(await res.arrayBuffer());
    return { status: res.status, headers: res.headers, body };
  };
}

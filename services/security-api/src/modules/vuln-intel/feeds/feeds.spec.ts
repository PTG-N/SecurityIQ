import { createHash } from 'node:crypto';
import { cpSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { gzipSync } from 'node:zlib';
import { cvss3BaseScore, severityOfLabel, severityOfScore } from './cvss';
import { parseKev } from './kev';
import { parseMsrcDocument, parseMsrcUpdates } from './msrc';
import { nvdItems, parseCpe23, parseNvdItem, parseNvdMeta } from './nvd';
import { parseOsvRecord } from './osv';
import { osvRecords } from './importer';
import { bundlePath, Fetcher, fetchKev, fetchNvd, fetchOsv, googMd5, listBundles, readBundle, validateManifest } from './sources';
import { readZip, writeZip } from './zip';

const FIX = join(__dirname, '..', 'fixtures');
const json = (p: string) => JSON.parse(readFileSync(join(FIX, p), 'utf8'));

describe('CVSS', () => {
  it.each([
    ['CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', 9.8],
    ['CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:H', 9.6],
    ['CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:H', 5.5],
    ['CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H/E:U/RL:O/RC:C', 8.1],
    ['CVSS:3.0/AV:A/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:H', 8.3],
    ['CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:N', 6.4],
    ['CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:U/C:N/I:N/A:N', 0],
  ])('%s = %s', (v, want) => expect(cvss3BaseScore(v)).toBe(want));
  it('refuses what is not a v3 vector', () => {
    expect(cvss3BaseScore('CVSS:4.0/AV:N')).toBeNull();
    expect(cvss3BaseScore('CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H')).toBeNull();
  });
  it('grades scores and vendor labels', () => {
    expect([9.0, 7.0, 4.0, 0.1, 0, null].map(severityOfScore)).toEqual(['critical', 'high', 'medium', 'low', 'none', 'unknown']);
    expect(['Important', 'moderate', 'negligible', 'Critical', 'weird'].map(severityOfLabel)).toEqual(['high', 'medium', 'low', 'critical', 'unknown']);
  });
});

describe('OSV', () => {
  const recs = json('bundle/osv/distros.json');
  it('turns ranges into rows with CVE ids, severity and summary', () => {
    const p = parseOsvRecord(recs[0])!;
    expect(p.rows).toHaveLength(2);
    expect(p.rows[0]).toMatchObject({ osv_id: 'UBUNTU-CVE-2024-0727', ecosystem: 'Ubuntu:22.04:LTS', package: 'openssl', introduced: null,
      fixed: '3.0.2-0ubuntu1.14', cve_ids: ['CVE-2024-0727'], severity_label: 'low', cvss_v3_score: 7.5 });
    const usn = parseOsvRecord(recs[1])!;
    expect(usn.rows[0].cve_ids).toEqual(['CVE-2023-6237', 'CVE-2024-0727']);
    const dsa = parseOsvRecord(recs[3])!;
    expect(dsa.rows[0].cve_ids).toEqual(['CVE-2023-6246', 'CVE-2023-6779']);
  });
  it('keeps open intervals, drops withdrawn records and GIT ranges', () => {
    const deb = parseOsvRecord(recs[4])!;
    expect(deb.rows.find((r) => r.ecosystem === 'Debian:11')).toMatchObject({ fixed: null, last_affected: null });
    expect(parseOsvRecord(recs[6])).toEqual({ id: 'UBUNTU-CVE-2000-0001', withdrawn: true, rows: [] });
    expect(parseOsvRecord(recs[7])!.rows).toEqual([]);
    expect(parseOsvRecord({})).toBeNull();
  });
  it('handles several introduced/fixed pairs, last_affected and explicit versions', () => {
    const p = parseOsvRecord({ id: 'X-1', aliases: ['CVE-2020-1234'], affected: [
      { package: { ecosystem: 'Debian:12', name: 'p' }, ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '1.0' }, { fixed: '1.2' }, { introduced: '2.0' }, { last_affected: '2.3' }] }] },
      { package: { ecosystem: 'Debian:12', name: 'q' }, versions: ['1.0-1', '1.0-2'] },
    ] })!;
    expect(p.rows.map((r) => [r.package, r.introduced, r.fixed, r.last_affected, r.versions])).toEqual([
      ['p', '1.0', '1.2', null, null], ['p', '2.0', null, '2.3', null], ['q', null, null, null, ['1.0-1', '1.0-2']]]);
  });
  it('reads zip exports, arrays and single records', () => {
    const zip = writeZip(recs.slice(0, 3).map((r: any) => ({ name: `${r.id}.json`, data: Buffer.from(JSON.stringify(r)) })));
    expect(osvRecords({ feed: 'osv', name: 'osv/Ubuntu/all.zip', data: zip, sha256: '', verified: 'none', scope: 'full' }).map((r) => r.id))
      .toEqual(['UBUNTU-CVE-2024-0727', 'USN-6622-1', 'UBUNTU-CVE-2022-3715']);
    expect(osvRecords({ feed: 'osv', name: 'x.json', data: Buffer.from(JSON.stringify(recs[0])), sha256: '', verified: 'none', scope: 'delta' })).toHaveLength(1);
  });
});

describe('NVD', () => {
  const items = nvdItems(json('bundle/nvd/nvdcve-2.0-sample.json'));
  it('parses CVSS, descriptions and application CPE criteria only', () => {
    const ff = parseNvdItem(items[1])!;
    expect(ff.cve).toMatchObject({ cve_id: 'CVE-2023-6856', cvss_v3_score: 8.8, cvss_v3_severity: 'high', cvss_v4_score: 8.6 });
    expect(ff.cpes.map((c) => `${c.vendor}:${c.product}:${c.target_sw}<${c.end_excluding}`)).toEqual([
      'mozilla:firefox:*<121.0', 'mozilla:firefox_esr:*<115.6', 'mozilla:thunderbird:*<115.6', 'mozilla:firefox:android<121.0']);
    expect(ff.cve.published_at).toBe('2023-12-19T14:15:07.540Z');
  });
  it('marks rejected CVEs and refuses non-NVD documents', () => {
    expect(parseNvdItem(items[3])).toMatchObject({ rejected: true, cpes: [] });
    expect(() => nvdItems({})).toThrow(/NVD/);
    expect(parseNvdItem({ cve: { id: 'nope' } })).toBeNull();
  });
  it('splits CPE 2.3 strings with escapes', () => {
    expect(parseCpe23('cpe:2.3:a:notepad-plus-plus:notepad\\+\\+:8.5:*:*:*:*:*:*:*')![4]).toBe('notepad++');
    expect(parseCpe23('cpe:2.3:a:x')).toBeNull();
  });
  it('reads .meta files', () => {
    expect(parseNvdMeta(`lastModifiedDate:2024-03-01T03:00:01-05:00\r\nsize:123\r\nsha256:${'AB'.repeat(32)}\r\n`))
      .toEqual({ sha256: 'ab'.repeat(32), size: 123, lastModified: '2024-03-01T03:00:01-05:00' });
  });
});

describe('MSRC and KEV', () => {
  it('maps CVE x product to KB and fixed build', () => {
    const { releaseId, rows } = parseMsrcDocument(json('bundle/msrc/2024-Jan.json'));
    expect(releaseId).toBe('2024-Jan');
    const w11 = rows.find((r) => r.cve_id === 'CVE-2024-20700' && r.product_id === '12242')!;
    expect(w11).toMatchObject({ product_name: 'Windows 11 Version 23H2 for x64-based Systems', kb: 'KB5034123', fixed_build: '10.0.22631.3007',
      supersedes: 'KB5033375', severity: 'Critical', cvss_score: 7.5 });
    expect(rows.filter((r) => r.cve_id === 'CVE-2024-20700')).toHaveLength(4); // release notes (type 5) are not fixes
    expect(rows.find((r) => r.cve_id === 'CVE-2024-20677')).toMatchObject({ kb: 'KB5002522', fixed_build: null });
    expect(() => parseMsrcDocument({})).toThrow();
    expect(parseMsrcUpdates({ value: [{ ID: '2024-Jan', CurrentReleaseDate: '2024-01-31T08:00:00Z' }, { ID: 'bogus' }] })).toHaveLength(1);
  });
  it('parses the KEV catalogue', () => {
    const k = parseKev(json('bundle/kev/known_exploited_vulnerabilities.json'));
    expect(k.version).toBe('2024.03.01');
    expect(k.rows.find((r) => r.cve_id === 'CVE-2023-6345')).toMatchObject({ due_date: '2023-12-21', ransomware: 'Unknown' });
    expect(() => parseKev({})).toThrow();
  });
});

describe('zip', () => {
  it('round-trips and checks CRCs', () => {
    const zip = writeZip([{ name: 'a.json', data: Buffer.from('{"a":1}') }, { name: 'dir/b.txt', data: Buffer.alloc(10000, 120) }]);
    const entries = readZip(zip);
    expect(entries.map((e) => [e.name, e.data().length])).toEqual([['a.json', 7], ['dir/b.txt', 10000]]);
    const bad = Buffer.from(zip);
    bad[40] ^= 0xff; // inside a's compressed bytes
    expect(() => readZip(bad).forEach((e) => e.data())).toThrow();
    expect(() => readZip(Buffer.from('not a zip at all, definitely not'))).toThrow(/not a zip/);
  });
});

describe('offline bundles', () => {
  it('verifies every file against the manifest (directory and zip)', () => {
    const b = readBundle(join(FIX, 'bundle'));
    expect(b.files.map((f) => `${f.feed}:${f.name}:${f.verified}:${f.scope}`)).toEqual([
      'osv:osv/distros.json:bundle-manifest:delta', 'nvd:nvd/nvdcve-2.0-sample.json:bundle-manifest:delta',
      'msrc:msrc/2024-Jan.json:bundle-manifest:delta', 'kev:kev/known_exploited_vulnerabilities.json:bundle-manifest:full',
      'epss:epss/epss_scores-sample.csv:bundle-manifest:full']);
    const dir = mkdtempSync(join(tmpdir(), 'vb-'));
    const files = ['manifest.json', ...b.manifest.files.map((f) => f.path)];
    const zip = writeZip(files.map((f) => ({ name: f, data: readFileSync(join(FIX, 'bundle', f)) })));
    writeFileSync(join(dir, 'b.zip'), zip);
    const z = readBundle(join(dir, 'b.zip'));
    expect(z.files).toHaveLength(5);
    expect(z.bundleSha256).toBe(createHash('sha256').update(zip).digest('hex'));
  });
  it('refuses a tampered file, unsafe paths and bad manifests', () => {
    const dir = mkdtempSync(join(tmpdir(), 'vb-'));
    cpSync(join(FIX, 'bundle'), join(dir, 'b'), { recursive: true });
    writeFileSync(join(dir, 'b', 'kev', 'known_exploited_vulnerabilities.json'), '{"vulnerabilities": []}');
    expect(() => readBundle(join(dir, 'b'))).toThrow(/does not match the manifest/);
    const m = { format: 'securityiq.vuln-bundle/v1', files: [{ path: '../etc/passwd', feed: 'osv', sha256: 'a'.repeat(64) }] };
    expect(() => validateManifest(m)).toThrow(/safe relative path/);
    expect(() => validateManifest({ ...m, files: [{ path: '/abs', feed: 'osv', sha256: 'a'.repeat(64) }] })).toThrow();
    expect(() => validateManifest({ ...m, files: [{ path: 'x.json', feed: 'evil', sha256: 'a'.repeat(64) }] })).toThrow(/unknown feed/);
    expect(() => validateManifest({ format: 'other', files: [] })).toThrow(/format/);
  });
  it('lists bundles and refuses names that are paths', () => {
    expect(listBundles(FIX).map((b) => b.name)).toEqual(['bundle', 'ci-bundle']);
    expect(() => bundlePath(FIX, '../x')).toThrow();
    expect(() => bundlePath(FIX, '/etc')).toThrow();
    expect(() => bundlePath(undefined, 'bundle')).toThrow(/VULN_FEED_BUNDLE_DIR/);
    expect(bundlePath(FIX, 'bundle')).toBe(join(FIX, 'bundle'));
  });
});

describe('online sources (fake fetcher, no network)', () => {
  const md5b64 = (b: Buffer) => createHash('md5').update(b).digest('base64');
  function fetcher(map: Record<string, { body: Buffer; headers?: Record<string, string>; status?: number }>): Fetcher & { calls: string[] } {
    const calls: string[] = [];
    const f = (async (url: string) => {
      calls.push(url);
      const r = map[url];
      if (!r) return { status: 404, headers: { get: () => null }, body: Buffer.alloc(0) };
      return { status: r.status ?? 200, headers: { get: (n: string) => r.headers?.[n.toLowerCase()] ?? null }, body: r.body };
    }) as any;
    f.calls = calls;
    return f;
  }
  it('OSV: checks the Cloud Storage MD5', async () => {
    const zip = writeZip([{ name: 'a.json', data: Buffer.from('{}') }]);
    const url = 'https://osv-vulnerabilities.storage.googleapis.com/Red%20Hat/all.zip';
    const ok = await fetchOsv(fetcher({ [url]: { body: zip, headers: { 'x-goog-hash': `crc32c=AAAAAA==,md5=${md5b64(zip)}` } } }), ['Red Hat']);
    expect(ok[0]).toMatchObject({ name: 'osv/Red Hat/all.zip', verified: 'source-md5', scope: 'full' });
    await expect(fetchOsv(fetcher({ [url]: { body: zip, headers: { 'x-goog-hash': `md5=${md5b64(Buffer.from('x'))}` } } }), ['Red Hat'])).rejects.toThrow(/MD5/);
    expect(googMd5('crc32c=n03x6A==, md5=1B2M2Y8AsgTpgAmY7PhCfg==')).toBe('d41d8cd98f00b204e9800998ecf8427e');
  });
  it('NVD: checks the SHA-256 from the .meta file', async () => {
    const body = readFileSync(join(FIX, 'bundle/nvd/nvdcve-2.0-sample.json'));
    const sha = createHash('sha256').update(body).digest('hex').toUpperCase();
    const base = 'https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-modified';
    const good = await fetchNvd(fetcher({ [`${base}.meta`]: { body: Buffer.from(`sha256:${sha}\r\n`) }, [`${base}.json.gz`]: { body: gzipSync(body) } }), ['modified']);
    expect(good[0]).toMatchObject({ verified: 'source-sha256', name: 'nvd/nvdcve-2.0-modified.json' });
    await expect(fetchNvd(fetcher({ [`${base}.meta`]: { body: Buffer.from(`sha256:${'0'.repeat(64)}\r\n`) }, [`${base}.json.gz`]: { body: gzipSync(body) } }), ['modified']))
      .rejects.toThrow(/does not match/);
    await expect(fetchKev(fetcher({}))).rejects.toThrow(/HTTP 404/);
  });
});

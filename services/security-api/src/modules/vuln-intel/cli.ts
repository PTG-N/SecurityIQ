/**
 * Vulnerability feeds from the command line (no API needed):
 *
 *   node dist/modules/vuln-intel/cli.js import-bundle <dir|bundle.zip>
 *       Load an offline bundle into the database named by DATABASE_URL
 *       (air-gapped servers). Every file is verified against the manifest.
 *   node dist/modules/vuln-intel/cli.js verify-bundle <dir|bundle.zip>
 *       Check a bundle's manifest and hashes without a database.
 *   node dist/modules/vuln-intel/cli.js build-bundle <out.zip> [feeds]
 *       On a machine WITH internet access: download the feeds (osv, nvd,
 *       msrc, kev; default all), verify them as the source allows, and
 *       write a bundle for an air-gapped server. Environment as for the API:
 *       VULN_OSV_ECOSYSTEMS, VULN_NVD_FIRST_YEAR (NVD_BUNDLE=modified for the
 *       8-day file only), VULN_MSRC_MONTHS.
 *   node dist/modules/vuln-intel/cli.js import-online [feeds]
 *       Download and load now (what the scheduled job does).
 */
import 'reflect-metadata';
import { writeFileSync } from 'node:fs';
import { DataSource } from 'typeorm';
import { importBundle, runFeedImport } from './feeds/importer';
import {
  BUNDLE_FORMAT, DEFAULT_OSV_ECOSYSTEMS, defaultFetcher, Feed, FEEDS, FeedFile, fetchEpss, fetchKev, fetchMsrc, fetchNvd, fetchOsv, readBundle,
} from './feeds/sources';
import { writeZip } from './feeds/zip';

function feedsArg(arg: string | undefined): Feed[] {
  if (!arg) return FEEDS;
  const list = arg.split(',').map((s) => s.trim()) as Feed[];
  const bad = list.filter((f) => !FEEDS.includes(f));
  if (bad.length) throw new Error(`unknown feed(s) ${bad.join(', ')}; known: ${FEEDS.join(', ')}`);
  return list;
}

async function download(feeds: Feed[]): Promise<FeedFile[]> {
  const f = defaultFetcher();
  const eco = (process.env.VULN_OSV_ECOSYSTEMS || DEFAULT_OSV_ECOSYSTEMS.join(',')).split(',').map((s) => s.trim()).filter(Boolean);
  const first = Math.max(2002, Number(process.env.VULN_NVD_FIRST_YEAR || 2002));
  const years: string[] = [];
  for (let y = first; y <= new Date().getUTCFullYear(); y++) years.push(String(y));
  const months = Math.max(1, Number(process.env.VULN_MSRC_MONTHS || 24));
  const out: FeedFile[] = [];
  for (const feed of feeds) {
    console.log(`downloading ${feed} ...`);
    if (feed === 'osv') out.push(...await fetchOsv(f, eco));
    if (feed === 'nvd') out.push(...await fetchNvd(f, process.env.NVD_BUNDLE === 'modified' ? ['modified'] : years));
    if (feed === 'msrc') out.push(...await fetchMsrc(f, new Date(Date.now() - months * 31 * 86400_000)));
    if (feed === 'kev') out.push(...await fetchKev(f));
    if (feed === 'epss') out.push(...await fetchEpss(f));
  }
  return out;
}

function dataSource(): DataSource {
  const url = process.env.DATABASE_URL || process.env.DATABASE_OWNER_URL;
  if (!url) throw new Error('DATABASE_URL is not set');
  return new DataSource({ type: 'postgres', url, logging: ['error'] });
}

async function main() {
  const [cmd, arg, extra] = process.argv.slice(2);
  if (cmd === 'verify-bundle' && arg) {
    const b = readBundle(arg);
    for (const f of b.files) console.log(`ok  ${f.feed.padEnd(5)} ${f.name}  ${f.sha256}  ${f.data.length} bytes  scope ${f.scope}`);
    console.log(`${b.files.length} file(s) verified against the manifest${b.bundleSha256 ? `; bundle sha256 ${b.bundleSha256}` : ''}`);
    return;
  }
  if (cmd === 'build-bundle' && arg) {
    const files = await download(feedsArg(extra));
    const manifest = {
      format: BUNDLE_FORMAT, created_at: new Date().toISOString(),
      description: `SecurityIQ vulnerability feeds (${[...new Set(files.map((f) => f.feed))].join(', ')})`,
      files: files.map((f) => ({ path: f.name, feed: f.feed, sha256: f.sha256, scope: f.scope, source_url: f.sourceUrl, source_verified: f.verified })),
    };
    const zip = writeZip([{ name: 'manifest.json', data: Buffer.from(JSON.stringify(manifest, null, 2)) }, ...files.map((f) => ({ name: f.name, data: f.data }))]);
    writeFileSync(arg, zip);
    console.log(`wrote ${arg}: ${files.length} file(s), ${zip.length} bytes`);
    return;
  }
  if ((cmd === 'import-bundle' && arg) || cmd === 'import-online') {
    const ds = dataSource();
    await ds.initialize();
    try {
      const by = `cli:${process.env.USER || 'operator'}`;
      const out = cmd === 'import-bundle'
        ? await importBundle(ds, arg, arg.split('/').pop() || arg, by)
        : await (async () => {
          const res = [];
          for (const feed of feedsArg(arg)) {
            res.push(await runFeedImport(ds, feed, 'online', `online (cli): ${feed}`, by, () => download([feed])));
          }
          return res;
        })();
      for (const r of out) console.log(`${r.feed}: ${r.status}, ${r.records} record(s)${r.error ? ` - ${r.error}` : ''}`);
      if (out.some((r) => r.status !== 'succeeded')) process.exitCode = 1;
    } finally {
      await ds.destroy();
    }
    return;
  }
  console.error('usage: cli.js import-bundle <path> | verify-bundle <path> | build-bundle <out.zip> [feeds] | import-online [feeds]');
  process.exitCode = 2;
}

main().catch((err) => {
  console.error(`vuln-intel: ${(err as Error)?.message ?? err}`);
  process.exit(1);
});

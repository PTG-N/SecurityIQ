import { readFileSync } from 'node:fs';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { generateKey, buildBundle, verifyBundleDir, writeBundle } from './bundle';
import { BUILTIN_FEEDS, builtinFeed, sourceWeight } from './catalogue';
import { contentHash, encodeSet, Layers, lineType, nextVersion, score, SetEntry } from './device-set';
import { parseBuiltin } from './parsers';
import { cidrContains, normalise } from '../soc/threat-intel/indicators';
import { parseFeedConfig, validateManifest } from '../soc/threat-intel/feeds';

const FIX = join(__dirname, 'fixtures');
const fixture = (n: string) => readFileSync(join(FIX, n));
const FIXTURE_OF: Record<string, string> = {
  'abusech-feodo': 'feodo-ipblocklist_recommended.json', 'abusech-sslbl-ip': 'sslbl-sslipblacklist.csv',
  'spamhaus-drop-v4': 'spamhaus-drop_v4.json', 'spamhaus-drop-v6': 'spamhaus-drop_v6.json',
  'digitalside-ips': 'digitalside-latestips.txt', 'digitalside-domains': 'digitalside-latestdomains.txt', 'digitalside-urls': 'digitalside-latesturls.txt',
  'abusech-malwarebazaar': 'malwarebazaar-sha256-recent.txt', 'abusech-urlhaus': 'urlhaus-csv_recent.csv', 'abusech-threatfox': 'threatfox-csv_recent.csv',
};

describe('built-in feed catalogue (licences)', () => {
  it('has a fixture for every feed and only https URLs', () => {
    for (const f of BUILTIN_FEEDS) {
      expect(FIXTURE_OF[f.id]).toBeDefined();
      expect(new URL(f.url).protocol).toBe('https:');
      expect(f.licence.url).toMatch(/^https:\/\//);
    }
  });
  it('switches on by default only feeds whose terms allow commercial use; subscription feeds need the abuse.ch key and stay off', () => {
    for (const f of BUILTIN_FEEDS) {
      if (f.defaultEnabled) expect([f.id, f.licence.commercial]).toEqual([f.id, 'free']);
      if (f.licence.commercial === 'subscription') expect([f.id, f.defaultEnabled, f.auth]).toEqual([f.id, false, 'abusech']);
    }
    expect(BUILTIN_FEEDS.filter((f) => f.defaultEnabled).map((f) => f.id).sort()).toEqual(
      ['abusech-feodo', 'abusech-sslbl-ip', 'digitalside-domains', 'digitalside-ips', 'digitalside-urls', 'spamhaus-drop-v4', 'spamhaus-drop-v6']);
  });
  it('weights sources for the score', () => {
    expect(sourceWeight('manual')).toBe(1);
    expect(sourceWeight('digitalside-ips')).toBe(0.8);
    expect(sourceWeight('some-bundle-feed')).toBe(0.9);
  });
});

describe('built-in feed parsers (recorded-format fixtures)', () => {
  const parse = (id: string) => parseBuiltin(id, fixture(FIXTURE_OF[id]));
  it('Feodo Tracker JSON: IPv4 and IPv6, malware tag, bad rows rejected', () => {
    const r = parse('abusech-feodo');
    expect(r.indicators.map((i) => `${i.type}:${i.value}`)).toEqual(['ipv4:192.0.2.10', 'ipv4:192.0.2.11', 'ipv6:2001:db8::10']);
    expect(r.indicators[0].tags).toEqual(['botnet_cc', 'qakbot']);
    expect(r.rejected).toBe(1);
  });
  it('SSL Blacklist CSV skips comments', () => {
    const r = parse('abusech-sslbl-ip');
    expect(r.indicators.map((i) => i.value)).toEqual(['198.51.100.20', '198.51.100.21']);
    expect(r.rejected).toBe(1);
  });
  it('Spamhaus DROP: CIDR blocks, too-wide block refused, metadata line required', () => {
    const r = parse('spamhaus-drop-v4');
    expect(r.indicators.map((i) => `${i.type}:${i.value}`)).toEqual(['cidr:198.51.100.0/24', 'cidr:203.0.113.0/25']);
    expect(r.indicators[0].externalId).toBe('SBL000001');
    expect(r.rejected).toBe(1);
    expect(parse('spamhaus-drop-v6').indicators[0].value).toBe('2001:db8:100::/48');
    expect(() => parseBuiltin('spamhaus-drop-v4', Buffer.from('{"cidr":"198.51.100.0/24"}\n'))).toThrow(/metadata/);
  });
  it('DigitalSide lists: values per line, defanged URLs undone, junk rejected', () => {
    expect(parse('digitalside-ips').indicators.map((i) => i.value)).toEqual(['203.0.113.30', '203.0.113.31']);
    expect(parse('digitalside-domains').indicators.map((i) => i.value)).toEqual(['malware-drop.example', 'cdn.payload-host.test']);
    expect(parse('digitalside-domains').rejected).toBe(1);
    const u = parse('digitalside-urls');
    expect(u.indicators.map((i) => i.value)).toEqual(['http://malware-drop.example/load/stage2.bin', 'http://cdn.payload-host.test/x.exe']);
    expect(u.rejected).toBe(1);
  });
  it('MalwareBazaar, URLhaus and ThreatFox (licence-gated) parse their formats', () => {
    const mb = parse('abusech-malwarebazaar');
    expect(mb.indicators).toHaveLength(2);
    expect(mb.rejected).toBe(1);
    const uh = parse('abusech-urlhaus');
    expect(uh.indicators.map((i) => `${i.type}:${i.value}`)).toEqual(['url:http://203.0.113.50/bins/x86', 'ipv4:203.0.113.50',
      'url:https://dropper.malware-drop.example/inv.zip', 'domain:dropper.malware-drop.example']);
    const tf = parse('abusech-threatfox');
    expect(tf.indicators.map((i) => `${i.type}:${i.confidence}`)).toEqual(['sha256:100', 'md5:75', 'ipv4:50', 'domain:90']);
    expect(tf.indicators[2].value).toBe('192.0.2.60');
    expect(tf.rejected).toBe(1);
  });
  it('refuses a file over the feed cap and an unknown feed', () => {
    expect(() => parseBuiltin('spamhaus-drop-v4', Buffer.alloc(builtinFeed('spamhaus-drop-v4')!.maxBytes + 1))).toThrow(/larger/);
    expect(() => parseBuiltin('nope', Buffer.from(''))).toThrow(/not a built-in feed/);
  });
});

describe('CIDR indicators', () => {
  it('normalises and matches', () => {
    expect(normalise('cidr', '2001:DB8:0:0::/32')).toBe('2001:db8::/32');
    expect(() => normalise('cidr', '10.0.0.1/8')).toThrow(/host bits/);
    expect(() => normalise('cidr', '0.0.0.0/0')).toThrow(/wider/);
    expect(cidrContains('203.0.113.0/25', '203.0.113.127')).toBe(true);
    expect(cidrContains('203.0.113.0/25', '203.0.113.128')).toBe(false);
  });
});

const LAYERS: Layers = { hash: { mode: 'block', min_confidence: 90 }, domain: { mode: 'audit', min_confidence: 70 }, ip: { mode: 'audit', min_confidence: 70 } };
const GOLDEN: SetEntry[] = [
  { type: 'sha256', value: 'a'.repeat(64), score: 95 },
  { type: 'md5', value: 'b'.repeat(32), score: 91 },
  { type: 'domain', value: 'evil.example', score: 80 },
  { type: 'ip', value: '203.0.113.7', score: 90 },
  { type: 'ip', value: '198.51.100.0/24', score: 95 },
  { type: 'allow-sha256', value: 'c'.repeat(64) },
  { type: 'allow-domain', value: 'ok.evil.example' },
  { type: 'allow-ip', value: '198.51.100.9' },
];

describe('indicator set (securityiq.indicator-set/v1)', () => {
  it('encodes exactly the golden file the agent parser is tested with (agent/securityiq-agent/internal/tiset/testdata)', () => {
    const body = encodeSet('1.1766052800000', new Date('2026-12-18T10:00:00Z'), LAYERS, GOLDEN);
    const golden = readFileSync(join(__dirname, '../../../../../agent/securityiq-agent/internal/tiset/testdata/golden.set'));
    expect(body.toString('utf8')).toBe(golden.toString('utf8'));
  });
  it('refuses values the device would refuse, and caps', () => {
    expect(() => encodeSet('1.1', new Date(), LAYERS, [{ type: 'domain', value: 'UPPER.example', score: 1 }])).toThrow(/not valid/);
    expect(() => encodeSet('1.1', new Date(), LAYERS, [{ type: 'sha256', value: 'xyz', score: 1 }])).toThrow(/not valid/);
    expect(() => encodeSet('1.1', new Date(), LAYERS, Array.from({ length: 10_001 }, (_, i) => ({ type: 'allow-domain' as const, value: `d${i}.example` })))).toThrow(/more than/);
  });
  it('maps store types to lines (URLs stay server-side) and detects unchanged content', () => {
    expect([lineType('cidr'), lineType('ipv6'), lineType('url'), lineType('md5', true)]).toEqual(['ip', 'ip', null, 'allow-md5']);
    expect(contentHash(LAYERS, GOLDEN)).toBe(contentHash(LAYERS, [...GOLDEN].reverse()));
    expect(contentHash(LAYERS, GOLDEN)).not.toBe(contentHash({ ...LAYERS, ip: { mode: 'block', min_confidence: 70 } }, GOLDEN));
  });
  it('versions strictly increase', () => {
    expect(nextVersion(null, 1000)).toBe('1.1000');
    expect(nextVersion('1.5000', 1000)).toBe('1.5001');
  });
});

describe('score', () => {
  const now = new Date('2026-12-18T00:00:00Z');
  const day = 86400_000;
  it('decays after a week to half at expiry and adds sightings', () => {
    const base = { confidence: 80, weight: 1, validUntil: new Date(now.getTime() + 30 * day), sightingDevices: 0 };
    expect(score({ ...base, listedAt: new Date(now.getTime() - 3 * day) }, now)).toBe(80);
    const late = { ...base, listedAt: new Date(now.getTime() - 37 * day), validUntil: now };
    expect(score(late, now)).toBe(40);
    expect(score({ ...base, listedAt: now, sightingDevices: 5 }, now)).toBe(95);
    expect(score({ ...base, confidence: 100, listedAt: now, sightingDevices: 3 }, now)).toBe(100);
  });
});

describe('signed offline bundles of built-in feeds', () => {
  it('build, verify and refuse tampering; the manifest uses format builtin', () => {
    const dir = mkdtempSync(join(tmpdir(), 'ti-bundle-'));
    try {
      const k = generateKey();
      const b = buildBundle([{ feed: 'abusech-feodo', data: fixture(FIXTURE_OF['abusech-feodo']) }, { feed: 'spamhaus-drop-v4', data: fixture(FIXTURE_OF['spamhaus-drop-v4']) }], k.privatePem);
      writeBundle(dir, b);
      const files = verifyBundleDir(dir, k.publicKey);
      expect(files.map((f) => [f.feed, f.indicators])).toEqual([['abusech-feodo', 3], ['spamhaus-drop-v4', 2]]);
      expect(() => verifyBundleDir(dir, generateKey().publicKey)).toThrow(/signature/);
      require('node:fs').writeFileSync(join(dir, 'abusech-feodo.dat'), '[]');
      expect(() => verifyBundleDir(dir, k.publicKey)).toThrow(/SHA-256/);
      expect(() => buildBundle([{ feed: 'abusech-feodo', data: Buffer.from('[]') }], k.privatePem)).toThrow(/no valid indicator/);
      expect(() => validateManifest({ format: 'securityiq.ti-bundle/v1', files: [{ path: 'x', feed: 'not-builtin', format: 'builtin', sha256: 'a'.repeat(64) }] })).toThrow(/built-in feed/);
    } finally { rmSync(dir, { recursive: true, force: true }); }
  });
  it('TI_FEEDS cannot point a builtin parser at another URL', () => {
    expect(parseFeedConfig(JSON.stringify([{ id: 'x', url: 'https://example.com/a', format: 'builtin' }])).errors[0]).toMatch(/configured in the console/);
  });
});

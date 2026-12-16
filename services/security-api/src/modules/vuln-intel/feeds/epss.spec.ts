import { gzipSync } from 'node:zlib';
import { parseEpss } from './epss';
import { FEEDS, validateManifest } from './sources';

describe('EPSS feed', () => {
  const csv = '#model_version:v2025.03.14,score_date:2026-12-15T12:55:00+0000\ncve,epss,percentile\n'
    + 'CVE-2021-44228,0.94358,0.99950\nCVE-2024-0001,0.00043,0.10000\nnot-a-cve,0.5,0.5\nCVE-2024-0002,7,0.5\n';
  it('parses the daily CSV, plain or gzip, and skips bad rows', () => {
    for (const data of [Buffer.from(csv), gzipSync(Buffer.from(csv))]) {
      const r = parseEpss(data);
      expect(r.scoreDate).toBe('2026-12-15');
      expect(r.modelVersion).toBe('v2025.03.14');
      expect(r.rows).toEqual([
        { cve_id: 'CVE-2021-44228', epss: 0.94358, percentile: 0.9995, score_date: '2026-12-15' },
        { cve_id: 'CVE-2024-0001', epss: 0.00043, percentile: 0.1, score_date: '2026-12-15' },
      ]);
    }
  });
  it('refuses a file that is not EPSS', () => {
    expect(() => parseEpss(Buffer.from('{"vulnerabilities": []}'))).toThrow(/EPSS/);
  });
  it('is a known feed, also in offline bundles', () => {
    expect(FEEDS).toContain('epss');
    expect(() => validateManifest({ format: 'securityiq.vuln-bundle/v1', files: [{ path: 'epss/scores.csv.gz', feed: 'epss', sha256: 'a'.repeat(64) }] })).not.toThrow();
  });
});

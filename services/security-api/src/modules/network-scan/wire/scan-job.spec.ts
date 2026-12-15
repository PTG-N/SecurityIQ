import { createPrivateKey, createPublicKey, sign, verify } from 'node:crypto';
import { domainSeparated } from '../../agent-control/keys/command-key.service';
import {
  GOLDEN_SCAN_JOB, GOLDEN_SCAN_JOB_BYTES, GOLDEN_SCAN_JOB_SIGNATURE, LIMITS, checkScope, formatPrefix, parseJobSettings, parsePrefix,
  parseTarget, scanJobSigningBytes,
} from './scan-job';

/** Ed25519 private key from a 32-byte seed (PKCS#8 prefix + seed). */
function seedKey(seed: Buffer) {
  return createPrivateKey({ key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), seed]), format: 'der', type: 'pkcs8' });
}

describe('scan job signing bytes (WIRE.md "Scan job signature")', () => {
  it('golden vector: byte-identical with the Go scanner (TestScanJobSigningBytesGolden)', () => {
    expect(scanJobSigningBytes(GOLDEN_SCAN_JOB).toString('utf8')).toBe(GOLDEN_SCAN_JOB_BYTES);
  });

  it('golden Ed25519 signature (seed 32 x 0x07) matches the one pinned in Go, and verifies', () => {
    const key = seedKey(Buffer.alloc(32, 7));
    const sig = sign(null, Buffer.from(GOLDEN_SCAN_JOB_BYTES), key);
    expect(sig.toString('base64')).toBe(GOLDEN_SCAN_JOB_SIGNATURE);
    expect(verify(null, Buffer.from(GOLDEN_SCAN_JOB_BYTES), createPublicKey(key), sig)).toBe(true);
  });

  it('list order does not change the bytes; every signed field does', () => {
    const base = scanJobSigningBytes(GOLDEN_SCAN_JOB);
    expect(scanJobSigningBytes({ ...GOLDEN_SCAN_JOB, targets: ['10.20.0.17', '10.20.0.0/28'] }).equals(base)).toBe(true);
    for (const change of [
      { id: 'nsj-0002' }, { scanner_id: 'DEV-FFFFFFFFFFFFFFFF' }, { tenant_id: 'x' }, { profile: 'discovery' as const },
      { approval_ref: 'schedule:1' }, { issued_at: 1 }, { expires_at: 1 }, { not_before: 1 }, { not_after: 1 }, { top_ports: 10 },
      { allow_anonymous_ftp: true }, { targets: ['10.20.0.0/24'] }, { approved_ranges: ['10.20.0.0/16'] },
      { rate: { ...GOLDEN_SCAN_JOB.rate, max_concurrency: 1 } },
    ]) {
      expect(scanJobSigningBytes({ ...GOLDEN_SCAN_JOB, ...change }).equals(base)).toBe(false);
    }
    expect(() => scanJobSigningBytes({ ...GOLDEN_SCAN_JOB, issued_at: 1.5 })).toThrow(/integers/);
  });

  it('the command key signs scan jobs (a known signing domain) and still nothing undomained', async () => {
    const key = seedKey(Buffer.alloc(32, 9));
    const signer = domainSeparated({ algorithm: 'Ed25519', publicKeyBytes: () => Buffer.alloc(32), sign: async (d: Buffer) => sign(null, d, key) } as any);
    await expect(signer.sign(scanJobSigningBytes(GOLDEN_SCAN_JOB))).resolves.toHaveLength(64);
    await expect(signer.sign(Buffer.from('{"targets":["0.0.0.0/0"]}'))).rejects.toThrow(/signing domain/);
  });
});

describe('scan scope (mirrors internal/netscan/scope.go)', () => {
  it('parses and masks addresses and ranges, refuses what the scanner refuses', () => {
    const p = parsePrefix('10.1.2.3/24');
    expect('prefix' in p && formatPrefix(p.prefix)).toBe('10.1.2.0/24');
    const one = parsePrefix('10.1.2.3');
    expect('prefix' in one && formatPrefix(one.prefix)).toBe('10.1.2.3');
    const mapped = parsePrefix('::ffff:10.1.2.3');
    expect('prefix' in mapped && formatPrefix(mapped.prefix)).toBe('10.1.2.3');
    const v6 = parsePrefix('fd00:0:0:1::/120');
    expect('prefix' in v6 && formatPrefix(v6.prefix)).toBe('fd00:0:0:1::/120');
    for (const bad of ['0.0.0.0/0', '10.0.0.0/7', '224.0.0.1', '::/0', '2001:db8::/64', 'fe80::1%eth0', '255.255.255.255', '10.0.0.256', '10.0.0.1/33', 'x', '']) {
      expect('error' in parsePrefix(bad)).toBe(true);
    }
    expect(parseTarget('Web01.Corp.Example')).toEqual({ target: { raw: 'web01.corp.example', name: 'web01.corp.example' } });
    expect('error' in parseTarget('host;id')).toBe(true);
    expect('error' in parseTarget('10.0.0.1; rm -rf /')).toBe(true);
  });

  it('refuses targets outside every approved range and outside the scanner --allow list', () => {
    const ok = checkScope(['10.20.0.0/28', '10.20.0.17', 'app.corp.example'], ['10.20.0.0/24', '10.30.0.0/24'], ['10.0.0.0/8']);
    expect(ok.errors).toEqual([]);
    expect(ok.targets).toEqual(['10.20.0.0/28', '10.20.0.17', 'app.corp.example']);
    // A name puts every range in the job: the scanner checks each resolved address.
    expect(ok.approvedRanges).toEqual(['10.20.0.0/24', '10.30.0.0/24']);
    expect(checkScope(['10.20.0.0/28'], ['10.20.0.0/24', '10.30.0.0/24'], null).approvedRanges).toEqual(['10.20.0.0/24']);

    expect(checkScope(['10.21.0.1'], ['10.20.0.0/24'], null).errors[0]).toMatch(/outside every approved scan range/);
    expect(checkScope(['10.20.0.0/23'], ['10.20.0.0/24'], null).errors[0]).toMatch(/outside every approved/);
    expect(checkScope(['10.20.0.1'], ['10.20.0.0/24'], ['192.168.0.0/16']).errors[0]).toMatch(/--allow/);
    expect(checkScope(['10.20.0.1'], [], null).errors[0]).toMatch(/no approved scan range/);
    expect(checkScope([], ['10.20.0.0/24'], null).errors.length).toBe(1);
    expect(checkScope(['10.0.0.0/8'], ['10.0.0.0/8'], null).errors.join()).toMatch(/more than 65536/);
  });

  it('job settings: closed profile set, ceilings, anonymous FTP only in standard', () => {
    const d = parseJobSettings({});
    expect('settings' in d && d.settings).toEqual({ profile: 'standard', rate: { max_probes_per_second: 200, max_probes_per_host_per_second: 20, max_concurrency: 64 },
      topPorts: 100, allowAnonymousFtp: false, windowMinutes: 240 });
    for (const bad of [
      { profile: 'full_and_deep' }, { rate: { max_probes_per_second: LIMITS.maxProbesPerSecond + 1 } },
      { rate: { max_probes_per_second: 5, max_probes_per_host_per_second: 10 } }, { top_ports: 129 }, { window_minutes: 5 },
      { profile: 'tls-only', allow_anonymous_ftp: true }, { allow_anonymous_ftp: 'yes' },
    ]) {
      expect('errors' in parseJobSettings(bad)).toBe(true);
    }
  });
});

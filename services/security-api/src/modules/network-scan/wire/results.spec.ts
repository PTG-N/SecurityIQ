import { netscanFindingKey, parseScanResult, resolvableCheck } from './results';

const JOB_ID = 'nsj-0123456789abcdef01234567';

function body(over: Record<string, unknown> = {}) {
  return {
    job_id: JOB_ID, status: 'completed', profile: 'standard', started_at: 1765195200, finished_at: 1765195260, hosts_tried: 14, icmp: false,
    hosts: [
      { address: '172.30.240.10', alive: true, method: 'tcp-open', ports: [
        { port: 443, proto: 'tcp', service: 'https', product: 'nginx', version: '1.27.3', cpe: 'cpe:2.3:a:f5:nginx:1.27.3:*:*:*:*:*:*:*', tls: true },
        { port: 70000 }, { port: 'x' },
      ] },
      { address: '10.9.9.9', alive: true, ports: [] },
    ],
    findings: [
      { host: '172.30.240.10', port: 443, type: 'misconfiguration', check_id: 'tls.self_signed', title: 'TLS certificate is self-signed', severity: 'medium',
        evidence: 'issuer equals subject\u0000\u0007', cpe: 'not a cpe' },
      { host: '10.9.9.9', port: 22, type: 'exposure', check_id: 'x.y', title: 't', severity: 'high' },
      { host: '172.30.240.10', type: 'bogus', check_id: 'a', title: 't', severity: 'high' },
      { host: '172.30.240.10', type: 'exposure', check_id: 'DROP TABLE', title: 't', severity: 'high' },
    ],
    probes: { count: 812, refused_scope: 1, sha256: 'a'.repeat(64) },
    ...over,
  };
}

describe('scanner results (WIRE.md "Network scanner")', () => {
  it('keeps only hosts and findings inside the job\'s approved ranges, and only valid fields', () => {
    const r = parseScanResult(body(), JOB_ID, ['172.30.240.0/24']);
    expect(r.hosts.map((h) => h.address)).toEqual(['172.30.240.10']);
    expect(r.hosts[0].ports).toEqual([{ port: 443, proto: 'tcp', service: 'https', product: 'nginx', version: '1.27.3',
      cpe: 'cpe:2.3:a:f5:nginx:1.27.3:*:*:*:*:*:*:*', banner: null, tls: true }]);
    expect(r.findings).toHaveLength(1);
    expect(r.findings[0]).toMatchObject({ host: '172.30.240.10', port: 443, checkId: 'tls.self_signed', cpe: null, evidence: 'issuer equals subject' });
    expect(r.outOfScope).toBe(2);
    expect(r.probes).toEqual({ count: 812, refusedScope: 1, sha256: 'a'.repeat(64) });
  });

  it('refuses a body for another job, an unknown status or broken times', () => {
    expect(() => parseScanResult(body({ job_id: 'nsj-x' }), JOB_ID, ['172.30.240.0/24'])).toThrow(/job_id/);
    expect(() => parseScanResult(body({ status: 'done' }), JOB_ID, ['172.30.240.0/24'])).toThrow(/status/);
    expect(() => parseScanResult(body({ finished_at: 1 }), JOB_ID, ['172.30.240.0/24'])).toThrow(/in order/);
    expect(() => parseScanResult([], JOB_ID, [])).toThrow(/object/);
  });

  it('finding keys are stable per host, check and port; resolution follows the profile', () => {
    expect(netscanFindingKey('172.30.240.10', 'tls.self_signed', 443)).toBe(netscanFindingKey('172.30.240.10', 'tls.self_signed', 443));
    expect(netscanFindingKey('172.30.240.10', 'tls.self_signed', 443)).not.toBe(netscanFindingKey('172.30.240.11', 'tls.self_signed', 443));
    expect(netscanFindingKey('h', 'c', null)).toMatch(/^NET-[0-9A-F]{16}$/);
    expect(resolvableCheck('standard', 'redis.no_auth')).toBe(true);
    expect(resolvableCheck('tls-only', 'tls.weak_cipher')).toBe(true);
    expect(resolvableCheck('tls-only', 'redis.no_auth')).toBe(false);
    expect(resolvableCheck('discovery', 'tls.weak_cipher')).toBe(false);
  });
});

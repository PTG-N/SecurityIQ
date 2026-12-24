import { createPublicKey, generateKeyPairSync, sign, verify } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { SIGNING_DOMAINS, hasSigningDomain } from '../wire/canonical';
import {
  ACCESS_POLICY_FORMAT, ACCESS_POLICY_FORMAT_V2, ACCESS_POLICY_TTL_SECONDS, AccessInputError, GOLDEN_ACCESS_POLICY, GOLDEN_ACCESS_POLICY_BYTES,
  accessPolicySigningBytes, agentAccessSection, buildAccessDocument, checkHostPattern, checkPort, deviceState,
  newRegistrationCode, parseAppInput, parseGatewayInput, parseRuleInput, registrationCodeMatches, usersFromRows,
} from './access-wire';

function goTest(): string | null {
  let dir = __dirname;
  for (let i = 0; i < 10; i++) {
    const p = join(dir, 'agent/securityiq-agent/internal/accesspolicy/accesspolicy_test.go');
    if (existsSync(p)) return readFileSync(p, 'utf8');
    dir = dirname(dir);
  }
  return null;
}

describe('access policy signing bytes', () => {
  it('match the golden vector, byte for byte, and the Go test pins the same', () => {
    const g = GOLDEN_ACCESS_POLICY;
    expect(accessPolicySigningBytes(g.gatewayId, g.version, g.issuedAt, g.expiresAt, g.document).toString('utf8')).toBe(GOLDEN_ACCESS_POLICY_BYTES);
    const go = goTest();
    if (go) {
      const goBytes = /const goldenBytes = "([^"]+)" \+\s*"([^"]+)"/.exec(go);
      expect(goBytes).not.toBeNull();
      expect((goBytes![1] + goBytes![2]).replace(/\\n/g, '\n')).toBe(GOLDEN_ACCESS_POLICY_BYTES);
    }
  });

  it('carry a signing domain the command key may sign', () => {
    expect(SIGNING_DOMAINS).toContain('securityiq-access-policy-v1');
    const g = GOLDEN_ACCESS_POLICY;
    expect(hasSigningDomain(accessPolicySigningBytes(g.gatewayId, g.version, g.issuedAt, g.expiresAt, g.document))).toBe(true);
  });
});

describe('app, rule and gateway input', () => {
  it('accepts names, wildcards, IPs and CIDR; refuses /0 and short wildcards', () => {
    for (const ok of ['wiki.corp.example', '*.dev.corp.example', '10.1.0.0/16', '10.1.2.3', 'fd00::/8', 'app-1.internal']) {
      expect([ok, checkHostPattern(ok)]).toEqual([ok, null]);
    }
    for (const bad of ['0.0.0.0/0', '*.example', 'a b', '10.0.0.0/33', '', '-x.test']) expect(checkHostPattern(bad)).not.toBeNull();
    expect(checkPort(443)).toBeNull();
    expect(checkPort('8000-8100')).toBeNull();
    for (const bad of ['0', '9-3', '70000', 'x']) expect(checkPort(bad)).not.toBeNull();
  });

  it('parses an app and refuses bad ones', () => {
    expect(parseAppInput({ app_key: 'wiki', hosts: ['wiki.corp.test'], ports: [443] })).toEqual({
      app_key: 'wiki', name: 'wiki', hosts: ['wiki.corp.test'], ports: ['443'], gateways: [], enabled: true, route: 'gateway',
    });
    expect(() => parseAppInput({ app_key: 'Wiki', hosts: ['a.test'], ports: [1] })).toThrow(AccessInputError);
    expect(() => parseAppInput({ app_key: 'w', hosts: [], ports: [1] })).toThrow(/hosts/);
    expect(() => parseAppInput({ app_key: 'w', hosts: ['a.test'], ports: ['0'] })).toThrow(/port/);
  });

  it('parses a rule', () => {
    expect(parseRuleInput({ rule_key: 'r1', app_key: 'wiki', action: 'allow', device_groups: ['staff'],
      require: { healthy_agent: true, posture_pass: true, max_state_age_seconds: 120 } })).toEqual({
      rule_key: 'r1', app_key: 'wiki', priority: 100, action: 'allow', device_groups: ['staff'], users: [],
      require: { healthy_agent: true, posture_pass: true, max_state_age_seconds: 120 }, enabled: true, idp_users: [], idp_groups: [],
    });
    expect(() => parseRuleInput({ rule_key: 'r1', app_key: 'wiki', action: 'permit' })).toThrow(/action/);
    expect(() => parseRuleInput({ rule_key: 'r1', app_key: 'wiki', action: 'deny', require: { max_state_age_seconds: 5 } })).toThrow(/max_state_age/);
  });

  it('parses a gateway; the server name defaults to the address host', () => {
    expect(parseGatewayInput({ gateway_key: 'gw-1', address: '10.200.1.1:8444' })).toEqual({
      gateway_key: 'gw-1', name: 'gw-1', address: '10.200.1.1:8444', server_name: '10.200.1.1',
    });
    expect(() => parseGatewayInput({ gateway_key: 'gw-1', address: 'gw.corp' })).toThrow(/host:port/);
  });

  it('registration codes are hashed and compared in constant time', () => {
    const { code, hash } = newRegistrationCode();
    expect(code).toMatch(/^siqgw_/);
    expect(hash).toMatch(/^[0-9a-f]{64}$/);
    expect(registrationCodeMatches(code, hash)).toBe(true);
    expect(registrationCodeMatches(`${code}x`, hash)).toBe(false);
    expect(registrationCodeMatches(code, null)).toBe(false);
  });
});

describe('access policy document', () => {
  const now = new Date('2026-12-14T10:00:00Z');
  const apps = [{ app_key: 'wiki', name: 'Wiki', hosts: ['wiki.corp.test'], ports: ['443'], gateways: [] }];
  const rules = [
    { rule_key: 'r1', app_key: 'wiki', priority: 10, action: 'allow', device_groups: [], users: [], require: { healthy_agent: true } },
    { rule_key: 'orphan', app_key: 'gone', priority: 10, action: 'allow', device_groups: [], users: [], require: null },
  ];
  const devices = [{
    device_id: 'DEV-A', device_group: 'staff', certs: ['ab'.repeat(32), 'not-hex'], isolated: true, state_at: '1765706400',
    module_health: [{ state: 'healthy' }], critical_failures: '2', posture_at: 1765706000, users: [{ user: 'alice', domain: 'CORP' }],
  }];

  it('is the Go document shape, with a version that never goes backwards', () => {
    const b = buildAccessDocument('gw-1', apps, rules, devices, now, null);
    const d = JSON.parse(b.document.toString('utf8'));
    expect(d.format).toBe(ACCESS_POLICY_FORMAT);
    expect([d.gateway_id, d.version, d.issued_at, d.expires_at]).toEqual(['gw-1', b.version, b.issuedAt, b.expiresAt]);
    expect(b.expiresAt - b.issuedAt).toBe(ACCESS_POLICY_TTL_SECONDS);
    expect(d.rules.map((r: any) => r.id)).toEqual(['r1']); // a rule for a missing app is dropped
    expect(d.devices[0]).toEqual({
      device_id: 'DEV-A', group: 'staff', users: ['CORP\\alice'], cert_sha256: ['ab'.repeat(32)], isolated: true,
      state_at: 1765706400, agent_healthy: true, posture_critical_failures: 2, posture_at: 1765706000,
    });
    const later = buildAccessDocument('gw-1', apps, rules, devices, now, '99999999999999');
    expect(later.version).toBe('100000000000000');
  });

  it('becomes v2 with live tickets only when a rule needs the IdP user (lane idp)', () => {
    const tickets = [
      { device_id: 'DEV-A', ticket_sha256: 'cd'.repeat(32), user_name: 'alice@corp.test', subject: 'oid-a', idp_groups: ['SecurityIQ.PrivateApps'],
        mfa: true, cert_sha256: 'ab'.repeat(32), expires_at: Math.floor(now.getTime() / 1000) + 600 },
      { device_id: 'DEV-A', ticket_sha256: 'ef'.repeat(32), user_name: 'old@corp.test', subject: null, idp_groups: [],
        mfa: true, cert_sha256: 'ab'.repeat(32), expires_at: Math.floor(now.getTime() / 1000) - 1 },
    ];
    // No IdP rule: v1, no tickets, byte-for-byte as before.
    const v1 = JSON.parse(buildAccessDocument('gw-1', apps, rules, devices, now, null, tickets).document.toString('utf8'));
    expect(v1.format).toBe(ACCESS_POLICY_FORMAT);
    expect(v1.devices[0].user_tickets).toBeUndefined();
    const idpRule = parseRuleInput({ rule_key: 'staff', app_key: 'wiki', action: 'allow', idp_groups: ['SecurityIQ.PrivateApps'],
      require: { mfa: true, max_posture_age_seconds: 900 } });
    expect(idpRule.idp_groups).toEqual(['SecurityIQ.PrivateApps']);
    const v2 = JSON.parse(buildAccessDocument('gw-1', apps, [{ ...idpRule }], devices, now, null, tickets).document.toString('utf8'));
    expect(v2.format).toBe(ACCESS_POLICY_FORMAT_V2);
    expect(v2.rules[0]).toEqual({ id: 'staff', app_id: 'wiki', priority: 100, action: 'allow', idp_groups: ['SecurityIQ.PrivateApps'],
      require: { mfa: true, max_posture_age_seconds: 900 } });
    expect(v2.devices[0].user_tickets).toEqual([{ sha256: 'cd'.repeat(32), user: 'alice@corp.test', subject: 'oid-a',
      groups: ['SecurityIQ.PrivateApps'], mfa: true, cert_sha256: 'ab'.repeat(32), expires_at: Math.floor(now.getTime() / 1000) + 600 }]);
    expect(() => parseRuleInput({ rule_key: 'x', app_key: 'wiki', action: 'allow', require: { max_posture_age_seconds: 5 } }))
      .toThrow(AccessInputError);
  });

  it('signs and verifies with Ed25519 over the signing bytes', () => {
    const { publicKey, privateKey } = generateKeyPairSync('ed25519');
    const b = buildAccessDocument('gw-1', apps, rules, devices, now);
    const tbs = accessPolicySigningBytes('gw-1', b.version, b.issuedAt, b.expiresAt, b.document);
    const sig = sign(null, tbs, privateKey);
    expect(verify(null, tbs, createPublicKey(publicKey.export({ format: 'pem', type: 'spki' })), sig)).toBe(true);
  });

  it('marks agents with a failed module or no heartbeat unhealthy; reads users', () => {
    expect(deviceState({ ...devices[0], module_health: [{ state: 'failed' }] }).agent_healthy).toBe(false);
    expect(deviceState({ ...devices[0], state_at: null }).agent_healthy).toBe(false);
    expect(usersFromRows([{ user: 'bob' }, { username: 'carol' }, { user: 'bad user' }, 'x'])).toEqual(['bob', 'carol']);
  });
});

describe('agent access section', () => {
  const pem = '-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n';
  const gateways = [
    { gateway_key: 'gw-1', address: '10.0.0.5:8444', server_name: '10.0.0.5', certificate_pem: pem, enabled: true, device_id: 'DEV-G' },
    { gateway_key: 'gw-new', address: 'gw2:8444', server_name: 'gw2', certificate_pem: null, enabled: true, device_id: null },
  ];
  const apps = [
    { app_key: 'wiki', name: 'Wiki', hosts: ['wiki.corp.test'], ports: ['443'], gateways: [] },
    { app_key: 'db', name: 'DB', hosts: ['10.9.0.0/24'], ports: ['5432'], gateways: ['gw-new'] },
    { app_key: 'git', name: 'Git', hosts: ['git.corp.test'], ports: ['22', '443'], gateways: ['gw-1', 'gw-new'] },
  ];

  it('lists registered gateways with their pinned certificate and the apps they can serve', () => {
    const s = agentAccessSection(gateways, apps, { pac_default: 'PROXY 127.0.0.1:3129; DIRECT' }) as any;
    expect(s.enabled).toBe(true);
    expect(s.gateways).toEqual([{ id: 'gw-1', address: '10.0.0.5:8444', server_name: '10.0.0.5', certificate_pem: pem }]);
    expect(s.apps.map((a: any) => a.id)).toEqual(['wiki', 'git']);
    expect(s.apps[1].gateways).toEqual(['gw-1']);
    expect(s.pac_default).toBe('PROXY 127.0.0.1:3129; DIRECT');
  });

  it('sends no apps without a registered gateway, and refuses non-loopback options', () => {
    expect((agentAccessSection([gateways[1]], apps) as any).apps).toEqual([]);
    expect(() => agentAccessSection(gateways, apps, { http_listen: '0.0.0.0:3128' })).toThrow(/loopback/);
    expect(() => agentAccessSection(gateways, apps, { pac_default: 'PROXY evil.example:80' })).toThrow(/pac_default/);
    expect(() => agentAccessSection(gateways, apps, { forwards: [{ listen: '10.0.0.1:1', app: 'db', target: 'x:1' }] })).toThrow(/forwards/);
  });
});

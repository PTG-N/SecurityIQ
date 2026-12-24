import { existsSync, readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { SIGNING_DOMAINS, hasSigningDomain } from '../wire/canonical';
import { AccessInputError, agentAccessSection, parseAppInput } from './access-wire';
import {
  BROKER_FORMAT, BROKER_SIGNING_DOMAIN, CONNECTOR_FORMAT, CONNECTOR_SIGNING_DOMAIN, GOLDEN_BROKER_BYTES, GOLDEN_CONNECTOR_BYTES,
  agentBrokerEntries, brokerTiming, buildBrokerDocument, buildConnectorDocument, connectorState, hashZtaCode, newZtaCode, onlineState,
  parseBrokerInput, parseConnectorInput, sanitiseHealth, ztaCodeMatches, ztaSigningBytes,
} from './zta-wire';

function goTest(): string | null {
  let dir = __dirname;
  for (let i = 0; i < 10; i++) {
    const p = join(dir, 'agent/securityiq-agent/internal/ztawire/ztawire_test.go');
    if (existsSync(p)) return readFileSync(p, 'utf8');
    dir = dirname(dir);
  }
  return null;
}

const T0 = 1765195200;
const T1 = 1765196100;

describe('zero-trust access signing bytes', () => {
  it('match the golden vectors byte for byte, and the Go test pins the same', () => {
    expect(ztaSigningBytes(BROKER_SIGNING_DOMAIN, 'brk-1', '7', T0, T1, Buffer.from(`{"format":"${BROKER_FORMAT}"}`)).toString()).toBe(GOLDEN_BROKER_BYTES);
    expect(ztaSigningBytes(CONNECTOR_SIGNING_DOMAIN, 'conn-1', '7', T0, T1, Buffer.from(`{"format":"${CONNECTOR_FORMAT}"}`)).toString())
      .toBe(GOLDEN_CONNECTOR_BYTES);
    const go = goTest();
    if (go) {
      for (const [name, want] of [['goldenBroker', GOLDEN_BROKER_BYTES], ['goldenConnector', GOLDEN_CONNECTOR_BYTES]]) {
        const m = new RegExp(`${name} = "([^"]+)" \\+\\s*"([^"]+)"`).exec(go);
        expect(m).not.toBeNull();
        expect((m![1] + m![2]).replace(/\\n/g, '\n')).toBe(want);
      }
    }
  });

  it('carry signing domains the command key may sign', () => {
    expect(SIGNING_DOMAINS).toContain(BROKER_SIGNING_DOMAIN);
    expect(SIGNING_DOMAINS).toContain(CONNECTOR_SIGNING_DOMAIN);
    expect(hasSigningDomain(ztaSigningBytes(BROKER_SIGNING_DOMAIN, 'b', '1', 1, 2, Buffer.from('x')))).toBe(true);
    expect(hasSigningDomain(ztaSigningBytes(CONNECTOR_SIGNING_DOMAIN, 'c', '1', 1, 2, Buffer.from('x')))).toBe(true);
  });
});

describe('broker and connector input', () => {
  it('parses a broker with separate device and connector addresses', () => {
    const b = parseBrokerInput({ broker_key: 'brk-1', address: 'access.example.com:443', connector_address: 'connectors.example.com:8443' });
    expect(b).toMatchObject({ server_name: 'access.example.com', connector_server_name: 'connectors.example.com', withdraw_within_seconds: 60 });
    expect(parseBrokerInput({ broker_key: 'b', address: '10.0.0.1:8447' }).connector_address).toBe('10.0.0.1:8447');
  });

  it.each([
    [{ broker_key: 'BAD', address: 'a.test:1' }, /broker_key/],
    [{ broker_key: 'b', address: 'no-port' }, /address/],
    [{ broker_key: 'b', address: 'a.test:1', withdraw_within_seconds: 5 }, /withdraw/],
    [{ broker_key: 'b', address: 'a.test:1', withdraw_within_seconds: 901 }, /withdraw/],
    [{ broker_key: 'b', address: 'a.test:1', server_name: 'bad name' }, /server_name/],
  ])('refuses broker %j', (body, re) => {
    expect(() => parseBrokerInput(body)).toThrow(re);
  });

  it('parses connectors and refuses bad app keys', () => {
    expect(parseConnectorInput({ connector_key: 'conn-1', apps: ['b', 'a', 'a'] }).apps).toEqual(['a', 'b']);
    expect(() => parseConnectorInput({ connector_key: 'conn-1', apps: ['../x'] })).toThrow(AccessInputError);
  });

  it('takes an app route and refuses gateways on broker apps', () => {
    expect(parseAppInput({ app_key: 'a', hosts: ['a.test'], ports: [443] }).route).toBe('gateway');
    expect(parseAppInput({ app_key: 'a', hosts: ['a.test'], ports: [443], route: 'broker' }).route).toBe('broker');
    expect(() => parseAppInput({ app_key: 'a', hosts: ['a.test'], ports: [443], route: 'vpn' })).toThrow(/route/);
    expect(() => parseAppInput({ app_key: 'a', hosts: ['a.test'], ports: [443], route: 'broker', gateways: ['gw'] })).toThrow(/broker/);
  });

  it('registration codes have their own hash domain', () => {
    const { code, hash } = newZtaCode('broker');
    expect(code.startsWith('siqbr_')).toBe(true);
    expect(ztaCodeMatches('broker', code, hash)).toBe(true);
    expect(ztaCodeMatches('connector', code, hash)).toBe(false);
    expect(hashZtaCode('connector', code)).not.toBe(hash);
    expect(ztaCodeMatches('broker', 'wrong', hash)).toBe(false);
    expect(ztaCodeMatches('broker', code, null)).toBe(false);
  });
});

const SHA = 'a'.repeat(64);
const apps = [
  { app_key: 'wiki', name: 'Wiki', hosts: ['wiki.corp.test'], ports: ['443'], gateways: [], route: 'broker' },
  { app_key: 'hr', name: 'HR', hosts: ['hr.corp.test'], ports: ['443'], gateways: [], route: 'broker' },
  { app_key: 'old', name: 'Old', hosts: ['old.corp.test'], ports: ['80'], gateways: [], route: 'gateway' },
];
const connectors = [
  { connector_key: 'conn-a', enabled: true, device_id: 'DEV-A', certs: [SHA], apps: ['wiki', 'old'] },
  { connector_key: 'conn-off', enabled: false, device_id: 'DEV-B', certs: [SHA], apps: ['hr'] },
  { connector_key: 'conn-new', enabled: true, device_id: null, certs: null, apps: ['hr'] },
];
const brokerRow = {
  broker_key: 'brk-1', name: 'b', address: 'access.example.com:443', server_name: 'access.example.com', connector_address: 'c.example.com:8443',
  connector_server_name: 'c.example.com', enabled: true, device_id: 'DEV-BRK', certificate_pem: '-----BEGIN CERTIFICATE-----\nx\n-----END CERTIFICATE-----\n',
  withdraw_within_seconds: 30,
};

describe('broker document', () => {
  const now = new Date(T0 * 1000);
  const built = buildBrokerDocument(brokerRow, apps,
    [{ rule_key: 'r1', app_key: 'wiki', priority: 10, action: 'allow', device_groups: [], users: [], require: { mfa: true }, idp_groups: ['g'], idp_users: [] },
      { rule_key: 'r2', app_key: 'hr', priority: 10, action: 'allow', device_groups: [], users: [], require: {} }],
    [{ device_id: 'DEV-1', device_group: 'staff', certs: [SHA], isolated: false, state_at: T0, module_health: [], critical_failures: 0, posture_at: T0, users: [] }],
    connectors,
    [{ device_id: 'DEV-1', ticket_sha256: SHA, user_name: 'u@idp.test', subject: null, idp_groups: ['g'], mfa: true, cert_sha256: SHA, expires_at: T0 + 3600 }],
    now, '99999999999999');
  const doc = JSON.parse(built.document.toString('utf8'));

  it('lists only broker apps a live connector serves, their rules, devices with tickets, and live connectors', () => {
    expect(doc.format).toBe(BROKER_FORMAT);
    expect(doc.apps.map((a: any) => a.id)).toEqual(['wiki']);
    expect(doc.rules.map((r: any) => r.id)).toEqual(['r1']);
    expect(doc.rules[0].idp_groups).toEqual(['g']);
    expect(doc.devices[0].user_tickets[0]).toMatchObject({ user: 'u@idp.test', mfa: true });
    expect(doc.connectors).toEqual([{ id: 'conn-a', device_id: 'DEV-A', cert_sha256: [SHA], apps: ['wiki'] }]);
    expect(doc.settings).toEqual({ withdraw_within_seconds: 30, recheck_seconds: 5 });
    expect(built.expiresAt - built.issuedAt).toBe(900);
    expect(BigInt(built.version) > 99999999999999n).toBe(true);
  });

  it('times polls and re-checks from withdraw_within_seconds', () => {
    expect(brokerTiming(60)).toEqual({ pollAfter: 10, recheck: 5 });
    expect(brokerTiming(15)).toEqual({ pollAfter: 5, recheck: 2 });
    expect(brokerTiming(10)).toEqual({ pollAfter: 3, recheck: 1 });
    expect(brokerTiming(-1)).toEqual({ pollAfter: 10, recheck: 5 });
  });
});

describe('connector configuration', () => {
  it('lists its mapped broker apps and every live broker connector endpoint', () => {
    const built = buildConnectorDocument('conn-a', apps, ['wiki', 'old'], [brokerRow, { ...brokerRow, broker_key: 'brk-off', enabled: false }], new Date(T0 * 1000));
    const doc = JSON.parse(built.document.toString('utf8'));
    expect(doc.apps.map((a: any) => a.id)).toEqual(['wiki']); // 'old' is a gateway app
    expect(doc.brokers).toEqual([{ id: 'brk-1', address: 'c.example.com:8443', server_name: 'c.example.com', certificate_pem: brokerRow.certificate_pem }]);
  });
});

describe('agent access section with brokers', () => {
  it('routes broker apps to broker entries (kind broker) and keeps gateway apps on gateways', () => {
    const gw = { gateway_key: 'gw-1', address: 'gw:8444', server_name: 'gw', certificate_pem: 'PEM', enabled: true, device_id: 'DEV-GW' };
    const s: any = agentAccessSection([gw], apps, {}, agentBrokerEntries([brokerRow]));
    expect(s.gateways.map((g: any) => [g.id, g.kind ?? 'gateway'])).toEqual([['gw-1', 'gateway'], ['brk-1', 'broker']]);
    expect(s.apps.find((a: any) => a.id === 'old').gateways).toEqual(['gw-1']);
    expect(s.apps.find((a: any) => a.id === 'wiki').gateways).toEqual(['brk-1']);
    const noGw: any = agentAccessSection([], apps, {}, agentBrokerEntries([brokerRow]));
    expect(noGw.apps.map((a: any) => a.id)).toEqual(['wiki', 'hr']);
    const none: any = agentAccessSection([gw], apps, {}, []);
    expect(none.apps.map((a: any) => a.id)).toEqual(['old']);
  });
});

describe('health', () => {
  it('derives broker and connector states', () => {
    const now = Date.now();
    expect(onlineState({ device_id: null, enabled: true, last_seen_at: null, registration_pending: true }, now)).toBe('awaiting_registration');
    expect(onlineState({ device_id: 'D', enabled: true, last_seen_at: new Date(now - 5000) }, now)).toBe('online');
    expect(onlineState({ device_id: 'D', enabled: true, last_seen_at: new Date(now - 600000) }, now)).toBe('offline');
    const seen = { device_id: 'D', enabled: true, last_seen_at: new Date(now - 1000) };
    expect(connectorState({ ...seen, last_health: { brokers: [{ links: 1 }] } }, now)).toBe('online');
    expect(connectorState({ ...seen, last_health: { brokers: [{ links: 0 }] } }, now)).toBe('no_broker_link');
    expect(connectorState({ ...seen, last_health: { config_stale: true, brokers: [] } }, now)).toBe('config_stale');
  });

  it('bounds reported health', () => {
    const h: any = sanitiseHealth({ config_version: 'x'.repeat(100), brokers: Array(40).fill({ broker_id: 'b', state: 'evil', links: 1.7 }),
      stats: { allowed: 3, injected: 'no' } });
    expect(h.config_version.length).toBe(32);
    expect(h.brokers.length).toBe(16);
    expect(h.brokers[0]).toMatchObject({ state: 'unknown', links: 1 });
    expect(h.stats).not.toHaveProperty('injected');
    expect(sanitiseHealth('nope')).toEqual({});
  });
});

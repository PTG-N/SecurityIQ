import { createHash } from 'crypto';
import {
  AclApp, AclDevice, AclRule, HostRuleRow, PerimeterInputError, appMatches, checkLocalAbs, compileWebfilterLists, composeDlpSection,
  composeFirewall, decideAcl, mergeWebfilterSection, parseAclRequest, parseComposeOptions, parseDlpSettings, parseFwRule, parseHostRule,
  rpzZone, DEFAULT_DLP_SETTINGS, validateNetdetectSection,
} from './perimeter-wire';

const row = (r: Partial<HostRuleRow>): HostRuleRow => ({ rule_key: 'r', surface: 'dns', kind: 'domain', value: 'x.example', action: 'block', enabled: true, ...r });

describe('web and DNS rules', () => {
  it('normalise domains and URLs to hosts', () => {
    expect(parseHostRule('dns', { rule_key: 'a', kind: 'domain', value: '*.Evil.Example.', action: 'block' }).value).toBe('evil.example');
    expect(parseHostRule('web', { rule_key: 'b', kind: 'url', value: 'https://Files.Example.com/', action: 'block' }).value).toBe('files.example.com');
  });
  it.each([
    ['web', { rule_key: 'a', kind: 'url', value: 'https://x.example/path', action: 'block' }, 'TLS interception'],
    ['web', { rule_key: 'a', kind: 'url', value: 'https://u:p@x.example/', action: 'block' }, 'credentials'],
    ['dns', { rule_key: 'a', kind: 'url', value: 'https://x.example/', action: 'block' }, 'kind'],
    ['dns', { rule_key: 'a', kind: 'category', value: 'gambling', action: 'allow' }, 'only be blocked'],
    ['dns', { rule_key: 'a', kind: 'domain', value: '10.0.0.1', action: 'block' }, 'not a domain'],
    ['dns', { rule_key: 'a', kind: 'domain', value: 'localhost', action: 'block' }, 'not a domain'],
    ['dns', { rule_key: 'A!', kind: 'domain', value: 'x.example', action: 'block' }, 'rule_key'],
    ['dns', { rule_key: 'a', kind: 'domain', value: 'x.example', action: 'redirect' }, 'action'],
  ])('refuses %s %j', (surface, body, why) => {
    expect(() => parseHostRule(surface as any, body)).toThrow(why);
  });
  it('compile both surfaces into one webfilter list; disabled rules drop out', () => {
    const lists = compileWebfilterLists([row({ value: 'b.example' }), row({ surface: 'web', value: 'a.example' }),
      row({ value: 'ok.example', action: 'allow' }), row({ kind: 'category', value: 'malware' }), row({ value: 'off.example', enabled: false })]);
    expect(lists).toEqual({ block_domains: ['a.example', 'b.example'], allow_domains: ['ok.example'], blocked_categories: ['malware'] });
  });
  it('merge into the current webfilter section, keeping other keys; never guess upstreams', () => {
    const lists = compileWebfilterLists([row({})]);
    expect(() => mergeWebfilterSection(undefined, lists)).toThrow('upstreams');
    const merged = mergeWebfilterSection(JSON.stringify({ enabled: false, upstreams: ['10.0.0.53'], safe_search: true }), lists);
    expect(merged).toMatchObject({ enabled: true, upstreams: ['10.0.0.53'], safe_search: true, block_domains: ['x.example'] });
    expect(mergeWebfilterSection(undefined, lists, ['1.1.1.1:53', '[2606:4700::1111]']).upstreams).toEqual(['1.1.1.1:53', '[2606:4700::1111]']);
    expect(() => mergeWebfilterSection(undefined, lists, ['dns.example'])).toThrow(PerimeterInputError);
  });
  it('export an RPZ zone: allows win, subdomains covered, categories not expanded', () => {
    const z = rpzZone([row({ value: 'evil.example' }), row({ value: 'good.example', action: 'allow' }), row({ value: 'good.example', rule_key: 'x' }),
      row({ kind: 'category', value: 'malware' })], 1765195200);
    expect(z).toContain('@ IN SOA localhost. hostmaster.localhost. 1765195200 ');
    expect(z).toContain('evil.example CNAME .\n*.evil.example CNAME .');
    expect(z).toContain('good.example CNAME rpz-passthru.');
    expect(z).not.toContain('good.example CNAME .');
    expect(z).toContain('; category malware');
  });
});

describe('ACL decision', () => {
  const now = new Date('2026-12-16T10:00:00Z');
  const nowS = Math.floor(now.getTime() / 1000);
  const apps: AclApp[] = [{ app_key: 'wiki', name: 'Wiki', hosts: ['wiki.corp.example', '*.dev.corp.example', '10.1.0.0/16'], ports: ['443', '8000-8100'], gateways: [] }];
  const rules: AclRule[] = [
    { rule_key: 'deny-contractors', app_key: 'wiki', priority: 1, action: 'deny', device_groups: ['contractors'], users: [], require: {} },
    { rule_key: 'allow-eng', app_key: 'wiki', priority: 10, action: 'allow', device_groups: [], users: [], require: { posture_pass: true, healthy_agent: true } },
  ];
  const dev: AclDevice = { device_id: 'D1', group: 'eng', users: ['CORP\\priya'], isolated: false, state_at: nowS - 30, agent_healthy: true,
    posture_critical_failures: 0, posture_at: nowS - 3600 };

  it('matches apps like the gateway (names to names, IPs to CIDRs, port ranges)', () => {
    expect(appMatches(apps[0], 'wiki.corp.example', 443)).toBe(true);
    expect(appMatches(apps[0], 'a.dev.corp.example', 8050)).toBe(true);
    expect(appMatches(apps[0], 'dev.corp.example', 443)).toBe(false);
    expect(appMatches(apps[0], '10.1.2.3', 443)).toBe(true);
    expect(appMatches(apps[0], '10.2.0.1', 443)).toBe(false);
    expect(appMatches(apps[0], 'wiki.corp.example', 22)).toBe(false);
  });
  it('allows a healthy device, then denies by priority, isolation, posture and health', () => {
    const req = parseAclRequest({ host: 'wiki.corp.example', port: 443 });
    expect(decideAcl(req, [], apps, rules, dev, now)).toMatchObject({ decision: 'allow', reason: 'allowed', rule_id: 'allow-eng', app_id: 'wiki' });
    expect(decideAcl(req, [], apps, rules, { ...dev, group: 'contractors' }, now)).toMatchObject({ decision: 'deny', reason: 'rule_deny' });
    expect(decideAcl(req, [], apps, rules, { ...dev, isolated: true }, now)).toMatchObject({ reason: 'device_isolated' });
    expect(decideAcl(req, [], apps, rules, { ...dev, state_at: nowS - 900 }, now)).toMatchObject({ reason: 'posture_stale' });
    expect(decideAcl(req, [], apps, rules, { ...dev, posture_critical_failures: 2 }, now)).toMatchObject({ reason: 'posture_failed' });
    expect(decideAcl(req, [], apps, rules, { ...dev, agent_healthy: false }, now)).toMatchObject({ reason: 'agent_unhealthy' });
    expect(decideAcl(req, [], apps, rules, null, now)).toMatchObject({ decision: 'deny', reason: 'unknown_device' });
    expect(decideAcl(req, [], apps, [], dev, now)).toMatchObject({ decision: 'deny', reason: 'no_matching_rule' });
  });
  it('applies web rules first: block list, allow overrides, then direct', () => {
    const web = [row({ surface: 'web', value: 'evil.example', rule_key: 'blk' }), row({ surface: 'web', value: 'ok.evil.example', action: 'allow' })];
    expect(decideAcl(parseAclRequest({ host: 'x.evil.example' }), web, apps, rules, null, now))
      .toMatchObject({ decision: 'deny', reason: 'block_list', source: 'web_rule', rule_id: 'blk', matched_domain: 'evil.example' });
    expect(decideAcl(parseAclRequest({ host: 'ok.evil.example' }), web, apps, rules, null, now)).toMatchObject({ decision: 'allow', reason: 'not_an_app' });
    expect(decideAcl(parseAclRequest({ url: 'https://news.example/' }), web, apps, rules, null, now)).toMatchObject({ decision: 'allow', source: 'none' });
  });
  it('validates the request', () => {
    expect(() => parseAclRequest({ host: 'a b' })).toThrow(PerimeterInputError);
    expect(() => parseAclRequest({ host: 'x.example', port: 0 })).toThrow('port');
    expect(parseAclRequest({ url: 'http://x.example/a' })).toEqual({ host: 'x.example', port: 80 });
  });
});

describe('network-security rules', () => {
  it('use the host-firewall validator and refuse programs', () => {
    const r = parseFwRule({ rule_key: 'block-smb', direction: 'inbound', action: 'block', protocol: 'tcp', local_ports: [445] });
    expect(r).toMatchObject({ local_ports: ['445'], position: 1000 });
    expect(() => parseFwRule({ rule_key: 'x', direction: 'inbound', action: 'block', application: { path: '/bin/sh' } })).toThrow('unknown key');
    expect(() => parseFwRule({ rule_key: 'x', direction: 'inbound', action: 'block', local_ports: [445] })).toThrow('tcp or udp');
    expect(() => parseFwRule({ rule_key: 'x', direction: 'out', action: 'block' })).toThrow('direction');
    expect(() => parseFwRule({ rule_key: 'x', direction: 'outbound', action: 'block', remote_addresses: ['0.0.0.0/0'] })).toThrow('every address');
    expect(() => parseFwRule({ rule_key: 'default_inbound', direction: 'outbound', action: 'block' })).toThrow('reserved');
  });
  it('compose an ordered firewall section with the hash the agent computes', () => {
    const rows = [parseFwRule({ rule_key: 'b', position: 20, direction: 'outbound', action: 'block', remote_addresses: ['203.0.113.0/24'] }),
      parseFwRule({ rule_key: 'a', position: 10, direction: 'inbound', action: 'allow', protocol: 'tcp', local_ports: ['22'] })];
    const c = composeFirewall(rows, parseComposeOptions({ mode: 'enforce' }));
    expect((c.document.rules as any[]).map((r) => r.id)).toEqual(['a', 'b']);
    expect(c.summary).toMatchObject({ enabled: true, mode: 'enforce', default_inbound: 'allow', rules: 2 });
    expect(c.sha256).toBe(createHash('sha256').update(c.text).digest('hex'));
    expect(() => parseComposeOptions({ mode: 'block' })).toThrow('mode');
  });
});

describe('DLP settings and section', () => {
  it('apply path safety to watched folders', () => {
    expect(checkLocalAbs('C:\\Users\\Public\\Finance')).toBeNull();
    expect(checkLocalAbs('/srv/share')).toBeNull();
    for (const p of ['\\\\server\\share', 'data', '/a/../etc', '\\??\\C:\\x']) expect(checkLocalAbs(p)).not.toBeNull();
    expect(() => parseDlpSettings({ watched_folders: ['relative/path'] })).toThrow('absolute');
    expect(() => parseDlpSettings({ removable_media: { action: 'delete' } })).toThrow('action');
  });
  it('compose the agent section (exact text and hash)', () => {
    const s = parseDlpSettings({ enabled: true, watched_folders: ['/srv/finance'], removable_media: { enabled: true, action: 'block' }, extensions: ['.CSV'] },
      DEFAULT_DLP_SETTINGS);
    const c = composeDlpSection(s, [{ id: 'cards', kind: 'builtin', builtin: 'card_number', min_matches: 1, severity: 'high' }]);
    expect(c.section).toEqual({ enabled: true, detectors: [{ id: 'cards', kind: 'builtin', builtin: 'card_number', min_matches: 1, severity: 'high' }],
      watched_folders: ['/srv/finance'], max_file_bytes: 10485760, max_files_per_minute: 120,
      removable_media: { enabled: true, action: 'block' }, extensions: ['csv'] });
    expect(c.sha256).toBe(createHash('sha256').update(c.text).digest('hex'));
  });
});

describe('netdetect section', () => {
  it('accepts the documented keys and refuses anything else', () => {
    const ok = { enabled: true, port_scan: { window: '60s', distinct_ports: 20 }, indicators: { ips: ['203.0.113.0/24'], domains: ['*.evil.example'] },
      unusual_ports: { enabled: true, ports: [4444] }, ignore_destinations: ['10.0.0.5'], cooldown: '10m', beaconing: { min_interval: '10s', max_interval: '1h' } };
    expect(validateNetdetectSection(ok)).toBe(ok);
    for (const bad of [{ rules: 'alert tcp any any' }, { port_scan: { script: 'x' } }, { indicators: { ips: ['0.0.0.0/0'] } },
      { port_scan: { window: '1s' } }, { beaconing: { min_interval: '1h', max_interval: '10s' } }, { unusual_ports: { ports: [70000] } }]) {
      expect(() => validateNetdetectSection(bad)).toThrow(PerimeterInputError);
    }
  });
});

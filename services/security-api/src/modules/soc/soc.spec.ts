/**
 * Pure parts of the soc lane: indicator rules, feed parsing, signed bundles,
 * SLA, incident transitions, graph search, IOC candidates, TLP redaction and
 * the alert route order. No database.
 */
import { generateKeyPairSync, sign } from 'node:crypto';
import { INestApplication } from '@nestjs/common';
import { Test } from '@nestjs/testing';
import request from 'supertest';
import { AlertsController } from '../alerts/alerts.controller';
import { AlertsService } from '../alerts/alerts.service';
import { slaFor } from './alert-workflow.service';
import { adjacency, bfs, Edge } from './attack-graph.service';
import { INCIDENT_TRANSITIONS, newIncidentKey } from './incidents.service';
import { candidates, domainSuffixes } from './pipeline.service';
import { AlertWorkflowController } from './soc.controllers';
import { AlertWorkflowService } from './alert-workflow.service';
import { parseCsv, parseFeedConfig, parsePlain, parseStix, parsePublicKey, sha256hex, stixPattern, validateManifest, verifyBundle } from './threat-intel/feeds';
import { inferType, normalise, verdict } from './threat-intel/indicators';
import { redact } from './threat-intel/threat-intel.service';
import { percentiles, rowsOf } from './util';

describe('indicators', () => {
  it('infers and normalises types', () => {
    expect(inferType('A'.repeat(64))).toBe('sha256');
    expect(inferType('a'.repeat(40))).toBe('sha1');
    expect(inferType('a'.repeat(32))).toBe('md5');
    expect(inferType('10.0.0.1')).toBe('ipv4');
    expect(inferType('2001:db8::1')).toBe('ipv6');
    expect(inferType('https://x.example/a')).toBe('url');
    expect(inferType('Evil.Example.')).toBe('domain');
    expect(inferType('not a value')).toBeNull();
    expect(normalise('domain', 'Evil[.]Example.')).toBe('evil.example');
    expect(normalise('url', 'hxxps://x.example/a#frag')).toBe('https://x.example/a');
    expect(() => normalise('ipv4', '010.0.0.1')).toThrow(/IPv4/); // ambiguous octal form refused
    expect(() => normalise('sha256', 'zz')).toThrow(/sha256/);
    expect(() => normalise('url', 'ftp://x.example')).toThrow(/http/);
  });

  it('never calls an unknown value clean', () => {
    expect(verdict([])).toBe('unknown');
    expect(verdict([{ active: true, confidence: 50, expired: false }])).toBe('suspicious');
    expect(verdict([{ active: true, confidence: 90, expired: false }])).toBe('malicious');
    expect(verdict([{ active: true, confidence: 90, expired: true }])).toBe('unknown');
  });
});

describe('feed parsing', () => {
  it('parses CSV with rejects counted, not guessed', () => {
    const out = parseCsv('# comment\ntype,value,confidence,tlp,tags\ndomain,a.example,90,TLP:GREEN,c2;"x y"\nipv4,999.1.1.1,50,green,\nfoo,bar,,,\n', {});
    expect(out.indicators).toEqual([expect.objectContaining({ type: 'domain', value: 'a.example', confidence: 90, tlp: 'green', tags: ['c2', 'x y'] })]);
    expect(out.rejected).toBe(2);
    expect(() => parseCsv('value\nx', {})).toThrow(/type/);
  });

  it('parses plain lists with a declared type', () => {
    const out = parsePlain(`${'a'.repeat(64)}  # one\n\nnot-hex\n`, { type: 'sha256' });
    expect(out.indicators).toHaveLength(1);
    expect(out.rejected).toBe(1);
    expect(() => parsePlain('x', {})).toThrow(/declare/);
  });

  it('accepts only simple STIX equality patterns', () => {
    expect(stixPattern("[file:hashes.'SHA-256' = '" + 'b'.repeat(64) + "'] OR [domain-name:value = 'x.example']")).toEqual([
      { type: 'sha256', value: 'b'.repeat(64) }, { type: 'domain', value: 'x.example' }]);
    expect(stixPattern("[process:name = 'evil.exe']")).toBeNull();
    expect(stixPattern("[domain-name:value = 'x.example'] AND [ipv4-addr:value = '1.2.3.4']")).toBeNull();
    const out = parseStix(JSON.stringify({ type: 'bundle', objects: [
      { type: 'threat-actor', id: 'threat-actor--1', name: 'Actor One', aliases: ['A1'] },
      { type: 'indicator', id: 'indicator--1', pattern: "[url:value = 'http://x.example/p']", confidence: 70 },
      { type: 'indicator', id: 'indicator--2', pattern: "[process:name = 'x']" },
      { type: 'relationship', id: 'r--1', relationship_type: 'indicates', source_ref: 'indicator--1', target_ref: 'threat-actor--1' },
    ] }), {});
    expect(out.actors[0].name).toBe('Actor One');
    expect(out.indicators[0]).toMatchObject({ type: 'url', value: 'http://x.example/p', actor: 'Actor One', confidence: 70 });
    expect(out.rejected).toBe(1);
  });

  it('validates TI_FEEDS strictly', () => {
    const { feeds, errors } = parseFeedConfig(JSON.stringify([
      { id: 'ok', url: 'https://feeds.example/list.txt', format: 'plain', type: 'domain' },
      { id: 'http', url: 'http://feeds.example/x', format: 'csv' },
      { id: 'plain-no-type', url: 'https://feeds.example/x', format: 'plain' },
      { id: 'manual', url: 'https://feeds.example/x', format: 'csv' },
    ]));
    expect(feeds.map((f) => f.id)).toEqual(['ok']);
    expect(errors).toHaveLength(3);
  });
});

describe('signed bundles', () => {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const raw = publicKey.export({ format: 'der', type: 'spki' }).subarray(12);
  const key = parsePublicKey(raw.toString('base64'));
  const file = Buffer.from('type,value\ndomain,x.example\n');
  const manifest = Buffer.from(JSON.stringify({ format: 'securityiq.ti-bundle/v1', files: [{ path: 'f.csv', feed: 'f1', format: 'csv', sha256: sha256hex(file) }] }));
  const sig = sign(null, manifest, privateKey);

  it('verifies the signature and every file, and fails closed', () => {
    const ok = verifyBundle(manifest, sig, () => file, [key]);
    expect(ok.keyId).toBe(key.keyId);
    expect(() => verifyBundle(manifest, sig, () => file, [])).toThrow(/no trusted/);
    expect(() => verifyBundle(manifest, Buffer.alloc(64), () => file, [key])).toThrow(/does not verify/);
    expect(() => verifyBundle(manifest, sig, () => Buffer.from('changed'), [key])).toThrow(/does not match/);
    const other = generateKeyPairSync('ed25519');
    expect(() => verifyBundle(manifest, sign(null, manifest, other.privateKey), () => file, [key])).toThrow(/does not verify/);
  });

  it('refuses unsafe manifests', () => {
    expect(() => validateManifest({ format: 'x', files: [] })).toThrow(/format/);
    expect(() => validateManifest({ format: 'securityiq.ti-bundle/v1', files: [{ path: '../x', feed: 'f', format: 'csv', sha256: 'a'.repeat(64) }] })).toThrow(/safe/);
    expect(() => validateManifest({ format: 'securityiq.ti-bundle/v1', files: [{ path: 'x', feed: 'manual', format: 'csv', sha256: 'a'.repeat(64) }] })).toThrow(/manual/);
    expect(() => parsePublicKey('AAAA')).toThrow();
  });
});

describe('workflow rules', () => {
  it('computes SLA state', () => {
    const now = new Date('2026-12-16T12:00:00Z');
    expect(slaFor({ severity: 'critical', first_seen_at: '2026-12-16T11:55:00Z' }, now).state).toBe('within');
    expect(slaFor({ severity: 'critical', first_seen_at: '2026-12-16T11:48:00Z' }, now).state).toBe('at_risk');
    expect(slaFor({ severity: 'critical', first_seen_at: '2026-12-16T11:00:00Z' }, now).state).toBe('breached');
    expect(slaFor({ severity: 'high', first_seen_at: '2026-12-16T11:00:00Z', acknowledged_at: '2026-12-16T11:30:00Z' }, now).state).toBe('met');
  });

  it('keeps incidents on their lifecycle', () => {
    expect(INCIDENT_TRANSITIONS.closed).toEqual([]);
    expect(INCIDENT_TRANSITIONS.new).not.toContain('resolved');
    expect(newIncidentKey(new Date('2026-12-16T00:00:00Z'))).toMatch(/^INC-20261216-[0-9A-F]{6}$/);
  });

  it('percentiles and rowsOf', () => {
    expect(percentiles([5, 1, 3, 2, 4])).toEqual({ median: 3, p90: 5, n: 5 });
    expect(percentiles([])).toEqual({ median: null, p90: null, n: 0 });
    expect(rowsOf([[{ id: 1 }], 1])).toEqual([{ id: 1 }]);
    expect(rowsOf([{ id: 1 }])).toEqual([{ id: 1 }]);
  });

  it('withholds indicator values above clearance', () => {
    expect(redact({ tlp: 'red', value: 'x', description: 'd' }, 'amber')).toEqual({ tlp: 'red', value: null, description: null, withheld: true });
    expect(redact({ tlp: 'green', value: 'x', description: 'd' }, 'amber').withheld).toBe(false);
  });
});

describe('matching and graph', () => {
  it('extracts IOC candidates from agent events', () => {
    const c = candidates({ event_type: 'network_connect', file_hash: null, destination_ip: '203.0.113.1', source_ip: '10.0.0.1', domain: 'A.Evil.Example', url: null });
    expect(c.map((x) => x.field)).toEqual(['destination_ip', 'domain']);
    expect(c[1].value).toBe('a.evil.example');
    expect(domainSuffixes('a.evil.example')).toEqual(['a.evil.example', 'evil.example']);
    const logon = candidates({ event_type: 'logon', file_hash: null, destination_ip: null, source_ip: '203.0.113.2', domain: null, url: null });
    expect(logon[0].field).toBe('source_ip');
  });

  it('finds shortest paths, through exposed credentials too', () => {
    const e = (kind: Edge['kind'], src: string, dst: string): Edge => ({ kind, src, dst, count: 1, last_seen: '2026-12-16', event_id: 'e' });
    const adj = adjacency([e('connected_to', 'device:a', 'device:b'), e('logged_on', 'user:u', 'device:b'), e('logged_on', 'user:u', 'device:c'), e('connected_to', 'device:a', 'device:c')]);
    const p = bfs(adj, 'device:a', 3);
    expect(p.get('device:c')!.length).toBe(1);
    expect(p.get('user:u')!.map((h) => h.kind)).toEqual(['connected_to', 'credential_exposure']);
    expect(bfs(adj, 'device:a', 1).has('user:u')).toBe(false);
  });
});

describe('alert routes', () => {
  let app: INestApplication;
  beforeAll(async () => {
    const mod = await Test.createTestingModule({
      controllers: [AlertsController, AlertWorkflowController],
      providers: [
        { provide: AlertsService, useValue: { get: async (id: string) => ({ from: 'alerts', id }) } },
        { provide: AlertWorkflowService, useValue: { groups: async () => ({ from: 'groups' }), triage: async () => ({ from: 'triage' }), assignees: async () => ({ from: 'assignees' }) } },
      ],
    }).compile();
    app = mod.createNestApplication();
    app.use((req: any, _res: any, next: any) => { req.principal = { tenantId: 't', userId: 'u', roles: [], capabilities: new Set(['*']) }; next(); });
    await app.init();
  });
  afterAll(async () => app?.close());

  it('never takes a static alert route for an id', async () => {
    for (const r of ['groups', 'triage', 'assignees']) {
      const res = await request(app.getHttpServer()).get(`/api/v1/alerts/${r}`);
      expect(res.body.from).toBe(r);
    }
    const id = '0b1d6c2e-3f4a-4b5c-8d9e-0f1a2b3c4d5e';
    expect((await request(app.getHttpServer()).get(`/api/v1/alerts/${id}`)).body).toEqual({ from: 'alerts', id });
    expect((await request(app.getHttpServer()).get('/api/v1/alerts/not-a-uuid')).status).toBe(404);
  });
});


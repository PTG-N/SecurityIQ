import { existsSync, readFileSync } from 'fs';
import { dirname, join } from 'path';
import { AgentEventsService } from '../agent-events.service';
import { AgentPolicyService } from '../agent-policy.service';
import { prepareExperience } from './experience-store';
import {
  WEIGHTS, band, checkTargetUrl, computeScore, desiredAlerts, parseGoDuration, probeRows, ramp, sampleRow, summariseExperiencePolicy,
  validateExperiencePolicy,
} from './experience-wire';

const DEV = 'DEV-0123456789ABCDEF';
const device = { tenantId: '00000000-0000-4000-8000-000000000001', deviceId: DEV } as any;

function sharedCases(): { accept: unknown[]; refuse: unknown[] } | null {
  let dir = __dirname;
  for (let i = 0; i < 10; i++) {
    const p = join(dir, 'agent/securityiq-agent/internal/modules/experience/testdata/policy-cases.json');
    if (existsSync(p)) return JSON.parse(readFileSync(p, 'utf8'));
    dir = dirname(dir);
  }
  return null;
}

describe('experience policy section (mirror of the agent)', () => {
  const cases = sharedCases();
  (cases ? it : it.skip)('accepts and refuses exactly the shared cases the agent tests', () => {
    for (const c of cases!.accept) expect([JSON.stringify(c), validateExperiencePolicy(c)]).toEqual([JSON.stringify(c), []]);
    for (const c of cases!.refuse) expect([JSON.stringify(c), validateExperiencePolicy(c).length > 0]).toEqual([JSON.stringify(c), true]);
  });

  it('refuses a section with a non-https target before it is signed', () => {
    expect(() => AgentPolicyService.sectionsFrom({ experience: { enabled: true, targets: [{ id: 'a', url: 'http://plain.example/' }] } }))
      .toThrow(/Section 'experience': targets\[0\]: url must be https/);
    expect(AgentPolicyService.sectionsFrom({ experience: { enabled: true, targets: [{ id: 'a', url: 'https://ok.example/' }] } }))
      .toHaveProperty('experience');
  });

  it('parses Go durations and URL rules', () => {
    expect(parseGoDuration('1m30s')).toBe(90000);
    expect(parseGoDuration('5m')).toBe(300000);
    expect(parseGoDuration('soon')).toBeNull();
    expect(checkTargetUrl('https://intranet.example:8443/x?y=1')).toBeNull();
    expect(checkTargetUrl('https://a@b.example/')).toMatch(/user information/);
  });

  it('summarises a section without the URL paths', () => {
    const s = summariseExperiencePolicy({ enabled: true, targets: [{ id: 'erp', url: 'https://erp.example/secret/path?token=1', via_access: true }] });
    expect(s).toMatchObject({ enabled: true, targets: [{ id: 'erp', host: 'erp.example', via_access: true, slow_ms: 1000 }] });
    expect(JSON.stringify(s)).not.toContain('secret');
  });
});

const SAMPLE = {
  window_start: '2026-12-15T10:00:00Z', window_end: '2026-12-15T10:05:00Z', samples: 5, platform: 'linux', os_build: 'ubuntu 24.04',
  cpu_avg_pct: 12.5, cpu_max_pct: 40, mem_avg_pct: 61, mem_max_pct: 70, mem_total_mb: 16000, disk_used_pct: 71.5, disk_queue_avg: 0.3,
  battery_health_pct: 88, crashes: 2, hangs: 1, crash_apps: [{ app: 'outlook.exe', crashes: 1, hangs: 1 }, { app: 'teams', crashes: 1, hangs: 0 }],
  network_kind: 'wifi', gateway_subnet: '10.20.30.0/24', gateway_rtt_ms: 4.5, gateway_loss_pct: 0, dns_ms: 12, dns_ok: true, wifi_signal_pct: 72,
  unavailable: ['logon_ms'],
};

describe('experience events → rows', () => {
  it('maps a sample, keeping only bounded documented values', () => {
    const r = sampleRow(SAMPLE, '2026-12-15T10:05:00Z');
    if (typeof r === 'string') throw new Error(r);
    expect(r).toMatchObject({ cpu_avg_pct: 12.5, gateway_subnet: '10.20.30.0/24', crashes: 2, hangs: 1, dns_ok: true, network_kind: 'wifi' });
    expect(r.crash_apps).toHaveLength(2);
    expect(r.metrics).not.toHaveProperty('crash_apps');
    const bad = sampleRow({ ...SAMPLE, cpu_avg_pct: 400, gateway_subnet: 'home', network_kind: 'satellite' }, '2026-12-15T10:05:00Z') as any;
    expect([bad.cpu_avg_pct, bad.gateway_subnet, bad.network_kind]).toEqual([null, null, null]);
    expect(sampleRow({ ...SAMPLE, window_start: '2026-12-16T10:00:00Z' }, '')).toMatch(/inconsistent/);
    expect(sampleRow('x', '')).toMatch(/raw_event/);
  });

  it('maps a probe round to one row per target', () => {
    const rows = probeRows({ started_at: '2026-12-15T10:00:00Z', results: [
      { target_id: 'intranet', host: 'intranet.example', via: 'direct', ok: true, status: 200, ttfb_ms: 80, total_ms: 95, slow: false },
      { target_id: 'erp', host: 'erp.internal', via: 'access_gateway', ok: false, status: 0, error: 'tls' },
      { target_id: 'odd', host: 'x', ok: false, error: 'made-up' },
    ] }, '');
    if (typeof rows === 'string') throw new Error(rows);
    expect(rows.map((r) => [r.target_id, r.via, r.ok, r.error])).toEqual([
      ['intranet', 'direct', true, null], ['erp', 'access_gateway', false, 'tls'], ['odd', 'direct', false, 'other']]);
    expect(probeRows({ results: [{ target_id: 'a' }, { target_id: 'a' }], started_at: '2026-12-15T10:00:00Z' }, '')).toMatch(/repeated/);
    expect(probeRows({}, '')).toMatch(/results/);
  });

  it('routes experience events away from security_event in the upload', () => {
    const base = { severity: 'info', occurred_at: '2026-12-15T10:05:00Z', device_id: DEV, module: 'experience' };
    const out = AgentEventsService.prepare(device, { schema_version: '2.7.0' }, [
      { ...base, event_key: '0000000000000001aaaaaaaaaaaaaaaa', event_type: 'experience_sample', raw_event: SAMPLE },
      { ...base, event_key: '0000000000000002aaaaaaaaaaaaaaaa', event_type: 'experience_probe',
        raw_event: { started_at: '2026-12-15T10:00:00Z', results: [{ target_id: 'a', host: 'a.example', ok: true, status: 200 }] } },
      { ...base, event_key: '0000000000000003aaaaaaaaaaaaaaaa', event_type: 'experience_probe', raw_event: { results: 'nope' } },
    ]);
    expect(out.rows).toHaveLength(0);
    expect(out.experience.map((x) => x.kind)).toEqual(['sample', 'probe']);
    expect(out.rejected).toBe(1);
    expect(out.reasons[0]).toMatch(/results/);
    expect(prepareExperience({ event_type: 'experience_sample', event_key: 'k', raw_event: SAMPLE, occurred_at: '' })).toHaveProperty('kind', 'sample');
  });
});

describe('experience score (EXPERIENCE.md section 5)', () => {
  it('ramps between good and bad in both directions', () => {
    expect([ramp(40, 50, 95), ramp(95, 50, 95), ramp(72.5, 50, 95)]).toEqual([100, 0, 50]);
    expect([ramp(90, 80, 40), ramp(40, 80, 40), ramp(60, 80, 40)]).toEqual([100, 0, 50]);
  });

  it('weights sum to 100 and every component explains itself', () => {
    expect(Object.values(WEIGHTS).reduce((a, b) => a + b, 0)).toBe(100);
    const s = computeScore({ cpu_avg: 20, mem_avg: 60, disk_used: 50, disk_queue: 0.2, crashes_24h: 0, boot_ms: 30000, battery_health: 95,
      gateway_rtt: 3, gateway_loss: 0, dns_ms: 20, dns_checks: 5, dns_failures: 0, wifi_signal: 80,
      probes: [{ target_id: 'a', n: 12, ok: 12, slow: 0 }] });
    expect(s).toMatchObject({ score: 100, band: 'good', missing: [] });
    for (const c of s.components) expect(c.detail.length).toBeGreaterThan(10);
  });

  it('leaves out components without data and rescales the weights', () => {
    const s = computeScore({ cpu_avg: 95, probes: [{ target_id: 'a', n: 10, ok: 10, slow: 0 }] });
    // cpu 0 (weight 10), apps 100 (weight 25): 25/35 = 71.
    expect(s.score).toBe(71);
    expect(s.missing).toEqual(['memory', 'disk', 'stability', 'boot', 'battery', 'network']);
    expect(computeScore({})).toMatchObject({ score: null, band: 'no_data' });
  });

  it('a failing probe target and DNS failures pull the score down', () => {
    const s = computeScore({ probes: [{ target_id: 'a', n: 4, ok: 0, slow: 0 }, { target_id: 'b', n: 4, ok: 4, slow: 4 }],
      dns_checks: 4, dns_failures: 4, gateway_rtt: 5 });
    const apps = s.components.find((c) => c.name === 'apps')!;
    expect(apps.score).toBe(25); // (0 + 100 × 0.5) / 2
    const net = s.components.find((c) => c.name === 'network')!;
    expect(net.score).toBe(50); // (gateway 100 + DNS 0) / 2
    expect(band(59)).toBe('poor');
    expect(band(60)).toBe('fair');
    expect(band(80)).toBe('good');
  });
});

describe('experience alerts (EXPERIENCE.md section 7)', () => {
  const p = (device_id: string, ok: boolean, slow = false) => ({ group_key: 'site-a', target_id: 'intranet', device_id, ok, slow, error: ok ? null : 'status', status: ok ? 200 : 503 });

  it('opens probe_degraded when half or more of the latest results failed', () => {
    const a = desiredAlerts([p('d1', false), p('d2', true)], [], []);
    expect(a).toEqual([{ kind: 'probe_degraded', group_key: 'site-a', subject: 'intranet',
      detail: { devices: 2, failed: 1, slow: 0, errors: { status: 1 }, statuses: [503] } }]);
    expect(desiredAlerts([p('d1', false), p('d2', true), p('d3', true)], [], [])).toEqual([]);
    expect(desiredAlerts([p('d1', true, true)], [], [])[0].kind).toBe('probe_slow');
  });

  it('score_degraded below 60, kept open until 65', () => {
    expect(desiredAlerts([], [{ group_key: '', devices: 3, avg_score: 59 }], [])[0]).toMatchObject({ kind: 'score_degraded', group_key: '' });
    expect(desiredAlerts([], [{ group_key: '', devices: 3, avg_score: 62 }], [])).toEqual([]);
    const open = [{ kind: 'score_degraded' as const, group_key: '', subject: '' }];
    expect(desiredAlerts([], [{ group_key: '', devices: 3, avg_score: 62 }], open)).toHaveLength(1);
    expect(desiredAlerts([], [{ group_key: '', devices: 3, avg_score: 66 }], open)).toEqual([]);
  });
});

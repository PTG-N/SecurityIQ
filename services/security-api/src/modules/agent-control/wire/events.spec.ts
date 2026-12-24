import { existsSync, readFileSync } from 'fs';
import { dirname, join } from 'path';
import { EVENT_SCHEMA_VERSION, EVENT_TYPES, isExperience, isInventoryHistory, toChangeEventRow, toSecurityEventRow, validateEvent } from './events';
import { parseGoEventTypes } from './go-sync';

const DEV = 'DEV-0123456789ABCDEF';
const base = {
  event_key: '0000000000000001aaaaaaaaaaaaaaaa', event_type: 'process_start', severity: 'info',
  occurred_at: '2026-12-08T10:00:00Z', device_id: DEV, module: 'telemetry',
  process: { pid: 42, process_name: 'cmd.exe', process_sha256: 'ab'.repeat(32) },
};

function goEventSource(): string | null {
  let dir = __dirname;
  for (let i = 0; i < 10; i++) {
    const p = join(dir, 'agent/securityiq-agent/internal/events/event.go');
    if (existsSync(p)) return readFileSync(p, 'utf8');
    dir = dirname(dir);
  }
  return null;
}

describe('event types', () => {
  const src = goEventSource();
  (src ? it : it.skip)('are the closed set from event.go', () => {
    expect([...EVENT_TYPES].sort()).toEqual(parseGoEventTypes(src as string));
  });
  (src ? it : it.skip)('use the same schema version as event.go', () => {
    expect(/const SchemaVersion = "([^"]+)"/.exec(src as string)?.[1]).toBe(EVENT_SCHEMA_VERSION);
  });
});

describe('validateEvent mirrors events.Event.Validate', () => {
  it('accepts a valid event and payload-free types', () => {
    expect(validateEvent(base, DEV)).toEqual([]);
    expect(validateEvent({ ...base, event_type: 'logon', process: undefined }, DEV)).toEqual([]);
  });

  it.each([
    [{ event_type: 'made_up' }, /unknown event_type/],
    [{ severity: 'urgent' }, /invalid severity/],
    [{ occurred_at: '0001-01-01T00:00:00Z' }, /occurred_at/],
    [{ occurred_at: '12/08/2026' }, /occurred_at/],
    [{ event_key: '' }, /event_key/],
    [{ module: '' }, /module/],
    [{ device_id: 'DEV-FFFFFFFFFFFFFFFF' }, /authenticated device/],
    [{ process: undefined }, /requires process/],
    [{ event_type: 'file_create', file: { file_hash: 'ab'.repeat(32) } }, /file\.file_path/],
    [{ event_type: 'dns_query' }, /requires network/],
    [{ event_type: 'access_connection', process: undefined }, /access_connection requires network/],
    [{ event_type: 'web_block', process: undefined }, /web_block requires network/],
    [{ event_type: 'config_change', process: undefined }, /config_change requires rule\.rule_id/],
    [{ event_type: 'config_drift', process: undefined, rule: { rule_id: '' } }, /config_drift requires rule\.rule_id/],
    [{ event_type: 'firewall_block', process: undefined }, /firewall_block requires network/],
    [{ event_type: 'registry_set', registry: {} }, /registry\.registry_key/],
    [{ event_type: 'response_action' }, /command_id/],
    [{ rule: { mitre_technique: 'T59' } }, /mitre_technique/],
    [{ process: { process_sha256: 'XYZ' } }, /process_sha256/],
    [{ response_status: 'nuked' }, /response_status/],
  ])('rejects %j', (patch, re) => {
    expect(validateEvent({ ...base, ...(patch as object) }, DEV).join('; ')).toMatch(re as RegExp);
  });
});

describe('access_connection and web_block (decision 14)', () => {
  it('are accepted with a network payload', () => {
    expect(validateEvent({ ...base, process: undefined, event_type: 'access_connection', module: 'access',
      response_status: 'blocked', network: { protocol: 'tcp', domain: 'wiki.corp.test', destination_port: 443 },
      raw_event: { decision: 'deny', reason: 'device_isolated' } }, DEV)).toEqual([]);
    expect(validateEvent({ ...base, process: undefined, event_type: 'web_block', module: 'webfilter',
      response_status: 'blocked', network: { protocol: 'dns', domain: 'casino.example' } }, DEV)).toEqual([]);
  });
});

describe('device events (schema 2.4.0, decision 14 batch F1)', () => {
  const device = { vendor_id: '0781', product_id: '5581', serial: '4C530001', device_class: 'mass_storage', bus: 'usb' };
  const ev = (over: Record<string, unknown>) => ({ ...base, process: undefined, module: 'devicecontrol', ...over });
  it('accept a valid device payload', () => {
    for (const t of ['device_connect', 'device_blocked', 'device_disconnect']) {
      expect(validateEvent(ev({ event_type: t, device, response_status: 'blocked' }), DEV)).toEqual([]);
    }
    // macOS mount events from telemetry carry no device payload.
    expect(validateEvent(ev({ event_type: 'device_connect', module: 'telemetry', raw_event: { action: 'mount' } }), DEV)).toEqual([]);
  });
  it.each([
    [{ event_type: 'device_blocked' }, /device_blocked requires device/],
    [{ event_type: 'device_disconnect' }, /device_disconnect requires device/],
    [{ event_type: 'device_connect', device: { ...device, vendor_id: '0781X' } }, /vendor_id/],
    [{ event_type: 'device_connect', device: { ...device, product_id: '55AB' } }, /product_id/],
    [{ event_type: 'device_blocked', device: { ...device, device_class: 'usb_stick' } }, /device_class/],
    [{ event_type: 'device_blocked', device: { ...device, bus: 'firewire' } }, /device\.bus/],
    [{ event_type: 'device_blocked', device: 'x' }, /device must be an object/],
  ])('rejects %j', (over, re) => {
    expect(validateEvent(ev(over), DEV).join('; ')).toMatch(re);
  });
  it('keep the device in metadata.agent', () => {
    const row = toSecurityEventRow(ev({ event_type: 'device_blocked', device }) as any, { tenantId: 't', schemaVersion: '2.4.0', agentVersion: 'v' });
    expect((row.metadata as any).agent.device).toEqual(device);
  });
});

describe('config_change and config_drift (batch F3)', () => {
  it('are accepted with the posture check as rule_id', () => {
    for (const t of ['config_change', 'config_drift']) {
      expect(validateEvent({ ...base, process: undefined, event_type: t, module: 'config',
        rule: { rule_id: 'EP-CFG-L-SYSCTL-SR' },
        raw_event: { remediation_id: 'linux.sysctl.send_redirects', outcome: 'applied', post_check: 'pass' } }, DEV)).toEqual([]);
    }
  });
});

describe('firewall_block and firewall_status (decision 14, batch F2)', () => {
  it('firewall_block needs a network payload; firewall_status does not', () => {
    expect(validateEvent({ ...base, process: undefined, event_type: 'firewall_block', module: 'firewall',
      response_status: 'blocked', rule: { rule_id: 'smb-others' },
      network: { protocol: 'tcp', direction: 'inbound', source_ip: '10.0.0.9', destination_port: 445 },
      raw_event: { mode: 'enforce', source: 'nflog' } }, DEV)).toEqual([]);
    expect(validateEvent({ ...base, process: undefined, event_type: 'firewall_status', module: 'firewall',
      response_status: 'allowed', raw_event: { state: 'applied', policy_sha256: 'ab'.repeat(32) } }, DEV)).toEqual([]);
  });
});

describe('experience_sample and experience_probe (decision 14, batch D1)', () => {
  it('need no payload object and are routed away from security_event', () => {
    expect(validateEvent({ ...base, process: undefined, event_type: 'experience_sample', module: 'experience',
      raw_event: { window_start: '2026-12-15T10:00:00Z', samples: 5, cpu_avg_pct: 12.5 } }, DEV)).toEqual([]);
    expect(validateEvent({ ...base, process: undefined, event_type: 'experience_probe', module: 'experience',
      raw_event: { round_id: 'r1', results: [{ target_id: 'intranet', ok: true, status: 200 }] } }, DEV)).toEqual([]);
    expect(isExperience('experience_sample')).toBe(true);
    expect(isExperience('experience_probe')).toBe(true);
    expect(isExperience('firewall_status')).toBe(false);
  });
});

describe('dlp_match (decision 15)', () => {
  it('requires file.file_path and stores counts only', () => {
    const e = { ...base, process: undefined, event_type: 'dlp_match', module: 'dlp', severity: 'high',
      raw_event: { channel: 'removable', detectors: { card_number: 2 }, total_matches: 2, action: 'audit' } };
    expect(validateEvent(e, DEV)).toEqual(['dlp_match requires file.file_path']);
    expect(validateEvent({ ...e, file: { file_path: '/media/usb/a.csv', file_size: 20 } }, DEV)).toEqual([]);
  });
});

describe('app control events (decision 17, SME EPP-01)', () => {
  it('app_control_event requires file.file_path; app_control_status needs no payload', () => {
    const e = { ...base, process: undefined, event_type: 'app_control_event', module: 'appcontrol', severity: 'medium',
      response_status: 'blocked', raw_event: { event_id: 3077, mode: 'enforce' } };
    expect(validateEvent(e, DEV)).toEqual(['app_control_event requires file.file_path']);
    expect(validateEvent({ ...e, file: { file_path: 'C:\\Users\\a\\tool.exe' } }, DEV)).toEqual([]);
    expect(validateEvent({ ...base, process: undefined, event_type: 'app_control_status', module: 'appcontrol',
      raw_event: { state: 'applied', mode: 'audit' } }, DEV)).toEqual([]);
  });
});

describe('bitlocker events (decision 17, SME MGT-02.1)', () => {
  const pw = '123456-234567-345678-456789-567890-678901-789012-890123';
  it('bitlocker_status needs a volume and never a recovery password', () => {
    const e = { ...base, process: undefined, event_type: 'bitlocker_status', module: 'bitlocker', raw_event: { protection: 'on' } };
    expect(validateEvent(e, DEV)).toEqual(['bitlocker_status requires raw_event.volume (a drive letter such as C:)']);
    expect(validateEvent({ ...e, raw_event: { volume: 'C:', protection: 'on' } }, DEV)).toEqual([]);
    expect(validateEvent({ ...e, raw_event: { volume: 'C:', x: [{ y: pw }] } }, DEV))
      .toEqual(['bitlocker_status raw_event holds a value shaped like a BitLocker recovery password']);
    expect(validateEvent({ ...e, raw_event: { volume: 'C:', [pw.replace(/-/g, '')]: 1 } }, DEV)).toHaveLength(1);
  });
  it('bitlocker_escrow needs its command and a GUID protector id', () => {
    const e = { ...base, process: undefined, event_type: 'bitlocker_escrow', module: 'bitlocker',
      raw_event: { volume: 'C:', protector_id: '{6F1D2C3B-0000-4000-8000-00000000000A}', outcome: 'escrowed' } };
    expect(validateEvent(e, DEV)).toEqual(['bitlocker_escrow requires command_id']);
    expect(validateEvent({ ...e, command_id: 'c1' }, DEV)).toEqual([]);
    expect(validateEvent({ ...e, command_id: 'c1', raw_event: { ...e.raw_event, protector_id: 'x' } }, DEV)).toHaveLength(1);
  });
});

describe('assist_session_* (decision 14, batch D2)', () => {
  it('needs the START_ASSIST_SESSION command id', () => {
    for (const event_type of ['assist_session_consent', 'assist_session_start', 'assist_session_end']) {
      const ev = { ...base, process: undefined, event_type, module: 'assist', command_id: '5f0c8e7a-1b2c-4d3e-8f90-123456789abc',
        raw_event: { session_id: 's1', outcome: 'accepted' } };
      expect(validateEvent(ev, DEV)).toEqual([]);
      expect(validateEvent({ ...ev, command_id: undefined }, DEV).join()).toMatch(/START_ASSIST_SESSION command_id/);
      expect(validateEvent({ ...ev, command_id: 'auto-1' }, DEV).join()).toMatch(/START_ASSIST_SESSION command_id/);
    }
  });
});

describe('toSecurityEventRow', () => {
  it('maps onto security_event columns without inventing values', () => {
    const row = toSecurityEventRow({
      ...base, event_type: 'network_connect',
      network: { source_ip: '10.0.0.1', destination_ip: 'not-an-ip', destination_port: 443, domain: 'x.test' },
      rule: { rule_id: 'R1', mitre_technique: 'T1059.001' },
    }, { tenantId: 't', schemaVersion: '2.0.0', agentVersion: '1.0.0' });
    expect(row).toMatchObject({
      source: 'AGENT', tenant_id: 't', device_id: DEV, source_ip: '10.0.0.1', destination_ip: null,
      destination_port: 443, file_hash: 'ab'.repeat(32), rule_id: 'R1', mitre_technique: 'T1059.001',
      hostname: null, response_status: null,
    });
    expect((row.metadata as any).agent.network.domain).toBe('x.test');
  });
});

describe('toChangeEventRow (inventory_change)', () => {
  it('is history, keyed by event_key, with prior and current state and no invented ticket', () => {
    const e = { ...base, process: undefined, event_type: 'inventory_change', module: 'inventory', severity: 'low',
      raw_event: { table: 'users', change: 'removed', key: 'bob', before: { name: 'bob' } } };
    expect(validateEvent(e, DEV)).toEqual([]);
    expect(isInventoryHistory('inventory_change')).toBe(true);
    expect(isInventoryHistory('detection')).toBe(false);
    const row = toChangeEventRow(e, { tenantId: 't', schemaVersion: '2.1.0', agentVersion: '1' });
    expect(row).toMatchObject({ tenant_id: 't', change_key: base.event_key, subject_type: 'endpoint', subject_id: DEV,
      change_type: 'inventory.removed', field_name: 'users:bob', prior_state: { name: 'bob' }, source: 'AGENT' });
    expect(toChangeEventRow({ ...e, raw_event: { change: 'exploded' } }, { tenantId: 't', schemaVersion: '', agentVersion: '' }))
      .toMatchObject({ change_type: 'inventory.unknown', field_name: 'unknown', prior_state: null });
  });
});

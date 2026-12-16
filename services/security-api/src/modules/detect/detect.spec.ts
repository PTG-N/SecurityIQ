/**
 * Detect lane (decision 15) without a database: typed inputs, the pure
 * decisions, RBAC on every route, and the server file scanner's fail-closed
 * behaviour. The Postgres behaviour is in detect.pg.spec.ts.
 */
import 'reflect-metadata';
import { BadRequestException } from '@nestjs/common';
import { CAPABILITY_KEY, PUBLIC_KEY } from '../../common/auth/capabilities.guard';
import {
  AgentTelemetryController, AvController, InvestigationController, LiveQueryController, MalwareController, ProtectionController,
  READ_ONLY_JOBS, ResponseLifecycleController, TelemetryProfileController,
} from './detect.controller';
import { checkLocationPath, scanStatus } from './av.service';
import { applyFilters, findQuery, LIVE_QUERY_CATALOGUE, parseFilters } from './live-query';
import { dispatchOutcomeUnknown } from './response-lifecycle.service';
import {
  canonicalJson, profileDeviceState, profileSha256, profileSigningBytes, sectionSha256, validateTelemetryProfile,
} from './telemetry-profile';
import { hasSigningDomain } from '../agent-control/wire/canonical';
import { UploadScanService, parseUploads } from './upload-scan.service';
import { buildZip, crc32, readZip } from './zip';
import { intParam, reasonParam, sinceParam } from './detect-common';
import { AgentRequestGuard } from '../agent-control/agent-request.guard';

describe('telemetry profiles: typed documents, no expressions', () => {
  const good = { event_types: ['process_start', 'process_exit', 'fim_change'], exclude_process_names: ['backup.exe'],
    fim: { paths: ['/etc', 'C:\\Windows\\System32\\drivers\\etc'], interval_seconds: 600 },
    rate_limit: { events_per_second: 300, burst: 1500, per_type_per_second: { process_start: 100 } } };

  it('accepts the agent\'s telemetry section keys', () => {
    expect(validateTelemetryProfile(good)).toEqual([]);
  });

  it.each([
    [{ ...good, event_types: [] }, 'event_types'],
    [{ ...good, event_types: ['detection'] }, 'not a telemetry event type'],
    [{ ...good, query: 'SELECT * FROM processes' }, 'query: unknown key'],
    [{ ...good, exclude_process_names: ['C:\\x\\evil.exe'] }, 'bare executable name'],
    [{ ...good, exclude_process_names: ['*.exe'] }, 'bare executable name'],
    [{ ...good, fim: { paths: ['\\\\server\\share'] } }, 'fim.paths'],
    [{ ...good, fim: { paths: ['/etc/*'] } }, 'without wildcards'],
    [{ ...good, fim: { paths: ['/etc/../root'] } }, 'fim.paths'],
    [{ ...good, fim: { script: 'x' } }, 'fim.script: unknown key'],
    [{ ...good, rate_limit: { events_per_second: 10_000 } }, 'events_per_second'],
    [{ ...good, event_types: ['process_start'], fim: { paths: ['/etc'] } }, 'fim_change is not in event_types'],
    ['not an object', 'document must be an object'],
  ])('refuses %j', (doc, msg) => {
    expect(validateTelemetryProfile(doc).join('; ')).toContain(msg);
  });

  it('hashes one canonical text whatever the key order', () => {
    const a = { event_types: ['logon'], hash_processes: true };
    const b = { hash_processes: true, event_types: ['logon'] };
    expect(canonicalJson(a)).toBe(canonicalJson(b));
    expect(profileSha256(a)).toBe(profileSha256(b));
    expect(sectionSha256(JSON.stringify(b))).toBe(profileSha256(a));
    expect(sectionSha256('not json')).toBeNull();
  });

  it('signs domain-tagged bytes the command-key signer accepts', () => {
    expect(hasSigningDomain(profileSigningBytes('t', 1, 'ab'.repeat(32)))).toBe(true);
  });

  it('derives the device state from target and applied policy', () => {
    const base = { targetVersion: '5', targetSha: 'x', appliedVersion: '5', appliedSha: 'x', telemetryError: null };
    expect(profileDeviceState(base)).toBe('in_sync');
    expect(profileDeviceState({ ...base, appliedVersion: '4', appliedSha: 'y' })).toBe('pending');
    expect(profileDeviceState({ ...base, appliedVersion: '4', appliedSha: 'x' })).toBe('in_sync');
    expect(profileDeviceState({ ...base, appliedSha: 'y' })).toBe('drift');
    expect(profileDeviceState({ ...base, telemetryError: 'refused' })).toBe('error');
    expect(profileDeviceState({ ...base, appliedVersion: null, appliedSha: null })).toBe('unknown');
    expect(profileDeviceState({ ...base, targetVersion: null })).toBe('no_profile');
  });
});

describe('live query: catalogue ids and typed filters only', () => {
  it('mirrors the collect module\'s query ids', () => {
    expect(LIVE_QUERY_CATALOGUE.map((q) => q.id).sort()).toEqual([
      'browser_extensions', 'dns_cache', 'installed_software', 'kernel_modules', 'listening_ports', 'local_admins', 'logged_in_users',
      'network_connections', 'processes', 'scheduled_tasks', 'services', 'startup_items', 'usb_devices', 'users']);
  });

  it('validates filters by kind and refuses unknown ones', () => {
    const q = findQuery('network_connections')!;
    expect(parseFilters(q, { remote_port: '443', remote_address: '10.0.0.5' })).toEqual({ filters: { remote_port: 443, remote_address: '10.0.0.5' }, errors: [] });
    expect(parseFilters(q, { remote_port: 70000 }).errors[0]).toContain('port');
    expect(parseFilters(q, { remote_address: '10.0.0.5; DROP' }).errors[0]).toContain('IP');
    expect(parseFilters(q, { where: '1=1' }).errors[0]).toContain('not defined');
    expect(parseFilters(q, 'pid > 4').errors).toEqual(['filters must be an object']);
  });

  it('applies every filter to the rows the agent returned', () => {
    const q = findQuery('processes')!;
    const rows = [{ pid: 1, name: 'systemd', path: '/usr/lib/systemd/systemd', user: 'root' },
      { pid: 99, name: 'securityiq-agent', path: '/opt/securityiq/securityiq-agent', user: 'root' }, 'garbage'];
    expect(applyFilters(q, rows, { name_contains: 'SECURITYIQ' })).toEqual([rows[1]]);
    expect(applyFilters(q, rows, { name_contains: 'securityiq', user: 'nobody' })).toEqual([]);
    expect(applyFilters(q, rows, {})).toBe(rows);
  });
});

describe('scans and response lifecycle decisions', () => {
  it('folds command statuses into one scan status', () => {
    expect(scanStatus(['queued'], false)).toBe('pending');
    expect(scanStatus(['cancelled'], true)).toBe('cancelled');
    expect(scanStatus(['accepted'], false)).toBe('running');
    expect(scanStatus(['succeeded', 'succeeded'], false)).toBe('completed');
    expect(scanStatus(['succeeded', 'failed'], false)).toBe('partial');
    expect(scanStatus(['expired'], false)).toBe('expired');
    expect(scanStatus([], false)).toBe('unknown');
  });

  it('accepts only absolute local scan locations for the platform', () => {
    expect(checkLocationPath('linux', '/srv/data')).toBeNull();
    expect(checkLocationPath('windows', 'C:\\Users\\Public')).toBeNull();
    expect(checkLocationPath('windows', '\\\\fileserver\\share')).not.toBeNull();
    expect(checkLocationPath('linux', 'C:\\x')).not.toBeNull();
    expect(checkLocationPath('linux', '/srv/*')).toContain('wildcards');
    expect(checkLocationPath('linux', '/srv/../etc')).not.toBeNull();
    expect(checkLocationPath('solaris', '/srv')).toContain('platform');
  });

  it('calls a dispatch outcome unknown only when the device may have acted unseen', () => {
    const past = new Date(Date.now() - 60_000).toISOString();
    const future = new Date(Date.now() + 600_000).toISOString();
    expect(dispatchOutcomeUnknown({ status: 'executing' }, { status: 'delivered', delivered_at: past, expires_at: past }).unknown).toBe(true);
    expect(dispatchOutcomeUnknown({ status: 'executing' }, { status: 'delivered', delivered_at: past, expires_at: future }).unknown).toBe(false);
    expect(dispatchOutcomeUnknown({ status: 'failed' }, { status: 'expired', delivered_at: past }).unknown).toBe(true);
    expect(dispatchOutcomeUnknown({ status: 'failed' }, { status: 'expired', delivered_at: null }).unknown).toBe(false);
    expect(dispatchOutcomeUnknown({ status: 'failed' }, { status: 'failed', result: { deadline: true } }).unknown).toBe(true);
    expect(dispatchOutcomeUnknown({ status: 'failed', outcome: { detail: 'Device X was revoked before…' } }, { status: 'expired' }).unknown).toBe(true);
    expect(dispatchOutcomeUnknown({ status: 'completed' }, { status: 'succeeded' }).unknown).toBe(false);
    expect(dispatchOutcomeUnknown({ status: 'executing' }, null).unknown).toBe(false);
  });

  it('only read-only commands can be agent jobs', () => {
    expect(READ_ONLY_JOBS).toEqual(['RUN_APPROVED_QUERY', 'SCAN_PATH', 'SCAN_DEVICE', 'REFRESH_POLICY']);
  });
});

describe('helpers', () => {
  it('bounds paging and time inputs', () => {
    expect(intParam('9999', 50, 1, 200)).toBe(200);
    expect(intParam('x', 50, 1, 200)).toBe(50);
    expect(Date.now() - sinceParam('2h').getTime()).toBeLessThan(2 * 3600_000 + 5000);
    expect(Date.now() - sinceParam('400d').getTime()).toBeLessThanOrEqual(90 * 86_400_000 + 5000);
    expect(() => sinceParam('yesterday')).toThrow(BadRequestException);
    expect(() => reasonParam('  ')).toThrow(BadRequestException);
    expect(reasonParam(' why ')).toBe('why');
  });

  it('writes a ZIP that reads back byte for byte', () => {
    const entries = [{ name: 'a.json', data: Buffer.from('{"x":1}') }, { name: 'dir/b.ndjson', data: Buffer.from('1\n2\n') }];
    const zip = buildZip(entries);
    expect(zip.readUInt32LE(0)).toBe(0x04034b50);
    expect(readZip(zip).map((e) => [e.name, e.data.toString()])).toEqual([['a.json', '{"x":1}'], ['dir/b.ndjson', '1\n2\n']]);
    expect(crc32(Buffer.from('123456789'))).toBe(0xcbf43926);
    expect(() => buildZip([{ name: '../evil', data: Buffer.alloc(0) }])).toThrow();
  });
});

describe('server upload scans fail closed', () => {
  it('bounds uploads', () => {
    expect(parseUploads({ files: [{ name: 'a.txt', contentBase64: Buffer.from('x').toString('base64') }] })[0].bytes.toString()).toBe('x');
    expect(() => parseUploads({ files: [] })).toThrow(BadRequestException);
    expect(() => parseUploads({ files: [{ name: '../a', contentBase64: '' }] })).toThrow(BadRequestException);
    expect(() => parseUploads({ files: [{ name: 'a', contentBase64: 'not base64!' }] })).toThrow(BadRequestException);
    expect(() => parseUploads({ files: Array.from({ length: 9 }, () => ({ name: 'a', contentBase64: '' })) })).toThrow(BadRequestException);
    expect(() => parseUploads({ files: [{ name: 'a', contentBase64: Buffer.alloc(4 * 1024 * 1024 + 1).toString('base64') }] })).toThrow(BadRequestException);
  });

  function fakeManager(sets: any[]) {
    const inserted: any[] = [];
    const m: any = {
      query: async (sql: string, params: any[]) => {
        if (sql.includes('FROM agent_artifact_release')) return sets;
        if (sql.includes('FROM device_agent')) return [{ enrolled: 1, prevent_healthy: 1 }];
        if (sql.startsWith('INSERT INTO detect_upload_scan')) { inserted.push(params); return []; }
        if (sql.includes('FROM detect_upload_scan')) {
          const p = inserted[inserted.length - 1];
          return [{ run_key: p[1], status: p[2], reason: p[3], versions: p[4], files: p[5], requested_by: p[6], created_at: new Date() }];
        }
        return [];
      },
    };
    return { m, inserted };
  }
  const audit = { append: async () => undefined } as any;
  const body = { files: [{ name: 'x.ps1', contentBase64: Buffer.from('IEX (New-Object Net.WebClient).DownloadString(1)').toString('base64') }] };

  it('without the scanner binary the run is "unavailable", never clean', async () => {
    process.env.SIQ_FILESCAN_BIN = '/nonexistent/siq-filescan';
    const { m } = fakeManager([{ kind: 'ARTIFACT_KIND_YARA_SET', version: '1', published_at: new Date() }]);
    const run = await new UploadScanService(audit, {} as any).scanUploads(m, 't', 'u', body);
    expect(run.status).toBe('unavailable');
    expect(run.reason).toContain('not installed');
    expect(run.files[0].verdict).toBe('not_scanned');
    expect(run.summary.clean).toBe(0);
  });

  it('runs the engine with fixed flags on files in its own directory and keeps the verdicts', async () => {
    process.env.SIQ_FILESCAN_BIN = process.execPath; // any executable file stands in for the binary
    const { m } = fakeManager([{ kind: 'ARTIFACT_KIND_YARA_SET', version: '7', published_at: new Date() }]);
    const calls: any[] = [];
    const store = { get: async (ref: any) => (calls.push(ref), Buffer.from('{"envelope":true}')) } as any;
    const runner = async (bin: string, args: string[]) => {
      calls.push({ bin, args });
      return { code: 0, stdout: JSON.stringify({ format: 'securityiq.filescan/v1', versions: ['yara_set:7'],
        results: [{ path: args[args.length - 1], verdict: 'malicious', severity: 'high', findings: [{ source: 'yara', rule: 'SIQ_PowerShell_Download_Cradle', severity: 'high' }] }] }) };
    };
    const run = await new UploadScanService(audit, store, runner).scanUploads(m, 'tenant-1', 'u', body);
    expect(run.status).toBe('completed');
    expect(run.files[0]).toMatchObject({ name: 'x.ps1', verdict: 'malicious', findings: [{ rule: 'SIQ_PowerShell_Download_Cradle' }] });
    expect(calls[0]).toMatchObject({ kind: 'ARTIFACT_KIND_YARA_SET', version: '7', tenant: 'tenant-1', platform: 'any', arch: 'any' });
    const { args } = calls[1];
    expect(args.slice(0, 1)).toEqual(['-yara-set']);
    expect(args).toContain('--');
    expect(args[args.length - 1]).toMatch(/upload-0\.bin$/); // never the caller's file name
    delete process.env.SIQ_FILESCAN_BIN;
  });

  it('a failing scanner is "failed", never clean', async () => {
    process.env.SIQ_FILESCAN_BIN = process.execPath;
    const { m } = fakeManager([{ kind: 'ARTIFACT_KIND_HASH_SET', version: '1', published_at: new Date() }]);
    const run = await new UploadScanService(audit, { get: async () => Buffer.from('{}') } as any,
      async () => ({ code: 2, stdout: '{"error":"bad envelope","results":[]}' })).scanUploads(m, 't', 'u', body);
    expect(run.status).toBe('failed');
    expect(run.reason).toContain('bad envelope');
    expect(run.files[0].verdict).toBe('not_scanned');
    delete process.env.SIQ_FILESCAN_BIN;
  });
});

describe('RBAC on every detect route', () => {
  const controllers: any[] = [AvController, MalwareController, ProtectionController, LiveQueryController, TelemetryProfileController,
    InvestigationController, ResponseLifecycleController];
  it('every user route names a capability; writes need more than read', () => {
    const writes: Record<string, string> = {};
    for (const C of controllers) {
      for (const name of Object.getOwnPropertyNames(C.prototype)) {
        if (name === 'constructor') continue;
        const fn = C.prototype[name];
        const method = Reflect.getMetadata('method', fn);
        if (method === undefined) continue;
        const cap = Reflect.getMetadata(CAPABILITY_KEY, fn);
        expect(`${C.name}.${name}:${cap}`).toMatch(/:[a-z_]+:[a-z_]+$/);
        if (method !== 0) writes[`${C.name}.${name}`] = cap; // 0 = GET
      }
    }
    expect(writes).toMatchObject({
      'AvController.createScan': 'malware:scan', 'AvController.cancel': 'malware:scan', 'AvController.statusCheck': 'agent_command:issue',
      'AvController.addLocation': 'config:write', 'MalwareController.scan': 'malware:scan', 'LiveQueryController.run': 'endpoint:live_query',
      'TelemetryProfileController.publish': 'agent_policy:publish', 'TelemetryProfileController.activate': 'agent_policy:publish',
      'InvestigationController.queueJob': 'agent_command:issue', 'ResponseLifecycleController.reject': 'response:approve',
      'ResponseLifecycleController.cancel': 'response:execute', 'ResponseLifecycleController.resolve': 'response:approve',
    });
    expect(Reflect.getMetadata(CAPABILITY_KEY, InvestigationController.prototype.export)).toBe('endpoint:forensics');
  });

  it('agent/telemetry is device-authenticated by the agent-control guard, never open', () => {
    expect(Reflect.getMetadata(PUBLIC_KEY, AgentTelemetryController)).toBe(true);
    const guards = Reflect.getMetadata('__guards__', AgentTelemetryController.prototype.upload) ?? [];
    expect(guards).toContain(AgentRequestGuard);
  });
});

describe('closed response actions stay closed', () => {
  it('a rejected or cancelled action can be neither approved nor executed', async () => {
    const { ResponseService } = await import('../response/response.service');
    for (const status of ['rejected', 'cancelled']) {
      const manager: any = { findOne: async () => ({ actionKey: 'RESP-X', status, requestedBy: 'alice', approvedBy: [] }) };
      const ctx: any = { manager: { transaction: (fn: any) => fn(manager) } };
      const svc = new ResponseService(ctx, {} as any, {} as any, { dispatch: async () => { throw new Error('must not dispatch'); } } as any);
      const p: any = { tenantId: 't', userId: 'bob', capabilities: [] };
      await expect(svc.approve(p, 'RESP-X')).rejects.toThrow(new RegExp(`is ${status}`));
      await expect(svc.execute(p, 'RESP-X')).rejects.toThrow(new RegExp(`is ${status}`));
    }
  });
});

import 'reflect-metadata';
import { METHOD_METADATA, PATH_METADATA } from '@nestjs/common/constants';
import { CAPABILITY_KEY } from '../../common/auth/capabilities.guard';
import { parseContainerPart } from './containers/inventory';
import { apkComponents, containerFindingKey, matchApk, matchPlan, scannerSeverity } from './containers/match';
import { FindingsController } from './findings.controller';
import { displayStatus, FindingsService, transition } from './findings.service';
import { VulnScansController } from './scans.controller';
import { VulnSchedulesController } from './schedules.controller';
import { parseSla, slaFor } from './sla';
import { SCAN_FIELDS } from './schedules.service';

const IMG = 'a'.repeat(64);

describe('container_inventory parts', () => {
  const part = (over: Record<string, unknown> = {}) => ({
    scan_id: 'cis-0123456789abcdef01234567', kind: 'image', image_id: IMG, part: 1, parts: 1, store: 'docker', repo_tags: ['debian:12'],
    created: '2026-12-01T00:00:00Z', os: { id: 'debian', version_id: '12' }, package_db: 'dpkg', packages_available: true, reason: '',
    packages: [{ name: 'openssl', version: '3.0.11-1' }], ...over,
  });
  it('accepts a valid image part and a summary', () => {
    const p = parseContainerPart(part());
    expect(typeof p).toBe('object');
    expect((p as any).imageId).toBe(IMG);
    const s = parseContainerPart({ scan_id: 'cis-0123456789abcdef01234567', kind: 'summary', images: [IMG, IMG], complete: true,
      stores: [{ store: 'docker', state: 'read' }], errors: [] });
    expect((s as any).body.images).toEqual([IMG]);
  });
  it('refuses what the contract does not allow', () => {
    expect(parseContainerPart(part({ scan_id: '../x' }))).toMatch(/scan_id/);
    expect(parseContainerPart(part({ image_id: 'sha256:abc' }))).toMatch(/image_id/);
    expect(parseContainerPart(part({ part: 3, parts: 2 }))).toMatch(/part/);
    expect(parseContainerPart(part({ store: 'containerd' }))).toMatch(/store/);
    expect(parseContainerPart(part({ package_db: 'rpmdb' }))).toMatch(/package_db/);
    expect(parseContainerPart(part({ packages: Array.from({ length: 301 }, () => ({ name: 'x', version: '1' })) }))).toMatch(/packages/);
    expect(parseContainerPart(part({ packages: [{ name: 'x' }] }))).toMatch(/name and version/);
    expect(parseContainerPart({ scan_id: 'cis-0123456789abcdef01234567', kind: 'summary', images: ['nope'] })).toMatch(/images/);
    expect(parseContainerPart({ scan_id: 'cis-0123456789abcdef01234567', kind: 'run' })).toMatch(/kind/);
  });
});

describe('container matching', () => {
  it('plans dpkg for Debian and Ubuntu, apk for Alpine, nothing for rpm', () => {
    expect(matchPlan({ imageId: IMG, os: { id: 'debian', version_id: '12' }, packageDb: 'dpkg', packages: [] }).kind).toBe('dpkg');
    expect(matchPlan({ imageId: IMG, os: { id: 'alpine', version_id: '3.19.1' }, packageDb: 'apk', packages: [] })).toEqual({ kind: 'apk', ecosystem: 'Alpine:v3.19' });
    expect(matchPlan({ imageId: IMG, os: { id: 'rhel', version_id: '9.4' }, packageDb: 'rpm', packages: [] }).kind).toBeNull();
    expect(matchPlan({ imageId: IMG, os: { id: 'arch' }, packageDb: 'none', packages: [] }).reason).toMatch(/no package database/);
  });
  it('matches Alpine origins with the apk comparator', () => {
    const pkgs = [{ name: 'libcrypto3', version: '3.1.4-r5', source_name: 'openssl' }, { name: 'libssl3', version: '3.1.4-r4', source_name: 'openssl' },
      { name: 'busybox', version: '1.36.1-r20', source_name: 'busybox' }];
    expect(apkComponents(pkgs).find((c) => c.origin === 'openssl')!.version).toBe('3.1.4-r4');
    const affected: any[] = [
      { osv_id: 'ALPINE-CVE-2024-0001', ecosystem: 'Alpine:v3.19', package: 'openssl', introduced: '0', fixed: '3.1.4-r6', last_affected: null, versions: null,
        cve_ids: ['CVE-2024-0001'], summary: 's', severity_label: null, cvss_v3_vector: null, cvss_v3_score: null, cvss_v4_vector: null },
      { osv_id: 'ALPINE-CVE-2024-0002', ecosystem: 'Alpine:v3.19', package: 'busybox', introduced: '0', fixed: '1.36.1-r19', last_affected: null, versions: null,
        cve_ids: ['CVE-2024-0002'], summary: 's', severity_label: null, cvss_v3_vector: null, cvss_v3_score: null, cvss_v4_vector: null },
      { osv_id: 'ALPINE-CVE-2024-0003', ecosystem: 'Alpine:v3.18', package: 'openssl', introduced: '0', fixed: '9', last_affected: null, versions: null,
        cve_ids: ['CVE-2024-0003'], summary: 's', severity_label: null, cvss_v3_vector: null, cvss_v3_score: null, cvss_v4_vector: null },
    ];
    const m = matchApk(pkgs, 'Alpine:v3.19', affected);
    expect(m.map((x) => [x.vulnId, x.component, x.installedVersion, x.fixedVersion])).toEqual([['CVE-2024-0001', 'openssl', '3.1.4-r4', '3.1.4-r6']]);
  });
  it('maps severities onto the findings store and keys findings per image', () => {
    expect(scannerSeverity('unknown')).toEqual({ severity: 'medium', note: expect.stringMatching(/No CVSS/) });
    expect(scannerSeverity('none').severity).toBe('info');
    expect(containerFindingKey('DEV-1', IMG, 'dpkg:openssl', 'CVE-1')).toBe(`ctr:DEV-1:${IMG.slice(0, 16)}:dpkg:openssl:CVE-1`);
  });
});

describe('dispositions', () => {
  it('maps onto each store without breaking its rules', () => {
    expect(transition('scanner', 'open', 'accepted_risk')).toEqual({ state: 'accepted' });
    expect(transition('scanner', 'open', 'false_positive')).toEqual({ state: 'false_positive' });
    expect(transition('scanner', 'open', 'fixed')).toEqual({ state: 'pending_validation' });
    expect(transition('scanner', 'resolved', 'open')).toHaveProperty('error');
    expect(transition('agent_cve', 'open', 'false_positive')).toEqual({ state: 'accepted' });
    expect(transition('agent_cve', 'open', 'fixed')).toEqual({ state: 'open' });
    expect(transition('agent_cve', 'accepted', 'fixed')).toHaveProperty('error');
    expect(transition('agent_cve', 'fixed', 'open')).toHaveProperty('error');
    expect(transition('agent_cve', 'accepted', 'open')).toEqual({ state: 'open' });
  });
  it('shows one status vocabulary for both stores', () => {
    expect(displayStatus('agent_cve', { state: 'accepted' }, { disposition: 'false_positive' })).toBe('false_positive');
    expect(displayStatus('agent_cve', { state: 'open' }, { disposition: 'fixed' })).toBe('pending_validation');
    expect(displayStatus('agent_cve', { state: 'fixed' }, null)).toBe('resolved');
    expect(displayStatus('scanner', { status: 'pending_validation' }, null)).toBe('pending_validation');
  });
});

describe('validation SLA', () => {
  const sla = { critical: 72, high: 168, medium: 720, low: 2160 };
  const claimed = new Date('2026-12-01T00:00:00Z');
  it('says validated, late, reopened, overdue or pending', () => {
    expect(slaFor({ set_at: claimed }, 'critical', sla, '2026-12-02T00:00:00Z', 'resolved').state).toBe('validated');
    expect(slaFor({ set_at: claimed }, 'critical', sla, '2026-12-10T00:00:00Z', 'resolved').state).toBe('validated_late');
    expect(slaFor({ set_at: claimed }, 'high', sla, null, 'open').state).toBe('reopened');
    expect(slaFor({ set_at: claimed }, 'high', sla, null, 'pending_validation', new Date('2026-12-20T00:00:00Z')).state).toBe('overdue');
    expect(slaFor({ set_at: claimed }, 'low', sla, null, 'pending_validation', new Date('2026-12-02T00:00:00Z')).state).toBe('pending');
  });
  it('validates the PUT body', () => {
    expect(parseSla({ critical_hours: 24, high_hours: 72, medium_hours: 300, low_hours: 1000 })).toEqual({ critical: 24, high: 72, medium: 300, low: 1000 });
    expect(parseSla({ critical_hours: 100, high_hours: 72, medium_hours: 300, low_hours: 1000 })).toHaveProperty('error');
    expect(parseSla({ critical_hours: 0, high_hours: 72, medium_hours: 300, low_hours: 1000 })).toHaveProperty('error');
  });
});

describe('scan runs and schedules', () => {
  it('reports network job completeness honestly', () => {
    expect(FindingsService.networkCompleteness({ status: 'completed', hosts_up: 2, findings_count: 1, result_summary: { hosts_tried: 4 } }).state).toBe('complete');
    const p = FindingsService.networkCompleteness({ status: 'partial', result_summary: { detail: 'window closed', out_of_scope_dropped: 1 } });
    expect(p.state).toBe('incomplete');
    expect(p.reasons).toEqual(['window closed', '1 result(s) outside the approved ranges dropped']);
    expect(FindingsService.networkCompleteness({ status: 'pending_approval' }).state).toBe('not_finished');
    expect(FindingsService.networkCompleteness({ status: 'rejected' }).state).toBe('not_run');
  });
  it('treats every scan parameter as needing a new approval', () => {
    expect([...SCAN_FIELDS].sort()).toEqual(['allow_anonymous_ftp', 'interval_hours', 'max_concurrency', 'max_probes_per_host_per_second',
      'max_probes_per_second', 'profile', 'scanner_id', 'targets', 'top_ports', 'window_minutes']);
  });
});

describe('routes and RBAC (scope rows of lane vulnmgmt)', () => {
  const routes: Record<string, string> = {};
  for (const ctl of [FindingsController, VulnScansController, VulnSchedulesController]) {
    const base = Reflect.getMetadata(PATH_METADATA, ctl);
    for (const name of Object.getOwnPropertyNames(ctl.prototype)) {
      const fn = (ctl.prototype as any)[name];
      const path = Reflect.getMetadata(PATH_METADATA, fn);
      if (path === undefined || name === 'constructor') continue;
      const method = ['GET', 'POST', 'PUT', 'DELETE', 'PATCH'][Reflect.getMetadata(METHOD_METADATA, fn)] ?? '?';
      routes[`${method} /${base}/${path}`.replace(/\/$/, '')] = Reflect.getMetadata(CAPABILITY_KEY, fn);
    }
  }
  it('serves every build row with the expected capability', () => {
    expect(routes).toMatchObject({
      'GET /api/v1/endpoints/:deviceId/vulnerabilities': 'risk:read',
      'GET /api/v1/vulnerability/scans': 'risk:read',
      'POST /api/v1/vulnerability/scans': 'scan:execute',
      'POST /api/v1/vulnerability/scans/per-endpoint': 'scan:execute',
      'GET /api/v1/vulnerability/scans/:requestKey': 'risk:read',
      'POST /api/v1/vulnerability/scans/:requestKey/start': 'response:approve',
      'POST /api/v1/vulnerability/scans/:requestKey/poll': 'risk:read',
      'POST /api/v1/vulnerability/scans/:requestKey/cancel': 'scan:execute',
      'GET /api/v1/vulnerability/validation-sla': 'risk:read',
      'PUT /api/v1/vulnerability/validation-sla': 'config:write',
      'POST /api/v1/vulnerability/web-scans': 'scan:execute',
      'GET /api/v1/vulnerability/container-images/images/:deviceId': 'risk:read',
      'POST /api/v1/vulnerability/container-images/scans': 'scan:execute',
      'POST /api/v1/vulnerability/container-images/scans/:requestKey/cancel': 'scan:execute',
      'GET /api/v1/findings/:findingKey': 'risk:read',
      'PATCH /api/v1/findings/:findingKey/disposition': 'risk:prioritize',
      'GET /api/v1/findings/:findingKey/dispositions': 'risk:read',
      'GET /api/v1/findings/:findingKey/observations': 'risk:read',
      'GET /api/v1/findings/scan-runs': 'risk:read',
      'GET /api/v1/findings/scan-runs/:id': 'risk:read',
      'PATCH /api/v1/endpoint-management/endpoints/:deviceId/scan-target': 'endpoint:write',
      'GET /api/v1/endpoint-scan-schedules': 'risk:read',
      'GET /api/v1/scan-schedules': 'risk:read',
      'POST /api/v1/scan-schedules': 'scan:execute',
      'DELETE /api/v1/scan-schedules/:id': 'scan:execute',
      'GET /api/v1/scan-schedules/:id': 'risk:read',
      'PATCH /api/v1/scan-schedules/:id': 'scan:execute',
      'POST /api/v1/scan-schedules/:id/pause': 'scan:execute',
      'POST /api/v1/scan-schedules/:id/resume': 'scan:execute',
      'POST /api/v1/scan-schedules/:id/run': 'scan:execute',
      'GET /api/v1/vulnerability/software-cve': 'risk:read',
      'POST /api/v1/vulnerability/software-cve/sync': 'config:write',
    });
  });
  it('guards every route', () => {
    for (const [r, cap] of Object.entries(routes)) expect([r, cap]).toEqual([r, expect.any(String)]);
  });
});

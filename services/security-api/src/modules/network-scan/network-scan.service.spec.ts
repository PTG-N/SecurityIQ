import { createPrivateKey, createPublicKey, sign, verify } from 'node:crypto';
import { BadRequestException, ConflictException, ForbiddenException } from '@nestjs/common';
import { ROLE_CAPABILITIES, capabilitiesFor } from '../../common/auth/capabilities';
import { SelfApprovalError } from '../../common/auth/separation-of-duties';
import { Principal } from '../../common/auth/principal';
import { noRotation } from '../agent-control/keys/testing';
import { FakeNetworkScanDb, TENANT } from './network-scan.fake-db';
import { NetworkScanAgentService } from './network-scan-agent.service';
import { NetworkScanService } from './network-scan.service';
import { scanJobSigningBytes } from './wire/scan-job';

const SCANNER = 'DEV-0123456789ABCDEF';
const AGENT = 'DEV-FEDCBA9876543210';
const requester: Principal = { userId: 'alice', tenantId: TENANT, roles: ['ENDPOINT_SECURITY', 'PLATFORM_ADMIN'], capabilities: capabilitiesFor(['ENDPOINT_SECURITY', 'PLATFORM_ADMIN']) };
const approver: Principal = { userId: 'carol', tenantId: TENANT, roles: ['CISO'], capabilities: capabilitiesFor(['CISO']) };
const device = { tenantId: TENANT, deviceId: SCANNER, platform: 'linux' };

const key = createPrivateKey({ key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), Buffer.alloc(32, 3)]), format: 'der', type: 'pkcs8' });
const pub = createPublicKey(key);

function setup() {
  const db = new FakeNetworkScanDb();
  const enrolment = {
    createToken: jest.fn(async () => ({ id: 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb', token: 'siq-enrol-secret', kind: 'single_use', device_group: 'network-scanners', max_devices: null, expires_at: '2026-12-21T00:00:00.000Z' })),
    revokeDevice: jest.fn(async () => ({ certificates: 1 })),
  };
  const svc = new NetworkScanService(db.dataSource as any, db.auditService as any, enrolment as any);
  const keys = noRotation({ signerFor: async () => ({ algorithm: 'Ed25519', publicKeyBytes: () => Buffer.alloc(32), sign: async (d: Buffer) => sign(null, d, key) }) });
  const agentSvc = new NetworkScanAgentService(db.dataSource as any, keys as any, db.auditService as any);
  return { db, svc, agentSvc, enrolment, m: db.manager as any };
}

/** A registered scanner (allow list 172.30.240.0/24) and an approved range. */
async function ready() {
  const s = setup();
  await s.svc.addRange(s.m, requester, { cidr: '172.30.240.0/24', label: 'CI test targets' });
  await s.svc.createScannerToken(s.m, requester, { name: 'ci scanner' });
  s.db.tokenUses.push({ token_id: 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb', device_id: SCANNER });
  await s.agentSvc.register(device, { version: 't', hostname: 'scanner-1', allow_ranges: ['172.30.240.0/24'], profiles: ['standard'] });
  return s;
}

describe('network scan: capabilities', () => {
  it('scan:execute is requested by endpoint security; approval is response:approve (not held by the requester role)', () => {
    expect(ROLE_CAPABILITIES.ENDPOINT_SECURITY).toContain('scan:execute');
    expect(ROLE_CAPABILITIES.ENDPOINT_SECURITY).not.toContain('response:approve');
    expect(ROLE_CAPABILITIES.CISO).toContain('response:approve');
    expect(ROLE_CAPABILITIES.CISO).not.toContain('scan:execute');
  });
});

describe('network scan: ranges and scanners', () => {
  it('approves ranges canonically, refuses junk and duplicates, audits', async () => {
    const { svc, m, db } = setup();
    const r = await svc.addRange(m, requester, { cidr: '10.20.0.7/24', label: 'Pune lab' });
    expect(r.cidr).toBe('10.20.0.0/24');
    await expect(svc.addRange(m, requester, { cidr: '10.20.0.0/24', label: 'again' })).rejects.toBeInstanceOf(ConflictException);
    await expect(svc.addRange(m, requester, { cidr: '0.0.0.0/0', label: 'all' })).rejects.toBeInstanceOf(BadRequestException);
    await expect(svc.addRange(m, requester, { cidr: '10.30.0.0/24' })).rejects.toThrow(/label/);
    await svc.retireRange(m, requester, r.id, { reason: 'site closed' });
    expect(db.actions()).toEqual(['network_scan.range_approved', 'network_scan.range_retired']);
  });

  it('only a device enrolled with a scanner token can register; a revoked scanner cannot come back', async () => {
    const s = await ready();
    await expect(s.agentSvc.register({ ...device, deviceId: AGENT }, { allow_ranges: ['10.0.0.0/8'] })).rejects.toBeInstanceOf(ForbiddenException);
    expect(s.db.actions()).toContain('network_scan.scanner_registration_refused');
    await expect(s.agentSvc.next({ ...device, deviceId: AGENT })).rejects.toBeInstanceOf(ForbiddenException);
    expect(s.enrolment.createToken).toHaveBeenCalledWith(s.m, TENANT, 'alice', expect.objectContaining({ kind: 'single_use', device_group: 'network-scanners' }));
    await s.svc.revokeScanner(s.m, requester, SCANNER, { reason: 'decommissioned' });
    expect(s.enrolment.revokeDevice).toHaveBeenCalled();
    await expect(s.agentSvc.register(device, { allow_ranges: ['172.30.240.0/24'] })).rejects.toBeInstanceOf(ForbiddenException);
    await expect(s.agentSvc.next(device)).rejects.toBeInstanceOf(ForbiddenException);
  });
});

describe('network scan: jobs, approval and dispatch', () => {
  it('refuses targets outside the approved ranges or the scanner allow list', async () => {
    const { svc, m, db } = await ready();
    await svc.addRange(m, requester, { cidr: '10.50.0.0/24', label: 'not on the scanner allow list' });
    for (const targets of [['172.30.241.1'], ['172.30.240.0/23'], ['10.50.0.1'], ['8.8.8.8']]) {
      await expect(svc.createJob(m, requester, { scanner_id: SCANNER, targets, reason: 'x' })).rejects.toBeInstanceOf(BadRequestException);
    }
    expect(db.jobs).toHaveLength(0);
  });

  it('an ad-hoc job needs approval by someone else, then is signed at dispatch and verifies', async () => {
    const { svc, agentSvc, m, db } = await ready();
    const job = await svc.createJob(m, requester, { scanner_id: SCANNER, targets: ['172.30.240.0/28'], profile: 'standard', reason: 'CI target check' });
    expect(job.status).toBe('pending_approval');
    // Nothing is handed out before approval.
    expect((await agentSvc.next(device)).job).toBeNull();
    // Self-approval is refused (separation of duties).
    await expect(svc.approveJob(m, requester, job.id, {})).rejects.toBeInstanceOf(SelfApprovalError);
    const approved = await svc.approveJob(m, approver, job.id, { note: 'ok' });
    expect(approved.status).toBe('approved');
    expect(approved.approval_ref).toMatch(/^approval:/);

    const { job: wire } = await agentSvc.next(device);
    expect(wire).not.toBeNull();
    expect(wire!.targets).toEqual(['172.30.240.0/28']);
    expect(wire!.approved_ranges).toEqual(['172.30.240.0/24']);
    expect(wire!.expires_at - wire!.issued_at).toBeLessThanOrEqual(15 * 60);
    expect(verify(null, scanJobSigningBytes(wire!), pub, Buffer.from(wire!.signature!, 'base64'))).toBe(true);
    expect(db.jobs[0].status).toBe('dispatched');
    // Handed out once only.
    expect((await agentSvc.next(device)).job).toBeNull();
    expect(db.actions()).toEqual(expect.arrayContaining(['network_scan.job_requested', 'network_scan.job_approved', 'network_scan.job_dispatched']));
  });

  it('a range retired after approval cancels the job instead of sending it', async () => {
    const { svc, agentSvc, m, db } = await ready();
    const job = await svc.createJob(m, requester, { scanner_id: SCANNER, targets: ['172.30.240.5'], reason: 'x' });
    await svc.approveJob(m, approver, job.id, {});
    await svc.retireRange(m, requester, db.ranges[0].id, { reason: 'gone' });
    expect((await agentSvc.next(device)).job).toBeNull();
    expect(db.jobs[0].status).toBe('cancelled');
  });

  it('the scanner refusing a job is recorded with its reason', async () => {
    const { svc, agentSvc, m, db } = await ready();
    const job = await svc.createJob(m, requester, { scanner_id: SCANNER, targets: ['172.30.240.5'], reason: 'x' });
    await svc.approveJob(m, approver, job.id, {});
    await agentSvc.next(device);
    await agentSvc.ack(device, job.id, { accepted: false, reason: 'scan job refused: bad signature' });
    expect(db.jobs[0]).toMatchObject({ status: 'refused', refusal_reason: 'scan job refused: bad signature' });
    await expect(agentSvc.ack(device, job.id, { accepted: true })).rejects.toBeInstanceOf(ConflictException);
  });
});

describe('network scan: results into the shared findings store', () => {
  async function running() {
    const s = await ready();
    const job = await s.svc.createJob(s.m, requester, { scanner_id: SCANNER, targets: ['172.30.240.0/28'], reason: 'x' });
    await s.svc.approveJob(s.m, approver, job.id, {});
    await s.agentSvc.next(device);
    await s.agentSvc.ack(device, job.id, { accepted: true });
    return { ...s, key: job.id };
  }
  const result = (key: string, findings: any[], status = 'completed') => ({
    job_id: key, status, started_at: 1765195200, finished_at: 1765195300,
    hosts: [{ address: '172.30.240.10', alive: true, method: 'tcp-open', ports: [{ port: 6379, proto: 'tcp', service: 'redis', cpe: 'cpe:2.3:a:redis:redis:7.2.4:*:*:*:*:*:*:*' }] },
      { address: '192.168.1.1', alive: true, ports: [] }],
    findings, probes: { count: 100, refused_scope: 0, sha256: 'b'.repeat(64) },
  });
  const redis = { host: '172.30.240.10', port: 6379, type: 'exposure', check_id: 'redis.no_auth', title: 'Redis accepts commands without authentication', severity: 'critical' };
  const tls = { host: '172.30.240.10', port: 443, type: 'misconfiguration', check_id: 'tls.self_signed', title: 'self-signed', severity: 'medium' };

  it('stores in-scope findings with type, CPE, host and the device when the address is an enrolled endpoint', async () => {
    const { agentSvc, db, key } = await running();
    db.endpoints.push({ device_id: 'DEV-1111111111111111', ip: '172.30.240.10' });
    const out = await agentSvc.results(device, key, result(key, [redis, { ...redis, host: '192.168.1.1' }]));
    expect(out).toMatchObject({ accepted: true, status: 'completed', new_findings: 1 });
    expect(db.vulns).toHaveLength(1);
    expect(db.vulns[0]).toMatchObject({ device_id: 'DEV-1111111111111111', source_system: 'securityiq-netscan', finding_type: 'exposure',
      severity: 'critical', host_address: '172.30.240.10', detection_method: 'netscan:redis.no_auth', cvss: 0, port: 6379 });
    expect(db.hosts.map((h) => h.address)).toEqual(['172.30.240.10']);
    expect(db.jobs[0]).toMatchObject({ status: 'completed', hosts_up: 1, probe_log_sha256: 'b'.repeat(64) });
    expect(db.jobs[0].result_summary).toMatchObject({ out_of_scope_dropped: 2, cve_matching: 'unavailable' });
    // A second result for a finished job is refused.
    await expect(agentSvc.results(device, key, result(key, []))).rejects.toBeInstanceOf(ConflictException);
  });

  it('a later completed scan validates findings it no longer sees, and reopens ones it sees again', async () => {
    const s = await running();
    await s.agentSvc.results(device, s.key, result(s.key, [redis, tls]));
    const job2 = await s.svc.createJob(s.m, requester, { scanner_id: SCANNER, targets: ['172.30.240.0/28'], reason: 'rescan' });
    await s.svc.approveJob(s.m, approver, job2.id, {});
    await s.agentSvc.next(device);
    await s.agentSvc.ack(device, job2.id, { accepted: true });
    await s.agentSvc.results(device, job2.id, result(job2.id, [tls]));
    const byCheck = Object.fromEntries(s.db.vulns.map((v) => [v.detection_method, v]));
    expect(byCheck['netscan:redis.no_auth']).toMatchObject({ status: 'resolved', validation_report_id: job2.id });
    expect(byCheck['netscan:tls.self_signed'].status).toBe('open');
  });

  it('CVE matches come from the shared matcher when it is installed', async () => {
    const s = await running();
    const matcher = { matchCpe: jest.fn(async () => [{ cve: 'CVE-2025-49844', cvss: 9.9, severity: 'critical' as const, title: 'Redis Lua use-after-free' }, { cve: 'bad', cvss: 1, severity: 'low' as const, title: 'x' }]) };
    const keys = noRotation({ signerFor: async () => ({ algorithm: 'Ed25519', publicKeyBytes: () => Buffer.alloc(32), sign: async (d: Buffer) => sign(null, d, key) }) });
    const withMatcher = new NetworkScanAgentService(s.db.dataSource as any, keys as any, s.db.auditService as any, matcher);
    const out = await withMatcher.results(device, s.key, result(s.key, []));
    expect(matcher.matchCpe).toHaveBeenCalledWith(expect.anything(), TENANT, 'cpe:2.3:a:redis:redis:7.2.4:*:*:*:*:*:*:*');
    expect(out.findings).toBe(1);
    expect(s.db.vulns[0]).toMatchObject({ cve: 'CVE-2025-49844', cvss: 9.9, finding_type: 'vulnerability', cpe: 'cpe:2.3:a:redis:redis:7.2.4:*:*:*:*:*:*:*' });
  });
});

describe('network scan: schedules', () => {
  it('a schedule approved once creates approved jobs when due; a schedule out of scope is disabled', async () => {
    const { svc, m, db } = await ready();
    const sch = await svc.createSchedule(m, requester, { name: 'weekly CI', scanner_id: SCANNER, targets: ['172.30.240.0/28'], interval_hours: 168 });
    await expect(svc.decideSchedule(m, requester, sch.id, true, {})).rejects.toBeInstanceOf(SelfApprovalError);
    expect((await svc.runTenant(m, TENANT)).created).toEqual([]);
    await svc.decideSchedule(m, approver, sch.id, true, {});
    const { created } = await svc.runTenant(m, TENANT);
    expect(created).toHaveLength(1);
    expect(db.jobs[0]).toMatchObject({ status: 'approved', approval_ref: `schedule:${sch.id}`, approved_by: 'carol', schedule_id: sch.id });
    expect((await svc.runTenant(m, TENANT)).created).toEqual([]); // next run in a week

    db.schedules[0].next_run_at = new Date(Date.now() - 1000);
    db.ranges[0].status = 'retired';
    await svc.runTenant(m, TENANT);
    expect(db.schedules[0].status).toBe('disabled');
  });
});

#!/usr/bin/env node
/**
 * Contract mocks for Wazuh, GVM and AWX.
 *
 * ── WHAT THIS IS, AND WHAT IT IS NOT ─────────────────────────────────────────
 * These implement the REQUEST/RESPONSE SHAPES of the three external systems so
 * the end-to-end scenario is executable without provisioning ~12 GB of
 * infrastructure. Passing against these proves SecurityIQ's adapters, mapping,
 * orchestration and validation logic are correct.
 *
 * It does NOT prove the real systems behave this way. Anything verified here is
 * "CONTRACT-MOCK VERIFIED", never "REAL INTEGRATION VERIFIED". The two are
 * reported separately and must never be conflated.
 *
 * Run: node tools/mock-externals/server.js
 *   Wazuh API  :8010    GVM :8011    AWX :8012
 */
const http = require('http');
const { URL } = require('url');

const state = {
  // GVM scan state, so the validation loop can be exercised for real: the
  // first scan finds CVE-2026-1842, the rescan after remediation does not.
  gvmTasks: new Map(),
  gvmReports: new Map(),
  remediated: new Set(),
  awxJobs: new Map(),
  nextJobId: 9000,
  failNext: false,
};

const WAZUH_AGENTS = [
  { id: '001', name: 'FIN-WKS-027', ip: '10.20.30.45', status: 'active',
    os: { platform: 'windows', name: 'Microsoft Windows 11', version: '10.0.22631', arch: 'x86_64' },
    dateAdd: '2026-01-15T09:00:00Z', lastKeepAlive: new Date().toISOString() },
  { id: '002', name: 'LNX-SRV-004', ip: '10.20.30.88', status: 'active',
    os: { platform: 'ubuntu', name: 'Ubuntu', version: '24.04', arch: 'x86_64' },
    dateAdd: '2026-02-01T09:00:00Z', lastKeepAlive: new Date().toISOString() },
  { id: '003', name: 'OLD-WKS-991', ip: '10.20.30.12', status: 'disconnected',
    os: { platform: 'windows', name: 'Microsoft Windows 10', version: '10.0.19045', arch: 'x86_64' },
    dateAdd: '2025-06-01T09:00:00Z', lastKeepAlive: '2026-07-02T11:00:00Z' },
];

function json(res, code, body) {
  const payload = JSON.stringify(body);
  res.writeHead(code, { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(payload) });
  res.end(payload);
}
const items = (arr) => ({ data: { affected_items: arr, total_affected_items: arr.length }, error: 0 });

function readBody(req) {
  return new Promise((resolve) => {
    let raw = '';
    req.on('data', (c) => { raw += c; });
    req.on('end', () => { try { resolve(raw ? JSON.parse(raw) : {}); } catch { resolve({}); } });
  });
}

// ── WAZUH ───────────────────────────────────────────────────────────────────
const wazuh = http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://localhost');
  const p = url.pathname;

  if (p === '/security/user/authenticate') {
    if (!req.headers.authorization?.startsWith('Basic ')) return json(res, 401, { error: 'unauthorized' });
    return json(res, 200, { data: { token: 'mock-jwt-token' } });
  }
  if (!req.headers.authorization?.startsWith('Bearer ')) return json(res, 401, { error: 'unauthorized' });

  if (p === '/agents/summary/status') {
    return json(res, 200, { data: { active: 2, disconnected: 1, never_connected: 0, total: 3 } });
  }
  if (p === '/agents') return json(res, 200, items(WAZUH_AGENTS));

  let m;
  if ((m = p.match(/^\/syscollector\/(\d+)\/hardware$/))) {
    return json(res, 200, items([{ serial: `MOCK-SERIAL-${m[1]}`, cpu: { name: 'Intel Xeon' }, ram: { total: 16777216 } }]));
  }
  if ((m = p.match(/^\/syscollector\/(\d+)\/os$/))) {
    const a = WAZUH_AGENTS.find((x) => x.id === m[1]);
    return json(res, 200, items([{ os: a?.os, architecture: a?.os.arch, hostname: a?.name }]));
  }
  if ((m = p.match(/^\/syscollector\/(\d+)\/packages$/))) {
    return json(res, 200, items([
      { name: 'openssl', version: '3.0.2', vendor: 'OpenSSL', format: 'deb' },
      { name: 'curl', version: '7.81.0', vendor: 'curl', format: 'deb' },
    ]));
  }
  if ((m = p.match(/^\/syscollector\/(\d+)\/ports$/))) {
    return json(res, 200, items([{ local: { port: 22 }, protocol: 'tcp', state: 'listening', process: 'sshd', pid: 900 }]));
  }
  if ((m = p.match(/^\/syscollector\/(\d+)\/processes$/))) {
    return json(res, 200, items([
      { pid: 4120, ppid: 900, name: 'WINWORD.EXE', path: 'C:\\\\Program Files\\\\WINWORD.EXE', cmd: 'WINWORD.EXE /n', euser: 'maya.chen' },
      { pid: 4278, ppid: 4120, name: 'powershell.exe', path: 'C:\\\\Windows\\\\powershell.exe', cmd: 'powershell.exe -EncodedCommand JABzAD0A', euser: 'maya.chen' },
    ]));
  }
  if ((m = p.match(/^\/syscheck\/(\d+)$/))) {
    return json(res, 200, items([
      { file: '/etc/passwd', sha256: 'a'.repeat(64), size: 2048, perm: 'rw-r--r--',
        uname: 'root', changed_attributes: ['mtime'], event: 'modified', date: new Date().toISOString() },
    ]));
  }
  if ((m = p.match(/^\/sca\/(\d+)\/checks\/(.+)$/))) {
    return json(res, 200, items([
      { id: 6000, title: 'Ensure SSH root login is disabled', result: 'failed',
        rationale: 'Root login over SSH permits direct privileged access.', remediation: 'Set PermitRootLogin no' },
      { id: 6001, title: 'Ensure auditd is enabled', result: 'passed', rationale: 'Audit logging active.' },
      { id: 6002, title: 'Ensure AIDE is installed', result: 'not applicable', rationale: 'FIM provided by Wazuh.' },
    ]));
  }
  if ((m = p.match(/^\/sca\/(\d+)$/))) {
    return json(res, 200, items([{ policy_id: 'cis_ubuntu24-04', name: 'CIS Ubuntu 24.04 Benchmark' }]));
  }
  if ((m = p.match(/^\/vulnerability\/(\d+)$/))) {
    // Wazuh's own vulnerability detector. Distinct from the GVM finding, so the
    // two sources landing in one table can be told apart.
    return json(res, 200, items([
      { cve: 'CVE-2026-9001', title: 'OpenSSL buffer overflow', severity: 'High',
        cvss3_score: 8.1, name: 'openssl', version: '3.0.2',
        condition: 'Package version less than 3.0.13', detection_time: new Date().toISOString() },
    ]));
  }
  return json(res, 404, { error: 'not found', path: p });
});

// ── GVM ─────────────────────────────────────────────────────────────────────
const gvm = http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://localhost');
  const p = url.pathname;
  if (!req.headers.authorization?.startsWith('Basic ')) return json(res, 401, { error: 'unauthorized' });

  if (p === '/reports' && req.method === 'GET') return json(res, 200, { reports: [] });

  if (p === '/targets' && req.method === 'POST') {
    const body = await readBody(req);
    const id = `target-${Date.now()}`;
    return json(res, 201, { id, name: body.name, hosts: body.hosts });
  }

  if (p === '/tasks' && req.method === 'POST') {
    const body = await readBody(req);
    const id = `task-${Date.now()}`;
    state.gvmTasks.set(id, { id, name: body.name, status: 'new', progress: 0, reportId: null });
    return json(res, 201, { id, name: body.name });
  }

  let m;
  if ((m = p.match(/^\/tasks\/([^/]+)\/start$/)) && req.method === 'POST') {
    const task = state.gvmTasks.get(m[1]);
    if (!task) return json(res, 404, { error: 'no such task' });
    const reportId = `report-${Date.now()}`;
    task.status = 'requested';
    task.reportId = reportId;

    // The device is "remediated" once an AWX patch job has run for it. That is
    // what makes the rescan genuinely different from the first scan, rather
    // than a scripted result.
    const target = (task.name || '');
    const isRemediated = [...state.remediated].some((h) => target.includes(h));
    state.gvmReports.set(reportId, {
      id: reportId,
      scan_end: new Date().toISOString(),
      results: isRemediated ? [
        { nvt: { name: 'TLS weak cipher', cvss_base: '4.3', family: 'General' },
          severity: '4.3', threat: 'Medium', port: '443/tcp', host: { text: '10.20.30.45' } },
      ] : [
        { nvt: { name: 'Windows Kernel Elevation of Privilege', cve: 'CVE-2026-1842',
                 cvss_base: '8.8', family: 'Windows' },
          severity: '8.8', threat: 'High', port: 'general/tcp', host: { text: '10.20.30.45' },
          description: 'Missing KB5019959.' },
        { nvt: { name: 'TLS weak cipher', cvss_base: '4.3', family: 'General' },
          severity: '4.3', threat: 'Medium', port: '443/tcp', host: { text: '10.20.30.45' } },
      ],
    });
    return json(res, 202, { report_id: reportId, status: 'requested' });
  }

  if ((m = p.match(/^\/tasks\/([^/]+)$/)) && req.method === 'GET') {
    const task = state.gvmTasks.get(m[1]);
    if (!task) return json(res, 404, { error: 'no such task' });
    // Complete on first poll — the orchestration logic under test is the
    // ingest-and-validate path, not the waiting.
    task.status = 'done';
    task.progress = 100;
    return json(res, 200, { id: task.id, status: 'Done', progress: 100, last_report: { id: task.reportId } });
  }

  if ((m = p.match(/^\/reports\/([^/]+)$/)) && req.method === 'GET') {
    const report = state.gvmReports.get(m[1]);
    if (!report) return json(res, 404, { error: 'no such report' });
    return json(res, 200, report);
  }
  return json(res, 404, { error: 'not found', path: p });
});

// ── AWX ─────────────────────────────────────────────────────────────────────
const awx = http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://localhost');
  const p = url.pathname;
  if (!req.headers.authorization?.startsWith('Bearer ')) return json(res, 401, { error: 'unauthorized' });

  if (p === '/api/v2/ping/') return json(res, 200, { version: '24.6.1', instances: [{ node: 'awx-1' }] });

  if (p === '/api/v2/hosts/') {
    return json(res, 200, { results: [
      { name: 'FIN-WKS-027', enabled: true, has_active_failures: false,
        summary_fields: { inventory: { name: 'corp' }, groups: { count: 2 },
          recent_jobs: [{ name: 'patch.yml', status: 'successful', finished: new Date().toISOString() }] } },
    ] });
  }

  let m;
  if (p === '/api/v2/job_templates/' && req.method === 'GET') {
    return json(res, 200, { results: [
      { id: 42, name: 'Enable host firewall', playbook: 'firewall.yml',
        summary_fields: { inventory: { name: 'corp' } } },
      { id: 43, name: 'Restore configuration baseline', playbook: 'baseline.yml',
        summary_fields: { inventory: { name: 'corp' } } },
      { id: 44, name: 'Patch operating system', playbook: 'patch.yml',
        summary_fields: { inventory: { name: 'corp' } } },
      { id: 99, name: 'DANGEROUS shell runner', playbook: 'shell.yml',
        summary_fields: { inventory: { name: 'corp' } } },
    ] });
  }

  if ((m = p.match(/^\/api\/v2\/job_templates\/(\d+)\/launch\/$/)) && req.method === 'POST') {
    const body = await readBody(req);
    const jobId = ++state.nextJobId;
    const templateId = Number(m[1]);

    // Template 43 always fails. A demo that can only show the happy path
    // proves nothing about how the platform behaves when a remediation does
    // not work — which is the case that actually matters.
    const willFail = templateId === 43 || state.failNext;
    state.failNext = false;

    // Only a SUCCESSFUL job marks the host remediated, so the GVM rescan
    // reflects reality rather than intent.
    if (body.limit && !willFail) state.remediated.add(body.limit);

    state.awxJobs.set(String(jobId), {
      id: jobId,
      status: willFail ? 'failed' : 'successful',
      job_template: templateId,
      limit: body.limit,
      finished: new Date().toISOString(),
      elapsed: willFail ? 8.2 : 14.7,
      job_explanation: willFail
        ? 'TASK [restore baseline] failed: destination host unreachable over WinRM'
        : '',
      summary_fields: {
        host_status_counts: willFail
          ? { ok: 0, changed: 0, failures: 0, dark: 1 }
          : { ok: 3, changed: 1, failures: 0, dark: 0 },
      },
    });
    // 201 means ACCEPTED, never succeeded.
    return json(res, 201, { id: jobId, status: 'pending', limit: body.limit });
  }

  if ((m = p.match(/^\/api\/v2\/jobs\/(\d+)\/$/)) && req.method === 'GET') {
    const job = state.awxJobs.get(m[1]);
    if (!job) return json(res, 404, { error: 'no such job' });
    return json(res, 200, job);
  }
  return json(res, 404, { error: 'not found', path: p });
});

// The host key AWX records is the SecurityIQ device id; GVM matches on the
// scan task name which contains it. Expose a helper so the demo can align them.
const control = http.createServer((req, res) => {
  if (req.url === '/state') {
    return json(res, 200, {
      remediated: [...state.remediated],
      awxJobs: [...state.awxJobs.values()],
      gvmTasks: [...state.gvmTasks.values()],
    });
  }
  if (req.url === '/fail-next') {
    state.failNext = true;
    return json(res, 200, { failNext: true });
  }
  if (req.url === '/reset') {
    state.remediated.clear(); state.awxJobs.clear(); state.gvmTasks.clear(); state.gvmReports.clear();
    return json(res, 200, { reset: true });
  }
  return json(res, 404, {});
});

wazuh.listen(8010, () => console.log('mock Wazuh API   http://localhost:8010'));
gvm.listen(8011, () => console.log('mock GVM         http://localhost:8011'));
awx.listen(8012, () => console.log('mock AWX         http://localhost:8012'));
control.listen(8013, () => console.log('mock control     http://localhost:8013/state'));

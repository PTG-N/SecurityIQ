import { mkdtempSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { AgentControlAdminController } from './agent-control-admin.controller';
import { loadAgentControlConfig } from './agent-control.config';
import { AgentReadinessService } from './agent-readiness.service';
import {
  AGENT_CONTROL_MIGRATIONS, MIGRATION_MARKERS_SQL, buildReport, configProblems, migrationProblems,
} from './wire/readiness';

/** A complete, safe pilot configuration (no secrets: Key Vault and managed identity). */
const GOOD: Record<string, string> = {
  NODE_ENV: 'production',
  AUTH_MODE: 'entra',
  OIDC_ISSUER: 'https://login.microsoftonline.com/00000000-0000-0000-0000-000000000000/v2.0',
  OIDC_CLIENT_ID: '11111111-1111-1111-1111-111111111111',
  OIDC_REDIRECT_URI: 'https://securityiq.corp.example/auth/callback',
  OIDC_CLIENT_SECRET_FILE: '/run/secrets/oidc-client-secret',
  AGENT_ENROLMENT_SECRET: 'a-random-value-from-the-vault',
  AGENT_COMMAND_KEY_PROVIDER: 'azure-keyvault',
  AGENT_DEVICE_CA_PROVIDER: 'azure-keyvault',
  AGENT_AZURE_KEYVAULT_URL: 'https://siq-pilot.vault.azure.net',
  AGENT_TRUSTED_PROXY_ADDRESSES: '10.20.0.4,10.20.0.5',
  AGENT_APPROVAL_MAX_AGE_MINUTES: '30',
  AGENT_STORAGE_BACKEND: 'azure-blob',
  AGENT_AZURE_BLOB_ACCOUNT_URL: 'https://siqpilot.blob.core.windows.net',
};

function problems(env: Record<string, string | undefined>) {
  return configProblems(loadAgentControlConfig(env), env);
}
function errors(env: Record<string, string | undefined>) {
  return problems(env).filter((p) => p.severity === 'error');
}

describe('pilot readiness: configuration rules', () => {
  it('a complete production configuration has no problems', () => {
    expect(problems(GOOD)).toEqual([]);
  });

  it('the command key must be configured, and not the dev file provider in production', () => {
    expect(errors({ ...GOOD, AGENT_COMMAND_KEY_PROVIDER: '' }).map((p) => p.check)).toContain('command_key');
    // The config loader itself refuses nothing here; readiness must say it.
    const file = { ...GOOD, AGENT_COMMAND_KEY_PROVIDER: 'file', AGENT_COMMAND_KEY_FILE: '/etc/siq/command-key.pem' };
    const e = errors(file);
    expect(e.find((p) => p.check === 'command_key')?.detail).toMatch(/development file provider/);
    expect(e.find((p) => p.check === 'dev_flags')?.detail).toMatch(/AGENT_COMMAND_KEY_FILE/);
    expect(errors({ ...GOOD, AGENT_AZURE_KEYVAULT_URL: '' }).map((p) => p.detail)).toContain('AGENT_AZURE_KEYVAULT_URL is empty.');
    expect(errors({ ...GOOD, AGENT_AZURE_KEYVAULT_URL: 'http://siq.vault.azure.net' }).map((p) => p.detail)).toContain('AGENT_AZURE_KEYVAULT_URL must be https://.');
    expect(problems({ ...GOOD, AGENT_COMMAND_KEY_PROVIDER: 'azure-keyvault-wrapped' }).find((p) => p.severity === 'warning')?.detail).toMatch(/deprecated/);
  });

  it('a device CA is required (no CA: no client certificates), and not the file CA in production', () => {
    expect(errors({ ...GOOD, AGENT_DEVICE_CA_PROVIDER: '' }).map((p) => p.check)).toEqual(['device_ca']);
    expect(errors({ ...GOOD, AGENT_DEVICE_CA_PROVIDER: 'file' }).map((p) => p.check)).toEqual(['device_ca']);
  });

  it('a Managed HSM needs a separate vault for the CA certificate secret', () => {
    const hsm = { ...GOOD, AGENT_AZURE_KEYVAULT_URL: 'https://siq-pilot.managedhsm.azure.net' };
    expect(errors(hsm)).toEqual([expect.objectContaining({ check: 'device_ca', detail: expect.stringMatching(/AGENT_AZURE_KV_SECRET_URL/) })]);
    expect(problems({ ...hsm, AGENT_AZURE_KV_SECRET_URL: 'https://siq-pilot-certs.vault.azure.net' })).toEqual([]);
  });

  it('mTLS: certificates required, the proxy addresses present, exact IPs only', () => {
    expect(errors({ ...GOOD, AGENT_TRUSTED_PROXY_ADDRESSES: '' })[0].detail).toMatch(/X-Client-Cert-Sha256/);
    expect(errors({ ...GOOD, AGENT_TRUSTED_PROXY_ADDRESSES: 'proxy.corp.example' })[0].detail).toMatch(/not an IP address/);
    expect(errors({ ...GOOD, AGENT_TRUSTED_PROXY_ADDRESSES: '10.0.0.0/8' })[0].detail).toMatch(/not an IP address/);
    expect(errors({ ...GOOD, AGENT_TRUSTED_PROXY_ADDRESSES: '0.0.0.0' })[0].detail).toMatch(/wildcard/);
    expect(errors({ ...GOOD, AGENT_TRUSTED_PROXY_ADDRESSES: '::ffff:10.20.0.4' })).toEqual([]);
    // Outside production the client certificate is optional: reported.
    const dev = errors({ ...GOOD, NODE_ENV: 'development' });
    expect(dev.map((p) => p.check)).toContain('environment');
    expect(dev.map((p) => p.check)).toContain('mtls');
  });

  it('the approval max-age must be set explicitly; above 4 h is a warning', () => {
    const { AGENT_APPROVAL_MAX_AGE_MINUTES: _omit, ...without } = GOOD;
    expect(errors(without).map((p) => p.check)).toEqual(['approval_max_age']);
    expect(problems({ ...GOOD, AGENT_APPROVAL_MAX_AGE_MINUTES: '600' })).toEqual([
      expect.objectContaining({ check: 'approval_max_age', severity: 'warning' }),
    ]);
  });

  it.each([
    [{ AUTH_MODE: 'dev' }, /AUTH_MODE is dev/],
    [{ AUTH_MODE: 'DEV' }, /AUTH_MODE is dev/],
    [{ AGENT_AZURE_KV_REQUIRE_HSM: 'false' }, /REQUIRE_HSM=false/],
    [{ AGENT_DEVICE_CA_KEY_FILE: '/tmp/ca.key' }, /AGENT_DEVICE_CA_KEY_FILE/],
    [{ AGENT_ENROLMENT_SECRET: 'dev-enrolment-secret' }, /AGENT_ENROLMENT_SECRET/],
    [{ JWT_DEV_SECRET: 'dev-only-not-for-any-shared-environment' }, /JWT_DEV_SECRET/],
  ])('flags the dev-only setting %j', (extra, re) => {
    const env: Record<string, string | undefined> = { ...GOOD, ...extra };
    const e = errors(env);
    expect(e.some((p) => p.check === 'dev_flags' && re.test(p.detail))).toBe(true);
  });

  it('a client secret for Azure is a warning (managed identity preferred), never echoed', () => {
    const p = problems({ ...GOOD, AZURE_TENANT_ID: 't', AZURE_CLIENT_ID: 'c', AZURE_CLIENT_SECRET: 'sekrit-value' });
    expect(p).toEqual([expect.objectContaining({ check: 'dev_flags', severity: 'warning' })]);
    expect(JSON.stringify(p).includes('sekrit-value')).toBe(false);
  });

  it('shared-key blob auth is a dev flag (the loader refuses it in production; readiness says so in test configs)', () => {
    const env = { ...GOOD, NODE_ENV: 'test', AGENT_AZURE_BLOB_AUTH: 'shared-key', AGENT_AZURE_BLOB_ACCOUNT_NAME: 'a', AGENT_AZURE_BLOB_ACCOUNT_KEY: 'AAAA' };
    expect(errors(env).some((p) => p.check === 'dev_flags' && /shared-key/.test(p.detail))).toBe(true);
  });

  it('filesystem storage: the release directory is required, uploads optional, single instance only', () => {
    const fsEnv = { ...GOOD, AGENT_STORAGE_BACKEND: 'filesystem', AGENT_AZURE_BLOB_ACCOUNT_URL: '' };
    expect(errors(fsEnv).map((p) => p.detail)).toEqual([expect.stringMatching(/AGENT_ARTIFACT_DIR is empty/)]);
    const ok = problems({ ...fsEnv, AGENT_ARTIFACT_DIR: '/srv/siq/artifacts', AGENT_ARTEFACT_UPLOAD_DIR: '/srv/siq/uploads' });
    expect(ok.map((p) => p.severity)).toEqual(['warning']);
  });

  it('never echoes secret values', () => {
    const env = { ...GOOD, NODE_ENV: 'test', AGENT_AZURE_BLOB_AUTH: 'shared-key', AGENT_AZURE_BLOB_ACCOUNT_NAME: 'a',
      AGENT_AZURE_BLOB_ACCOUNT_KEY: 'U0VDUkVULUtFWS1WQUxVRQ==', AGENT_ENROLMENT_SECRET: 'super-secret-value' };
    const text = JSON.stringify(problems(env));
    expect(text.includes('U0VDUkVULUtFWS1WQUxVRQ==')).toBe(false);
    expect(text.includes('super-secret-value')).toBe(false);
  });
});

describe('pilot readiness: migrations', () => {
  it('lists every agent-control migration in the repository (drift check)', () => {
    const dir = resolve(__dirname, '../../migrations');
    const files = readdirSync(dir).filter((f) => /^\d{13}-.*\.(ts|js)$/.test(f) && !f.endsWith('.d.ts'))
      .map((f) => f.replace(/\.(ts|js)$/, '')).filter((f) => f >= '1735870000000');
    expect(AGENT_CONTROL_MIGRATIONS.map((m) => m.name)).toEqual([...new Set(files)].sort());
  });

  it('the marker query is fixed text, one row per migration, reading only pg_catalog functions', () => {
    expect(MIGRATION_MARKERS_SQL).not.toMatch(/\$\d/);
    for (const m of AGENT_CONTROL_MIGRATIONS) expect(MIGRATION_MARKERS_SQL).toContain(`('${m.name}',`);
    expect(MIGRATION_MARKERS_SQL).not.toMatch(/FROM migrations/);
  });

  it('reports missing migrations by name', () => {
    const all = AGENT_CONTROL_MIGRATIONS.map((m) => ({ name: m.name, applied: true }));
    expect(migrationProblems(all)).toEqual([]);
    const one = all.map((r) => (r.name.startsWith('1735980000000') ? { ...r, applied: false } : r));
    expect(migrationProblems(one)[0].detail).toMatch(/Not applied: 1735980000000-AgentDeviceGroupPolicy/);
    expect(migrationProblems([])[0].severity).toBe('error');
    expect(migrationProblems(all.map((r) => ({ ...r, applied: 't' })))).toEqual([]);
  });

  it('ready is false while any error remains; warnings alone keep it ready', () => {
    expect(buildReport([], ['mtls']).ready).toBe(true);
    expect(buildReport([{ check: 'mtls', severity: 'warning', detail: 'x' }], ['mtls'])).toMatchObject({ ready: true, checks: [{ check: 'mtls', ok: true }] });
    expect(buildReport([{ check: 'mtls', severity: 'error', detail: 'x' }], ['mtls', 'migrations']))
      .toMatchObject({ ready: false, checks: [{ check: 'mtls', ok: false }, { check: 'migrations', ok: true }] });
  });
});

describe('AgentReadinessService', () => {
  const allApplied = AGENT_CONTROL_MIGRATIONS.map((m) => ({ name: m.name, applied: true }));

  function service(env: Record<string, string>, opts: { rows?: any; dbError?: boolean; keys?: any; ca?: any } = {}) {
    const dataSource: any = { query: async (sql: string) => {
      if (opts.dbError) throw new Error('connection refused');
      expect(sql).toBe(MIGRATION_MARKERS_SQL);
      return opts.rows ?? allApplied;
    } };
    const s = new AgentReadinessService(dataSource, loadAgentControlConfig(env), opts.keys, opts.ca);
    s.env = env;
    return s;
  }
  const okKeys = { signerFor: async () => ({ publicKeyBytes: () => Buffer.alloc(65, 4) }) };
  const okCa = { caFor: async () => ({ issue: async () => ({}) }) };

  it('a good configuration with reachable storage, migrations applied and working tenant keys is ready', async () => {
    const s = service(GOOD, { keys: okKeys, ca: okCa });
    const listed: string[] = [];
    s.blobLister = async (c) => { listed.push(c); return []; };
    const r = await s.check('t-1');
    expect(r).toMatchObject({ ready: true, problems: [] });
    expect(listed).toEqual(['agent-artifacts', 'agent-artefact-uploads']);
    expect(r.checks.map((c) => c.check)).toContain('tenant_keys');
  });

  it('reports unreachable blob containers, a database error and failing tenant keys', async () => {
    const s = service(GOOD, { dbError: true,
      keys: { signerFor: async () => { throw new Error('Forbidden: keys/get'); } },
      ca: { caFor: async () => null } });
    s.blobLister = async () => { throw new Error('AuthorizationPermissionMismatch'); };
    const r = await s.check('t-1');
    expect(r.ready).toBe(false);
    const byCheck = (c: string) => r.problems.filter((p) => p.check === c).map((p) => p.detail);
    expect(byCheck('storage_reachable')).toHaveLength(2);
    expect(byCheck('storage_reachable')[0]).toMatch(/AuthorizationPermissionMismatch/);
    expect(byCheck('migrations')[0]).toMatch(/connection refused/);
    expect(byCheck('tenant_keys').join(' ')).toMatch(/keys\/get.*no device CA/);
  });

  it('filesystem: a missing or non-directory store is a problem; a writable one is not', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'siq-ready-'));
    try {
      const file = join(dir, 'not-a-dir');
      writeFileSync(file, 'x');
      const env = { ...GOOD, AGENT_STORAGE_BACKEND: 'filesystem', AGENT_AZURE_BLOB_ACCOUNT_URL: '', AGENT_ARTIFACT_DIR: dir, AGENT_ARTEFACT_UPLOAD_DIR: file };
      const p = await service(env).storageProblems();
      expect(p).toEqual([expect.objectContaining({ check: 'storage_reachable', severity: 'warning', detail: expect.stringMatching(/AGENT_ARTEFACT_UPLOAD_DIR/) })]);
      const missing = await service({ ...env, AGENT_ARTIFACT_DIR: join(dir, 'nope'), AGENT_ARTEFACT_UPLOAD_DIR: dir }).storageProblems();
      expect(missing).toEqual([expect.objectContaining({ severity: 'error', detail: expect.stringMatching(/AGENT_ARTIFACT_DIR/) })]);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('reports a migration that is not applied', async () => {
    const rows = allApplied.map((r) => (r.name.startsWith('1735970000000') ? { ...r, applied: false } : r));
    const s = service(GOOD, { rows });
    s.blobLister = async () => [];
    const r = await s.check();
    expect(r.ready).toBe(false);
    expect(r.problems).toEqual([expect.objectContaining({ check: 'migrations', detail: expect.stringMatching(/1735970000000-AgentKeyResign/) })]);
    expect(r.checks.map((c) => c.check)).not.toContain('tenant_keys');
  });

  it('the admin route checks the caller\'s tenant', async () => {
    const readiness = { check: jest.fn(async () => ({ ready: true, problems: [] })) };
    const c = new AgentControlAdminController({ manager: {} } as any, {} as any, {} as any, {} as any, {} as any, {} as any,
      loadAgentControlConfig({ NODE_ENV: 'test' }), undefined, undefined, undefined, undefined, undefined, readiness as any);
    await expect(c.getReadiness({ tenantId: 't-9' } as any)).resolves.toMatchObject({ ready: true });
    expect(readiness.check).toHaveBeenCalledWith('t-9');
    const without = new AgentControlAdminController({ manager: {} } as any, {} as any, {} as any, {} as any, {} as any, {} as any,
      loadAgentControlConfig({ NODE_ENV: 'test' }));
    await expect(without.getReadiness({ tenantId: 't-9' } as any)).rejects.toMatchObject({ status: 503 });
  });

  it('flags a production server without an identity provider (lane idp)', () => {
    const e = errors({ ...GOOD, OIDC_ISSUER: undefined });
    expect(e.some((p) => p.check === 'identity' && /identity provider/.test(p.detail))).toBe(true);
  });
});

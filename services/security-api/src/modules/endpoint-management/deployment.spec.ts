import { AwxDeploymentAdapter } from './deployment/awx-deployment.adapter';
import { ManualDeploymentAdapter } from './deployment/manual-deployment.adapter';
import { UnimplementedDeploymentAdapter } from './deployment/deployment-adapter';
import { DeploymentService } from './deployment/deployment.service';

const REQUEST = {
  deviceId: 'WAZUH-7', hostname: 'FIN-WKS-027',
  platform: 'windows' as const, reason: 'agent missing',
};

describe('SecurityIQ never installs software itself', () => {
  it('reports canDeploy false for the manual adapter even when it is available', () => {
    const manual = new ManualDeploymentAdapter({ WAZUH_MANAGER_ADDRESS: 'wazuh.corp' });
    const cap = manual.capability();
    expect(cap.availability).toBe('available');
    // Available means "can produce a package", never "can install".
    expect(cap.canDeploy).toBe(false);
  });

  it('refuses to deploy from the manual adapter and says nothing was installed', async () => {
    const result = await new ManualDeploymentAdapter({}).deploy(REQUEST);
    expect(result.dispatched).toBe(false);
    expect(result.detail).toMatch(/nothing was installed/i);
  });

  it('refuses every declared-but-unimplemented platform', async () => {
    for (const [key, name] of [['intune', 'Intune'], ['sccm', 'SCCM'], ['gpo', 'GPO'], ['jamf', 'Jamf']] as const) {
      const adapter = new UnimplementedDeploymentAdapter(key as any, name, ['windows'], 'note');
      expect(adapter.capability().availability).toBe('not_implemented');
      expect(adapter.capability().canDeploy).toBe(false);
      const result = await adapter.deploy(REQUEST);
      expect(result.dispatched).toBe(false);
      expect(result.detail).toMatch(/was NOT deployed to/);
    }
  });
});

describe('the enrolment package carries configuration, never a credential', () => {
  const manual = new ManualDeploymentAdapter({
    WAZUH_MANAGER_ADDRESS: 'wazuh.corp.internal',
    WAZUH_ENROLLMENT_SECRET_REF: 'vault://wazuh/enrolment',
    WAZUH_DEFAULT_AGENT_GROUP: 'corporate',
  });

  it('builds a package for each platform with real instructions', () => {
    for (const platform of ['windows', 'darwin', 'linux'] as const) {
      const pkg = manual.buildPackage(platform);
      expect(pkg.platform).toBe(platform);
      expect(pkg.managerAddress).toBe('wazuh.corp.internal');
      expect(pkg.registrationPort).toBe(1515);
      expect(pkg.dataPort).toBe(1514);
      expect(pkg.instructions.length).toBeGreaterThan(2);
      expect(pkg.agentGroup).toBe('corporate');
    }
  });

  it('emits the enrolment password as a reference, never a value', () => {
    const pkg = manual.buildPackage('linux');
    expect(pkg.configuration.WAZUH_REGISTRATION_PASSWORD).toBe('vault://wazuh/enrolment');
    expect(JSON.stringify(pkg)).not.toMatch(/password['"]?\s*[:=]\s*['"][a-z0-9]{8,}['"]/i);
    expect(pkg.note).toMatch(/REFERENCE/);
  });

  it('derives the manager host from the API URL, dropping the API port', () => {
    const derived = new ManualDeploymentAdapter({ WAZUH_API_URL: 'https://wazuh.corp:55000' });
    const pkg = derived.buildPackage('windows');
    expect(pkg.managerAddress).toBe('wazuh.corp');
    // 55000 is the API port and would be the wrong thing to enrol against.
    expect(JSON.stringify(pkg.configuration)).not.toContain('55000');
  });

  it('says it is not configured rather than naming a placeholder manager', () => {
    expect(new ManualDeploymentAdapter({}).capability().availability).toBe('not_configured');
  });
});

describe('AWX deployment respects the existing allow-list', () => {
  const healthy = { health: async () => ({ health: 'healthy', detail: 'ok' }) } as any;

  it('cannot deploy when no install template is mapped', async () => {
    const adapter = new AwxDeploymentAdapter(healthy, { AWX_ALLOWED_JOB_TEMPLATES: '10' });
    const cap = await adapter.capability();
    expect(cap.canDeploy).toBe(false);
    expect(cap.detail).toMatch(/AWX_TEMPLATE_DEPLOY_AGENT is not set/);
  });

  it('cannot deploy when the mapped template is off the allow-list', async () => {
    const adapter = new AwxDeploymentAdapter(healthy, {
      AWX_TEMPLATE_DEPLOY_AGENT: '99', AWX_ALLOWED_JOB_TEMPLATES: '10,11',
    });
    const cap = await adapter.capability();
    expect(cap.canDeploy).toBe(false);
    expect(cap.detail).toMatch(/not on AWX_ALLOWED_JOB_TEMPLATES/);
  });

  it('treats an empty allow-list as "nothing runs"', async () => {
    const adapter = new AwxDeploymentAdapter(healthy, {
      AWX_TEMPLATE_DEPLOY_AGENT: '10', AWX_ALLOWED_JOB_TEMPLATES: '',
    });
    expect((await adapter.capability()).canDeploy).toBe(false);
  });

  it('launches the allow-listed template scoped to one host', async () => {
    const calls: any[] = [];
    const awx = {
      health: async () => ({ health: 'healthy', detail: 'ok' }),
      launchJob: async (id: number, host: string, allow: number[]) => {
        calls.push({ id, host, allow });
        return { jobId: 4242, status: 'pending' };
      },
    } as any;
    const adapter = new AwxDeploymentAdapter(awx, {
      AWX_TEMPLATE_DEPLOY_AGENT: '10', AWX_ALLOWED_JOB_TEMPLATES: '10,11',
    });

    const result = await adapter.deploy(REQUEST);
    expect(result.dispatched).toBe(true);
    expect(result.reference).toBe('4242');
    expect(calls[0]).toEqual({ id: 10, host: 'FIN-WKS-027', allow: [10, 11] });
  });

  it('reports a refused launch as a refusal, never as success', async () => {
    const awx = {
      health: async () => ({ health: 'healthy', detail: 'ok' }),
      launchJob: async () => { throw new Error('not on the allow-list'); },
    } as any;
    const adapter = new AwxDeploymentAdapter(awx, {
      AWX_TEMPLATE_DEPLOY_AGENT: '10', AWX_ALLOWED_JOB_TEMPLATES: '10',
    });
    const result = await adapter.deploy(REQUEST);
    expect(result.dispatched).toBe(false);
    expect(result.detail).toMatch(/AWX refused/);
  });

  it('cannot deploy when AWX is unreachable', async () => {
    const awx = { health: async () => ({ health: 'unreachable', detail: 'timeout' }) } as any;
    const adapter = new AwxDeploymentAdapter(awx, {
      AWX_TEMPLATE_DEPLOY_AGENT: '10', AWX_ALLOWED_JOB_TEMPLATES: '10',
    });
    expect((await adapter.capability()).canDeploy).toBe(false);
  });
});

describe('the deployment registry', () => {
  const service = new DeploymentService({ get: () => undefined } as any);

  it('declares all six platforms §8 names', async () => {
    const { items } = await service.capabilities();
    expect(items.map((i) => i.platform).sort())
      .toEqual(['awx', 'gpo', 'intune', 'jamf', 'manual', 'sccm']);
  });

  it('says plainly that nothing can install when nothing is configured', async () => {
    const result = await service.capabilities();
    expect(result.deployableVia).toEqual([]);
    expect(result.note).toMatch(/cannot install anything/);
  });

  it('refuses an unknown platform rather than throwing', async () => {
    const result = await service.deploy('kaseya' as any, REQUEST);
    expect(result.dispatched).toBe(false);
    expect(result.detail).toMatch(/Unknown deployment platform/);
  });
});

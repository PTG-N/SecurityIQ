import { Logger } from '@nestjs/common';
import { AwxConnector } from '../../connectors/adapters/awx.connector';
import {
  DeploymentCapability, DeploymentRequest, DeploymentResult, EndpointDeploymentAdapter,
} from './deployment-adapter';

/**
 * AWX deployment adapter.
 *
 * ── WHY AWX AND NOT SOMETHING NEW ────────────────────────────────────────────
 * §8 says to integrate with an existing deployment platform if one is already
 * configured. AWX already is: `AwxConnector.launchJob()` exists, is
 * allow-listed by template id, and scopes every job with `limit` to a single
 * host. Building a second install path beside it would mean a second set of
 * credentials and a second thing to review.
 *
 * ── THE SAME TWO BOUNDARIES AS EVERY OTHER AWX CALL ──────────────────────────
 *   · Only template ids on AWX_ALLOWED_JOB_TEMPLATES can ever run. Empty means
 *     nothing runs, which is the correct default.
 *   · Every job is scoped to ONE host. There is no fleet-wide push from here.
 *
 * The template itself lives in AWX and was reviewed there. SecurityIQ passes an
 * id and a hostname; it does not pass a playbook, a script or a command.
 */
export class AwxDeploymentAdapter implements EndpointDeploymentAdapter {
  readonly platform = 'awx' as const;
  private readonly logger = new Logger('endpoint-management:awx-deploy');

  constructor(
    private readonly awx: AwxConnector | undefined,
    private readonly env: Record<string, string | undefined> = process.env,
  ) {}

  private templateId(): number | null {
    const raw = this.env.AWX_TEMPLATE_DEPLOY_AGENT;
    const id = Number(raw);
    return raw && Number.isFinite(id) ? id : null;
  }

  private allowList(): number[] {
    return String(this.env.AWX_ALLOWED_JOB_TEMPLATES ?? '')
      .split(',').map((s) => s.trim()).filter(Boolean).map(Number)
      .filter((n) => Number.isFinite(n));
  }

  async capability(): Promise<DeploymentCapability> {
    const base = {
      platform: this.platform,
      name: 'Ansible AWX',
      targets: ['windows', 'darwin', 'linux'] as ('windows' | 'darwin' | 'linux')[],
      requiredConfig: ['AWX_API_URL', 'AWX_TOKEN', 'AWX_TEMPLATE_DEPLOY_AGENT', 'AWX_ALLOWED_JOB_TEMPLATES'],
    };

    if (!this.awx) {
      return { ...base, availability: 'not_configured', canDeploy: false,
        detail: 'No AWX connector is registered.' };
    }

    const health = await this.awx.health();
    if (health.health === 'not_configured') {
      return { ...base, availability: 'not_configured', canDeploy: false, detail: health.detail };
    }

    const template = this.templateId();
    if (template === null) {
      return { ...base, availability: 'not_configured', canDeploy: false,
        detail: 'AWX is reachable but AWX_TEMPLATE_DEPLOY_AGENT is not set. No agent-install template is mapped.' };
    }
    if (!this.allowList().includes(template)) {
      return { ...base, availability: 'not_configured', canDeploy: false,
        detail: `Template ${template} is not on AWX_ALLOWED_JOB_TEMPLATES. Nothing can be launched until it is.` };
    }
    if (health.health !== 'healthy') {
      return { ...base, availability: 'not_configured', canDeploy: false,
        detail: `AWX is ${health.health}: ${health.detail}` };
    }

    return { ...base, availability: 'available', canDeploy: true,
      detail: `Agent installation runs through AWX job template ${template}, scoped to one host per job.` };
  }

  async deploy(request: DeploymentRequest): Promise<DeploymentResult> {
    const capability = await this.capability();
    if (!capability.canDeploy) {
      return { dispatched: false, platform: this.platform, reference: null,
        detail: `${capability.detail} ${request.hostname} was NOT deployed to.` };
    }

    const template = this.templateId()!;
    try {
      // `limit` is applied inside launchJob and pins the job to this one host.
      const result = await this.awx!.launchJob(template, request.hostname, this.allowList());
      this.logger.log(
        `agent deployment for ${request.hostname} launched as AWX job ${result.jobId}`,
      );
      return { dispatched: true, platform: this.platform, reference: String(result.jobId),
        detail: `AWX job ${result.jobId} launched for ${request.hostname} (status ${result.status}). `
          + 'Installation is asynchronous — the endpoint appears as managed once its agent connects.' };
    } catch (err: any) {
      // A refused launch is reported as a refusal, never swallowed into success.
      return { dispatched: false, platform: this.platform, reference: null,
        detail: `AWX refused the deployment: ${String(err?.message ?? err).slice(0, 200)}` };
    }
  }
}

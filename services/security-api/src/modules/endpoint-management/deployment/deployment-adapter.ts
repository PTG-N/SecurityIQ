/**
 * Endpoint deployment (§8).
 *
 * ══════════════════════════════════════════════════════════════════════════════
 * THE CONSTRAINT THAT SHAPES THIS FILE
 *
 * §8 forbids building a custom remote software-installation mechanism, and it
 * is right to. A platform that can push and execute an arbitrary payload on
 * 1,500 endpoints IS a remote-execution platform, and every control around it
 * becomes advisory the moment someone needs a shortcut.
 *
 * SecurityIQ therefore installs nothing. It DELEGATES to a platform that
 * already owns the credentials, the execution and the rollback — and where no
 * such platform is configured, it produces a package, a configuration and
 * instructions for a human, and says plainly that it did.
 * ══════════════════════════════════════════════════════════════════════════════
 */

export type DeploymentPlatform =
  | 'awx' | 'intune' | 'sccm' | 'gpo' | 'jamf' | 'manual';

export type DeploymentAvailability =
  /** Configured and reachable. */
  | 'available'
  /** Recognised platform, not configured in this deployment. */
  | 'not_configured'
  /** Declared for the roadmap; no implementation exists yet. */
  | 'not_implemented';

export interface DeploymentCapability {
  platform: DeploymentPlatform;
  name: string;
  availability: DeploymentAvailability;
  /** Platforms whose endpoints this can reach. */
  targets: ('windows' | 'darwin' | 'linux')[];
  /** True only when this adapter can actually cause an install to happen. */
  canDeploy: boolean;
  detail: string;
  /** Configuration an operator must set to move this to `available`. */
  requiredConfig: string[];
}

export interface EnrollmentPackage {
  platform: 'windows' | 'darwin' | 'linux';
  /** Wazuh manager address the agent will register against. */
  managerAddress: string | null;
  registrationPort: number;
  dataPort: number;
  /** Agent group to place the endpoint in, which carries the policy. */
  agentGroup: string | null;
  /**
   * Install instructions for a human.
   *
   * NEVER contains a credential. The enrolment password is referenced by name
   * so it can be injected from a secret store at deploy time; putting it in a
   * response body would put it in a browser, a log and a screenshot.
   */
  instructions: string[];
  configuration: Record<string, string>;
  /** Stated on every package so nobody mistakes this for a push. */
  note: string;
}

export interface DeploymentRequest {
  deviceId: string;
  hostname: string;
  platform: 'windows' | 'darwin' | 'linux';
  agentGroup?: string;
  reason: string;
}

export interface DeploymentResult {
  /** False whenever nothing was actually asked to install. */
  dispatched: boolean;
  platform: DeploymentPlatform;
  /** External job/reference id, when a platform accepted the work. */
  reference: string | null;
  detail: string;
}

export interface EndpointDeploymentAdapter {
  platform: DeploymentPlatform;
  capability(): Promise<DeploymentCapability> | DeploymentCapability;
  /** Never throws. An unavailable platform returns `dispatched: false`. */
  deploy(request: DeploymentRequest): Promise<DeploymentResult>;
}

/**
 * Declared-but-unimplemented platforms.
 *
 * These exist so the roadmap is visible in the product rather than only in a
 * document, and so adding a real adapter later is a substitution rather than a
 * new concept. Each reports `not_implemented` and refuses to deploy — §8's
 * "do not invent unsupported deployment functionality", enforced in code.
 */
export class UnimplementedDeploymentAdapter implements EndpointDeploymentAdapter {
  constructor(
    public readonly platform: DeploymentPlatform,
    private readonly name: string,
    private readonly targets: ('windows' | 'darwin' | 'linux')[],
    private readonly note: string,
  ) {}

  capability(): DeploymentCapability {
    return {
      platform: this.platform,
      name: this.name,
      availability: 'not_implemented',
      targets: this.targets,
      canDeploy: false,
      detail: this.note,
      requiredConfig: [],
    };
  }

  async deploy(request: DeploymentRequest): Promise<DeploymentResult> {
    return {
      dispatched: false,
      platform: this.platform,
      reference: null,
      detail:
        `${this.name} integration is not implemented. ${request.hostname} was NOT deployed to. `
        + 'Use the manual enrolment package, or configure AWX.',
    };
  }
}

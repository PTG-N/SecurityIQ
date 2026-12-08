import {
  DeploymentCapability, DeploymentRequest, DeploymentResult,
  EndpointDeploymentAdapter, EnrollmentPackage,
} from './deployment-adapter';

/**
 * The always-available fallback: produce a package, not a push.
 *
 * When no deployment platform is configured, §8 permits exactly four things —
 * an agent package/configuration, deployment metadata, installation
 * instructions and enrolment configuration. This adapter produces those and
 * nothing else, and `deploy()` always reports `dispatched: false` because
 * handing someone instructions is not installing software.
 */
export class ManualDeploymentAdapter implements EndpointDeploymentAdapter {
  readonly platform = 'manual' as const;

  constructor(private readonly env: Record<string, string | undefined> = process.env) {}

  capability(): DeploymentCapability {
    const manager = this.managerAddress();
    return {
      platform: this.platform,
      name: 'Manual enrolment package',
      availability: manager ? 'available' : 'not_configured',
      targets: ['windows', 'darwin', 'linux'],
      // Deliberately false even when available: this adapter never installs.
      canDeploy: false,
      detail: manager
        ? 'Produces an installation package, configuration and instructions. It installs nothing.'
        : 'Set WAZUH_MANAGER_ADDRESS (or WAZUH_API_URL) so the enrolment package can name a manager.',
      requiredConfig: ['WAZUH_MANAGER_ADDRESS', 'WAZUH_ENROLLMENT_SECRET_REF'],
    };
  }

  async deploy(request: DeploymentRequest): Promise<DeploymentResult> {
    return {
      dispatched: false,
      platform: this.platform,
      reference: null,
      detail:
        `No deployment platform is configured, so nothing was installed on ${request.hostname}. `
        + 'Retrieve the enrolment package and deploy it through your endpoint-management tooling.',
    };
  }

  /**
   * The Wazuh manager an agent should register against.
   *
   * Falls back to the host of `WAZUH_API_URL`, because in most deployments the
   * manager and its API are the same box — but the API port (55000) is not the
   * enrolment port (1515), so only the host is taken.
   */
  private managerAddress(): string | null {
    if (this.env.WAZUH_MANAGER_ADDRESS) return this.env.WAZUH_MANAGER_ADDRESS;
    const api = this.env.WAZUH_API_URL;
    if (!api) return null;
    try {
      return new URL(api).hostname;
    } catch {
      return null;
    }
  }

  /** The package for one platform. Contains no credential, by construction. */
  buildPackage(
    platform: 'windows' | 'darwin' | 'linux',
    agentGroup?: string,
  ): EnrollmentPackage {
    const manager = this.managerAddress();
    const group = agentGroup ?? this.env.WAZUH_DEFAULT_AGENT_GROUP ?? 'default';
    const secretRef = this.env.WAZUH_ENROLLMENT_SECRET_REF ?? '<enrolment-password-from-secret-store>';
    const host = manager ?? '<wazuh-manager-address>';

    const instructions: Record<string, string[]> = {
      windows: [
        'Download the Wazuh agent MSI for Windows from the Wazuh release the manager runs.',
        `msiexec.exe /i wazuh-agent.msi /q WAZUH_MANAGER="${host}" WAZUH_REGISTRATION_SERVER="${host}" WAZUH_AGENT_GROUP="${group}" WAZUH_REGISTRATION_PASSWORD="${secretRef}"`,
        'NET START WazuhSvc',
        'Confirm the endpoint appears in SecurityIQ under Endpoint Management within one sync cycle.',
      ],
      darwin: [
        'Download the Wazuh agent PKG for macOS from the Wazuh release the manager runs.',
        `echo "WAZUH_MANAGER='${host}' WAZUH_AGENT_GROUP='${group}' WAZUH_REGISTRATION_PASSWORD='${secretRef}'" > /tmp/wazuh_envs`,
        'sudo installer -pkg wazuh-agent.pkg -target /',
        'sudo /Library/Ossec/bin/wazuh-control start',
        'Grant Full Disk Access to the agent binary, or file integrity monitoring will silently miss protected paths.',
      ],
      linux: [
        'Install the Wazuh agent package for the distribution from the Wazuh repository.',
        `sudo WAZUH_MANAGER='${host}' WAZUH_AGENT_GROUP='${group}' WAZUH_REGISTRATION_PASSWORD='${secretRef}' apt-get install wazuh-agent`,
        'sudo systemctl daemon-reload && sudo systemctl enable --now wazuh-agent',
        'Confirm registration: sudo /var/ossec/bin/agent_control -l',
      ],
    };

    return {
      platform,
      managerAddress: manager,
      registrationPort: 1515,
      dataPort: 1514,
      agentGroup: group,
      instructions: instructions[platform],
      configuration: {
        WAZUH_MANAGER: host,
        WAZUH_AGENT_GROUP: group,
        WAZUH_REGISTRATION_SERVER: host,
        // The reference, never the value.
        WAZUH_REGISTRATION_PASSWORD: secretRef,
      },
      note:
        'SecurityIQ produces this package; it does not install it. The enrolment password is shown '
        + 'as a REFERENCE and must be injected from your secret store at deploy time — never pasted '
        + 'into a ticket, a script in version control, or a browser.',
    };
  }
}

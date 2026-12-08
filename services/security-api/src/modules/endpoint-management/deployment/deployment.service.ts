import { Injectable } from '@nestjs/common';
import { AwxConnector } from '../../connectors/adapters/awx.connector';
import { ConnectorsService } from '../../connectors/connectors.service';
import { AwxDeploymentAdapter } from './awx-deployment.adapter';
import { ManualDeploymentAdapter } from './manual-deployment.adapter';
import {
  DeploymentCapability, DeploymentPlatform, DeploymentRequest, DeploymentResult,
  EndpointDeploymentAdapter, UnimplementedDeploymentAdapter,
} from './deployment-adapter';

/**
 * The deployment adapter registry (§8).
 *
 * Holds one implemented platform (AWX, because it is already configured in this
 * repository), one always-available fallback that produces a package rather
 * than a push, and four declared stubs for the platforms §8 names as future
 * integrations. The stubs report `not_implemented` and refuse to deploy, so the
 * roadmap is visible in the product without any of it pretending to work.
 */
@Injectable()
export class DeploymentService {
  private readonly adapters = new Map<DeploymentPlatform, EndpointDeploymentAdapter>();
  private readonly manual = new ManualDeploymentAdapter();

  constructor(private readonly connectors: ConnectorsService) {
    const awx = this.connectors.get('awx') as AwxConnector | undefined;

    this.adapters.set('awx', new AwxDeploymentAdapter(awx));
    this.adapters.set('manual', this.manual);

    this.adapters.set('intune', new UnimplementedDeploymentAdapter(
      'intune', 'Microsoft Intune', ['windows', 'darwin'],
      'Declared for a future integration. Intune would deploy the agent through a Win32 app or macOS PKG assignment.',
    ));
    this.adapters.set('sccm', new UnimplementedDeploymentAdapter(
      'sccm', 'Microsoft SCCM / Configuration Manager', ['windows'],
      'Declared for a future integration. SCCM would deploy the agent as an application with a device-collection assignment.',
    ));
    this.adapters.set('gpo', new UnimplementedDeploymentAdapter(
      'gpo', 'Active Directory Group Policy', ['windows'],
      'Declared for a future integration. GPO would deploy the agent MSI through a software-installation policy.',
    ));
    this.adapters.set('jamf', new UnimplementedDeploymentAdapter(
      'jamf', 'Jamf Pro', ['darwin'],
      'Declared for a future integration. Jamf would deploy the agent PKG through a policy scoped to a smart group.',
    ));
  }

  async capabilities(): Promise<{
    items: DeploymentCapability[];
    deployableVia: DeploymentPlatform[];
    note: string;
  }> {
    const items = await Promise.all(
      [...this.adapters.values()].map((a) => a.capability()),
    );
    const deployable = items.filter((c) => c.canDeploy).map((c) => c.platform);

    return {
      items,
      deployableVia: deployable,
      note: deployable.length
        ? `Agent installation is delegated to: ${deployable.join(', ')}. SecurityIQ installs nothing itself.`
        : 'No deployment platform is configured. SecurityIQ can produce an enrolment package and '
          + 'instructions, but cannot install anything — and does not pretend to.',
    };
  }

  /** The package for one platform. Always available; installs nothing. */
  enrollmentPackage(platform: 'windows' | 'darwin' | 'linux', agentGroup?: string) {
    return this.manual.buildPackage(platform, agentGroup);
  }

  /**
   * Ask a platform to install the agent on one endpoint.
   *
   * Authorisation and audit happen in the controller and service above this;
   * the registry only routes. An unknown or unimplemented platform returns
   * `dispatched: false` rather than throwing.
   */
  async deploy(
    platform: DeploymentPlatform, request: DeploymentRequest,
  ): Promise<DeploymentResult> {
    const adapter = this.adapters.get(platform);
    if (!adapter) {
      return {
        dispatched: false, platform, reference: null,
        detail: `Unknown deployment platform '${platform}'. Known: ${[...this.adapters.keys()].join(', ')}.`,
      };
    }
    return adapter.deploy(request);
  }
}

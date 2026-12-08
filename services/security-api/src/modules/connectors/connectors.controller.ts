import { Controller, Get, Param, Post, Query, Res } from '@nestjs/common';
import type { Response } from 'express';
import { ApiOperation, ApiTags } from '@nestjs/swagger';
import { Requires } from '../../common/auth/capabilities.guard';
import {
  CAPABILITY_MAP,
  SECURITYIQ_CONTRIBUTION,
  coverageSummary,
} from '../coverage/capability-map';
import { ConnectorsService } from './connectors.service';
import { DashboardSsoService } from './dashboard-sso.service';
import { VelociraptorConnector } from './adapters/velociraptor.connector';

@ApiTags('integrations')
@Controller('api/v1/integrations')
export class ConnectorsController {
  constructor(
    private readonly connectors: ConnectorsService,
    private readonly sso: DashboardSsoService,
  ) { }

  @Get('dashboards')
  @Requires('integration:read')
  @ApiOperation({ summary: 'Console URLs and whether SecurityIQ can sign in for you' })
  dashboards() {
    return {
      items: this.sso.targets(),
      note:
        'Credentials are held server-side only. They are never sent to the browser and never '
        + 'placed in a URL — NEXT_PUBLIC_* values are compiled into the client bundle, and URLs '
        + 'persist in history, proxy logs and the Referer header.',
    };
  }

  /**
   * Sign in to one tool's console and return where to send the browser.
   *
   * ── WHY THIS RETURNS JSON RATHER THAN A 302 ──────────────────────────────
   * It was a redirect first, linked directly from an <a href>. That could never
   * work: the route requires `integration:read`, the caller's token lives in
   * localStorage, and a plain browser navigation cannot attach an
   * Authorization header — so every click arrived unauthenticated and got a
   * 401 page instead of the console.
   *
   * So the client fetches this WITH its bearer token, the response sets the
   * tool's session cookie on the shared hostname, and the client then points a
   * tab at `url`. The credentials still never leave the API process.
   */
  @Get('dashboards/:key/open')
  @Requires('integration:read')
  @ApiOperation({ summary: 'Sign in server-side; returns the console URL to open' })
  async openDashboard(@Param('key') key: string, @Res() res: Response) {
    const result = await this.sso.authenticate(key);
    console.log(
      '[Velociraptor SSO] key:',
      key,
      'proxyTicket present:',
      !!result.proxyTicket,
    );
    if (key === 'velociraptor' && result.proxyTicket) {
      res.cookie('securityiq_vr_proxy', result.proxyTicket, {
        httpOnly: true,
        sameSite: 'lax',
        secure: false,
        maxAge: 60_000,
        path: '/api/v1/integrations/velociraptor/proxy',
      });
    }

    if (!result.url) {
      return res.status(404).json({
        type: 'https://securityiq/errors/no-dashboard',
        title: 'No dashboard configured', status: 404, detail: result.detail,
      });
    }

    if (result.cookie && result.cookieDomain) {
      const idx = result.cookie.indexOf('=');
      const name = result.cookie.slice(0, idx);
      const value = result.cookie.slice(idx + 1);
      // Browsers scope cookies by host and ignore the port, so a cookie set
      // here for `localhost` is presented to the console on its own port. That
      // is what makes the hand-off work locally, and is also why this suits a
      // development host where every tool shares one hostname.
      res.cookie(name, value, {
        domain: result.cookieDomain,
        path: '/',
        httpOnly: true,
        sameSite: 'lax',
        secure: result.url.startsWith('https://'),
      });
    }

    return res.json({
      url: result.url,
      autoLogin: result.autoLogin,
      detail: result.detail,
    });
  }

  @Get()
  @Requires('integration:read')
  @ApiOperation({ summary: 'Declared connectors and their integration metadata' })
  list() {
    return { items: this.connectors.list() };
  }

  @Get('health')
  @Requires('integration:read')
  @ApiOperation({ summary: 'Live health of Wazuh, GVM and AWX' })
  health() {
    return this.connectors.health();
  }

  @Get('velociraptor/clients')
  @Requires('integration:read')
  @ApiOperation({ summary: 'List Velociraptor clients' })
  async velociraptorClients() {
    const velociraptor = this.connectors.get('velociraptor');

    if (!(velociraptor instanceof VelociraptorConnector)) {
      throw new Error('Velociraptor connector is not available');
    }

    return velociraptor.listClients();
  }

  @Get('coverage')
  @Requires('report:read')
  @ApiOperation({ summary: 'Incumbent-to-open-source capability coverage map' })
  coverage() {
    return {
      summary: coverageSummary(),
      mappings: CAPABILITY_MAP,
      securityIqContribution: SECURITYIQ_CONTRIBUTION,
      note:
        'Six of nine domains map cleanly onto production-proven open-source tools. Two require a staffing commitment or an accepted trade-off. One — browser isolation — has no credible open-source substitute today.',
    };
  }

  @Get('policies')
  @Requires('integration:read')
  @ApiOperation({ summary: 'Unified cross-platform ZTNA access policy and posture view' })
  policies() {
    return this.connectors.getUnifiedPolicies();
  }


  @Post(':key/sync')
  @Requires('integration:write')
  @ApiOperation({
    summary: 'Collect from a connector AND land the result as evidence',
  })
  sync(
    @Param('key') key: string,
    @Query('sinceHours') sinceHours?: string,
  ) {
    return this.connectors.sync(
      key,
      sinceHours ? parseInt(sinceHours, 10) : 24,
    );
  }

  @Post(':key/collect')
  @Requires('integration:write')
  @ApiOperation({ summary: 'Pull observations from one connector' })
  async collect(
    @Param('key') key: string,
    @Query('sinceHours') sinceHours?: string,
  ) {
    const hours = sinceHours ? parseInt(sinceHours, 10) : 24;
    const since = new Date(Date.now() - hours * 36e5);
    const observations = await this.connectors.collect(key, since);

    return {
      connector: key,
      since: since.toISOString(),
      observations: observations.length,
      items: observations,
    };
  }
}
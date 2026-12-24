import { Body, Controller, Get, Param, Post, Query } from '@nestjs/common';
import { ApiOperation, ApiTags } from '@nestjs/swagger';
import { Requires } from '../../common/auth/capabilities.guard';
import { CurrentUser, Principal } from '../../common/auth/principal';
import { TenantContext } from '../../common/tenancy/tenant-context';
import { IdentityService } from './identity.service';

/** Console: Identity (lane idp, IDENTITY.md 3.2, 6, 7, 8). */
@ApiTags('identity')
@Controller('api/v1/identity')
export class IdentityAdminController {
  constructor(private readonly ctx: TenantContext, private readonly ids: IdentityService) {}

  @Get('config')
  @Requires('user:write')
  @ApiOperation({ summary: 'Sign-in configuration, MFA rule, role map and the SME role matrix (no secrets)' })
  config() {
    return this.ids.adminConfig();
  }

  @Get('sessions')
  @Requires('user:write')
  @ApiOperation({ summary: 'Live console sessions' })
  async sessions(@CurrentUser() p: Principal) {
    return { items: await this.ids.listSessions(this.ctx.manager, p.tenantId) };
  }

  @Post('sessions/:id/end')
  @Requires('user:write')
  @ApiOperation({ summary: 'End a session (audited)' })
  endSession(@CurrentUser() p: Principal, @Param('id') id: string) {
    return this.ids.endSession(this.ctx.manager, p, id);
  }

  @Get('api-tokens')
  @Requires('api_token:manage')
  @ApiOperation({ summary: 'API tokens (never their value)' })
  async tokens(@CurrentUser() p: Principal) {
    return { items: await this.ids.listApiTokens(this.ctx.manager, p.tenantId) };
  }

  @Post('api-tokens')
  @Requires('api_token:manage')
  @ApiOperation({ summary: 'Create a scoped, expiring API token; the value is shown once' })
  createToken(@CurrentUser() p: Principal, @Body() body: Record<string, unknown>) {
    return this.ids.createApiToken(this.ctx.manager, p, body);
  }

  @Post('api-tokens/:id/revoke')
  @Requires('api_token:manage')
  revokeToken(@CurrentUser() p: Principal, @Param('id') id: string) {
    return this.ids.revokeApiToken(this.ctx.manager, p, id);
  }

  @Get('access-tickets')
  @Requires('endpoint:read')
  @ApiOperation({ summary: 'Private-access tickets (IdP sign-ins on devices)' })
  async tickets(@CurrentUser() p: Principal) {
    return { items: await this.ids.listTickets(this.ctx.manager, p.tenantId) };
  }

  @Post('access-tickets/:id/revoke')
  @Requires('agent_policy:publish')
  @ApiOperation({ summary: 'Revoke a ticket: the gateways withdraw access within one poll' })
  revokeTicket(@CurrentUser() p: Principal, @Param('id') id: string) {
    return this.ids.revokeTicket(this.ctx.manager, p, id);
  }

  @Get('sign-ins')
  @Requires('audit:read')
  @ApiOperation({ summary: 'Sign-in, token and ticket entries of the hash-chained audit log' })
  async signIns(@CurrentUser() p: Principal, @Query('limit') limit?: string) {
    return { items: await this.ids.signIns(this.ctx.manager, p.tenantId, Number(limit ?? 100)) };
  }
}

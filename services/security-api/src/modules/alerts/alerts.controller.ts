import { Body, Controller, Get, Param, Post, Query } from '@nestjs/common';
import { ApiOperation, ApiTags } from '@nestjs/swagger';
import { Requires } from '../../common/auth/capabilities.guard';
import { CurrentUser, Principal } from '../../common/auth/principal';
import { AlertsService } from './alerts.service';
import { AlertStatus } from '../../entities';

/**
 * Alert triage (§33).
 *
 * `:id` matches a UUID only, so the static routes of the soc module
 * (groups, hosts, triage, …) are never taken for an alert id.
 *
 * Reads sit behind `behavior:read` and mutations behind `case:write`, reusing
 * the capabilities that already exist rather than inventing an alert-specific
 * pair — the RBAC matrix is tested and working, and Part 1.2 was explicit about
 * not adding permissions the architecture does not require.
 */
@ApiTags('alerts')
@Controller('api/v1/alerts')
export class AlertsController {
  constructor(private readonly alerts: AlertsService) {}

  @Get()
  @Requires('behavior:read')
  @ApiOperation({ summary: 'Alerts across every source, newest first, paginated' })
  list(@Query() query: any) {
    return this.alerts.list(query);
  }

  @Get('summary')
  @Requires('behavior:read')
  @ApiOperation({ summary: 'Alert counts by severity and status, for the dashboard' })
  summary() {
    return this.alerts.summary();
  }

  @Get(':id([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})')
  @Requires('behavior:read')
  @ApiOperation({ summary: 'One alert' })
  get(@Param('id') id: string) {
    return this.alerts.get(id);
  }

  @Get(':id([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})/events')
  @Requires('behavior:read')
  @ApiOperation({ summary: 'Security events referenced by this alert' })
  events(@Param('id') id: string) {
    return this.alerts.relatedEvents(id);
  }

  // POST reconcile moved to the soc module (AlertWorkflowController): it now
  // also raises alerts for agent detection events, IOC matches and the
  // vulnerability policy, and honours the alert generation switch.

  @Post(':id([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})/status')
  @Requires('case:write')
  @ApiOperation({ summary: 'Move an alert through its lifecycle' })
  transition(
    @CurrentUser() principal: Principal,
    @Param('id') id: string,
    @Body() body: { status: AlertStatus; note?: string },
  ) {
    return this.alerts.transition(principal, id, body.status, body.note);
  }
}

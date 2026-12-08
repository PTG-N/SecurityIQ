import { Body, Controller, Get, Param, Post, Query } from '@nestjs/common';
import { ApiOperation, ApiTags } from '@nestjs/swagger';
import { Requires } from '../../common/auth/capabilities.guard';
import { CurrentUser, Principal } from '../../common/auth/principal';
import { ResponseService } from './response.service';
import { ACTION_CATALOGUE } from './action-catalogue';
import { ConnectorsService } from '../connectors/connectors.service';
import { AwxConnector } from '../connectors/adapters/awx.connector';
import { DispatcherService } from './dispatcher.service';

@ApiTags('response')
@Controller('api/v1/response')
export class ResponseController {
  constructor(
    private readonly response: ResponseService,
    private readonly connectors: ConnectorsService,
    private readonly dispatcher: DispatcherService,
  ) {}

  @Get('catalogue')
  @Requires('case:read')
  @ApiOperation({ summary: 'The closed set of typed response actions' })
  catalogue() {
    return {
      items: Object.values(ACTION_CATALOGUE),
      note: 'Closed set. There is no arbitrary command-execution action, and adding one requires a typed catalogue entry with declared reversibility and blast radius.',
    };
  }

  @Get('job-templates')
  @Requires('integration:read')
  @ApiOperation({ summary: 'AWX job templates, for building the execution allow-list' })
  async jobTemplates() {
    const awx = this.connectors.get('awx') as AwxConnector | undefined;
    const templates = awx ? await awx.listJobTemplates() : [];
    const allowed = (process.env.AWX_ALLOWED_JOB_TEMPLATES ?? '')
      .split(',').map((v) => v.trim()).filter(Boolean).map(Number);
    return {
      items: templates.map((t) => ({ ...t, allowed: allowed.includes(t.id) })),
      allowList: allowed,
      note: 'Only allow-listed templates can ever be launched, and every job is scoped with `limit` to a single host. An empty allow-list means nothing runs.',
    };
  }

  @Post('reconcile')
  @Requires('response:execute')
  @ApiOperation({ summary: 'Resolve in-flight actions against their real job outcome' })
  async reconcile() {
    await this.dispatcher.reconcileExecutingActions();
    return { reconciled: true };
  }

  @Get('actions')
  @Requires('case:read')
  list(@CurrentUser() principal: Principal, @Query('caseKey') caseKey?: string) {
    return this.response.list(principal, caseKey);
  }

  @Post('actions')
  @Requires('response:recommend')
  @ApiOperation({ summary: 'Propose a response action' })
  propose(@CurrentUser() principal: Principal, @Body() dto: any) {
    return this.response.propose(principal, dto);
  }

  @Get('actions/:actionKey/preflight')
  @Requires('case:read')
  @ApiOperation({ summary: 'Evaluate the eight decision gates without executing' })
  preflight(@CurrentUser() principal: Principal, @Param('actionKey') actionKey: string) {
    return this.response.preflight(principal, actionKey);
  }

  @Post('actions/:actionKey/approve')
  @Requires('response:approve')
  @ApiOperation({ summary: 'Approve an action (never your own)' })
  approve(@CurrentUser() principal: Principal, @Param('actionKey') actionKey: string) {
    return this.response.approve(principal, actionKey);
  }

  @Post('actions/:actionKey/execute')
  @Requires('response:execute')
  @ApiOperation({ summary: 'Execute, if and only if all eight gates pass' })
  execute(@CurrentUser() principal: Principal, @Param('actionKey') actionKey: string) {
    return this.response.execute(principal, actionKey);
  }
}

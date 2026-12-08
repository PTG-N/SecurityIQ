import { Body, Controller, Get, Post, Query } from '@nestjs/common';
import { ApiOperation, ApiTags } from '@nestjs/swagger';
import { Public, Requires } from '../../common/auth/capabilities.guard';
import { CurrentUser, Principal } from '../../common/auth/principal';
import { AdminService } from './admin.service';

@ApiTags('admin')
@Controller('api/v1')
export class AdminController {
  constructor(private readonly admin: AdminService) {}

  @Public()
  @Post('auth/dev-login')
  @ApiOperation({ summary: 'Development sign-in (disabled outside development)' })
  devLogin(@Body() body: { email: string; tenant?: string }) {
    return this.admin.devLogin(body.email, body.tenant ?? 'default');
  }

  @Get('auth/me')
  @ApiOperation({ summary: 'The caller, their roles and their effective capabilities' })
  me(@CurrentUser() principal: Principal) {
    return this.admin.me(principal);
  }

  @Public()
  @Get('admin/rbac-matrix')
  @ApiOperation({ summary: 'The full role-to-capability mapping' })
  rbac() {
    return this.admin.rbacMatrix();
  }

  @Get('admin/users')
  @Requires('user:write')
  users(@CurrentUser() principal: Principal) {
    return this.admin.listUsers(principal);
  }

  @Get('admin/audit')
  @Requires('audit:read')
  @ApiOperation({ summary: 'Hash-chained audit trail, newest first' })
  audit(@CurrentUser() principal: Principal, @Query('limit') limit?: string) {
    return this.admin.auditTrail(principal, limit ? parseInt(limit, 10) : 100);
  }

  @Get('admin/audit/verify')
  @Requires('audit:read')
  @ApiOperation({ summary: 'Verify the audit hash chain end to end' })
  verify(@CurrentUser() principal: Principal) {
    return this.admin.verifyAuditChain(principal);
  }
}

import { Module } from '@nestjs/common';
import { AgentControlModule } from '../agent-control/agent-control.module';
import { AccessUserController } from './access-user.controller';
import { AuthController } from './auth.controller';
import { IdentityAdminController } from './identity-admin.controller';
import { IdentityPrincipalMiddleware } from './identity-principal.middleware';
import { IdentityService } from './identity.service';

/** Lane idp: identity-provider sign-in, sessions, API tokens, access tickets (docs/agent/IDENTITY.md). */
@Module({
  imports: [AgentControlModule],
  controllers: [AuthController, IdentityAdminController, AccessUserController],
  providers: [IdentityService, IdentityPrincipalMiddleware],
  exports: [IdentityService, IdentityPrincipalMiddleware],
})
export class IdpModule {}

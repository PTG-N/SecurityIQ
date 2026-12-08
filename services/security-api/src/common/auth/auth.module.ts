import { Global, Module } from '@nestjs/common';
import { ConfigModule } from '@nestjs/config';
import { APP_GUARD } from '@nestjs/core';
import { CapabilitiesGuard } from './capabilities.guard';
import { PrincipalMiddleware } from './principal.middleware';

@Global()
@Module({
  imports: [ConfigModule],
  providers: [
    PrincipalMiddleware,
    // Global guard: every route is protected unless explicitly marked @Public.
    // Opt-out beats opt-in — a forgotten decorator should fail closed.
    { provide: APP_GUARD, useClass: CapabilitiesGuard },
  ],
  exports: [PrincipalMiddleware],
})
export class AuthModule {}

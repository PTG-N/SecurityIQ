import {
  CanActivate, ExecutionContext, ForbiddenException, Injectable,
  SetMetadata, UnauthorizedException,
} from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import { Capability, can } from './capabilities';
import { Principal } from './principal';

export const CAPABILITY_KEY = 'securityiq:capability';

/** Guard a handler with a capability. Never guard with a role name. */
export const Requires = (capability: Capability) => SetMetadata(CAPABILITY_KEY, capability);

/** Opt a route out of authentication entirely (health, enrolment). */
export const PUBLIC_KEY = 'securityiq:public';
export const Public = () => SetMetadata(PUBLIC_KEY, true);

@Injectable()
export class CapabilitiesGuard implements CanActivate {
  constructor(private readonly reflector: Reflector) {}

  canActivate(ctx: ExecutionContext): boolean {
    const isPublic = this.reflector.getAllAndOverride<boolean>(PUBLIC_KEY, [
      ctx.getHandler(), ctx.getClass(),
    ]);
    if (isPublic) return true;

    const required = this.reflector.getAllAndOverride<Capability>(CAPABILITY_KEY, [
      ctx.getHandler(), ctx.getClass(),
    ]);

    const request = ctx.switchToHttp().getRequest();
    const principal: Principal | undefined = request.principal;

    if (!principal) {
      throw new UnauthorizedException({
        type: 'https://securityiq/errors/unauthenticated',
        title: 'Authentication required', status: 401,
      });
    }

    // A route with no declared capability is readable by any authenticated
    // caller. Deliberate: forgetting @Requires must not silently open a write.
    // API tokens are the exception (lane idp, IDENTITY.md 6): a token reaches
    // only routes guarded by a capability in its scope, never the open ones.
    if (!required) {
      if (principal.authMethod === 'api_token') {
        throw new ForbiddenException({
          type: 'https://securityiq/errors/missing-capability',
          title: 'Not reachable with an API token',
          status: 403,
          detail: 'API tokens reach only routes guarded by a capability in their scope.',
        });
      }
      return true;
    }

    if (!can(principal.capabilities, required)) {
      throw new ForbiddenException({
        type: 'https://securityiq/errors/missing-capability',
        title: 'Missing capability',
        status: 403,
        detail: `This action requires the '${required}' capability.`,
        required,
      });
    }
    return true;
  }
}

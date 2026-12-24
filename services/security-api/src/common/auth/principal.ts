import { createParamDecorator, ExecutionContext } from '@nestjs/common';

/**
 * The authenticated caller. Tenant comes from the TOKEN, never from the request
 * body or a query parameter — accepting a client-supplied tenant id is how
 * multi-tenant systems leak.
 */
export interface Principal {
  userId: string;
  tenantId: string;
  email?: string;
  displayName?: string;
  roles: string[];
  capabilities: Set<string>;
  /** Set when the caller is a device agent rather than a human. */
  deviceId?: string;
  /**
   * How the caller authenticated (lane idp): an identity-provider session
   * cookie, a scoped API token, or a development token (pilot mode only).
   */
  authMethod?: 'session' | 'api_token' | 'dev_token';
  sessionId?: string;
  apiTokenId?: string;
}

export const CurrentUser = createParamDecorator(
  (_data: unknown, ctx: ExecutionContext): Principal => ctx.switchToHttp().getRequest().principal,
);

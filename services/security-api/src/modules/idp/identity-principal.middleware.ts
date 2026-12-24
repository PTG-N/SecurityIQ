import { ForbiddenException, Injectable, NestMiddleware, UnauthorizedException } from '@nestjs/common';
import { timingSafeEqual } from 'node:crypto';
import { NextFunction, Request, Response } from 'express';
import { API_TOKEN_PREFIX } from '../../common/auth/principal.middleware';
import { Principal } from '../../common/auth/principal';
import { cookieNames } from './identity.config';
import { IdentityService, csrfFor } from './identity.service';

const UNSAFE = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);

/** Constant-time string compare. */
export function sameString(a: string, b: string): boolean {
  const x = Buffer.from(a);
  const y = Buffer.from(b);
  return x.length === y.length && timingSafeEqual(x, y);
}

/**
 * Resolves identity-provider sessions (cookie) and API tokens (bearer
 * `siqat1.`) into a Principal (lane idp, IDENTITY.md 3.2, 3.3, 6). Runs
 * after PrincipalMiddleware (development tokens, pilot mode).
 *
 * Cookie-authenticated unsafe requests need X-CSRF-Token and, when the
 * browser sends Origin, an allowed origin.
 */
@Injectable()
export class IdentityPrincipalMiddleware implements NestMiddleware {
  constructor(private readonly ids: IdentityService) {}

  async use(req: Request & { principal?: Principal; sessionToken?: string }, _res: Response, next: NextFunction) {
    if (req.principal) return next();
    const auth = req.headers.authorization;
    if (auth?.startsWith(`Bearer ${API_TOKEN_PREFIX}`)) {
      const p = await this.ids.resolveApiToken(auth.slice('Bearer '.length));
      if (!p) throw new UnauthorizedException('API token is invalid, expired or revoked.');
      req.principal = p;
      return next();
    }
    const token = (req as any).cookies?.[cookieNames(this.ids.cfg).session];
    if (typeof token === 'string' && token) {
      const p = await this.ids.resolveSession(token);
      if (p) {
        if (UNSAFE.has(req.method.toUpperCase())) {
          const origin = req.headers.origin;
          const allowed = [...this.ids.cfg.webOrigins, ...(this.ids.cfg.publicUrl ? [new URL(this.ids.cfg.publicUrl).origin] : [])];
          if (typeof origin === 'string' && origin !== 'null' && !allowed.includes(origin)) {
            throw new ForbiddenException({ type: 'https://securityiq/errors/csrf', title: 'Origin not allowed', status: 403 });
          }
          const sent = req.headers['x-csrf-token'];
          if (typeof sent !== 'string' || !sameString(sent, csrfFor(token))) {
            throw new ForbiddenException({ type: 'https://securityiq/errors/csrf', title: 'CSRF token missing or wrong', status: 403,
              detail: 'Send the X-CSRF-Token header from GET /auth/session with every change.' });
          }
        }
        req.principal = p;
        req.sessionToken = token;
      }
    }
    return next();
  }
}

import { Injectable, NestMiddleware, UnauthorizedException } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { NextFunction, Request, Response } from 'express';
import * as crypto from 'crypto';
import { capabilitiesFor } from './capabilities';
import { Principal } from './principal';

/** Prefix of API tokens (modules/idp, IDENTITY.md 6). */
export const API_TOKEN_PREFIX = 'siqat1.';

/**
 * AUTH_MODE resolution (lane idp, IDENTITY.md 2): `dev` only when set
 * explicitly; unset, `oidc`, `entra` or anything else means `oidc`.
 */
export function authModeFrom(v: string | undefined | null): 'dev' | 'oidc' {
  return (v ?? '').trim().toLowerCase() === 'dev' ? 'dev' : 'oidc';
}

/**
 * Resolves a development token into a Principal (pilot mode only).
 *
 * AUTH_MODE=dev (explicit; lane idp: the default is now oidc) accepts a
 * locally-signed development token so the local pilot runs without an
 * identity provider. It refuses to activate when NODE_ENV is production.
 * In AUTH_MODE=oidc a bearer that is not an API token is refused here.
 *
 * Identity-provider sessions (cookie) and API tokens (`siqat1.` bearer) are
 * resolved by IdentityPrincipalMiddleware (modules/idp), which runs next.
 */
@Injectable()
export class PrincipalMiddleware implements NestMiddleware {
  constructor(private readonly config: ConfigService) {}

  use(req: Request & { principal?: Principal }, _res: Response, next: NextFunction) {
    const header = req.headers.authorization;
    if (!header?.startsWith('Bearer ')) return next();

    const token = header.slice('Bearer '.length);
    if (token.startsWith(API_TOKEN_PREFIX)) return next(); // modules/idp

    if (authModeFrom(this.config.get<string>('AUTH_MODE')) !== 'dev') {
      throw new UnauthorizedException('Development tokens are refused: AUTH_MODE is oidc.');
    }
    if (this.config.get('NODE_ENV') === 'production') {
      throw new UnauthorizedException('AUTH_MODE=dev is refused in production');
    }
    req.principal = { ...this.verifyDevToken(token), authMethod: 'dev_token' };
    return next();
  }

  /**
   * Development token: base64url(payload).hmac. Deliberately NOT a real JWT —
   * it should be impossible to mistake one for the other, or to accidentally
   * accept a dev token where a real one is expected.
   */
  private verifyDevToken(token: string): Principal {
    const [payloadPart, signature] = token.split('.');
    if (!payloadPart || !signature) throw new UnauthorizedException('Malformed development token');

    const secret = this.config.get<string>('JWT_DEV_SECRET', 'dev-only');
    const expected = crypto.createHmac('sha256', secret).update(payloadPart).digest('hex');

    // Constant-time compare, even in the dev path — habits matter.
    const ok =
      signature.length === expected.length &&
      crypto.timingSafeEqual(Buffer.from(signature), Buffer.from(expected));
    if (!ok) throw new UnauthorizedException('Invalid development token signature');

    let claims: any;
    try {
      claims = JSON.parse(Buffer.from(payloadPart, 'base64url').toString('utf8'));
    } catch {
      throw new UnauthorizedException('Unreadable development token payload');
    }
    if (claims.exp && claims.exp * 1000 < Date.now()) {
      throw new UnauthorizedException('Development token has expired');
    }

    return {
      userId: claims.sub,
      tenantId: claims.tid,
      email: claims.email,
      displayName: claims.name,
      roles: claims.roles ?? [],
      capabilities: capabilitiesFor(claims.roles ?? []),
      deviceId: claims.device_id,
    };
  }

  /** Mint a development token. Used by the seed script and the login endpoint. */
  static mintDevToken(
    secret: string,
    claims: { sub: string; tid: string; email?: string; name?: string; roles: string[]; ttlSeconds?: number },
  ): string {
    const payload = {
      ...claims,
      exp: Math.floor(Date.now() / 1000) + (claims.ttlSeconds ?? 12 * 3600),
      iss: 'securityiq-dev',
    };
    const encoded = Buffer.from(JSON.stringify(payload)).toString('base64url');
    const signature = crypto.createHmac('sha256', secret).update(encoded).digest('hex');
    return encoded + '.' + signature;
  }
}

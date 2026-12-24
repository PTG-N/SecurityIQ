import { BadRequestException, Controller, Get, HttpCode, Post, Query, Req, Res, UnauthorizedException } from '@nestjs/common';
import { ApiOperation, ApiTags } from '@nestjs/swagger';
import { CookieOptions, Request, Response } from 'express';
import { Public } from '../../common/auth/capabilities.guard';
import { Principal } from '../../common/auth/principal';
import { cookieNames } from './identity.config';
import { IdentityService } from './identity.service';

/**
 * SME B.2 sign-in routes (lane idp, IDENTITY.md 3): /auth/config,
 * /auth/login, /auth/callback, /auth/logout, plus /auth/session and the
 * browser leg of a device's private-access sign-in.
 */
@ApiTags('auth')
@Controller('auth')
export class AuthController {
  constructor(private readonly ids: IdentityService) {}

  private opts(sameSite: 'strict' | 'lax', maxAgeMs?: number): CookieOptions {
    return { httpOnly: true, secure: this.ids.cfg.cookie.secure, sameSite, path: '/', ...(maxAgeMs ? { maxAge: maxAgeMs } : {}) };
  }

  @Public()
  @Get('config')
  @ApiOperation({ summary: 'How to sign in (no secrets)' })
  config() {
    return this.ids.authConfig();
  }

  @Public()
  @Get('login')
  @ApiOperation({ summary: 'Start a sign-in through the identity provider (OIDC code + PKCE)' })
  async login(@Query('return_to') returnTo: string | undefined, @Res() res: Response) {
    const { url, binding } = await this.ids.startLogin(returnTo);
    res.cookie(cookieNames(this.ids.cfg).login, binding, this.opts('lax', 10 * 60 * 1000));
    res.setHeader('Cache-Control', 'no-store');
    res.redirect(302, url);
  }

  @Public()
  @Get('device-login')
  @ApiOperation({ summary: 'Browser leg of a device private-access sign-in (IDENTITY.md 8.3)' })
  async deviceLogin(@Query('request') request: string | undefined, @Res() res: Response) {
    const { url, binding } = await this.ids.deviceLogin(request);
    res.cookie(cookieNames(this.ids.cfg).login, binding, this.opts('lax', 10 * 60 * 1000));
    res.setHeader('Cache-Control', 'no-store');
    res.redirect(302, url);
  }

  @Public()
  @Get('callback')
  @ApiOperation({ summary: 'Complete the sign-in: token exchange, ID token validation, MFA, roles, session' })
  async callback(@Req() req: Request, @Res() res: Response) {
    const names = cookieNames(this.ids.cfg);
    const r = await this.ids.callback(req.query as Record<string, unknown>, (req as any).cookies?.[names.login],
      { ip: req.ip, ua: req.headers['user-agent'] });
    if (r.clearLogin) res.clearCookie(names.login, this.opts('lax'));
    if (r.sessionToken) {
      res.cookie(names.session, r.sessionToken, this.opts(this.ids.cfg.cookie.sameSite, this.ids.cfg.session.absoluteHours * 3600 * 1000));
    }
    res.setHeader('Cache-Control', 'no-store');
    res.redirect(302, r.redirect);
  }

  @Get('session')
  @ApiOperation({ summary: 'The signed-in user, the CSRF token and the session expiry' })
  async session(@Req() req: Request & { principal?: Principal; sessionToken?: string }) {
    if (req.principal?.authMethod !== 'session' || !req.sessionToken) throw new UnauthorizedException('No session.');
    return this.ids.sessionInfo(req.principal, req.sessionToken);
  }

  @Post('logout')
  @HttpCode(200)
  @ApiOperation({ summary: 'End the session (CSRF token required)' })
  async logout(@Req() req: Request & { principal?: Principal }, @Res({ passthrough: true }) res: Response) {
    if (req.principal?.authMethod !== 'session') throw new BadRequestException('Only a sign-in session can be logged out here.');
    const out = await this.ids.logout(req.principal);
    res.clearCookie(cookieNames(this.ids.cfg).session, this.opts(this.ids.cfg.cookie.sameSite));
    return out;
  }
}

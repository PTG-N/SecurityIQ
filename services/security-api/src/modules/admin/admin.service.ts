import { Injectable, UnauthorizedException } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { InjectDataSource, InjectRepository } from '@nestjs/typeorm';
import { DataSource, Repository } from 'typeorm';
import { AppUser, Tenant } from '../../entities';
import { TenantContext } from '../../common/tenancy/tenant-context';
import { PrincipalMiddleware } from '../../common/auth/principal.middleware';
import { ROLE_CAPABILITIES, ROLE_LABELS, allCapabilities, capabilitiesFor } from '../../common/auth/capabilities';
import { AuditService } from '../../common/audit/audit.service';
import { Principal } from '../../common/auth/principal';

@Injectable()
export class AdminService {
  constructor(
    // The tenant registry is not tenant-scoped and is therefore not under RLS,
    // so it is the one place a plain repository is correct.
    @InjectRepository(Tenant) private readonly tenants: Repository<Tenant>,
    @InjectDataSource() private readonly dataSource: DataSource,
    private readonly ctx: TenantContext,
    private readonly config: ConfigService,
    private readonly audit: AuditService,
  ) {}

  /**
   * Development sign-in.
   *
   * There is no password: this endpoint exists so the local pilot runs
   * without an identity provider (pilot mode: AUTH_MODE=dev set explicitly),
   * and it refuses to work otherwise. Production signs in through the
   * identity provider (modules/idp, docs/agent/IDENTITY.md).
   */
  async devLogin(email: string, tenantSlug = 'default') {
    if (this.config.get('app.env') === 'production' || this.config.get('app.auth.mode') !== 'dev') {
      throw new UnauthorizedException('Development sign-in is disabled.');
    }

    // Resolve the tenant BEFORE looking up the user. `app_user` is under row
    // level security, so a tenant-less lookup correctly returns nothing — the
    // fix is to establish which tenant we are asking about, not to exempt the
    // table. In production this is not a special case at all: the tenant comes
    // from the `tid` claim on the Entra token.
    const tenant = await this.tenants.findOne({ where: { slug: tenantSlug } });
    if (!tenant) throw new UnauthorizedException(`Unknown tenant '${tenantSlug}'`);

    const user = await this.dataSource.transaction(async (manager) => {
      await manager.query('SELECT set_config($1, $2, true)', ['app.tenant_id', tenant.id]);
      const u = await manager.findOne(AppUser, { where: { tenantId: tenant.id, email } });
      // Lane idp (IDENTITY.md 7): development sign-ins are audited too.
      if (u && u.active) {
        await this.audit.append(manager, { tenantId: tenant.id, actor: u.id, action: 'auth.dev_login', targetType: 'app_user', targetId: u.id,
          payload: { email: u.email, method: 'dev' } });
      }
      return u;
    });
    if (!user || !user.active) throw new UnauthorizedException(`No active user ${email}`);

    const token = PrincipalMiddleware.mintDevToken(this.config.get<string>('app.auth.devSecret'), {
      sub: user.id, tid: user.tenantId, email: user.email,
      name: user.displayName, roles: user.roles,
    });

    return {
      token,
      user: {
        id: user.id, email: user.email, displayName: user.displayName,
        roles: user.roles,
        roleLabels: user.roles.map((r) => ROLE_LABELS[r] ?? r),
        capabilities: [...capabilitiesFor(user.roles)].sort(),
      },
    };
  }

  me(principal: Principal) {
    return {
      userId: principal.userId,
      tenantId: principal.tenantId,
      email: principal.email,
      displayName: principal.displayName,
      roles: principal.roles,
      roleLabels: principal.roles.map((r) => ROLE_LABELS[r] ?? r),
      capabilities: [...principal.capabilities].sort(),
    };
  }

  /** The full RBAC matrix, so the mapping is inspectable rather than folklore. */
  rbacMatrix() {
    return {
      note: 'The source compendium contains no role-to-permission matrix. This mapping is a recommendation and is the highest-priority item to confirm with the customer.',
      capabilities: allCapabilities(),
      roles: Object.entries(ROLE_CAPABILITIES).map(([role, caps]) => ({
        role, label: ROLE_LABELS[role] ?? role, capabilities: caps,
      })),
    };
  }

  async listUsers(principal: Principal) {
    return {
      items: await this.ctx.manager.find(AppUser, {
        where: { tenantId: principal.tenantId }, order: { email: 'ASC' },
      }),
    };
  }

  async auditTrail(principal: Principal, limit = 100) {
    const rows = await this.ctx.manager.query(
      `SELECT sequence, occurred_at, actor, action, target_type, target_id, payload, hash
         FROM audit_log WHERE tenant_id = $1 ORDER BY sequence DESC LIMIT $2`,
      [principal.tenantId, Math.min(limit, 500)],
    );
    return { items: rows };
  }

  async verifyAuditChain(principal: Principal) {
    return this.audit.verify(principal.tenantId);
  }
}

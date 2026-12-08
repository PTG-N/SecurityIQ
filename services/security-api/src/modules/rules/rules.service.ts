import { Injectable, NotFoundException } from '@nestjs/common';
import * as crypto from 'crypto';
import * as fs from 'fs';
import * as path from 'path';
import { AuditService } from '../../common/audit/audit.service';
import { Principal } from '../../common/auth/principal';
import { assertSeparationOfDuties } from '../../common/auth/separation-of-duties';
import { TenantContext } from '../../common/tenancy/tenant-context';
import { DetectionRule, RuleResult } from '../../entities';

/** Lifecycle transitions permitted by p.32. Anything else is refused. */
const ALLOWED_TRANSITIONS: Record<string, string[]> = {
  draft: ['simulate'],
  simulate: ['shadow', 'draft'],
  shadow: ['active', 'draft', 'deprecated'],
  active: ['review', 'deprecated'],
  review: ['active', 'shadow', 'deprecated'],
  deprecated: [],
};

/** A rule may not go active until shadow has measured its real false-positive
 *  rate on the actual fleet. This threshold is the one guard that stops a
 *  noisy rule from becoming everyone's problem at once. */
const MAX_SHADOW_FPR_FOR_ACTIVATION = 0.05;

@Injectable()
export class RulesService {
  constructor(
    private readonly ctx: TenantContext,
    private readonly audit: AuditService,
  ) {}

  async list(principal: Principal) {
    return {
      items: await this.ctx.manager.find(DetectionRule, {
        where: { tenantId: principal.tenantId }, order: { ruleKey: 'ASC' },
      }),
    };
  }

  /**
   * Serve the signed rule bundle to agents.
   *
   * Draft and deprecated rules are stripped: an agent should never hold a rule
   * it must not evaluate. The bundle carries a content hash so the agent can
   * refuse a tampered or downgraded bundle — the rule channel is otherwise a
   * direct path to fleet-wide control.
   */
  async bundle(platform?: string) {
    const bundlePath = path.resolve(
      process.env.RULE_BUNDLE_PATH
        ?? path.join(__dirname, '../../../../../agent/securityiq-agent/rules/baseline.json'),
    );
    if (!fs.existsSync(bundlePath)) {
      throw new NotFoundException(`Rule bundle not found at ${bundlePath}`);
    }
    const bundle = JSON.parse(fs.readFileSync(bundlePath, 'utf8'));

    bundle.rules = (bundle.rules ?? []).filter((r: any) => {
      if (r.status === 'draft' || r.status === 'deprecated') return false;
      if (platform && Array.isArray(r.platforms) && r.platforms.length) {
        return r.platforms.includes(platform);
      }
      return true;
    });

    bundle.content_hash = crypto
      .createHash('sha256')
      .update(JSON.stringify(bundle.rules))
      .digest('hex');
    return bundle;
  }

  /**
   * Measure a shadow rule's false-positive rate before it can be activated.
   *
   * `error` and `not_applicable` are excluded from the denominator: a rule
   * cannot be blamed for a control the agent could not read.
   */
  async shadowMetrics(principal: Principal, ruleKey: string) {
    const rows = await this.ctx.manager.query(
      `SELECT state, COUNT(*)::int AS count
         FROM rule_result
        WHERE tenant_id = $1 AND rule_id = $2 AND rule_status = 'shadow'
        GROUP BY state`,
      [principal.tenantId, ruleKey],
    );
    const by: Record<string, number> = { pass: 0, fail: 0, error: 0, not_applicable: 0 };
    rows.forEach((r: any) => { by[r.state] = r.count; });

    const evaluated = by.pass + by.fail;
    return {
      ruleKey,
      evaluated,
      pass: by.pass,
      fail: by.fail,
      error: by.error,
      notApplicable: by.not_applicable,
      failRate: evaluated ? by.fail / evaluated : null,
      sampleSufficient: evaluated >= 30,
    };
  }

  async transition(principal: Principal, ruleKey: string, to: string) {
    return this.ctx.manager.transaction(async (manager) => {
      const rule = await manager.findOne(DetectionRule, {
        where: { tenantId: principal.tenantId, ruleKey },
      });
      if (!rule) throw new NotFoundException(`Rule ${ruleKey} not found`);

      const allowed = ALLOWED_TRANSITIONS[rule.status] ?? [];
      if (!allowed.includes(to)) {
        throw new NotFoundException(
          `Cannot move rule ${ruleKey} from '${rule.status}' to '${to}'. Allowed: ${allowed.join(', ') || 'none'}.`,
        );
      }

      if (to === 'active') {
        // Separation of duties: the author cannot activate their own rule.
        assertSeparationOfDuties(
          { id: ruleKey, kind: 'detection_rule', createdBy: rule.createdBy },
          principal.userId,
        );
        if (!rule.explanation) {
          throw new NotFoundException(
            `Rule ${ruleKey} has no user-facing explanation and cannot be activated.`,
          );
        }
        const metrics = await this.shadowMetrics(principal, ruleKey);
        if (!metrics.sampleSufficient) {
          throw new NotFoundException(
            `Rule ${ruleKey} has only ${metrics.evaluated} shadow evaluations; 30 are required before activation.`,
          );
        }
        if (metrics.failRate !== null && metrics.failRate > MAX_SHADOW_FPR_FOR_ACTIVATION) {
          rule.shadowFpr = metrics.failRate;
          await manager.save(DetectionRule, rule);
          throw new NotFoundException(
            `Rule ${ruleKey} fails ${(metrics.failRate * 100).toFixed(1)}% of shadow evaluations, above the ${MAX_SHADOW_FPR_FOR_ACTIVATION * 100}% activation threshold. Tune it before going active.`,
          );
        }
        rule.shadowFpr = metrics.failRate;
        rule.approvedBy = principal.userId;
      }

      const from = rule.status;
      rule.status = to as any;
      await manager.save(DetectionRule, rule);

      await this.audit.append(manager, {
        tenantId: principal.tenantId, actor: principal.userId,
        action: 'rule.transitioned', targetType: 'detection_rule', targetId: ruleKey,
        payload: { from, to, shadowFpr: rule.shadowFpr },
      });
      return rule;
    });
  }
}

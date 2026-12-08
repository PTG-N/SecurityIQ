import { Injectable } from '@nestjs/common';
import { PolicyEvaluation, PolicyRequest, RuleOutcome, mostRestrictive } from './decision';
import { POLICY_RULES, recommendedActions } from './rules';

/**
 * The deterministic policy engine.
 *
 * One evaluator serving Data Security and AI Security. Pure function: no model,
 * no I/O, no hidden state. An LLM may later explain a decision; it never makes
 * one.
 */
@Injectable()
export class PolicyEngine {
  evaluate(request: PolicyRequest): PolicyEvaluation {
    const applicable = POLICY_RULES.filter((r) => r.appliesTo.includes(request.kind));
    const matched: RuleOutcome[] = [];

    for (const rule of applicable) {
      try {
        const hit = rule.evaluate(request);
        if (hit) matched.push(hit);
      } catch {
        // A rule that throws must not decide the request by accident. Treat it
        // as non-matching and let the remaining rules stand — but never let the
        // failure silently become an ALLOW for a request others would block.
        matched.push({
          ruleId: rule.ruleId,
          decision: 'WARN',
          reason: `Rule ${rule.ruleId} failed to evaluate and was treated as inconclusive.`,
          factors: { evaluationError: true },
        });
      }
    }

    const decision = mostRestrictive(matched.map((m) => m.decision));

    return {
      decision,
      matched,
      evaluatedCount: applicable.length,
      explanation: this.explain(decision, matched, request),
      recommendedActions: recommendedActions(decision, request),
      request,
    };
  }

  /**
   * Human-readable explanation.
   *
   * Names the rule that DECIDED, not merely the first that matched — when an
   * operator asks "why was this blocked?", the answer must be the rule that
   * actually produced the block.
   */
  private explain(decision: string, matched: RuleOutcome[], req: PolicyRequest): string {
    if (matched.length === 0) {
      return `No policy rule matched this ${req.kind.replace(/_/g, ' ')}. Allowed by default.`;
    }
    const deciding = matched.filter((m) => m.decision === decision);
    const others = matched.length - deciding.length;
    const head = deciding.map((d) => `${d.ruleId}: ${d.reason}`).join(' ');
    return others > 0
      ? `${head} (${others} further rule(s) also matched at a lower severity.)`
      : head;
  }

  /**
   * Data-security risk contribution (0-100), feeding D5.
   *
   * Driven by the DECISION rather than by a count of violations: one BLOCK is a
   * material event, and twenty MONITORs are a normal working day.
   */
  dataRiskScore(evaluations: PolicyEvaluation[]): { score: number; drivers: string[] } {
    if (evaluations.length === 0) return { score: 0, drivers: [] };

    const weight: Record<string, number> = {
      BLOCK: 90, RESTRICT: 65, WARN: 40, MONITOR: 15, ALLOW: 0,
    };
    const peak = Math.max(...evaluations.map((e) => weight[e.decision] ?? 0));
    if (peak === 0) return { score: 0, drivers: [] };

    const reinforcing = evaluations.filter((e) => weight[e.decision] >= 65).length;
    const score = Math.min(100, peak + Math.min(10, Math.max(0, reinforcing - 1) * 3));

    const drivers = evaluations
      .filter((e) => weight[e.decision] >= 40)
      .slice(0, 5)
      .map((e) => `${e.decision}: ${e.matched[0]?.ruleId ?? 'policy'} — ${e.matched[0]?.reason ?? e.explanation}`);

    return { score, drivers };
  }
}

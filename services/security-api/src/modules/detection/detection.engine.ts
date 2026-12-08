import { Injectable, Logger } from '@nestjs/common';
import * as crypto from 'crypto';
import { DETECTION_RULES, DetectionContext, DetectionHit } from './techniques';

/**
 * The EDR detection engine.
 *
 * Pure, deterministic evaluation: same facts in, same detections out, every
 * time. That property is what makes a detection defensible in an incident
 * review, and it is why no model sits on this path.
 */
@Injectable()
export class DetectionEngine {
  private readonly logger = new Logger('detection');

  evaluate(ctx: DetectionContext): DetectionHit[] {
    const hits: DetectionHit[] = [];

    for (const rule of DETECTION_RULES) {
      if (rule.platforms?.length && !rule.platforms.includes(ctx.platform)) continue;
      try {
        hits.push(...rule.evaluate(ctx));
      } catch (err) {
        // A rule that throws must degrade itself, never the whole sweep.
        // Silently dropping every other detection because one rule has a bug
        // is a far worse outcome than one missing rule.
        this.logger.error(`rule ${rule.ruleId} threw: ${err}`);
      }
    }

    return this.deduplicate(hits);
  }

  /**
   * Collapse repeats of the same finding within one sweep.
   *
   * Sampling means the same long-lived process is re-observed every sweep. One
   * alert per distinct (rule, process, indicator) is a finding; eleven copies
   * of it is noise that trains analysts to ignore the console.
   */
  private deduplicate(hits: DetectionHit[]): DetectionHit[] {
    const seen = new Map<string, DetectionHit>();
    for (const hit of hits) {
      const key = this.fingerprint(hit);
      const existing = seen.get(key);
      if (!existing || hit.confidence > existing.confidence) {
        seen.set(key, hit);
      }
    }
    return [...seen.values()].sort((a, b) => b.confidence - a.confidence);
  }

  private fingerprint(hit: DetectionHit): string {
    const anchor = hit.evidence?.[0] ?? {};
    return [
      hit.ruleId,
      (anchor as any).pid ?? '',
      (anchor as any).name ?? (anchor as any).process ?? '',
      (anchor as any).indicator ?? (anchor as any).marker ?? (anchor as any).target ?? (anchor as any).remote ?? '',
    ].join('|');
  }

  /**
   * Stable detection key so re-observing the same behaviour updates one record
   * rather than creating a new alert on every sweep.
   */
  detectionKey(deviceId: string, hit: DetectionHit): string {
    const digest = crypto
      .createHash('sha256')
      .update(`${deviceId}|${this.fingerprint(hit)}`)
      .digest('hex');
    return `DET-${digest.slice(0, 16).toUpperCase()}`;
  }

  /**
   * Behavioural risk contribution from detections (feeds D2 → D5).
   *
   * Deliberately NOT a sum: twenty medium detections are not worse than one
   * critical, and letting them add up is how a noisy ruleset manufactures a
   * crisis. The highest-severity actionable detection sets the floor, and
   * corroborating detections lift it modestly.
   */
  behavioralScore(hits: DetectionHit[]): { score: number; drivers: string[] } {
    const actionable = hits.filter((h) => h.actionable);
    if (actionable.length === 0) return { score: 0, drivers: [] };

    const weight: Record<string, number> = { critical: 85, high: 70, medium: 45, low: 25 };
    const peak = Math.max(...actionable.map((h) => weight[h.severity] ?? 25));

    const corroboration = Math.min(15, (actionable.length - 1) * 3);
    const confidenceFactor = Math.max(...actionable.map((h) => h.confidence));

    const score = Math.min(100, Math.round((peak + corroboration) * confidenceFactor));
    const drivers = actionable
      .slice(0, 5)
      .map((h) => `${h.ruleId} ${h.name} (${h.severity}, confidence ${h.confidence})`);

    return { score, drivers };
  }
}

import { HttpException, HttpStatus, Inject, Injectable } from '@nestjs/common';
import { AGENT_CONTROL_CONFIG, AgentControlConfig } from './agent-control.config';
import { TokenBucketLimiter } from './wire/rate-limit';

export type AgentRateClass = 'session' | 'events' | 'enrol' | 'other' | 'artefact' | 'preauth';

/**
 * Limits for agent endpoints. Keys are chosen by the caller so that an
 * unauthenticated request can never spend another device's budget: a
 * verified client certificate, a device id only after its request signature
 * verified, or a client address (enrolment, and pre-auth without a certificate).
 */
@Injectable()
export class AgentRateLimitService {
  private readonly limiters: Record<AgentRateClass, TokenBucketLimiter>;

  constructor(@Inject(AGENT_CONTROL_CONFIG) config: AgentControlConfig) {
    this.limiters = {
      session: new TokenBucketLimiter(config.rate.session),
      events: new TokenBucketLimiter(config.rate.events),
      enrol: new TokenBucketLimiter(config.rate.enrol),
      other: new TokenBucketLimiter(config.rate.other),
      artefact: new TokenBucketLimiter(config.rate.artefact),
      preauth: new TokenBucketLimiter(config.rate.preauth ?? { ratePerSecond: 20, burst: 200 }),
    };
  }

  /**
   * Throws 429 when `key` has exhausted its budget for `cls`. With `res`,
   * the answer carries `Retry-After` (whole seconds until the next token);
   * the agent waits at least that long (WIRE.md "Artefact upload").
   */
  consume(cls: AgentRateClass, key: string, res?: { setHeader?: (name: string, value: string) => unknown }): void {
    if (!this.limiters[cls].take(key)) {
      res?.setHeader?.('Retry-After', String(this.limiters[cls].retryAfterSeconds(key)));
      throw new HttpException({
        type: 'https://securityiq/errors/agent-rate-limited',
        title: 'Too many requests', status: HttpStatus.TOO_MANY_REQUESTS,
      }, HttpStatus.TOO_MANY_REQUESTS);
    }
  }
}

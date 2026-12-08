import { HttpException, HttpStatus, Inject, Injectable } from '@nestjs/common';
import { AGENT_CONTROL_CONFIG, AgentControlConfig } from './agent-control.config';
import { TokenBucketLimiter } from './wire/rate-limit';

export type AgentRateClass = 'session' | 'events' | 'enrol' | 'other';

/** Per-device (per-address for enrolment) limits for agent endpoints. */
@Injectable()
export class AgentRateLimitService {
  private readonly limiters: Record<AgentRateClass, TokenBucketLimiter>;

  constructor(@Inject(AGENT_CONTROL_CONFIG) config: AgentControlConfig) {
    this.limiters = {
      session: new TokenBucketLimiter(config.rate.session),
      events: new TokenBucketLimiter(config.rate.events),
      enrol: new TokenBucketLimiter(config.rate.enrol),
      other: new TokenBucketLimiter(config.rate.other),
    };
  }

  /** Throws 429 when `key` has exhausted its budget for `cls`. */
  consume(cls: AgentRateClass, key: string): void {
    if (!this.limiters[cls].take(key)) {
      throw new HttpException({
        type: 'https://securityiq/errors/agent-rate-limited',
        title: 'Too many requests', status: HttpStatus.TOO_MANY_REQUESTS,
      }, HttpStatus.TOO_MANY_REQUESTS);
    }
  }
}

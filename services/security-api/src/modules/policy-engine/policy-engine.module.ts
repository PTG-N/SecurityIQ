import { Global, Module } from '@nestjs/common';
import { PolicyEngine } from './policy.engine';

/** Global: both Data Security and AI Security depend on the same evaluator. */
@Global()
@Module({
  providers: [PolicyEngine],
  exports: [PolicyEngine],
})
export class PolicyEngineModule {}

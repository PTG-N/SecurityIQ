import { Injectable } from '@nestjs/common';
import { scoreIdentityConfidence, IdentityConfidenceInput, automationEligibility } from './identity-confidence';
import { scoreBehavioralRisk, BehavioralRiskInput } from './behavioral-risk';
import { scoreAgentRisk, AgentRiskInput } from './agent-risk';
import { scoreRelationshipRisk, RelationshipRiskInput } from './relationship-risk';
import { scoreCompositeRisk, CompositeRiskInput } from './composite-risk';

@Injectable()
export class ScoringService {
  identityConfidence = (input: IdentityConfidenceInput) => scoreIdentityConfidence(input);
  behavioralRisk = (input: BehavioralRiskInput) => scoreBehavioralRisk(input);
  agentRisk = (input: AgentRiskInput) => scoreAgentRisk(input);
  relationshipRisk = (input: RelationshipRiskInput) => scoreRelationshipRisk(input);
  compositeRisk = (input: CompositeRiskInput) => scoreCompositeRisk(input);
  automationEligibility = (confidence: number) => automationEligibility(confidence);
}

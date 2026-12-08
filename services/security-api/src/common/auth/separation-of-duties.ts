/**
 * Separation of duties.
 *
 * The compendium's policy and rule metadata models (p.31, p.32) both name an
 * AUTHOR and an APPROVER as distinct roles, and the exception model (p.33) names
 * a REQUESTER and an APPROVER. That distinction is worthless if one person can
 * hold both capabilities and self-approve, so it is enforced here rather than
 * left to process.
 */
import { ForbiddenException } from '@nestjs/common';

export interface ApprovableArtifact {
  id: string;
  kind: 'policy' | 'detection_rule' | 'guardrail' | 'exception' | 'response_action';
  createdBy: string;
  submittedBy?: string;
}

export class SelfApprovalError extends ForbiddenException {
  constructor(kind: string, id: string) {
    super({
      type: 'https://securityiq/errors/separation-of-duties',
      title: 'Self-approval is not permitted',
      status: 403,
      detail: `You authored ${kind} ${id}. Approval must come from a different identity.`,
    });
  }
}

/** Throws when the approver is also the author or submitter. */
export function assertSeparationOfDuties(artifact: ApprovableArtifact, approverUserId: string): void {
  if (artifact.createdBy === approverUserId || artifact.submittedBy === approverUserId) {
    throw new SelfApprovalError(artifact.kind, artifact.id);
  }
}

/**
 * Break-glass requires two distinct approvers (p.36: emergency automation
 * "requires after-action review"). One person must never be able to trigger a
 * fleet-wide emergency action alone.
 */
export function assertTwoPersonRule(approvers: string[], requesterUserId: string): void {
  const distinct = new Set(approvers.filter((a) => a && a !== requesterUserId));
  if (distinct.size < 2) {
    throw new ForbiddenException({
      type: 'https://securityiq/errors/two-person-rule',
      title: 'Break-glass requires two distinct approvers',
      status: 403,
      detail: `Received ${distinct.size} qualifying approver(s); two are required, neither of which may be the requester.`,
    });
  }
}

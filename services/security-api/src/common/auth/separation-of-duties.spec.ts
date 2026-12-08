import { ForbiddenException } from '@nestjs/common';
import { assertSeparationOfDuties, assertTwoPersonRule } from './separation-of-duties';

/** NestJS puts a structured problem body in getResponse(), not in `message`. */
function problemFrom(fn: () => void): any {
  try {
    fn();
  } catch (err) {
    if (err instanceof ForbiddenException) return err.getResponse();
    throw err;
  }
  throw new Error('expected the call to throw, but it did not');
}

describe('separation of duties', () => {
  const policy = { id: 'POL-AI-014', kind: 'policy' as const, createdBy: 'user-a' };

  it('permits approval by a different identity', () => {
    expect(() => assertSeparationOfDuties(policy, 'user-b')).not.toThrow();
  });

  it('refuses self-approval by the author', () => {
    const problem = problemFrom(() => assertSeparationOfDuties(policy, 'user-a'));
    expect(problem.title).toMatch(/Self-approval is not permitted/);
    expect(problem.status).toBe(403);
    expect(problem.detail).toMatch(/POL-AI-014/);
  });

  it('refuses self-approval by the submitter', () => {
    const submitted = { ...policy, submittedBy: 'user-c' };
    const problem = problemFrom(() => assertSeparationOfDuties(submitted, 'user-c'));
    expect(problem.title).toMatch(/Self-approval is not permitted/);
  });
});

describe('break-glass two-person rule', () => {
  it('accepts two distinct approvers who are not the requester', () => {
    expect(() => assertTwoPersonRule(['user-b', 'user-c'], 'user-a')).not.toThrow();
  });

  it('refuses when the requester is one of the approvers', () => {
    const problem = problemFrom(() => assertTwoPersonRule(['user-a', 'user-b'], 'user-a'));
    expect(problem.title).toMatch(/two distinct approvers/);
    expect(problem.detail).toMatch(/1 qualifying approver/);
  });

  it('refuses a single approver', () => {
    const problem = problemFrom(() => assertTwoPersonRule(['user-b'], 'user-a'));
    expect(problem.title).toMatch(/two distinct approvers/);
  });

  it('refuses duplicate approvers masquerading as two', () => {
    const problem = problemFrom(() => assertTwoPersonRule(['user-b', 'user-b'], 'user-a'));
    expect(problem.title).toMatch(/two distinct approvers/);
  });

  it('refuses empty approver entries', () => {
    const problem = problemFrom(() => assertTwoPersonRule(['user-b', ''], 'user-a'));
    expect(problem.title).toMatch(/two distinct approvers/);
  });
});

# Proposal: serialise `AuditService.append` per tenant (audit_log_sequence_uk race)

- **From:** control-plane lane, round 13 (11 Dec 2026)
- **For:** the owner of `services/security-api/src/common/audit/audit.service.ts`
  (outside agent-control; rule 8 allows the control-plane lane additive changes only)
- **Status:** worked around inside agent-control; the shared fix is proposed here, not applied

## Symptom

The agent-control e2e spec logged `duplicate key value violates unique
constraint "audit_log_sequence_uk"` when enrolments ran concurrently (the fleet
token test: eight enrolments at once, six refused). The test passed because the
refusal audits are written by `AgentAuditService.record`, which logs and
swallows the failure — so those audit records were **lost**, not merely noisy.
With independent tokens the same race fails the enrolment transaction itself
and the agent gets a 500.

## Root cause

`AuditService.append` (common/audit/audit.service.ts) does, in the caller's
transaction:

1. `SELECT … FROM audit_log WHERE tenant_id = $1 ORDER BY sequence DESC LIMIT 1` (the head),
2. `INSERT … sequence = head.sequence + 1, previous_hash = head.hash`.

Nothing serialises step 1. Under READ COMMITTED (every transaction in the API),
two transactions of one tenant read the same head, both insert the same
sequence; the second insert waits on the first's uncommitted index entry and
fails with 23505 on `audit_log_sequence_uk` (InitialSchema, `UNIQUE (tenant_id,
sequence)`) once the first commits. The constraint is doing its job — it stops
a forked hash chain — but every concurrent writer except one fails.

Reproduced on PostgreSQL 16 with 20 concurrent transactions running the same
read-then-insert: **16 to 18 of 20 failed** with 23505 and their rows were lost.
With a per-tenant `pg_advisory_xact_lock` before the read: 0 failures, 20 rows,
sequences 1..20, every `previous_hash` the previous row's hash.

## What agent-control does now (no edit to the shared service)

`modules/agent-control/serialised-audit.service.ts`, provided in
`AgentControlModule` under the `AuditService` token (not exported, so only this
module's writers get it):

1. `SELECT pg_advisory_xact_lock(hashtextextended('audit_log/' || tenant_id, 0))`
   before `super.append`, held until commit. agent-control writers of one tenant
   append one after another; the head each reads is the last committed record.
2. Each append runs under a `SAVEPOINT`; on 23505 **on `audit_log_sequence_uk`
   only** it rolls back to the savepoint and appends again on the new head (up to
   8 attempts). This covers writers outside agent-control, which do not take the
   lock. The service's own comment allows it ("the caller retries").
3. A manager with no open transaction gets one, since the lock is transaction-scoped.

Proof: the e2e spec runs 20 concurrent enrolments plus 20 concurrent refusals.
It checks that every enrolment gets 200 and every refusal gets 403, and that all
40 audit records are written. It also checks that the tenant's chain has no gap
or fork and that nothing is logged as an audit failure.

This fixes agent-control only. Other modules that append concurrently for the
same tenant, such as response or ingest, still race with each other.

## Proposed fix in `AuditService.append` (for the owner)

**Recommended: a per-tenant transaction-scoped advisory lock**, one line at the
top of `append`:

```ts
await manager.query(`SELECT pg_advisory_xact_lock(hashtextextended('audit_log/' || $1::text, 0))`, [entry.tenantId]);
```

- Use exactly this key, so agent-control's lock and the shared one become the
  same lock. Once it lands, agent-control's override is redundant but harmless.
- Keeps the gap-free per-tenant `sequence` and the hash chain, which needs the
  previous row's hash anyway, so the appends must be serialised.
- Cost: audit appends of one tenant serialise until their transactions commit.
  Today they already wait on each other through the unique index and then fail,
  so this is not a new wait. Keep the append late in long transactions, as now.
- `append` must require an open transaction. Wrap it in one if there is none, or
  the lock is released straight away.

Alternatives considered:

- **A sequence object** (`nextval`): removes the clash on `sequence`, but leaves
  gaps on rollback. It also does not fix the chain: two writers would still read
  the same `previous_hash` and fork the chain. Rejected unless the chain moves to
  a separate step.
- **SERIALIZABLE with retry**: correct, but it needs every caller's transaction
  at SERIALIZABLE and a whole-transaction retry (40001) at every call site. The
  interceptor's request transaction cannot be retried from inside `append`. It is
  too wide for this problem.
- **Retry on 23505 alone** (what the comment suggests): correct with savepoints,
  but under contention the N-th writer retries up to N−1 times. Locally, 20
  writers needed 139 retries, and some writers gave up when attempts were capped at
  10. Keep it only as a safety net behind the lock.

No migration is needed: the constraint stays as the last line of defence.

import { AUDIT_APPEND_ATTEMPTS, AUDIT_CHAIN_LOCK_SQL, SerialisedAuditService, isAuditSequenceConflict } from './serialised-audit.service';

const TENANT = '11111111-1111-4111-8111-111111111111';
const entry = { tenantId: TENANT, actor: 'device:x', action: 'agent.enrolled', targetType: 'device_agent', targetId: 'x' };
const conflict = () => Object.assign(new Error('duplicate key value violates unique constraint "audit_log_sequence_uk"'),
  { code: '23505', constraint: 'audit_log_sequence_uk' });

/** A transactional manager whose audit_log holds `rows`; `failSaves` saves fail with `failWith`. */
function fakeManager(opts: { active?: boolean; failSaves?: number; failWith?: () => Error } = {}) {
  const rows: any[] = [];
  const queries: string[] = [];
  let failSaves = opts.failSaves ?? 0;
  const m: any = {
    queryRunner: opts.active === false ? undefined : { isTransactionActive: true },
    query: async (sql: string) => { queries.push(sql); return []; },
    createQueryBuilder: () => {
      const qb: any = { where: () => qb, orderBy: () => qb, limit: () => qb,
        getOne: async () => [...rows].sort((a, b) => b.sequence - a.sequence)[0] ?? null };
      return qb;
    },
    create: (_e: unknown, v: any) => ({ ...v }),
    save: async (_e: unknown, row: any) => {
      if (failSaves > 0) {
        failSaves--;
        // A concurrent writer outside the module committed this sequence meanwhile.
        rows.push({ ...row, id: `other-${row.sequence}`, hash: `h${row.sequence}` });
        throw (opts.failWith ?? conflict)();
      }
      rows.push(row);
      return row;
    },
    transaction: jest.fn(async (fn: (x: any) => Promise<unknown>) => fn({ ...m, queryRunner: { isTransactionActive: true } })),
  };
  return { m, rows, queries };
}

describe('SerialisedAuditService (agent-control audit writes)', () => {
  const svc = new SerialisedAuditService({} as any);

  it('takes the tenant audit-chain lock before reading the head, under a savepoint', async () => {
    const { m, rows, queries } = fakeManager();
    await svc.append(m, entry);
    expect(queries).toEqual([AUDIT_CHAIN_LOCK_SQL, 'SAVEPOINT siq_audit_append_1', 'RELEASE SAVEPOINT siq_audit_append_1']);
    expect(AUDIT_CHAIN_LOCK_SQL).toContain('pg_advisory_xact_lock');
    expect(rows.map((r) => r.sequence)).toEqual([1]);
  });

  it('on the sequence clash, rolls back to the savepoint and appends on the new head', async () => {
    const { m, rows, queries } = fakeManager({ failSaves: 2 });
    const row = await svc.append(m, entry);
    expect(queries.filter((q) => q.startsWith('ROLLBACK TO SAVEPOINT'))).toEqual(['ROLLBACK TO SAVEPOINT siq_audit_append_1', 'ROLLBACK TO SAVEPOINT siq_audit_append_2']);
    expect(queries.filter((q) => q === AUDIT_CHAIN_LOCK_SQL)).toHaveLength(1);
    expect(row.sequence).toBe(3);
    expect(row.previousHash).toBe('h2'); // chained to the other writer's record, not forked
    expect(rows.map((r) => r.sequence)).toEqual([1, 2, 3]);
  });

  it('gives up after AUDIT_APPEND_ATTEMPTS and rethrows the clash', async () => {
    const { m } = fakeManager({ failSaves: AUDIT_APPEND_ATTEMPTS });
    await expect(svc.append(m, entry)).rejects.toMatchObject({ code: '23505' });
  });

  it('rethrows any other error at once, without rolling back', async () => {
    const { m, queries } = fakeManager({ failSaves: 1, failWith: () => Object.assign(new Error('other unique'), { code: '23505', constraint: 'audit_log_pkey' }) });
    await expect(svc.append(m, entry)).rejects.toThrow('other unique');
    expect(queries.some((q) => q.startsWith('ROLLBACK'))).toBe(false);
  });

  it('opens a transaction when the manager has none (the lock is transaction-scoped)', async () => {
    const { m } = fakeManager({ active: false });
    await svc.append(m, entry);
    expect(m.transaction).toHaveBeenCalledTimes(1);
  });

  it('recognises the clash from pg and from TypeORM QueryFailedError', () => {
    expect(isAuditSequenceConflict(conflict())).toBe(true);
    expect(isAuditSequenceConflict({ driverError: { code: '23505', constraint: 'audit_log_sequence_uk' } })).toBe(true);
    expect(isAuditSequenceConflict({ code: '23505', constraint: 'agent_command_pkey' })).toBe(false);
    expect(isAuditSequenceConflict(null)).toBe(false);
  });
});

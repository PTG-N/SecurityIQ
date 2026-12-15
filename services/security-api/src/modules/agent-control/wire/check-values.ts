/**
 * Values of a closed-set CHECK as pg_get_constraintdef prints it:
 * `CHECK ((type = ANY (ARRAY['A'::text, ...])))` or `CHECK (type IN ('A', ...))`.
 * Used by migrations that widen a constraint other lanes widen too, so they
 * add to its CURRENT values instead of replacing them with a fixed list.
 * (Kept out of the migration file: TypeORM treats every export of a
 * migration file as a migration class.) Dependency-free.
 */
export function checkValues(def: string): string[] {
  return [...def.matchAll(/'([A-Z_]+)'/g)].map((m) => m[1]);
}

/** The command types migration 1736052000000 adds (host firewall, batch F2). */
export const FIREWALL_COMMAND_TYPES = ['APPLY_FIREWALL_POLICY', 'REMOVE_FIREWALL_POLICY'];

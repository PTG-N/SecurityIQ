/**
 * The SQL that decides whether a decision-gate evaluation approves an agent
 * command. Dependency-free so the Postgres self-check runs the SAME statements
 * as AgentCommandService (__selfcheck__/postgres.ts).
 */

/**
 * $1 evaluation id, $2 tenant, $3 response action id: a PASSED evaluation of
 * this very action (decision 7, explicit approval reference).
 */
export const EXPLICIT_APPROVAL_SQL = `SELECT id FROM decision_gate_evaluation
        WHERE id = $1 AND tenant_id = $2 AND response_action_id = $3 AND passed`;

/**
 * The approval of ANY approval-needing agent command (gated operations and
 * edr_delegate response actions alike; SR-02, SR-17):
 * $1 evaluation id, $2 tenant, $3 command type, $4 device id, $5 max age in
 * minutes. A PASSED evaluation, made within the last $5 minutes, of a
 * response action of the SAME type targeting the SAME endpoint, with no
 * failed gate in the same evaluation batch. Returns the action's
 * parameters: the caller must issue exactly those (approvalParamsMatch),
 * and consumes the approval with CONSUME_APPROVAL_SQL.
 */
export const GATED_APPROVAL_SQL = `SELECT e.response_action_id, a.parameters, e.evaluated_at
         FROM decision_gate_evaluation e
         JOIN response_action a ON a.id = e.response_action_id AND a.tenant_id = e.tenant_id
        WHERE e.id = $1 AND e.tenant_id = $2 AND e.passed
          AND a.action_type = $3 AND a.target_type = 'endpoint' AND a.target_id = $4
          AND e.evaluated_at > now() - make_interval(mins => $5::int)
          AND NOT EXISTS (SELECT 1 FROM decision_gate_evaluation f
                           WHERE f.tenant_id = e.tenant_id AND f.response_action_id = e.response_action_id
                             AND f.evaluated_at = e.evaluated_at AND NOT f.passed)`;

/**
 * Single use (SR-02): one agent command per approved response action
 * ($1 tenant, $2 response action, $3 evaluation, $4 command id, $5 device,
 * $6 command type). UNIQUE (response_action_id): of two concurrent issues
 * the second waits for the first to commit and then inserts nothing, so it
 * is refused. Runs before the command row is inserted (the command FK is
 * deferred to commit).
 */
export const CONSUME_APPROVAL_SQL = `
  INSERT INTO agent_approval_use (tenant_id, response_action_id, evaluation_id, command_id, device_id, command_type)
  VALUES ($1, $2, $3, $4, $5, $6)
  ON CONFLICT (response_action_id) DO NOTHING
  RETURNING id`;

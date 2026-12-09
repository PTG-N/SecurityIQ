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
 * $1 evaluation id, $2 tenant, $3 command type, $4 device id: a PASSED
 * evaluation of a response action of the SAME type targeting the SAME
 * endpoint, with no failed gate in the same evaluation batch (gated
 * operations: software, patches, artefact collection).
 */
export const GATED_APPROVAL_SQL = `SELECT e.response_action_id
         FROM decision_gate_evaluation e
         JOIN response_action a ON a.id = e.response_action_id AND a.tenant_id = e.tenant_id
        WHERE e.id = $1 AND e.tenant_id = $2 AND e.passed
          AND a.action_type = $3 AND a.target_type = 'endpoint' AND a.target_id = $4
          AND NOT EXISTS (SELECT 1 FROM decision_gate_evaluation f
                           WHERE f.tenant_id = e.tenant_id AND f.response_action_id = e.response_action_id
                             AND f.evaluated_at = e.evaluated_at AND NOT f.passed)`;

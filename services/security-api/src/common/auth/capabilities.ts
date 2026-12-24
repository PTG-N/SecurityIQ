/**
 * Capability catalogue and role mapping.
 *
 * Handlers check CAPABILITIES, never role names. Adding a role is configuration;
 * adding a capability is a code change reviewed alongside the endpoint it guards.
 *
 * The role set is derived from the operational RACI grid on compendium p.36 and
 * the value personas on p.38. NOTE: the source document does NOT contain a
 * role-to-permission matrix — this mapping is a RECOMMENDATION and is the single
 * highest-priority item to confirm with the customer (gap G1).
 */
export type Capability =
  // D1 endpoint identity
  | 'endpoint:read' | 'endpoint:write'
  // D2 behavior
  | 'behavior:read' | 'detection:tune'
  /**
   * Endpoint security (added with the Wazuh/Velociraptor/osquery/ClamAV layer).
   *
   * The brief proposed `endpoint.security.read|investigate|hunt|respond|
   * isolate|quarantine|admin`. Those are NOT introduced verbatim, for two
   * reasons. First, this codebase's convention is `noun:verb` and a second
   * naming scheme in one catalogue is a bug waiting to happen. Second — and
   * more importantly — five of the seven ALREADY EXIST under other names:
   *
   *   endpoint.security.read        → endpoint:read + behavior:read
   *   endpoint.security.investigate → behavior:read (gates detections, hunt,
   *                                   correlation and the incident view)
   *   endpoint.security.hunt        → behavior:read (historic) +
   *                                   endpoint:live_query (live)
   *   endpoint.security.respond     → response:recommend / response:execute
   *   endpoint.security.isolate     → response:execute, gated further by the
   *                                   action catalogue's own capability field
   *                                   and by the eight decision gates
   *   endpoint.security.quarantine  → response:execute, as above
   *   endpoint.security.admin       → integration:write + config:write
   *
   * Minting duplicates would create two capabilities guarding one action, and
   * the weaker of the two would eventually be the one someone checks. Only the
   * three genuinely-new surfaces below get new capabilities.
   */
  /** Ask a specific endpoint an approved question, right now. */
  | 'endpoint:live_query'
  /** Acquire forensic artefacts from an endpoint (Velociraptor). */
  | 'endpoint:forensics'
  /** Submit held evidence for a malware verdict, and read scan results. */
  | 'malware:scan'
  /**
   * Central endpoint & device management.
   *
   * §11 proposed `endpoint.read`, `endpoint.manage`, `endpoint.policy.read`,
   * `endpoint.policy.manage` and `endpoint.agent.manage`. Four of the five map
   * onto capabilities that ALREADY exist, and minting duplicates would put two
   * capabilities in front of one action — the weaker of which is the one
   * somebody eventually checks:
   *
   *   endpoint.read          -> endpoint:read     (fleet views, reports, detail)
   *   endpoint.manage        -> endpoint:write    (owner, location, classification)
   *   endpoint.policy.read   -> endpoint:read     (policy display is a read)
   *   endpoint.policy.manage -> NOT MINTED. SecurityIQ does not write endpoint
   *                             policy; Wazuh owns enforcement (§7). A
   *                             capability guarding an action that cannot
   *                             happen is a promise the product does not keep.
   *   endpoint.agent.manage  -> endpoint:agent_manage, below — genuinely new,
   *                             because agent deployment and fleet sync are
   *                             write actions against the estate that
   *                             `endpoint:write` (a data edit) should not imply.
   */
  | 'endpoint:agent_manage'
  // D3 AI agents
  | 'agent:read' | 'agent:register' | 'agent:constrain'
  // D4 communications
  | 'comms:read'
  // D5 risk
  | 'risk:read' | 'risk:prioritize'
  // governance
  | 'policy:read' | 'policy:author' | 'policy:approve'
  | 'rule:author' | 'rule:approve'
  | 'guardrail:author' | 'exception:request' | 'exception:approve'
  // operations
  | 'case:read' | 'case:write'
  | 'response:recommend' | 'response:approve' | 'response:execute' | 'response:breakglass'
  // platform
  | 'integration:read' | 'integration:write'
  | 'graph:query'
  | 'report:read' | 'dashboard:exec'
  | 'audit:read' | 'user:write' | 'role:write' | 'config:write'
  // the agent's own service principal
  | 'agent_ingest:write'
  /** Run guided demonstration scenarios against the real services. */
  | 'scenario:run'
  /**
   * In-house endpoint agent control plane (agent-control module).
   *
   * Issue an agent command that needs NO decision-gate approval
   * (REFRESH_POLICY, RUN_APPROVED_QUERY, SCAN_PATH). Response actions are not
   * reachable with this capability at all: they go through response:execute,
   * the eight gates and the dispatcher.
   */
  | 'agent_command:issue'
  /** Publish a new signed agent policy version for the tenant's fleet. */
  | 'agent_policy:publish'
  /**
   * Request a network scan or a recurring scan schedule (decision 14, the
   * in-house network scanner). Requesting is not running: every ad-hoc job
   * and every schedule is approved by another person with
   * `response:approve` before anything reaches a scanner.
   */
  | 'scan:execute'
  /**
   * Request, watch and end a view-only remote-assistance session
   * (decision 14, batch D2; docs/agent/REMOTE-ASSISTANCE.md). Nothing is
   * shared unless the logged-in user accepts on the device; when the tenant
   * requires it, a different person with `response:approve` approves first.
   * There is no remote control, shell or file access behind it.
   */
  | 'assist:request'
  /**
   * Create and revoke scoped, expiring API tokens for automation (lane idp,
   * docs/agent/IDENTITY.md section 6). Administrators only.
   */
  | 'api_token:manage'
  /**
   * Request and, after a different person with `response:approve`
   * approved, view once a device's escrowed BitLocker recovery password
   * (decision 17, SME MGT-02.1; docs/agent/BITLOCKER-RANSOMWARE.md 2.5).
   * Needs a reason; rate-limited; every view audited. Never held with
   * `response:approve`.
   */
  | 'bitlocker:recover';

export const ROLE_LABELS: Record<string, string> = {
  SOC_ANALYST: 'SOC Analyst',
  ENDPOINT_SECURITY: 'Endpoint Security',
  IDENTITY_TEAM: 'Identity Team',
  AGENT_OWNER: 'AI-Agent Owner',
  IT_OPERATIONS: 'IT Operations',
  BUSINESS_OWNER: 'Business Owner',
  DETECTION_ENGINEER: 'SOC Detection Engineering',
  CISO: 'CISO / Risk',
  COMPLIANCE_AUDIT: 'Compliance / Audit',
  PLATFORM_ADMIN: 'Platform Administrator',
  // SME design v1.3 roles (lane idp, docs/agent/IDENTITY.md section 5).
  ADMINISTRATOR: 'Administrator',
  ANALYST: 'Analyst',
  VIEWER: 'Viewer',
  RESPONSE_APPROVER: 'Response Approver (second analyst)',
  DEVICE_AGENT: 'Device Agent (service principal)',
};

export const ROLE_CAPABILITIES: Record<string, Capability[]> = {
  // ── Operational ──────────────────────────────────────────────────────────
  SOC_ANALYST: [
    'endpoint:read', 'behavior:read', 'agent:read', 'comms:read', 'risk:read',
    'case:read', 'case:write', 'graph:query', 'policy:read', 'report:read',
    'response:recommend', 'exception:request',

    'integration:read',
    // Triage needs live endpoint state. Forensic acquisition does NOT sit here:
    // it is heavier, slower and takes evidence off a machine, so it stays with
    // the incident-response function below.
    'endpoint:live_query', 'malware:scan',
  ],
  ENDPOINT_SECURITY: [
    'endpoint:read', 'endpoint:write', 'behavior:read', 'comms:read', 'risk:read',
    'risk:prioritize', 'case:read', 'case:write', 'graph:query', 'policy:read',
    'report:read', 'response:recommend', 'response:execute', 'detection:tune',
    'endpoint:live_query', 'endpoint:forensics', 'malware:scan',
    'endpoint:agent_manage',
    // In-house agent: low-risk operational commands and fleet policy.
    'agent_command:issue', 'agent_policy:publish',
    // Network scans (decision 14): request only; approval is response:approve.
    'scan:execute',
    // Remote assistance, view only (decision 14, batch D2).
    'assist:request',
    // BitLocker recovery with a second person's approval (decision 17).
    'bitlocker:recover',
  ],
  IDENTITY_TEAM: [
    'endpoint:read', 'behavior:read', 'agent:read', 'risk:read', 'case:read',
    'graph:query', 'policy:read', 'report:read', 'response:recommend',
  ],
  AGENT_OWNER: [
    'agent:read', 'agent:register', 'agent:constrain', 'risk:read', 'case:read',
    'policy:read', 'guardrail:author', 'exception:request', 'report:read', 'graph:query',
  ],
  IT_OPERATIONS: [
    'endpoint:read', 'endpoint:write', 'risk:read', 'case:read', 'report:read',
    'integration:read', 'response:execute',
    // IT Operations owns endpoint deployment and agent rollout — that is the
    // function whose job this actually is.
    'endpoint:agent_manage',
    // The help desk: view-only remote assistance (decision 14, batch D2).
    'assist:request',
    // The help desk unlocks laptops: BitLocker recovery, two people (decision 17).
    'bitlocker:recover',
  ],

  // ── Strategic / approval ─────────────────────────────────────────────────
  BUSINESS_OWNER: ['risk:read', 'case:read', 'report:read', 'dashboard:exec', 'response:approve'],
  CISO: [
    'endpoint:read', 'behavior:read', 'agent:read', 'comms:read', 'risk:read',
    'case:read', 'report:read', 'dashboard:exec', 'policy:read', 'policy:approve',
    'response:approve', 'exception:approve', 'audit:read', 'graph:query',
    'integration:read', 'scenario:run',
  ],

  // ── Engineering / governance ─────────────────────────────────────────────
  DETECTION_ENGINEER: [
    'behavior:read', 'endpoint:read', 'comms:read', 'risk:read',
    'rule:author', 'detection:tune', 'policy:read', 'policy:author',
    'guardrail:author', 'graph:query', 'case:read',
    // Rule authors must be able to test a rule against real endpoint state,
    // otherwise tuning is guesswork against production.
    'endpoint:live_query',
    // Lane idp (IDENTITY.md 5.2): peer approval of detection rules. Nobody
    // held rule:approve before, so no rule could be activated. Separation
    // of duties is by identity (RulesService.transition): a detection
    // engineer can never activate their own rule.
    'rule:approve',
  ],
  COMPLIANCE_AUDIT: [
    'endpoint:read', 'agent:read', 'risk:read', 'policy:read', 'case:read',
    'report:read', 'audit:read', 'graph:query',
    // Auditors need to see which integrations are feeding evidence and whether
    // they are healthy — an unreachable connector means missing evidence, which
    // is itself an audit finding.
    'integration:read',
  ],

  // ── Platform ─────────────────────────────────────────────────────────────
  PLATFORM_ADMIN: [
    'user:write', 'role:write', 'config:write', 'integration:read', 'integration:write',
    'audit:read', 'endpoint:read', 'agent:read', 'risk:read', 'report:read',
    'endpoint:agent_manage',
    // Lane idp: automation tokens (IDENTITY.md 6).
    'api_token:manage',
  ],

  // ── SME design v1.3 roles (lane idp, docs/agent/IDENTITY.md 5.1) ───────
  // The SME's IT operator and auditor are IT_OPERATIONS and COMPLIANCE_AUDIT.
  ADMINISTRATOR: [
    'user:write', 'role:write', 'config:write', 'integration:read', 'integration:write',
    'audit:read', 'endpoint:read', 'endpoint:agent_manage', 'agent:read',
    'behavior:read', 'risk:read', 'report:read', 'policy:read', 'policy:author', 'case:read',
    'agent_policy:publish', 'api_token:manage',
  ],
  ANALYST: [
    'endpoint:read', 'behavior:read', 'agent:read', 'comms:read', 'risk:read', 'case:read',
    'case:write', 'graph:query', 'policy:read', 'report:read', 'integration:read',
    'response:recommend', 'response:execute', 'exception:request',
    'endpoint:live_query', 'malware:scan', 'agent_command:issue',
    // No response:approve: no role holds both approve and execute
    // (separation of duties). The SME's "second analyst" who approves a
    // high-impact action also holds RESPONSE_APPROVER; approvals still check
    // that the approver is not the proposer.
  ],
  RESPONSE_APPROVER: [
    'endpoint:read', 'behavior:read', 'risk:read', 'case:read', 'policy:read', 'report:read',
    'response:approve',
  ],
  VIEWER: [
    'endpoint:read', 'behavior:read', 'agent:read', 'risk:read', 'case:read',
    'policy:read', 'report:read', 'integration:read',
  ],

  // ── Service principal used by the endpoint agent ─────────────────────────
  // Deliberately minimal: the agent may WRITE evidence and nothing else. It
  // cannot read other devices, cannot query the graph, cannot execute response.
  DEVICE_AGENT: ['agent_ingest:write'],
};

export function capabilitiesFor(roles: string[]): Set<string> {
  const caps = new Set<string>();
  for (const role of roles ?? []) {
    for (const cap of ROLE_CAPABILITIES[role] ?? []) caps.add(cap);
  }
  return caps;
}

export function can(caps: Set<string>, capability: Capability): boolean {
  return caps.has('*') || caps.has(capability);
}

/** Every capability that exists, for the admin UI and for tests that assert
 *  no role references a capability that was renamed out from under it. */
export function allCapabilities(): Capability[] {
  const set = new Set<Capability>();
  for (const caps of Object.values(ROLE_CAPABILITIES)) caps.forEach((c) => set.add(c));
  return [...set].sort();
}

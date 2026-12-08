/**
 * ZIA capability states (Zscaler Part 2 §1, §36).
 *
 * Every ZIA capability reports one of these. The distinctions are operational,
 * not cosmetic — each state implies a different action by a different person:
 *
 *   NOT_CONFIGURED  no credentials → an administrator configures the tenant
 *   NOT_LICENSED    tenant lacks the subscription → a commercial conversation
 *   NO_DATA         working, nothing to show → nothing to do
 *   ERROR           the last attempt failed → an engineer investigates
 *   MOCK            fixture data → nobody should act on it at all
 *   LIVE            real tenant data → the only state worth an operational decision
 *
 * Collapsing NOT_LICENSED into NO_DATA is the failure §36 targets: an empty
 * DLP panel reading "no violations" when the truth is "we cannot see DLP" is a
 * false assurance, and false assurance is worse than a visible gap.
 */
export type CapabilityState =
  | 'LIVE' | 'MOCK' | 'NOT_CONFIGURED' | 'NOT_LICENSED' | 'NO_DATA' | 'ERROR';

export interface CapabilityReport {
  key: ZiaCapabilityKey;
  label: string;
  product: 'ZIA' | 'ZPA' | 'ZDX';
  state: CapabilityState;
  /** Why it is in this state, in words an operator can act on. */
  detail: string;
  /** Rows currently held for this capability. Null when not measurable. */
  records: number | null;
  lastSyncAt: string | null;
  /** What the operator should do next, if anything. */
  remediation: string | null;
}

/** ZPA and ZDX live in the SAME capability model as ZIA — §56 forbids a
 *  second one, and the state machine is identical across all three. */
export type ZiaCapabilityKey =
  | 'url_filtering' | 'web_security' | 'firewall' | 'dns_security'
  | 'threat_protection' | 'ips' | 'sandbox' | 'ssl_inspection'
  | 'casb' | 'shadow_it' | 'saas_security' | 'dlp'
  // ── ZPA (Part 3 §1–16) ──
  | 'private_applications' | 'application_segments' | 'app_connectors'
  | 'service_edges' | 'access_policies' | 'device_posture' | 'access_events'
  // ── ZDX (Part 3 §17–24) ──
  | 'device_experience' | 'application_experience' | 'network_experience'
  | 'user_experience' | 'experience_anomalies';

export interface ZiaCapabilityDef {
  key: ZiaCapabilityKey;
  /** ZIA | ZPA | ZDX */
  product: 'ZIA' | 'ZPA' | 'ZDX';
  label: string;
  /** §1 — not every tenant licenses every module. */
  requiresSubscription: string | null;
  /** The canonical event_type this capability normalises into. */
  eventType: string | null;
}

/**
 * The twelve capabilities Part 2 covers.
 *
 * `eventType` is the important column: it shows that all of them land in the
 * existing `security_event` table as different `event_type` values, not in
 * twelve vendor tables.
 */
export const ZIA_CAPABILITIES: ZiaCapabilityDef[] = [
  { key: 'url_filtering', product: 'ZIA', label: 'URL Filtering', requiresSubscription: null, eventType: 'WEB' },
  { key: 'web_security', product: 'ZIA', label: 'Web Security', requiresSubscription: null, eventType: 'WEB' },
  { key: 'firewall', product: 'ZIA', label: 'Cloud Firewall', requiresSubscription: 'Cloud Firewall', eventType: 'FIREWALL' },
  { key: 'dns_security', product: 'ZIA', label: 'DNS Security', requiresSubscription: 'Cloud Firewall', eventType: 'DNS' },
  { key: 'threat_protection', product: 'ZIA', label: 'Threat Protection', requiresSubscription: null, eventType: 'THREAT' },
  { key: 'ips', product: 'ZIA', label: 'Intrusion Prevention', requiresSubscription: 'Advanced Threat Protection', eventType: 'IPS' },
  { key: 'sandbox', product: 'ZIA', label: 'Sandbox', requiresSubscription: 'Cloud Sandbox', eventType: 'SANDBOX' },
  { key: 'ssl_inspection', product: 'ZIA', label: 'SSL/TLS Inspection', requiresSubscription: null, eventType: 'SSL' },
  { key: 'casb', product: 'ZIA', label: 'Cloud App Control (CASB)', requiresSubscription: 'Cloud App Control', eventType: 'CASB' },
  { key: 'shadow_it', product: 'ZIA', label: 'Shadow IT Discovery', requiresSubscription: 'Cloud App Control', eventType: 'CASB' },
  { key: 'saas_security', product: 'ZIA', label: 'SaaS Security', requiresSubscription: 'SaaS Security', eventType: 'SAAS' },
  { key: 'dlp', product: 'ZIA', label: 'Data Loss Prevention', requiresSubscription: 'DLP', eventType: 'DLP' },

  // ── ZPA — Zero Trust private access (Part 3 §1–16) ────────────────────────
  // All access telemetry lands in `security_event` as event_type ACCESS; the
  // inventories (applications, connectors) reuse `application` and the
  // integration/health model rather than new tables.
  { key: 'private_applications', product: 'ZPA', label: 'Private Applications', requiresSubscription: 'ZPA', eventType: null },
  { key: 'application_segments', product: 'ZPA', label: 'Application Segments', requiresSubscription: 'ZPA', eventType: null },
  { key: 'app_connectors', product: 'ZPA', label: 'App Connectors', requiresSubscription: 'ZPA', eventType: null },
  { key: 'service_edges', product: 'ZPA', label: 'Service Edges', requiresSubscription: 'ZPA', eventType: null },
  { key: 'access_policies', product: 'ZPA', label: 'Access Policies', requiresSubscription: 'ZPA', eventType: null },
  { key: 'device_posture', product: 'ZPA', label: 'Device Posture', requiresSubscription: 'ZPA', eventType: null },
  { key: 'access_events', product: 'ZPA', label: 'Access Events', requiresSubscription: 'ZPA', eventType: 'ACCESS' },

  // ── ZDX — digital experience (Part 3 §17–24) ─────────────────────────────
  // Experience telemetry is NOT security telemetry (§17). It shares the
  // canonical event row but is typed EXPERIENCE so it never inflates a
  // security metric — a slow application is not a threat.
  { key: 'device_experience', product: 'ZDX', label: 'Device Experience', requiresSubscription: 'ZDX', eventType: 'EXPERIENCE' },
  { key: 'application_experience', product: 'ZDX', label: 'Application Experience', requiresSubscription: 'ZDX', eventType: 'EXPERIENCE' },
  { key: 'network_experience', product: 'ZDX', label: 'Network Experience', requiresSubscription: 'ZDX', eventType: 'EXPERIENCE' },
  { key: 'user_experience', product: 'ZDX', label: 'User Experience', requiresSubscription: 'ZDX', eventType: 'EXPERIENCE' },
  { key: 'experience_anomalies', product: 'ZDX', label: 'Experience Anomalies', requiresSubscription: 'ZDX', eventType: 'EXPERIENCE' },
];

/** Capabilities for one product, for the §58 matrix. */
export function capabilitiesForProduct(product: 'ZIA' | 'ZPA' | 'ZDX'): ZiaCapabilityDef[] {
  return ZIA_CAPABILITIES.filter((c) => c.product === product);
}

export interface CapabilityContext {
  /** Whether ZIA credentials are present at all. */
  configured: boolean;
  /** Endpoint is a local fixture/mock rather than a real tenant. */
  usingMock: boolean;
  /** Subscriptions the tenant reported. Null means "we have not asked yet". */
  subscriptions: string[] | null;
  /** Rows currently held per capability. */
  recordCounts: Partial<Record<ZiaCapabilityKey, number>>;
  lastSyncAt: string | null;
  /** Capabilities whose last sync raised. */
  errors: Partial<Record<ZiaCapabilityKey, string>>;
}

/**
 * Resolve one capability's state from observed facts only.
 *
 * Order matters and encodes precedence: configuration before licensing, both
 * before errors, and data volume last. A capability that is not configured
 * cannot meaningfully be "NO_DATA" — we never asked.
 */
export function resolveCapability(
  def: ZiaCapabilityDef,
  ctx: CapabilityContext,
): CapabilityReport {
  const records = ctx.recordCounts[def.key] ?? null;
  const base = {
    key: def.key,
    label: def.label,
    product: def.product,
    records,
    lastSyncAt: ctx.lastSyncAt,
  };

  if (!ctx.configured) {
    return {
      ...base,
      state: 'NOT_CONFIGURED',
      records: null,
      detail: 'No ZIA credentials are configured, so this capability has never been queried.',
      remediation: 'Set ZSCALER_ZIA_API_URL, ZSCALER_ZIA_USERNAME, ZSCALER_ZIA_PASSWORD and ZSCALER_ZIA_API_KEY.',
    };
  }

  // A subscription list we have never retrieved is not evidence of absence, so
  // null must not be treated as "not licensed".
  if (def.requiresSubscription && ctx.subscriptions !== null
      && !ctx.subscriptions.includes(def.requiresSubscription)) {
    return {
      ...base,
      state: 'NOT_LICENSED',
      records: null,
      detail: `The tenant does not report a '${def.requiresSubscription}' subscription, so this data is not retrievable.`,
      remediation: `Licensing question, not a configuration one — confirm '${def.requiresSubscription}' entitlement with Zscaler.`,
    };
  }

  const error = ctx.errors[def.key];
  if (error) {
    return {
      ...base,
      state: 'ERROR',
      detail: `The last synchronisation failed: ${error}`,
      remediation: 'Check the integration health detail and the API user permissions.',
    };
  }

  if (ctx.usingMock) {
    return {
      ...base,
      state: 'MOCK',
      detail: 'Backed by local fixture data, not a Zscaler tenant. Not suitable for any operational decision.',
      remediation: 'Point ZSCALER_ZIA_API_URL at a real tenant before relying on this.',
    };
  }

  if (records === null || records === 0) {
    return {
      ...base,
      state: 'NO_DATA',
      detail: 'Configured and reachable, but no records have been synchronised yet.',
      remediation: 'Run a synchronisation, or widen the time range.',
    };
  }

  return {
    ...base,
    state: 'LIVE',
    detail: `${records} record(s) synchronised from the configured tenant.`,
    remediation: null,
  };
}

export function resolveAllCapabilities(ctx: CapabilityContext): CapabilityReport[] {
  return ZIA_CAPABILITIES.map((def) => resolveCapability(def, ctx));
}

/** True only when at least one capability holds real tenant data. */
export function hasAnyLiveData(reports: CapabilityReport[]): boolean {
  return reports.some((r) => r.state === 'LIVE');
}

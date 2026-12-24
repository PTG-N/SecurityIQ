/**
 * Pilot readiness: is the agent-control configuration complete and safe?
 *
 * Pure and dependency-free (Node built-ins only), so the admin endpoint
 * (AgentReadinessService), the start-up log and the command-line check
 * (__selfcheck__/readiness.ts) give the same answers. Every check returns
 * problems, never throws; `error` blocks the pilot, `warning` should be
 * understood and accepted. docs/agent/DEPLOY-SERVER.md explains each one.
 */
import { isIP } from 'node:net';
import type { AgentControlConfig } from '../agent-control.config';

export type ReadinessSeverity = 'error' | 'warning';

export interface ReadinessProblem {
  check: string;
  severity: ReadinessSeverity;
  detail: string;
}

export interface ReadinessReport {
  ready: boolean;
  checked_at: string;
  checks: Array<{ check: string; ok: boolean }>;
  problems: ReadinessProblem[];
}

type Env = Record<string, string | undefined>;

export const READINESS_CHECKS = [
  'environment', 'command_key', 'device_ca', 'mtls', 'approval_max_age', 'dev_flags', 'storage_config',
  'storage_reachable', 'migrations', 'tenant_keys', 'identity',
] as const;
export type ReadinessCheck = typeof READINESS_CHECKS[number];

function set(env: Env, key: string): boolean {
  return env[key] !== undefined && String(env[key]).trim() !== '';
}

/** Configuration and environment rules (no I/O). */
export function configProblems(config: AgentControlConfig, env: Env): ReadinessProblem[] {
  const out: ReadinessProblem[] = [];
  const err = (check: ReadinessCheck, detail: string) => out.push({ check, severity: 'error', detail });
  const warn = (check: ReadinessCheck, detail: string) => out.push({ check, severity: 'warning', detail });
  const production = config.production || env.NODE_ENV === 'production';

  if (!production) {
    err('environment', `NODE_ENV is '${env.NODE_ENV ?? ''}', not 'production': development key files, optional client certificates and dev auth stay possible.`);
  }

  // Command key: signs every command, policy and artefact.
  const ck = config.commandKey.provider;
  if (ck === 'none') {
    err('command_key', 'No command-key provider (AGENT_COMMAND_KEY_PROVIDER): enrolment, commands and policy are refused.');
  } else if (ck === 'file') {
    if (production) err('command_key', 'AGENT_COMMAND_KEY_PROVIDER is the development file provider; use azure-keyvault (Managed HSM or Premium vault).');
    else warn('command_key', 'The development file provider signs commands; production needs azure-keyvault.');
  } else {
    if (ck === 'azure-keyvault-wrapped') {
      warn('command_key', 'azure-keyvault-wrapped is deprecated (decision 8); new tenants should use azure-keyvault.');
    }
    keyVaultUrlProblems(config, production, 'command_key', out);
    if (!config.azureKeyVault.commandKey.includes('{tenant}')) {
      warn('command_key', 'AGENT_AZURE_KV_COMMAND_KEY has no {tenant}: every tenant would share one command key.');
    }
  }

  // Device CA: without one no client certificate is issued, so mTLS fails.
  const ca = config.deviceCa.provider;
  if (ca === 'none') {
    err('device_ca', 'No device CA (AGENT_DEVICE_CA_PROVIDER): enrolled devices get no client certificate and every mTLS call fails.');
  } else if (ca === 'file') {
    if (production) err('device_ca', 'AGENT_DEVICE_CA_PROVIDER is the development file provider; use azure-keyvault.');
    else warn('device_ca', 'The development file CA issues client certificates; production needs azure-keyvault.');
  } else {
    if (ck === 'file' || ck === 'none') keyVaultUrlProblems(config, production, 'device_ca', out);
    // The CA certificate is a Key Vault SECRET; a Managed HSM has no secrets.
    const secretUrl = config.azureKeyVault.secretUrl || config.azureKeyVault.url;
    if (/\.managedhsm\./i.test(secretUrl)) {
      err('device_ca', 'The device CA certificate is read as a Key Vault secret, and a Managed HSM stores no secrets: set AGENT_AZURE_KV_SECRET_URL '
        + 'to a Key Vault (Standard or Premium) holding the siq-device-ca-cert-{tenant} secrets, or use a Premium Key Vault for everything.');
    } else if (secretUrl && !secretUrl.startsWith('https://')) {
      err('device_ca', 'AGENT_AZURE_KV_SECRET_URL must be https://.');
    }
  }

  // mTLS: the API listens on plain HTTP (main.ts), so a client certificate
  // can only reach it as X-Client-Cert-Sha256 from a trusted reverse proxy.
  if (!config.requireClientCert) {
    err('mtls', 'Client certificates are not required (AGENT_REQUIRE_CLIENT_CERT): agent calls are authenticated by request signature alone.');
  }
  if (config.trustedProxies.length === 0) {
    err('mtls', 'AGENT_TRUSTED_PROXY_ADDRESSES is empty. The API serves plain HTTP, so client certificates arrive only as X-Client-Cert-Sha256 '
      + 'from the TLS-terminating proxy; without its address every agent call after enrolment is refused.');
  }
  for (const a of config.trustedProxies) {
    const plain = a.replace(/^::ffff:/i, '');
    if (!isIP(plain)) {
      err('mtls', `AGENT_TRUSTED_PROXY_ADDRESSES entry '${a.slice(0, 64)}' is not an IP address (exact addresses only; no names or CIDR ranges).`);
    } else if (/^(0\.0\.0\.0|::)$/.test(plain)) {
      err('mtls', `AGENT_TRUSTED_PROXY_ADDRESSES entry '${a}' is a wildcard address.`);
    }
  }

  // SR-02: how long a gate approval authorises a command.
  if (!set(env, 'AGENT_APPROVAL_MAX_AGE_MINUTES')) {
    err('approval_max_age', 'AGENT_APPROVAL_MAX_AGE_MINUTES is not set (the default is 60). Set it explicitly for the pilot.');
  } else if (config.approvalMaxAgeMinutes > 240) {
    warn('approval_max_age', `AGENT_APPROVAL_MAX_AGE_MINUTES=${config.approvalMaxAgeMinutes}: an approval stays usable for more than 4 hours.`);
  }

  // Development-only switches.
  // Lane idp (IDENTITY.md 2): dev only when set explicitly; unset means oidc.
  const authMode = (env.AUTH_MODE ?? '').trim().toLowerCase() === 'dev' ? 'dev' : 'oidc';
  if (authMode === 'dev') err('dev_flags', 'AUTH_MODE is dev (pilot mode): locally issued development tokens are accepted.');
  if (authMode === 'oidc' && (!set(env, 'OIDC_ISSUER') || !set(env, 'OIDC_CLIENT_ID') || !set(env, 'OIDC_REDIRECT_URI')
    || (!set(env, 'OIDC_CLIENT_SECRET_FILE') && !set(env, 'OIDC_CLIENT_SECRET')))) {
    err('identity', 'No identity provider configured (OIDC_ISSUER, OIDC_CLIENT_ID, OIDC_REDIRECT_URI, OIDC_CLIENT_SECRET_FILE): nobody can sign in to the console.');
  }
  if ((env.AGENT_REQUIRE_CLIENT_CERT ?? '').trim().toLowerCase() === 'false') err('dev_flags', 'AGENT_REQUIRE_CLIENT_CERT=false.');
  if ((env.AGENT_AZURE_KV_REQUIRE_HSM ?? '').trim().toLowerCase() === 'false') {
    err('dev_flags', 'AGENT_AZURE_KV_REQUIRE_HSM=false: software-protected Key Vault keys would be accepted outside production.');
  }
  if (config.azureBlob.auth === 'shared-key' || set(env, 'AGENT_AZURE_BLOB_ACCOUNT_KEY')) {
    err('dev_flags', 'Azure Blob shared-key auth (AGENT_AZURE_BLOB_AUTH=shared-key / AGENT_AZURE_BLOB_ACCOUNT_KEY): use managed identity.');
  }
  for (const k of ['AGENT_COMMAND_KEY_FILE', 'AGENT_DEVICE_CA_KEY_FILE', 'AGENT_COMMAND_KEY_ROTATION_DIR']) {
    if (set(env, k) && production) err('dev_flags', `${k} is set: development key files must not exist on a production server.`);
  }
  if ((env.AGENT_ENROLMENT_SECRET ?? '') === 'dev-enrolment-secret' || !set(env, 'AGENT_ENROLMENT_SECRET')) {
    err('dev_flags', 'AGENT_ENROLMENT_SECRET is unset or the public development value (the API refuses to start in production).');
  }
  if (set(env, 'AZURE_CLIENT_SECRET') && production) {
    warn('dev_flags', 'AZURE_CLIENT_SECRET is set: Key Vault and Blob are reached with a standing client secret; prefer the managed identity (or workload identity).');
  }
  if (set(env, 'AGENT_DEV_ASSUMED_IDENTITY')) {
    err('dev_flags', 'AGENT_DEV_ASSUMED_IDENTITY is set: owner, business unit and network zone are assumed, not observed, and raise identity confidence (local pilot only).');
  }
  if ((env.JWT_DEV_SECRET ?? '') === 'dev-only-not-for-any-shared-environment') {
    err('dev_flags', 'JWT_DEV_SECRET is the public development value.');
  }

  // Storage configuration (reachability is probed separately).
  if (config.storageBackend === 'filesystem') {
    if (!config.artifactDir) {
      err('storage_config', 'AGENT_ARTIFACT_DIR is empty: rule bundles, hash sets and software packages cannot be published or served.');
    }
    if (!config.artefactUploadDir) {
      warn('storage_config', 'AGENT_ARTEFACT_UPLOAD_DIR is empty: COLLECT_ARTEFACT uploads are refused (503).');
    }
    if (production) {
      warn('storage_config', 'AGENT_STORAGE_BACKEND=filesystem: acceptable for a single-instance pilot only; back the directories up and use azure-blob for more than one API instance.');
    }
  } else if (!config.azureBlob.accountUrl.startsWith('https://')) {
    err('storage_config', 'AGENT_AZURE_BLOB_ACCOUNT_URL must be https://.');
  }
  return out;
}

function keyVaultUrlProblems(config: AgentControlConfig, production: boolean, check: ReadinessCheck, out: ReadinessProblem[]): void {
  const url = config.azureKeyVault.url;
  if (!url) {
    out.push({ check, severity: 'error', detail: 'AGENT_AZURE_KEYVAULT_URL is empty.' });
    return;
  }
  let host = '';
  try {
    const u = new URL(url);
    if (u.protocol !== 'https:') out.push({ check, severity: 'error', detail: 'AGENT_AZURE_KEYVAULT_URL must be https://.' });
    host = u.hostname;
  } catch {
    out.push({ check, severity: 'error', detail: 'AGENT_AZURE_KEYVAULT_URL is not a URL.' });
    return;
  }
  if (production && !/\.(vault\.azure\.net|managedhsm\.azure\.net|vault\.azure\.cn|vault\.usgovcloudapi\.net|managedhsm\.azure\.cn|managedhsm\.usgovcloudapi\.net)$/i.test(host)) {
    out.push({ check, severity: 'warning', detail: `AGENT_AZURE_KEYVAULT_URL host '${host}' is not an Azure Key Vault or Managed HSM host.` });
  }
}

/**
 * Agent-control migrations and the schema object each one leaves behind.
 * Checked through pg_catalog (readable by the application role), not the
 * TypeORM `migrations` table (which the application role may not read).
 */
export const AGENT_CONTROL_MIGRATIONS: Array<{ name: string; marker: string }> = [
  { name: '1735870000000-AgentControl', marker: `to_regclass('public.agent_policy') IS NOT NULL AND to_regclass('public.agent_device_route') IS NOT NULL` },
  { name: '1735880000000-AgentFleetEnrolmentTokens', marker: `to_regclass('public.agent_enrolment_token_use') IS NOT NULL` },
  { name: '1735890000000-AgentCommandAccepted', marker: col('agent_command', 'final_deadline_at') },
  { name: '1735900000000-ResponseAgentOperations', marker: `EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = to_regclass('public.response_action') AND contype = 'c' AND pg_get_constraintdef(oid) LIKE '%agent_operation%')` },
  { name: '1735910000000-AgentArtefactUpload', marker: `to_regclass('public.agent_artefact_upload') IS NOT NULL` },
  { name: '1735920000000-AgentTenantSettings', marker: `to_regclass('public.agent_tenant_settings') IS NOT NULL` },
  { name: '1735930000000-AgentApprovalUse', marker: `to_regclass('public.agent_approval_use') IS NOT NULL` },
  { name: '1735940000000-AgentSoftwarePackage', marker: `to_regclass('public.agent_software_package') IS NOT NULL` },
  { name: '1735950000000-AgentArtifactRelease', marker: `to_regclass('public.agent_artifact_release') IS NOT NULL` },
  { name: '1735960000000-AgentCommandKeyRotation', marker: `to_regclass('public.agent_command_key_rotation') IS NOT NULL` },
  { name: '1735970000000-AgentKeyResign', marker: `to_regclass('public.agent_key_resign') IS NOT NULL` },
  { name: '1735980000000-AgentDeviceGroupPolicy', marker: `${col('agent_policy', 'device_group')} AND ${col('device_agent', 'device_group')}` },
  { name: '1735990000000-AgentAutoQuarantine', marker: `to_regclass('public.agent_auto_quarantine') IS NOT NULL` },
  { name: '1736000000000-AgentHeartbeatIsolation', marker: col('agent_heartbeat', 'isolation_reported') },
  // Decision 14: the network scanner (network-scan module; its scanner routes are agent-control routes).
  { name: '1736010000000-NetworkScan', marker: `to_regclass('public.network_scan_job') IS NOT NULL AND ${col('vulnerability', 'finding_type')}` },
  { name: '1736014000000-VulnIntel', marker: `to_regclass('public.vuln_finding') IS NOT NULL AND to_regclass('public.vuln_inventory_part') IS NOT NULL` },
  { name: '1736015000000-AgentWebCategoriesKind', marker: checkMentions('agent_artifact_release', 'ARTIFACT_KIND_WEB_CATEGORIES') },
  { name: '1736020000000-AgentDnsFilterCommands', marker: checkMentions('agent_command', 'APPLY_DNS_FILTER') },
  { name: '1736030000000-AccessZtna', marker: `to_regclass('public.access_gateway') IS NOT NULL AND to_regclass('public.access_rule') IS NOT NULL` },
  // Decision 14 F1: device control.
  { name: '1736040000000-AgentDeviceControlCommands', marker: `${checkMentions('agent_command', 'APPLY_DEVICE_CONTROL')} AND ${checkMentions('response_action', 'ALLOW_DEVICE_TEMPORARILY')}` },
  { name: '1736050000000-DeviceControl', marker: `to_regclass('public.device_control_policy') IS NOT NULL` },
  // Decision 14, batch F3: configuration enforcement.
  { name: '1736062000000-AgentConfigCommands', marker: `${checkMentions('agent_command', 'APPLY_CONFIG_BASELINE')} AND ${checkMentions('response_action', 'APPLY_CONFIG_BASELINE')}` },
  { name: '1736063000000-ConfigEnforcement', marker: `to_regclass('public.config_baseline') IS NOT NULL AND to_regclass('public.config_assignment') IS NOT NULL` },
  { name: '1736064000000-AgentFirewallCommands', marker: checkMentions('agent_command', 'APPLY_FIREWALL_POLICY') },
  { name: '1736066000000-HostFirewall', marker: `to_regclass('public.firewall_policy') IS NOT NULL AND to_regclass('public.firewall_rollout') IS NOT NULL` },
  { name: '1736082000000-Experience', marker: `to_regclass('public.experience_sample') IS NOT NULL AND to_regclass('public.experience_alert') IS NOT NULL` },
  // Decision 14 D2: remote assistance.
  { name: '1736083000000-AgentAssistCommands', marker: `${checkMentions('agent_command', 'START_ASSIST_SESSION')} AND ${checkMentions('response_action', 'START_ASSIST_SESSION')}` },
  { name: '1736084000000-AssistSessions', marker: `to_regclass('public.assist_session') IS NOT NULL AND to_regclass('public.assist_relay') IS NOT NULL AND to_regclass('public.assist_setting') IS NOT NULL` },
  // Decision 15, lane vulnmgmt: dispositions, observations, SLA, container images.
  { name: '1736090000000-VulnMgmt', marker: `to_regclass('public.container_image') IS NOT NULL AND to_regclass('public.vuln_disposition') IS NOT NULL AND to_regclass('public.vuln_epss') IS NOT NULL` },
  // Decision 15, detect lane: SCAN_DEVICE, detect tables and the `cancelled` command status.
  { name: '1736091000000-AgentScanDeviceCommand', marker: checkMentions('agent_command', 'SCAN_DEVICE') },
  { name: '1736092000000-DetectLane', marker: `to_regclass('public.detect_av_scan') IS NOT NULL AND to_regclass('public.detect_telemetry_profile') IS NOT NULL AND ${checkMentions('agent_command', 'cancelled')}` },
  // Decision 15 (itops): on-demand patch assessment.
  { name: '1736093000000-AgentAssessPatchesCommand', marker: checkMentions('agent_command', 'ASSESS_PATCHES') },
  { name: '1736093100000-ItOps', marker: `to_regclass('public.itops_patch_rollout') IS NOT NULL AND to_regclass('public.itops_assessment') IS NOT NULL` },
  // Decision 15, lane vulnmgmt: COLLECT_CONTAINER_IMAGES.
  { name: '1736093200000-AgentContainerCommands', marker: checkMentions('agent_command', 'COLLECT_CONTAINER_IMAGES') },
  { name: '1736094000000-SocWorkflow', marker: `to_regclass('public.incident_event') IS NOT NULL AND to_regclass('public.ti_match') IS NOT NULL` },
  // Decision 15: endpoint DLP commands and the perimeter and DLP tables.
  { name: '1736095000000-AgentDlpCommands', marker: checkMentions('agent_command', 'APPLY_DLP_POLICY') },
  { name: '1736096000000-PerimeterDlp', marker: `to_regclass('public.perimeter_rule') IS NOT NULL AND to_regclass('public.dlp_rollout') IS NOT NULL` },
  // Lane ti: the indicator-set artefact kind (proto 10).
  { name: '1736097000000-AgentIndicatorSetKind', marker: checkMentions('agent_artifact_release', 'ARTIFACT_KIND_INDICATOR_SET') },
  { name: '1736098000000-ThreatIntelProduction', marker: `to_regclass('public.ti_allow') IS NOT NULL AND to_regclass('public.ti_device_set') IS NOT NULL` },
  // Lane agentctl: agent control and guardrails commands.
  { name: '1736099000000-AgentGuardCommands', marker: checkMentions('agent_command', 'SET_UNINSTALL_CODE') },
  { name: '1736099100000-AgentGuard', marker: `to_regclass('public.agent_guard_decision') IS NOT NULL AND to_regclass('public.agent_rollout') IS NOT NULL` },
  // Lane pipeline: event loss counters and the event-store cursor (docs/agent/EVENT-PIPELINE.md).
  { name: '1736101700000-EventPipeline', marker: `to_regclass('public.agent_event_loss') IS NOT NULL AND to_regclass('public.event_store_cursor') IS NOT NULL` },
  // Lane idp: sessions, API tokens, access tickets (docs/agent/IDENTITY.md).
  { name: '1736101800000-IdentitySignIn', marker: `to_regclass('public.auth_session') IS NOT NULL AND to_regclass('public.access_user_ticket') IS NOT NULL` },
  // Decision 17 (lane appctl): App Control commands, tables and the app_control kill switch.
  { name: '1736101900000-AgentAppControlCommands', marker: checkMentions('agent_command', 'APPLY_APP_CONTROL_POLICY') },
  { name: '1736101900100-AppControl', marker: `to_regclass('public.app_control_policy') IS NOT NULL AND to_regclass('public.app_control_rollout') IS NOT NULL` },
  // Decision 17 (lane bitransom): BitLocker commands and the gated ENABLE_BITLOCKER action.
  { name: '1736102500000-AgentBitLockerCommands', marker: `${checkMentions('agent_command', 'ENABLE_BITLOCKER')} AND ${checkMentions('response_action', 'ENABLE_BITLOCKER')}` },
  { name: '1736102500100-BitLockerRansomware', marker: `to_regclass('public.bitlocker_recovery_key') IS NOT NULL AND to_regclass('public.bitlocker_recovery_request') IS NOT NULL` },
];

/** A CHECK constraint on `table` whose definition names `value` (widened closed sets). */
function checkMentions(table: string, value: string): string {
  return `EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = to_regclass('public.${table}') AND contype = 'c' AND pg_get_constraintdef(oid) LIKE '%${value}%')`;
}

function col(table: string, column: string): string {
  return `EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = to_regclass('public.${table}') AND attname = '${column}' AND NOT attisdropped)`;
}

/** One row per migration: name, applied (boolean). Fixed text: no parameters. */
export const MIGRATION_MARKERS_SQL = `SELECT m.name, m.applied FROM (VALUES\n${
  AGENT_CONTROL_MIGRATIONS.map((m) => `  ('${m.name}', (${m.marker}))`).join(',\n')
}\n) AS m(name, applied)`;

export function migrationProblems(rows: Array<{ name: string; applied: boolean | string }> | null | undefined): ReadinessProblem[] {
  if (!rows || rows.length === 0) return [{ check: 'migrations', severity: 'error', detail: 'Could not read the schema to check migrations.' }];
  const missing = AGENT_CONTROL_MIGRATIONS.map((m) => m.name)
    .filter((name) => { const r = rows.find((x) => x.name === name); return !r || !(r.applied === true || r.applied === 't' || r.applied === 'true'); });
  return missing.length
    ? [{ check: 'migrations', severity: 'error', detail: `Not applied: ${missing.join(', ')}. Run the migrations (npm run migration:run) as the owner role.` }]
    : [];
}

export function buildReport(problems: ReadinessProblem[], ran: readonly string[], now = new Date()): ReadinessReport {
  return {
    ready: !problems.some((p) => p.severity === 'error'),
    checked_at: now.toISOString(),
    checks: ran.map((check) => ({ check, ok: !problems.some((p) => p.check === check && p.severity === 'error') })),
    problems,
  };
}

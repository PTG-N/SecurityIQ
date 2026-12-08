/**
 * The approved endpoint-query catalogue.
 *
 * ══════════════════════════════════════════════════════════════════════════════
 * THE CENTRAL CONSTRAINT — read this before adding anything
 *
 * This is a CLOSED SET, for exactly the same reason `action-catalogue.ts` is a
 * closed set. osquery SQL and Velociraptor VQL are not "read-only queries";
 * they are languages that can read arbitrary files (`SELECT * FROM file`),
 * enumerate credential material metadata, trigger file carving, and in VQL's
 * case execute programs. A surface that forwards a browser-supplied query
 * string to either engine is a remote-execution platform, whatever the HTTP
 * verb says.
 *
 * Therefore:
 *   · Callers pass a query KEY, never query text.
 *   · Parameters are bound, never interpolated, and are validated against a
 *     declared type and pattern before binding.
 *   · Adding a query means adding a reviewed entry here — deliberately more
 *     friction than passing a string.
 * ══════════════════════════════════════════════════════════════════════════════
 */

export type QueryBackend = 'osquery' | 'velociraptor' | 'wazuh';

export type QueryCategory =
  | 'process' | 'network' | 'user' | 'software' | 'service'
  | 'persistence' | 'file' | 'system' | 'forensics';

export interface QueryParameterSpec {
  name: string;
  type: 'string' | 'number' | 'hash' | 'path';
  required: boolean;
  description: string;
}

export interface ApprovedQuery {
  key: string;
  title: string;
  description: string;
  backend: QueryBackend;
  category: QueryCategory;
  /** Platforms this query can answer on. `*` means any. */
  platforms: ('windows' | 'darwin' | 'linux' | '*')[];
  /** The capability a caller must hold. Forensics is heavier than state. */
  capability: 'endpoint:live_query' | 'endpoint:forensics';
  /** osquery SQL, with $name placeholders bound by the executor. */
  sql?: string;
  /** Velociraptor artefact name — a definition that already exists server-side. */
  artifact?: string;
  /**
   * True when the SQL cannot be written once because osquery's table differs
   * per platform. The executor MUST call `softwareQueryFor(platform)`; there is
   * no `sql` to fall back to, so forgetting fails loudly instead of shipping a
   * placeholder to an endpoint.
   */
  platformResolvedSql?: boolean;
  parameters: QueryParameterSpec[];
  /**
   * What an analyst learns from this, in one line. Shown in the UI so the
   * person running a query against someone's laptop knows why.
   */
  rationale: string;
}

const PATH_PARAM: QueryParameterSpec = {
  name: 'path', type: 'path', required: true, description: 'Absolute file path',
};

/**
 * osquery queries.
 *
 * Every one is a SELECT against an osquery virtual table with an explicit
 * column list and a LIMIT. `SELECT *` is avoided so that an osquery upgrade
 * adding a column cannot silently widen what SecurityIQ ships to a browser.
 */
const OSQUERY_QUERIES: ApprovedQuery[] = [
  {
    key: 'processes.running',
    title: 'Running processes',
    description: 'Every running process with its parent, path, user and start time.',
    backend: 'osquery', category: 'process', platforms: ['*'],
    capability: 'endpoint:live_query',
    sql: `SELECT p.pid, p.parent AS ppid, p.name, p.path, p.cmdline,
                 u.username AS user, p.start_time, p.state
            FROM processes p LEFT JOIN users u ON p.uid = u.uid
           LIMIT 500`,
    parameters: [],
    rationale: 'The live answer to "what is running on this machine right now", which sampled telemetry cannot give.',
  },
  {
    key: 'processes.by_name',
    title: 'Processes by name',
    description: 'Running processes whose image name matches.',
    backend: 'osquery', category: 'process', platforms: ['*'],
    capability: 'endpoint:live_query',
    sql: `SELECT p.pid, p.parent AS ppid, p.name, p.path, p.cmdline,
                 u.username AS user, p.start_time
            FROM processes p LEFT JOIN users u ON p.uid = u.uid
           WHERE p.name = $name LIMIT 200`,
    parameters: [{ name: 'name', type: 'string', required: true, description: 'Process image name' }],
    rationale: 'Confirms whether a process seen in a detection is still alive before acting on it.',
  },
  {
    key: 'network.listening_ports',
    title: 'Listening ports',
    description: 'Ports open for connections, with the owning process.',
    backend: 'osquery', category: 'network', platforms: ['*'],
    capability: 'endpoint:live_query',
    sql: `SELECT l.pid, p.name AS process, l.port, l.protocol, l.address, l.family
            FROM listening_ports l LEFT JOIN processes p ON l.pid = p.pid
           WHERE l.port != 0 LIMIT 300`,
    parameters: [],
    rationale: 'An unexpected listener is one of the cheapest indicators of a backdoor or an unmanaged service.',
  },
  {
    key: 'network.open_sockets',
    title: 'Open network connections',
    description: 'Established and outbound sockets with the owning process.',
    backend: 'osquery', category: 'network', platforms: ['*'],
    capability: 'endpoint:live_query',
    sql: `SELECT s.pid, p.name AS process, s.local_address, s.local_port,
                 s.remote_address, s.remote_port, s.protocol, s.state
            FROM process_open_sockets s LEFT JOIN processes p ON s.pid = p.pid
           WHERE s.remote_address NOT IN ('', '0.0.0.0', '::') LIMIT 300`,
    parameters: [],
    rationale: 'Answers "is this machine talking to the address in the alert, right now".',
  },
  {
    key: 'users.logged_in',
    title: 'Logged-in users',
    description: 'Active interactive and remote sessions.',
    backend: 'osquery', category: 'user', platforms: ['*'],
    capability: 'endpoint:live_query',
    sql: `SELECT user, tty, host, time, type FROM logged_in_users LIMIT 100`,
    parameters: [],
    rationale: 'Establishes WHO was on the machine when the behaviour occurred.',
  },
  {
    key: 'users.accounts',
    title: 'Local user accounts',
    description: 'Local accounts, including ones created for persistence.',
    backend: 'osquery', category: 'user', platforms: ['*'],
    capability: 'endpoint:live_query',
    sql: `SELECT uid, gid, username, description, directory, shell FROM users LIMIT 300`,
    parameters: [],
    rationale: 'A new local administrator is a classic persistence and privilege-escalation artefact.',
  },
  {
    key: 'software.installed',
    title: 'Installed software',
    description: 'Installed packages and applications.',
    backend: 'osquery', category: 'software', platforms: ['*'],
    capability: 'endpoint:live_query',
    // osquery's software tables are platform-specific; the executor resolves
    // the right one from the endpoint's platform rather than UNION-ing tables
    // that do not exist on the target and failing the whole query. There is
    // deliberately no `sql` here — see `platformResolvedSql`.
    platformResolvedSql: true,
    parameters: [],
    rationale: 'Confirms what is actually installed, independent of the inventory Wazuh cached hours ago.',
  },
  {
    key: 'services.running',
    title: 'Services / daemons',
    description: 'Installed services and their start mode.',
    backend: 'osquery', category: 'service', platforms: ['*'],
    capability: 'endpoint:live_query',
    sql: `SELECT name, path, status, start_type, user_account FROM services LIMIT 400`,
    parameters: [],
    rationale: 'Services are the most common Windows persistence mechanism after run keys.',
  },
  {
    key: 'persistence.startup_items',
    title: 'Startup items',
    description: 'Anything configured to run at boot or logon.',
    backend: 'osquery', category: 'persistence', platforms: ['*'],
    capability: 'endpoint:live_query',
    sql: `SELECT name, path, args, type, source, status, username
            FROM startup_items LIMIT 300`,
    parameters: [],
    rationale: 'Directly answers MITRE T1547 — Boot or Logon Autostart Execution.',
  },
  {
    key: 'persistence.scheduled_tasks',
    title: 'Scheduled tasks',
    description: 'Windows scheduled tasks.',
    backend: 'osquery', category: 'persistence', platforms: ['windows'],
    capability: 'endpoint:live_query',
    sql: `SELECT name, action, path, enabled, state, last_run_time, next_run_time
            FROM scheduled_tasks LIMIT 300`,
    parameters: [],
    rationale: 'MITRE T1053.005 — Scheduled Task persistence.',
  },
  {
    key: 'persistence.crontab',
    title: 'Cron jobs',
    description: 'Cron entries across users.',
    backend: 'osquery', category: 'persistence', platforms: ['linux', 'darwin'],
    capability: 'endpoint:live_query',
    sql: `SELECT event, minute, hour, day_of_month, month, day_of_week, command, path
            FROM crontab LIMIT 300`,
    parameters: [],
    rationale: 'MITRE T1053.003 — Cron persistence.',
  },
  {
    key: 'file.by_path',
    title: 'File details',
    description: 'Metadata for one file path.',
    backend: 'osquery', category: 'file', platforms: ['*'],
    capability: 'endpoint:live_query',
    sql: `SELECT path, directory, filename, size, mode, uid, gid,
                 btime, mtime, ctime, type
            FROM file WHERE path = $path LIMIT 10`,
    parameters: [PATH_PARAM],
    rationale: 'Confirms a file named in a detection still exists, and when it was written.',
  },
  {
    key: 'file.hash',
    title: 'File hash',
    description: 'SHA-256 of one file path.',
    backend: 'osquery', category: 'file', platforms: ['*'],
    capability: 'endpoint:live_query',
    sql: `SELECT path, sha256, md5 FROM hash WHERE path = $path LIMIT 10`,
    parameters: [PATH_PARAM],
    rationale: 'Turns a suspicious path into a hash that can be blocked or looked up.',
  },
  {
    key: 'system.info',
    title: 'System information',
    description: 'Hostname, hardware, OS build and uptime.',
    backend: 'osquery', category: 'system', platforms: ['*'],
    capability: 'endpoint:live_query',
    sql: `SELECT hostname, uuid, cpu_brand, physical_memory,
                 hardware_vendor, hardware_model, hardware_serial
            FROM system_info LIMIT 1`,
    parameters: [],
    rationale: 'Confirms the machine answering is the machine the analyst meant.',
  },
];

/**
 * Velociraptor artefact collections.
 *
 * Named artefacts only. Each already exists and was reviewed on the
 * Velociraptor server; SecurityIQ never ships VQL text for these. They are
 * gated behind `endpoint:forensics` rather than `endpoint:live_query` because
 * they are slow, they can be large, and they remove evidence from a machine.
 */
const VELOCIRAPTOR_QUERIES: ApprovedQuery[] = [
  {
    key: 'forensics.pstree',
    title: 'Process tree (forensic)',
    description: 'Full process tree with command lines and hashes.',
    backend: 'velociraptor', category: 'forensics', platforms: ['*'],
    capability: 'endpoint:forensics',
    artifact: 'Generic.System.Pstree',
    parameters: [],
    rationale: 'The parent-child chain sampled telemetry cannot reconstruct after the fact.',
  },
  {
    key: 'forensics.netstat',
    title: 'Network connections (forensic)',
    description: 'Sockets with owning process, collected as an artefact.',
    backend: 'velociraptor', category: 'forensics', platforms: ['*'],
    capability: 'endpoint:forensics',
    artifact: 'Generic.Network.Netstat',
    parameters: [],
    rationale: 'Preserves connection state as evidence rather than as a transient reading.',
  },
  {
    key: 'forensics.prefetch',
    title: 'Windows Prefetch',
    description: 'Execution evidence for binaries that have since been deleted.',
    backend: 'velociraptor', category: 'forensics', platforms: ['windows'],
    capability: 'endpoint:forensics',
    artifact: 'Windows.Forensics.Prefetch',
    parameters: [],
    rationale: 'Proves a binary ran even after it was removed — MITRE T1070 defence evasion.',
  },
  {
    key: 'forensics.usn_journal',
    title: 'NTFS USN journal',
    description: 'File creation and deletion history.',
    backend: 'velociraptor', category: 'forensics', platforms: ['windows'],
    capability: 'endpoint:forensics',
    artifact: 'Windows.Forensics.Usn',
    parameters: [],
    rationale: 'Reconstructs what was written and deleted, and when — the ransomware timeline.',
  },
  {
    key: 'forensics.autoruns',
    title: 'Autoruns',
    description: 'Comprehensive persistence enumeration.',
    backend: 'velociraptor', category: 'forensics', platforms: ['windows'],
    capability: 'endpoint:forensics',
    artifact: 'Windows.Sysinternals.Autoruns',
    parameters: [],
    rationale: 'Broader than osquery startup_items; covers the persistence locations attackers actually use.',
  },
  {
    key: 'forensics.file_collect',
    title: 'Collect a file',
    description: 'Retrieve one file from the endpoint as evidence.',
    backend: 'velociraptor', category: 'forensics', platforms: ['*'],
    capability: 'endpoint:forensics',
    artifact: 'Generic.Collectors.File',
    parameters: [PATH_PARAM],
    rationale: 'Acquires the sample so it can be scanned and retained — the input to ClamAV analysis.',
  },
];

export const APPROVED_QUERIES: ApprovedQuery[] = [
  ...OSQUERY_QUERIES,
  ...VELOCIRAPTOR_QUERIES,
];

const BY_KEY = new Map(APPROVED_QUERIES.map((q) => [q.key, q]));

export function findApprovedQuery(key: string): ApprovedQuery | undefined {
  return BY_KEY.get(key);
}

/**
 * Platform-specific software table.
 *
 * osquery does not have one `installed_software` table; it has four, and
 * querying the wrong one errors the whole request rather than returning
 * nothing. Resolving it from the endpoint's known platform is more honest than
 * a UNION that fails on every platform but one.
 */
export function softwareQueryFor(platform: string): string {
  switch (platform) {
    case 'windows':
      return `SELECT name, version, publisher AS source FROM programs LIMIT 500`;
    case 'darwin':
      return `SELECT name, bundle_short_version AS version, path AS source
                FROM apps LIMIT 500`;
    default:
      return `SELECT name, version, 'deb/rpm' AS source FROM deb_packages
               UNION ALL
              SELECT name, version, 'rpm' AS source FROM rpm_packages LIMIT 500`;
  }
}

export interface QueryValidation {
  valid: boolean;
  errors: string[];
  query?: ApprovedQuery;
}

const PATTERNS: Record<string, RegExp> = {
  hash: /^[a-fA-F0-9]{64}$/,
  path: /^(\/|[A-Za-z]:\\).+/,
  // Process/file names. Deliberately narrow: no quotes, no semicolons, no
  // whitespace tricks. Binding makes injection impossible anyway; this is the
  // second layer, and second layers are the ones that hold when the first is
  // refactored by someone who did not read this comment.
  string: /^[\w .\-+@()\\/:]{1,256}$/,
};

/**
 * Validate a query request against its catalogue entry.
 *
 * Unknown parameters are rejected as firmly as invalid ones: an unexpected key
 * is how a caller smuggles a value into a backend the type system never saw.
 */
export function validateQuery(
  key: string,
  parameters: Record<string, unknown> = {},
  platform?: string,
): QueryValidation {
  const query = BY_KEY.get(key);
  if (!query) {
    return {
      valid: false,
      errors: [
        `Unknown query '${key}'. Endpoint queries are a closed set; arbitrary SQL and VQL are never accepted. `
        + `Allowed keys: ${APPROVED_QUERIES.map((q) => q.key).join(', ')}.`,
      ],
    };
  }

  const errors: string[] = [];

  if (platform && !query.platforms.includes('*') && !query.platforms.includes(platform as any)) {
    errors.push(
      `'${key}' cannot answer on ${platform}. It is defined for ${query.platforms.join(', ')}.`,
    );
  }

  for (const p of query.parameters) {
    const value = parameters[p.name];
    if (value === undefined || value === null || value === '') {
      if (p.required) errors.push(`Missing required parameter '${p.name}' (${p.description}).`);
      continue;
    }
    if (p.type === 'number') {
      if (Number.isNaN(Number(value))) errors.push(`Parameter '${p.name}' must be a number.`);
      continue;
    }
    const pattern = PATTERNS[p.type];
    if (pattern && !pattern.test(String(value))) {
      errors.push(`Parameter '${p.name}' is not a valid ${p.type}.`);
    }
  }

  const allowed = new Set(query.parameters.map((p) => p.name));
  for (const k of Object.keys(parameters)) {
    if (!allowed.has(k)) {
      errors.push(
        `Unexpected parameter '${k}' for ${key}. Only ${[...allowed].join(', ') || 'no parameters'} accepted.`,
      );
    }
  }

  return { valid: errors.length === 0, errors, query };
}

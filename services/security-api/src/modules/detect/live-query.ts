/**
 * The approved live-query catalogue (decision 15): one entry per query id of
 * the agent's collect module (internal/modules/collect/spec.go), with typed,
 * optional result filters applied on the server to the rows the agent
 * returns. There is no query language: a run is a catalogue id plus filters
 * of fixed kinds, each bounded. Dependency-free.
 */

export type FilterKind = 'text' | 'port' | 'ip' | 'bool';

export interface QueryFilter {
  name: string;
  kind: FilterKind;
  /** Row fields the filter is compared with. */
  fields: string[];
  /** text: case-insensitive substring; port/ip/bool: equality. */
  description: string;
}

export interface ApprovedQuery {
  id: string;
  title: string;
  description: string;
  platforms: string[];
  columns: string[];
  filters: QueryFilter[];
}

const ALL = ['windows', 'linux', 'darwin'];
const t = (name: string, fields: string[], description: string): QueryFilter => ({ name, kind: 'text', fields, description });
const port = (name: string, fields: string[]): QueryFilter => ({ name, kind: 'port', fields, description: 'TCP/UDP port, 0-65535' });
const ip = (name: string, fields: string[]): QueryFilter => ({ name, kind: 'ip', fields, description: 'IPv4 or IPv6 address' });

export const LIVE_QUERY_CATALOGUE: ApprovedQuery[] = [
  { id: 'processes', title: 'Running processes', description: 'pid, parent, user, executable and redacted command line', platforms: ALL,
    columns: ['pid', 'ppid', 'name', 'path', 'user', 'cmdline'],
    filters: [t('name_contains', ['name', 'path'], 'process name or path contains'), t('user', ['user'], 'user contains'),
      t('cmdline_contains', ['cmdline'], 'command line contains')] },
  { id: 'listening_ports', title: 'Listening ports', description: 'Listening TCP and bound UDP sockets with owning process', platforms: ALL,
    columns: ['protocol', 'address', 'port', 'pid', 'process'],
    filters: [port('port', ['port']), t('process_contains', ['process', 'name'], 'owning process contains')] },
  { id: 'network_connections', title: 'Network connections', description: 'Open TCP connections with owning process', platforms: ALL,
    columns: ['protocol', 'local_address', 'local_port', 'remote_address', 'remote_port', 'state', 'pid', 'process'],
    filters: [ip('remote_address', ['remote_address']), port('remote_port', ['remote_port']), t('process_contains', ['process', 'name'], 'owning process contains')] },
  { id: 'logged_in_users', title: 'Logged-in users', description: 'Interactive and remote sessions', platforms: ALL,
    columns: ['user', 'tty', 'host', 'time'], filters: [t('user', ['user'], 'user contains')] },
  { id: 'users', title: 'Local users', description: 'Local user accounts', platforms: ALL,
    columns: ['username', 'uid', 'shell', 'disabled'], filters: [t('username', ['username'], 'user name contains')] },
  { id: 'local_admins', title: 'Local administrators', description: 'Members of the local administrator groups', platforms: ALL,
    columns: ['username', 'group'], filters: [t('username', ['username'], 'user name contains')] },
  { id: 'installed_software', title: 'Installed software', description: 'Installed packages and applications', platforms: ALL,
    columns: ['name', 'version', 'publisher', 'source'], filters: [t('name_contains', ['name'], 'name contains'), t('publisher', ['publisher'], 'publisher contains')] },
  { id: 'services', title: 'Services', description: 'Services and daemons with state and start mode', platforms: ALL,
    columns: ['name', 'display_name', 'state', 'start_mode', 'path'], filters: [t('name_contains', ['name', 'display_name'], 'name contains'),
      t('state', ['state'], 'state contains')] },
  { id: 'scheduled_tasks', title: 'Scheduled tasks', description: 'Task Scheduler tasks, cron entries, systemd timers, launchd calendar jobs',
    platforms: ALL, columns: ['source', 'name', 'command', 'schedule', 'state'], filters: [t('name_contains', ['name', 'command'], 'name or command contains')] },
  { id: 'startup_items', title: 'Startup items', description: 'Run keys, startup folders, systemd wants, XDG autostart, launch agents and daemons',
    platforms: ALL, columns: ['source', 'name', 'path', 'args'], filters: [t('name_contains', ['name', 'path'], 'name or path contains')] },
  { id: 'kernel_modules', title: 'Kernel modules and drivers', description: 'Loaded kernel modules, kernel extensions or drivers', platforms: ALL,
    columns: ['name', 'state', 'size'], filters: [t('name_contains', ['name'], 'name contains')] },
  { id: 'usb_devices', title: 'USB devices', description: 'Attached USB devices', platforms: ALL,
    columns: ['vendor_id', 'product_id', 'serial', 'name'], filters: [t('name_contains', ['name', 'vendor_id', 'product_id'], 'name or id contains')] },
  { id: 'dns_cache', title: 'DNS cache', description: 'Resolver cache entries (Windows only)', platforms: ['windows'],
    columns: ['name', 'type', 'data'], filters: [t('name_contains', ['name'], 'name contains')] },
  { id: 'browser_extensions', title: 'Browser extensions', description: 'Chrome, Edge and Firefox extensions per user profile', platforms: ALL,
    columns: ['browser', 'user', 'profile', 'id', 'name', 'version'], filters: [t('name_contains', ['name', 'id'], 'name or id contains'),
      t('browser', ['browser'], 'browser contains')] },
];

export function findQuery(id: string): ApprovedQuery | undefined {
  return LIVE_QUERY_CATALOGUE.find((q) => q.id === id);
}

const IPV4 = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/;
const IPV6 = /^[0-9a-fA-F:]{2,39}$/;

/** Validate filters against the query; returns normalised filters or errors. */
export function parseFilters(q: ApprovedQuery, input: unknown): { filters: Record<string, string | number | boolean>; errors: string[] } {
  const errors: string[] = [];
  const filters: Record<string, string | number | boolean> = {};
  if (input === undefined || input === null) return { filters, errors };
  if (typeof input !== 'object' || Array.isArray(input)) return { filters, errors: ['filters must be an object'] };
  for (const [name, raw] of Object.entries(input as Record<string, unknown>)) {
    const f = q.filters.find((x) => x.name === name);
    if (!f) { errors.push(`filter "${name.slice(0, 40)}" is not defined for query ${q.id}`); continue; }
    if (raw === '' || raw === null || raw === undefined) continue;
    switch (f.kind) {
      case 'text':
        if (typeof raw !== 'string' || raw.length > 128 || /[\u0000-\u001f]/.test(raw)) errors.push(`${name}: text of at most 128 characters`);
        else filters[name] = raw;
        break;
      case 'port': {
        const n = typeof raw === 'string' && /^\d{1,5}$/.test(raw) ? Number(raw) : raw;
        if (typeof n !== 'number' || !Number.isInteger(n) || n < 0 || n > 65535) errors.push(`${name}: a port 0-65535`);
        else filters[name] = n;
        break;
      }
      case 'ip':
        if (typeof raw !== 'string' || !(IPV4.test(raw) || (IPV6.test(raw) && raw.includes(':')))) errors.push(`${name}: an IP address`);
        else filters[name] = raw.toLowerCase();
        break;
      case 'bool':
        if (typeof raw !== 'boolean') errors.push(`${name}: true or false`);
        else filters[name] = raw;
        break;
    }
  }
  return { filters, errors };
}

/** Apply validated filters to rows (all must match). */
export function applyFilters(q: ApprovedQuery, rows: unknown[], filters: Record<string, string | number | boolean>): unknown[] {
  const active = Object.entries(filters);
  if (!active.length) return rows;
  return rows.filter((row) => {
    if (typeof row !== 'object' || row === null) return false;
    const r = row as Record<string, unknown>;
    return active.every(([name, want]) => {
      const f = q.filters.find((x) => x.name === name)!;
      return f.fields.some((field) => {
        const v = r[field];
        if (v === undefined || v === null) return false;
        if (f.kind === 'text') return String(v).toLowerCase().includes(String(want).toLowerCase());
        if (f.kind === 'port') return Number(v) === want;
        return String(v).toLowerCase() === String(want);
      });
    });
  });
}

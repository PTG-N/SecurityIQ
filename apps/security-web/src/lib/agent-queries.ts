/**
 * The SecurityIQ agent's closed query catalogue (collect module,
 * agent/securityiq-agent/internal/modules/collect/spec.go). The console sends
 * a query id in RUN_APPROVED_QUERY; there is no query text anywhere.
 */
export interface AgentQuery { id: string; description: string; scheduledByDefault?: string }

export const AGENT_QUERIES: AgentQuery[] = [
  { id: 'processes', description: 'Running processes: pid, parent, user, executable, redacted command line' },
  { id: 'listening_ports', description: 'Listening TCP and bound UDP sockets with owning process' },
  { id: 'network_connections', description: 'Open TCP connections with owning process' },
  { id: 'logged_in_users', description: 'Interactive and remote sessions' },
  { id: 'users', description: 'Local user accounts' },
  { id: 'local_admins', description: 'Members of the local administrator groups' },
  { id: 'installed_software', description: 'Installed packages and applications' },
  { id: 'services', description: 'Services and daemons with state and start mode' },
  { id: 'scheduled_tasks', description: 'Task Scheduler tasks, cron entries, systemd timers, launchd calendar jobs', scheduledByDefault: '6h' },
  { id: 'startup_items', description: 'Autostart entries: Run keys, startup folders, systemd wants, XDG autostart, launch agents', scheduledByDefault: '6h' },
  { id: 'kernel_modules', description: 'Loaded kernel modules, kernel extensions or drivers', scheduledByDefault: '24h' },
  { id: 'usb_devices', description: 'Attached USB devices' },
  { id: 'dns_cache', description: 'Resolver cache entries (Windows only)' },
  { id: 'browser_extensions', description: 'Chrome, Edge and Firefox extensions per user profile', scheduledByDefault: '24h' },
];

/** Command states after which nothing more will happen. */
export const TERMINAL_COMMAND_STATES = ['succeeded', 'failed', 'rejected', 'unsupported', 'expired'];

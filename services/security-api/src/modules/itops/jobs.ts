/**
 * The read-only agent job catalogue (decision 15): each job is one query id
 * of the collect module's RUN_APPROVED_QUERY
 * (docs/agent/proposals/collect-policy-and-catalogue.md section 2). No SQL,
 * no parameter beyond the id, no approval needed (read-only). Forensic
 * artefact collection is not here: it takes data off the device and needs
 * a two-person approval (COLLECT_ARTEFACT through the response flow).
 */
export interface AgentJobSpec { id: string; title: string; platforms: string[]; maxRows: number }

const ALL = ['windows', 'linux', 'darwin'];
export const AGENT_JOB_CATALOGUE: AgentJobSpec[] = [
  { id: 'processes', title: 'Running processes', platforms: ALL, maxRows: 5000 },
  { id: 'listening_ports', title: 'Listening ports', platforms: ALL, maxRows: 2000 },
  { id: 'network_connections', title: 'Network connections', platforms: ALL, maxRows: 5000 },
  { id: 'logged_in_users', title: 'Logged-in users', platforms: ALL, maxRows: 500 },
  { id: 'users', title: 'Local user accounts', platforms: ALL, maxRows: 2000 },
  { id: 'local_admins', title: 'Local administrators', platforms: ALL, maxRows: 500 },
  { id: 'installed_software', title: 'Installed software', platforms: ALL, maxRows: 10000 },
  { id: 'services', title: 'Services', platforms: ALL, maxRows: 5000 },
  { id: 'scheduled_tasks', title: 'Scheduled tasks', platforms: ALL, maxRows: 5000 },
  { id: 'startup_items', title: 'Startup items', platforms: ALL, maxRows: 5000 },
  { id: 'kernel_modules', title: 'Kernel modules and drivers', platforms: ALL, maxRows: 5000 },
  { id: 'usb_devices', title: 'USB devices', platforms: ALL, maxRows: 500 },
  { id: 'dns_cache', title: 'DNS client cache', platforms: ['windows'], maxRows: 2000 },
  { id: 'browser_extensions', title: 'Browser extensions', platforms: ALL, maxRows: 5000 },
];

export function jobSpec(id: string): AgentJobSpec | undefined {
  return AGENT_JOB_CATALOGUE.find((j) => j.id === id);
}

/** Job state from the command row (and the job row's own cancel). */
export function jobState(jobState: string, commandStatus: string | null | undefined): string {
  if (jobState === 'cancelled') return 'cancelled';
  switch (commandStatus) {
    case 'queued': return 'pending';
    case 'delivered': case 'accepted': return 'running';
    case 'succeeded': return 'succeeded';
    case 'failed': case 'rejected': case 'unsupported': return 'failed';
    case 'expired': return 'expired';
    case 'cancelled': return 'cancelled';
    default: return 'unknown';
  }
}

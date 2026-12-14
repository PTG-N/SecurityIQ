'use client';

/**
 * SecurityIQ agent status badge (healthy, offline, outdated, revoked,
 * isolated, no_agent; endpoint-management agent-status.ts).
 *
 * no_agent is coloured as severely as offline on purpose. A device with no
 * agent produces no findings, and a neutral grey badge invites the reader to
 * scan past it as "fine", when it is the least-protected row on the page.
 */
const TONE: Record<string, string> = {
  healthy: 'bg-emerald-50 text-emerald-700 border border-emerald-200',
  offline: 'bg-red-50 text-red-700 border border-red-200',
  outdated: 'bg-amber-50 text-amber-800 border border-amber-200',
  isolated: 'bg-sky-50 text-sky-700 border border-sky-200',
  revoked: 'bg-slate-100 text-slate-600 border border-slate-200',
  no_agent: 'bg-red-50 text-red-700 border border-red-200',
};

export function AgentPill({ status }: { status: string | null | undefined }) {
  const key = status && TONE[status] ? status : 'no_agent';
  return <span className={`pill ${TONE[key]}`}>{key.replace(/_/g, ' ')}</span>;
}

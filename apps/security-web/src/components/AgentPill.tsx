'use client';

/**
 * Agent lifecycle badge.
 *
 * NO_AGENT is coloured as severely as OFFLINE on purpose. A device with no
 * agent produces no findings, and a neutral grey badge invites the reader to
 * scan past it as "fine" — when it is the least-protected row on the page.
 */
const TONE: Record<string, string> = {
  ACTIVE: 'bg-emerald-50 text-emerald-700 border border-emerald-200',
  OFFLINE: 'bg-red-50 text-red-700 border border-red-200',
  UPGRADE_REQUIRED: 'bg-amber-50 text-amber-800 border border-amber-200',
  ENROLL: 'bg-sky-50 text-sky-700 border border-sky-200',
  DISABLED: 'bg-slate-100 text-slate-600 border border-slate-200',
  DECOMMISSIONED: 'bg-slate-100 text-slate-500 border border-slate-200',
  NO_AGENT: 'bg-red-50 text-red-700 border border-red-200',
};

export function AgentPill({ state }: { state: string | null | undefined }) {
  const key = state ?? 'NO_AGENT';
  return (
    <span className={`pill ${TONE[key] ?? TONE.NO_AGENT}`}>
      {key === 'NO_AGENT' ? 'no agent' : key.toLowerCase().replace(/_/g, ' ')}
    </span>
  );
}

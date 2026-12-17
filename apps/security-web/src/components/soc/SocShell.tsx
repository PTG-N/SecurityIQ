'use client';

import Link from 'next/link';
import { usePathname } from 'next/navigation';
import { PageHeader, Shell } from '@/components/Shell';
import { SEV_CLASS, SLA_CLASS, TLP_CLASS } from '@/lib/soc';

const TABS = [
  { href: '/soc', label: 'Overview' },
  { href: '/soc/alerts', label: 'Alerts' },
  { href: '/soc/incidents', label: 'Incidents' },
  { href: '/soc/threat-intel', label: 'Threat intelligence' },
  { href: '/soc/attack-paths', label: 'Attack paths' },
];

/** Shell + header + the SOC section's tab bar (one nav entry in the shell). */
export function SocShell({ title, subtitle, actions, children }: {
  title: string; subtitle?: string; actions?: React.ReactNode; children: React.ReactNode;
}) {
  const pathname = usePathname();
  return (
    <Shell>
      <PageHeader title={title} subtitle={subtitle}>{actions}</PageHeader>
      <nav aria-label="SOC" className="px-8 bg-white border-b border-slate-200 flex gap-1 overflow-x-auto">
        {TABS.map((t) => {
          const active = t.href === '/soc' ? pathname === '/soc' : pathname.startsWith(t.href);
          return (
            <Link key={t.href} href={t.href} aria-current={active ? 'page' : undefined}
              className={`px-3 py-2.5 text-sm whitespace-nowrap border-b-2 focus:outline-none focus-visible:ring-2 focus-visible:ring-sky-500 ${
                active ? 'border-sky-500 text-slate-900 font-medium' : 'border-transparent text-slate-500 hover:text-slate-900'}`}>
              {t.label}
            </Link>
          );
        })}
      </nav>
      <div className="p-8 space-y-6">{children}</div>
    </Shell>
  );
}

export function Sev({ s }: { s?: string | null }) {
  return <span className={`pill ${SEV_CLASS[s ?? 'info'] ?? SEV_CLASS.info}`}>{s ?? '—'}</span>;
}
export function Sla({ s, due }: { s: string; due?: string }) {
  const label = { within: 'Within SLA', at_risk: 'At risk', breached: 'Breached', met: 'Met', missed: 'Missed' }[s] ?? s;
  return <span className={`pill ${SLA_CLASS[s] ?? ''}`} title={due ? `Due ${new Date(due).toLocaleString()}` : undefined}>{label}</span>;
}
export function TlpPill({ t }: { t: string }) {
  return <span className={`pill ${TLP_CLASS[t] ?? ''}`}>TLP:{t.toUpperCase()}</span>;
}
export function DataState({ s }: { s?: string }) {
  if (!s || s === 'LIVE') return null;
  return <span className="pill bg-slate-100 text-slate-600">{s === 'NO DATA' ? 'No data yet' : s}</span>;
}

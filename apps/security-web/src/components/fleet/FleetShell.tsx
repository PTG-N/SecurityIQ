'use client';

import Link from 'next/link';
import { usePathname } from 'next/navigation';
import { useQuery } from '@tanstack/react-query';
import { api, isSignedIn } from '@/lib/api';
import { PageHeader, Shell } from '@/components/Shell';
import { hasCap } from '@/lib/fleet-core';

/**
 * The caller's capabilities, from the same `['me']` query the Shell uses
 * (one request, shared cache). Actions are hidden or disabled with the same
 * rule as the navigation: the capability, or `*`.
 */
export function useCaps() {
  const { data, isLoading } = useQuery({
    queryKey: ['me'],
    queryFn: () => api('/api/v1/auth/me'),
    enabled: typeof window !== 'undefined' && isSignedIn(),
  });
  const caps: string[] = data?.capabilities ?? [];
  return { caps, loading: isLoading, can: (c: string) => hasCap(caps, c) };
}

const TABS = [
  { href: '/agent-fleet', label: 'Overview' },
  { href: '/agent-fleet/devices', label: 'Devices' },
  { href: '/agent-fleet/tokens', label: 'Enrolment tokens' },
  { href: '/agent-fleet/policies', label: 'Policies' },
  { href: '/agent-fleet/releases', label: 'Releases' },
  { href: '/agent-fleet/software', label: 'Software' },
  { href: '/agent-fleet/evidence', label: 'Evidence' },
  { href: '/agent-fleet/key-rotation', label: 'Key rotation' },
  // Lane agentctl: agent control and guardrails.
  { href: '/agent-fleet/fleet-control', label: 'Fleet control' },
  { href: '/agent-fleet/guardrails', label: 'Guardrails' },
];

/** Shell + header + the section's own tab bar (the shell has one nav entry). */
export function FleetShell({ title, subtitle, actions, children }: {
  title: string; subtitle?: string; actions?: React.ReactNode; children: React.ReactNode;
}) {
  const pathname = usePathname() ?? '';
  return (
    <Shell>
      <PageHeader title={title} subtitle={subtitle}>{actions}</PageHeader>
      <nav aria-label="Agent Fleet" className="px-8 bg-white border-b border-slate-200 flex gap-1 overflow-x-auto">
        {TABS.map((t) => {
          const active = t.href === '/agent-fleet' ? pathname === t.href : pathname.startsWith(t.href);
          return (
            <Link
              key={t.href}
              href={t.href}
              aria-current={active ? 'page' : undefined}
              className={`px-3 py-2.5 text-sm whitespace-nowrap border-b-2 focus:outline-none focus-visible:ring-2 focus-visible:ring-sky-500 ${
                active ? 'border-sky-500 text-slate-900 font-medium' : 'border-transparent text-slate-500 hover:text-slate-900'
              }`}
            >
              {t.label}
            </Link>
          );
        })}
      </nav>
      <div className="p-8 space-y-6">{children}</div>
    </Shell>
  );
}

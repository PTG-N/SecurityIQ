'use client';

import Link from 'next/link';
import { usePathname, useRouter } from 'next/navigation';
import { useQuery } from '@tanstack/react-query';
import { api, getToken, isSignedIn, loadSession, signOut } from '@/lib/api';
import { useEffect, useState } from 'react';

/**
 * Navigation is capability-driven, not role-driven: a link appears because the
 * caller holds the capability behind it. Roles are configuration; capabilities
 * are the contract.
 */
const NAV = [
  { href: '/', label: 'Overview', capability: null },
  { href: '/endpoints', label: 'Endpoints', capability: 'endpoint:read' },
  { href: '/endpoint-security', label: 'Endpoint Security', capability: 'behavior:read' },
  { href: '/soc', label: 'SOC', capability: 'behavior:read' },
  { href: '/threat-intel', label: 'Threat Intelligence', capability: 'behavior:read' },
  { href: '/detection-rules', label: 'Detection Rules', capability: 'behavior:read' },
  { href: '/endpoint-management', label: 'Endpoint Management', capability: 'endpoint:read' },
  { href: '/it-ops', label: 'IT Operations', capability: 'endpoint:read' },
  { href: '/agent-fleet', label: 'Agent Fleet', capability: 'endpoint:read' },
  { href: '/access', label: 'Access', capability: 'endpoint:read' },
  { href: '/device-control', label: 'Device Control', capability: 'endpoint:read' },
  { href: '/configuration', label: 'Configuration', capability: 'endpoint:read' },
  { href: '/firewall', label: 'Host Firewall', capability: 'endpoint:read' },
  { href: '/app-control', label: 'App Control', capability: 'endpoint:read' },
  { href: '/experience', label: 'Experience', capability: 'endpoint:read' },
  { href: '/perimeter', label: 'Perimeter', capability: 'endpoint:read' },
  { href: '/data-protection', label: 'Data Protection', capability: 'endpoint:read' },
  { href: '/assist', label: 'Remote Assistance', capability: 'endpoint:read' },
  { href: '/agents', label: 'AI Agents', capability: 'agent:read' },
  { href: '/cases', label: 'Risk Cases', capability: 'risk:read' },
  { href: '/vulnerability', label: 'Vulnerability', capability: 'risk:read' },
  { href: '/compliance', label: 'Compliance', capability: 'report:read' },
  { href: '/governance', label: 'Governance', capability: 'policy:read' },
  { href: '/audit', label: 'Audit', capability: 'audit:read' },
  { href: '/identity', label: 'Identity', capability: 'user:write' },
];

export function Shell({ children }: { children: React.ReactNode }) {
  const pathname = usePathname();
  const router = useRouter();

  // Lane idp: a development token (pilot mode) or an identity-provider session cookie.
  const [ready, setReady] = useState(false);
  const { data: me, isError } = useQuery({
    queryKey: ['me'],
    queryFn: () => api('/api/v1/auth/me'),
    enabled: ready && isSignedIn(),
  });

  useEffect(() => {
    if (typeof window === 'undefined') return;
    if (getToken()) { setReady(true); return; }
    loadSession().then((s) => (s ? setReady(true) : router.replace('/login')));
  }, [router]);

  if (isError) return null;

  const caps: string[] = me?.capabilities ?? [];
  const visible = NAV.filter((n) => !n.capability || caps.includes(n.capability) || caps.includes('*'));

  return (
    <div className="min-h-screen flex">
      <aside className="w-60 shrink-0 bg-ink text-slate-300 flex flex-col">
        <div className="px-5 py-5 border-b border-white/10">
          <div className="text-white font-semibold tracking-tight">
            Security<span className="text-sky-400">IQ</span>
          </div>
          <div className="text-[11px] text-slate-400 mt-0.5">
            Endpoint + AI Agent Intelligence
          </div>
        </div>

        <nav className="flex-1 py-3">
          {visible.map((item) => {
            const active = pathname === item.href || (item.href !== '/' && pathname.startsWith(item.href));
            return (
              <Link
                key={item.href}
                href={item.href}
                className={`block px-5 py-2 text-sm transition-colors ${
                  active ? 'bg-white/10 text-white border-l-2 border-sky-400' : 'hover:bg-white/5 hover:text-white'
                }`}
              >
                {item.label}
              </Link>
            );
          })}
        </nav>

        <div className="px-5 py-4 border-t border-white/10 text-xs">
          <div className="text-white">{me?.displayName ?? '—'}</div>
          <div className="text-slate-400 mt-0.5">{me?.roleLabels?.join(', ') ?? ''}</div>
          <div className="text-slate-500 mt-1">{caps.length} capabilities</div>
          <button
            onClick={async () => {
              const idpLogout = await signOut();
              if (idpLogout) window.location.href = idpLogout; else router.replace('/login');
            }}
            className="mt-3 text-slate-400 hover:text-white underline underline-offset-2"
          >
            Sign out
          </button>
        </div>
      </aside>

      <main className="flex-1 min-w-0 overflow-x-auto">{children}</main>
    </div>
  );
}

export function PageHeader({ title, subtitle, children }: {
  title: string; subtitle?: string; children?: React.ReactNode;
}) {
  return (
    <div className="px-8 pt-7 pb-5 border-b border-slate-200 bg-white flex items-start justify-between">
      <div>
        <h1 className="text-xl font-semibold tracking-tight">{title}</h1>
        {subtitle && <p className="text-sm text-slate-500 mt-1 max-w-3xl">{subtitle}</p>}
      </div>
      {children}
    </div>
  );
}

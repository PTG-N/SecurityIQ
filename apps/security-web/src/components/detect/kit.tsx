'use client';

/**
 * Small building blocks for the detect pages (decision 15): a generic table,
 * an error line, a sub-navigation and a tab strip. Everything shown comes
 * from the SecurityIQ API; nothing is invented when a value is missing.
 */
import Link from 'next/link';
import { usePathname } from 'next/navigation';
import { ApiError } from '@/lib/api';

export function fmt(v: unknown): string {
  if (v === null || v === undefined || v === '') return '—';
  if (typeof v === 'boolean') return v ? 'yes' : 'no';
  if (typeof v === 'string' && /^\d{4}-\d{2}-\d{2}T/.test(v)) return new Date(v).toLocaleString();
  if (Array.isArray(v)) return v.map(fmt).join(', ');
  if (typeof v === 'object') return JSON.stringify(v);
  return String(v);
}

export function errorText(e: unknown): string {
  if (e instanceof ApiError) {
    const p = e.problem ?? {};
    return [p.title, typeof p.detail === 'string' ? p.detail : null, typeof p.message === 'string' ? p.message : null]
      .filter(Boolean).join(': ') || `Request failed (${e.status})`;
  }
  return String((e as any)?.message ?? e);
}

export function ErrorLine({ error }: { error: unknown }) {
  if (!error) return null;
  return <div className="text-sm text-red-700 bg-red-50 border border-red-200 rounded px-3 py-2">{errorText(error)}</div>;
}

export interface Column<T> { key: string; label: string; render?: (row: T) => React.ReactNode }

export function DataTable<T extends Record<string, any>>({ rows, columns, empty, rowKey }: {
  rows: T[] | undefined | null; columns: Column<T>[]; empty?: string; rowKey?: (r: T, i: number) => string;
}) {
  if (!rows || !rows.length) return <p className="text-sm text-slate-500 py-4">{empty ?? 'No data reported by the SecurityIQ agents.'}</p>;
  return (
    <div className="overflow-x-auto">
      <table className="data">
        <thead><tr>{columns.map((c) => <th key={c.key}>{c.label}</th>)}</tr></thead>
        <tbody>
          {rows.map((r, i) => (
            <tr key={rowKey ? rowKey(r, i) : i}>
              {columns.map((c) => <td key={c.key} className="align-top">{c.render ? c.render(r) : fmt(r[c.key])}</td>)}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

const SUBNAV = [
  { href: '/endpoint-security', label: 'Overview' },
  { href: '/endpoint-security/av', label: 'Antivirus' },
  { href: '/endpoint-security/malware', label: 'Malware scanning' },
  { href: '/endpoint-security/protection', label: 'Protection' },
  { href: '/endpoint-security/ransomware', label: 'Ransomware' },
  { href: '/endpoint-security/live-query', label: 'Live query' },
  { href: '/endpoint-security/telemetry-profiles', label: 'Telemetry profiles' },
  { href: '/endpoint-security/hunt', label: 'Threat hunting' },
];

export function SecuritySubnav() {
  const path = usePathname();
  return (
    <div className="px-8 pt-3 flex gap-1 flex-wrap border-b border-slate-200 bg-white">
      {SUBNAV.map((s) => (
        <Link key={s.href} href={s.href}
          className={`text-sm px-3 py-2 -mb-px border-b-2 ${path === s.href ? 'border-sky-500 text-slate-900' : 'border-transparent text-slate-500 hover:text-slate-800'}`}>
          {s.label}
        </Link>
      ))}
    </div>
  );
}

export function Tabs({ tabs, value, onChange }: { tabs: { id: string; label: string }[]; value: string; onChange: (id: string) => void }) {
  return (
    <div className="flex gap-1 flex-wrap border-b border-slate-200 mb-4">
      {tabs.map((t) => (
        <button key={t.id} onClick={() => onChange(t.id)}
          className={`text-sm px-3 py-2 -mb-px border-b-2 ${value === t.id ? 'border-sky-500 text-slate-900' : 'border-transparent text-slate-500 hover:text-slate-800'}`}>
          {t.label}
        </button>
      ))}
    </div>
  );
}

export function Pill({ value }: { value: string | null | undefined }) {
  const v = String(value ?? 'unknown');
  const tone = /^(healthy|protected|ok|completed|in_sync|clean|quarantined|restored|succeeded|LIVE)$/.test(v) ? 'bg-emerald-50 text-emerald-700'
    : /^(malicious|failed|error|compromised_or_silent|drift|critical|high|not_installed|quarantine_failed|expired)$/.test(v) ? 'bg-red-50 text-red-700'
      : /^(pending|running|degraded|attention|suspicious|medium|offline|unknown|not_remediated|cancelled|incomplete|unavailable|NO DATA)$/.test(v)
        ? 'bg-amber-50 text-amber-700' : 'bg-slate-100 text-slate-700';
  return <span className={`pill ${tone}`}>{v}</span>;
}

export const inputClass = 'border border-slate-300 rounded px-2 py-1.5 text-sm';
export const buttonClass = 'text-sm px-3 py-1.5 rounded border border-slate-300 hover:bg-slate-50 disabled:opacity-50';
export const primaryButtonClass = 'text-sm px-3 py-1.5 rounded bg-sky-600 text-white hover:bg-sky-700 disabled:opacity-50';

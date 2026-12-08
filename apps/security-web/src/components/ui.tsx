'use client';

import { bandClass, formatBand } from '@/lib/bands';

export function Band({ value, scale = 'risk' }: { value?: string; scale?: 'identity' | 'risk' | 'state' }) {
  return <span className={`pill ${bandClass(value, scale)}`}>{formatBand(value)}</span>;
}

export function Card({ title, action, children, className = '' }: {
  title?: string; action?: React.ReactNode; children: React.ReactNode; className?: string;
}) {
  return (
    <div className={`card ${className}`}>
      {title && (
        <div className="card-header">
          <h2 className="card-title">{title}</h2>
          {action}
        </div>
      )}
      <div className="card-body">{children}</div>
    </div>
  );
}

export function Stat({ label, value, sub, tone = 'default' }: {
  label: string; value: React.ReactNode; sub?: string;
  tone?: 'default' | 'good' | 'warn' | 'bad';
}) {
  const toneClass = {
    default: 'text-slate-900', good: 'text-emerald-600',
    warn: 'text-amber-600', bad: 'text-red-600',
  }[tone];
  return (
    <div className="card px-5 py-4">
      <div className="text-xs text-slate-500 uppercase tracking-wide">{label}</div>
      <div className={`text-2xl font-semibold mt-1 ${toneClass}`}>{value}</div>
      {sub && <div className="text-xs text-slate-500 mt-1">{sub}</div>}
    </div>
  );
}

export function Empty({ message, hint }: { message: string; hint?: string }) {
  return (
    <div className="text-center py-12">
      <p className="text-sm text-slate-500">{message}</p>
      {hint && <p className="text-xs text-slate-400 mt-2 max-w-md mx-auto">{hint}</p>}
    </div>
  );
}

export function Loading() {
  return <div className="text-sm text-slate-400 py-8 text-center">Loading…</div>;
}

/** Score with its weighted-contribution breakdown, so a number is never
 *  presented without the arithmetic that produced it. */
export function ScoreBreakdown({ contributions, base, adjustments, final, label }: {
  contributions: any[]; base?: number; adjustments?: any[]; final?: number; label?: string;
}) {
  return (
    <table className="w-full text-sm">
      <thead>
        <tr className="text-xs text-slate-500 uppercase tracking-wide">
          <th className="text-left font-medium pb-2">{label ?? 'Component'}</th>
          <th className="text-right font-medium pb-2">Score</th>
          <th className="text-right font-medium pb-2">Weight</th>
          <th className="text-right font-medium pb-2">Weighted</th>
        </tr>
      </thead>
      <tbody>
        {contributions?.map((c) => (
          <tr key={c.key} className="border-t border-slate-100">
            <td className="py-2 text-slate-700">{c.label}</td>
            <td className="py-2 text-right">{c.score}</td>
            <td className="py-2 text-right text-slate-500">{c.weight}</td>
            <td className="py-2 text-right font-medium">{c.weighted}</td>
          </tr>
        ))}
        {base !== undefined && (
          <tr className="border-t border-slate-200">
            <td colSpan={3} className="py-2 text-slate-500">Base score</td>
            <td className="py-2 text-right font-medium">{base}</td>
          </tr>
        )}
        {adjustments?.map((a, i) => (
          <tr key={i}>
            <td colSpan={3} className="py-1.5 text-xs text-slate-500 pl-3">{a.reason}</td>
            <td className={`py-1.5 text-right text-xs font-medium ${a.delta < 0 ? 'text-red-600' : 'text-emerald-600'}`}>
              {a.delta > 0 ? '+' : ''}{a.delta}
            </td>
          </tr>
        ))}
        {final !== undefined && (
          <tr className="border-t-2 border-slate-300">
            <td colSpan={3} className="py-2 font-semibold">Final</td>
            <td className="py-2 text-right font-semibold text-base">{final}</td>
          </tr>
        )}
      </tbody>
    </table>
  );
}

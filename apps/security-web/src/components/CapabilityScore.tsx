'use client';

import { useState } from 'react';

/**
 * The capability indicator (Phase 12).
 *
 * ── WHY THE GAP IS RENDERED, NOT JUST THE SCORE ──────────────────────────────
 * A bare "4/5" invites the reader to fill in the missing fifth with optimism.
 * The remaining segments are drawn in a muted tone AND the shortfall is stated
 * in words underneath, because the number alone is the part people quote and
 * the words are the part that keeps the quote honest.
 */
export function CapabilityScore({ assessment, tone }: {
  assessment: any;
  tone: 'edr' | 'prevention';
}) {
  const [open, setOpen] = useState(false);
  const filled = Math.round(assessment.score);
  const max = assessment.maximum ?? 5;

  const barColor = tone === 'edr' ? 'bg-sky-500' : 'bg-amber-500';

  return (
    <div className="card">
      <div className="card-header">
        <h2 className="card-title">{assessment.label}</h2>
        <button
          onClick={() => setOpen((v) => !v)}
          className="text-xs text-slate-500 hover:text-slate-800 underline underline-offset-2"
        >
          {open ? 'Hide detail' : 'Show detail'}
        </button>
      </div>

      <div className="card-body">
        <div className="flex items-baseline gap-3">
          <span className="text-3xl font-semibold">{assessment.score}</span>
          <span className="text-slate-400 text-lg">/ {max}</span>
          <span className="text-xs text-slate-500">target ≈ {assessment.target}</span>
        </div>

        <div className="flex gap-1 mt-3">
          {Array.from({ length: max }).map((_, i) => (
            <div
              key={i}
              className={`h-2 flex-1 rounded ${i < filled ? barColor : 'bg-slate-200'}`}
              title={i < filled ? 'covered' : 'not covered'}
            />
          ))}
        </div>

        <p className="text-sm text-slate-600 mt-4">{assessment.statement}</p>

        {assessment.disclaimer && (
          <p className="text-xs text-amber-800 bg-amber-50 border border-amber-200 rounded px-3 py-2 mt-3">
            {assessment.disclaimer}
          </p>
        )}

        {open && (
          <div className="mt-4 border-t border-slate-100 pt-4">
            <table className="data">
              <thead>
                <tr>
                  <th>Capability</th>
                  <th className="text-right">Score</th>
                  <th>What is covered</th>
                  {tone === 'prevention' && <th>Remaining gap</th>}
                </tr>
              </thead>
              <tbody>
                {assessment.capabilities.map((c: any) => (
                  <tr key={c.key}>
                    <td className="font-medium">{c.name}</td>
                    <td className="text-right">
                      <span className={c.score <= 1 ? 'text-red-600 font-semibold' : ''}>
                        {c.score}
                      </span>
                    </td>
                    <td className="text-slate-600 text-xs">
                      {c.implementation}
                      {c.components?.length ? (
                        <div className="text-slate-400 mt-1">{c.components.join(' · ')}</div>
                      ) : null}
                      {c.verification ? (
                        <div className="text-slate-400 mt-1">Verified: {c.verification}</div>
                      ) : null}
                    </td>
                    {tone === 'prevention' && (
                      <td className="text-slate-600 text-xs">{c.remainingGap}</td>
                    )}
                  </tr>
                ))}
              </tbody>
            </table>

            {assessment.limitations?.length ? (
              <div className="mt-4">
                <div className="text-xs font-medium text-slate-500 uppercase tracking-wide mb-2">
                  Known limitations
                </div>
                <ul className="text-xs text-slate-600 space-y-1.5 list-disc pl-4">
                  {assessment.limitations.map((l: string, i: number) => <li key={i}>{l}</li>)}
                </ul>
              </div>
            ) : null}
          </div>
        )}

        {assessment.gaps?.length ? (
          <ul className="text-[11px] text-slate-500 mt-4 pt-3 border-t border-slate-100 space-y-1">
            {assessment.gaps.map((g: string, i: number) => <li key={i}><sup>{i + 1}</sup> {g}</li>)}
          </ul>
        ) : null}
      </div>
    </div>
  );
}

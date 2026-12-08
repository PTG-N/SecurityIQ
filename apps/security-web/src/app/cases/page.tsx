'use client';

import { useQuery } from '@tanstack/react-query';
import { useState } from 'react';
import { api } from '@/lib/api';
import { PageHeader, Shell } from '@/components/Shell';
import { Band, Card, Empty, Loading, ScoreBreakdown } from '@/components/ui';

export default function CasesPage() {
  const [selected, setSelected] = useState<string | null>(null);
  const list = useQuery({ queryKey: ['cases'], queryFn: () => api('/api/v1/risk/cases') });
  const detail = useQuery({
    queryKey: ['case', selected],
    queryFn: () => api(`/api/v1/risk/cases/${selected}`),
    enabled: !!selected,
  });

  const breakdown = detail.data?.case?.scoreBreakdown;

  return (
    <Shell>
      <PageHeader
        title="Risk Cases"
        subtitle="Residual risk is inherent risk gated by identity confidence, then reduced by verified controls. Controls reduce the score; they never reduce the evidence severity."
      />

      <div className="p-8 space-y-6">
        <Card title="Open cases">
          {list.isLoading ? <Loading /> : !list.data?.items?.length ? (
            <Empty message="No risk cases." hint="Open an endpoint and press “Assess risk”." />
          ) : (
            <table className="data">
              <thead>
                <tr><th>Case</th><th>Subject</th><th>Inherent</th><th>Confidence</th><th>Residual</th><th>Band</th><th>Priority</th><th>SLA</th></tr>
              </thead>
              <tbody>
                {list.data.items.map((c: any) => (
                  <tr key={c.caseKey}>
                    <td>
                      <button onClick={() => setSelected(c.caseKey)} className="text-sky-700 hover:underline font-medium">
                        {c.caseKey}
                      </button>
                      <div className="text-xs text-slate-500">{c.title}</div>
                    </td>
                    <td className="mono text-slate-500">{c.subjectId}</td>
                    <td>{Number(c.inherentScore).toFixed(2)}</td>
                    <td className="text-slate-500">{Number(c.identityConfidence).toFixed(1)}</td>
                    <td className="font-semibold">{Number(c.residualScore).toFixed(1)}</td>
                    <td><Band value={c.band} /></td>
                    <td><Band value={c.priority} scale="state" /></td>
                    <td className="text-xs">
                      {c.sla?.acknowledgeBreached
                        ? <span className="text-red-600">ack breached</span>
                        : <span className="text-slate-500">{c.sla?.ageMinutes}m old</span>}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </Card>

        {breakdown && (
          <div className="grid grid-cols-2 gap-6">
            <Card title="Composite risk">
              <ScoreBreakdown
                contributions={breakdown.contributions}
                base={breakdown.inherentScore}
                final={breakdown.residualScore}
              />
              <div className="mt-4 pt-3 border-t border-slate-100 text-sm space-y-1">
                <div className="flex justify-between">
                  <span className="text-slate-500">Confidence gate (× {breakdown.identityConfidence}%)</span>
                  <span className="font-medium">{breakdown.confidenceAdjustedScore}</span>
                </div>
                <p className="text-xs text-slate-500 pt-1">
                  High confidence increases trust in the score rather than adding risk.
                </p>
              </div>
            </Card>

            <div className="space-y-6">
              <Card title="Control waterfall">
                {breakdown.waterfall?.length ? (
                  <table className="w-full text-sm">
                    <tbody>
                      {breakdown.waterfall.map((s: any, i: number) => (
                        <tr key={i} className="border-b border-slate-100">
                          <td className="py-2">{s.control}</td>
                          <td className="py-2 text-right">
                            {s.applied
                              ? <span className="text-emerald-600 font-medium">{s.impact}</span>
                              : <span className="text-xs text-amber-700">no credit</span>}
                          </td>
                          <td className="py-2 text-right font-medium">{s.runningScore}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                ) : <Empty message="No controls apply to this subject." />}
                {breakdown.waterfall?.some((s: any) => !s.applied) && (
                  <p className="text-xs text-amber-700 mt-3">
                    {breakdown.waterfall.filter((s: any) => !s.applied).map((s: any) => s.reason).join(' ')}
                  </p>
                )}
              </Card>

              <Card title="Decision rationale">
                <ul className="text-xs text-slate-600 space-y-1.5 list-disc pl-4">
                  {(breakdown.priorityRationale ?? []).map((r: string, i: number) => <li key={i}>{r}</li>)}
                </ul>
                <div className="mt-3 pt-3 border-t border-slate-100">
                  <div className="text-xs font-medium text-slate-700 mb-1.5">Standing constraints</div>
                  <ul className="text-xs text-slate-500 space-y-1 list-disc pl-4">
                    {(breakdown.constraints ?? []).map((c: string, i: number) => <li key={i}>{c}</li>)}
                  </ul>
                </div>
              </Card>
            </div>
          </div>
        )}
      </div>
    </Shell>
  );
}

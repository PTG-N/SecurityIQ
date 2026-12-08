'use client';

import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useState } from 'react';
import { api } from '@/lib/api';
import { PageHeader, Shell } from '@/components/Shell';
import { Band, Card, Empty, Loading, ScoreBreakdown, Stat } from '@/components/ui';

export default function AgentsPage() {
  const queryClient = useQueryClient();
  const [selected, setSelected] = useState<string | null>(null);

  const list = useQuery({ queryKey: ['agents'], queryFn: () => api('/api/v1/agents') });
  const detail = useQuery({
    queryKey: ['agent', selected],
    queryFn: () => api(`/api/v1/agents/${selected}`),
    enabled: !!selected,
  });

  const rescore = useMutation({
    mutationFn: (key: string) => api(`/api/v1/agents/${key}/rescore`, {
      method: 'POST', body: JSON.stringify({ identityConfidence: 90 }),
    }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['agents'] });
      queryClient.invalidateQueries({ queryKey: ['agent', selected] });
    },
  });

  const inv = list.data?.inventory;

  return (
    <Shell>
      <PageHeader
        title="AI Agents"
        subtitle="An AI agent is an accountable, observable actor — not merely another process. Risk is the explainable gap between approved intent and consequential observed behaviour."
      />

      <div className="p-8 space-y-6">
        {inv && (
          <div className="grid grid-cols-5 gap-4">
            <Stat label="Known" value={inv.known} tone="good" />
            <Stat label="Unowned" value={inv.unowned} sub="no accountable human" tone={inv.unowned ? 'warn' : 'good'} />
            <Stat label="Shadow" value={inv.shadow} sub="discovered, never registered" tone={inv.shadow ? 'bad' : 'good'} />
            <Stat label="Constrained" value={inv.constrained} sub="capability limited" />
            <Stat label="Owned" value={`${inv.ownedPct}%`} tone={inv.ownedPct >= 98 ? 'good' : 'warn'} />
          </div>
        )}

        <Card title="Agent inventory">
          {list.isLoading ? <Loading /> : !list.data?.items?.length ? (
            <Empty message="No AI agents registered." hint="Run `npm run seed` to load the demonstration agent." />
          ) : (
            <table className="data">
              <thead>
                <tr><th>Agent</th><th>Owner</th><th>Model / runtime</th><th>Risk</th><th>Band</th><th>State</th><th></th></tr>
              </thead>
              <tbody>
                {list.data.items.map((a: any) => (
                  <tr key={a.agentKey}>
                    <td>
                      <button onClick={() => setSelected(a.agentKey)} className="text-sky-700 hover:underline font-medium">
                        {a.name}
                      </button>
                      <div className="mono text-slate-400">{a.agentKey}</div>
                    </td>
                    <td className="text-slate-600">{a.owner ?? <span className="text-red-600">unowned</span>}</td>
                    <td className="text-xs text-slate-500">{a.model} · {a.runtime}</td>
                    <td className="font-medium">{Number(a.agentRisk).toFixed(2)}</td>
                    <td><Band value={a.riskBand} /></td>
                    <td><Band value={a.inventoryState} scale="state" /></td>
                    <td>
                      <button
                        onClick={() => rescore.mutate(a.agentKey)}
                        disabled={rescore.isPending}
                        className="text-xs px-2 py-1 rounded border border-slate-300 hover:bg-slate-50"
                      >
                        Rescore
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </Card>

        {selected && detail.data && (
          <div className="grid grid-cols-2 gap-6">
            <Card title={`Risk breakdown — ${selected}`}>
              {detail.data.agent.riskBreakdown ? (
                <>
                  <div className="flex items-baseline gap-3 mb-4">
                    <span className="text-3xl font-semibold">{detail.data.agent.riskBreakdown.score}</span>
                    <Band value={detail.data.agent.riskBreakdown.band} />
                  </div>
                  <ScoreBreakdown
                    contributions={detail.data.agent.riskBreakdown.contributions}
                    base={detail.data.agent.riskBreakdown.rawScore}
                    adjustments={detail.data.agent.riskBreakdown.adjustments}
                    final={detail.data.agent.riskBreakdown.score}
                  />
                  <p className="text-xs text-slate-500 mt-3 pt-3 border-t border-slate-100">
                    {detail.data.agent.riskBreakdown.caveat}
                  </p>
                </>
              ) : <Empty message="Not scored yet — press Rescore." />}
            </Card>

            <div className="space-y-6">
              <Card title="Granted vs used">
                <div className="text-sm space-y-3">
                  <div>
                    <div className="text-xs text-slate-500 mb-1">Declared tools</div>
                    <div className="flex flex-wrap gap-1">
                      {detail.data.capabilityUse.granted.map((t: string) => (
                        <span key={t} className="pill bg-slate-100 text-slate-700">{t}</span>
                      ))}
                    </div>
                  </div>
                  {detail.data.capabilityUse.undeclaredUse.length > 0 && (
                    <div>
                      <div className="text-xs text-red-600 mb-1">Undeclared use — tool drift</div>
                      <div className="flex flex-wrap gap-1">
                        {detail.data.capabilityUse.undeclaredUse.map((t: string) => (
                          <span key={t} className="pill bg-red-50 text-red-700 border border-red-200">{t}</span>
                        ))}
                      </div>
                    </div>
                  )}
                  {detail.data.capabilityUse.unusedGrants.length > 0 && (
                    <div>
                      <div className="text-xs text-amber-700 mb-1">Granted but never used — over-permissioned</div>
                      <div className="flex flex-wrap gap-1">
                        {detail.data.capabilityUse.unusedGrants.map((t: string) => (
                          <span key={t} className="pill bg-amber-50 text-amber-800 border border-amber-200">{t}</span>
                        ))}
                      </div>
                    </div>
                  )}
                </div>
              </Card>

              <Card title="Recent trace">
                <table className="w-full text-xs">
                  <tbody>
                    {detail.data.recentActions.slice(0, 10).map((a: any) => (
                      <tr key={a.id} className="border-b border-slate-100">
                        <td className="py-1.5 text-slate-400">
                          {new Date(a.occurredAt).toLocaleTimeString()}
                        </td>
                        <td className="py-1.5">{a.actionType}</td>
                        <td className="py-1.5 mono">{a.tool ?? '—'}</td>
                        <td className="py-1.5">
                          <span className={`pill ${
                            a.policyDecision === 'block'
                              ? 'bg-red-50 text-red-700 border border-red-200'
                              : 'bg-emerald-50 text-emerald-700 border border-emerald-200'
                          }`}>{a.policyDecision}</span>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </Card>
            </div>
          </div>
        )}
      </div>
    </Shell>
  );
}

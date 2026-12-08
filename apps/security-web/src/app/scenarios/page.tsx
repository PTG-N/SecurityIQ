'use client';

import { useMutation, useQuery } from '@tanstack/react-query';
import { useState } from 'react';
import { api } from '@/lib/api';
import { PageHeader, Shell } from '@/components/Shell';
import { Card, Empty, Loading } from '@/components/ui';

const STATUS: Record<string, { label: string; cls: string; icon: string }> = {
  passed:  { label: 'passed',  cls: 'bg-emerald-50 text-emerald-700 border-emerald-200', icon: '✓' },
  failed:  { label: 'failed',  cls: 'bg-red-50 text-red-700 border-red-200',             icon: '✕' },
  blocked: { label: 'blocked', cls: 'bg-amber-50 text-amber-800 border-amber-200',       icon: '⊘' },
  info:    { label: 'info',    cls: 'bg-sky-50 text-sky-700 border-sky-200',             icon: 'i' },
  skipped: { label: 'skipped', cls: 'bg-slate-100 text-slate-500 border-slate-200',      icon: '–' },
};

const TONE: Record<string, string> = {
  good: 'text-emerald-600', warn: 'text-amber-600', bad: 'text-red-600', neutral: 'text-slate-900',
};

export default function ScenariosPage() {
  const [active, setActive] = useState<string | null>(null);
  const [results, setResults] = useState<Record<string, any>>({});
  const [fresh, setFresh] = useState(true);

  const list = useQuery({
    queryKey: ['scenarios'], queryFn: () => api('/api/v1/scenarios'), retry: false,
  });

  const run = useMutation({
    mutationFn: (key: string) =>
      api(`/api/v1/scenarios/${key}/run`, { method: 'POST', body: JSON.stringify({ fresh }) }),
    onSuccess: (data: any) => setResults((r) => ({ ...r, [data.scenario]: data })),
  });

  function execute(key: string) {
    setActive(key);
    run.mutate(key, { onSettled: () => setActive(null) });
  }

  return (
    <Shell>
      <PageHeader
        title="Live Scenarios"
        subtitle="Each scenario executes the real platform — connectors, policy engine, decision gates, risk engine and audit. Nothing here is simulated inside SecurityIQ."
      >
        <label className="flex items-center gap-2 text-sm text-slate-600">
          <input
            type="checkbox" checked={fresh} onChange={(e) => setFresh(e.target.checked)}
            className="rounded border-slate-300"
          />
          Reset state before running
        </label>
      </PageHeader>

      <div className="p-8 space-y-6">
        {list.isError ? (
          <Empty
            message="Your role does not hold scenario:run."
            hint="Sign in as ciso@securityiq.dev or admin@securityiq.dev."
          />
        ) : list.isLoading ? <Loading /> : (
          <div className="grid grid-cols-2 gap-4">
            {(list.data?.items ?? []).map((s: any) => {
              const result = results[s.key];
              const busy = active === s.key;
              return (
                <div key={s.key} className="card p-5 flex flex-col">
                  <div className="flex items-start justify-between gap-4">
                    <div className="min-w-0">
                      <h3 className="font-semibold text-slate-900">{s.title}</h3>
                      <p className="text-sm text-slate-500 mt-0.5">{s.subtitle}</p>
                    </div>
                    <button
                      onClick={() => execute(s.key)}
                      disabled={busy || run.isPending}
                      className="shrink-0 text-sm px-3 py-1.5 rounded bg-slate-900 text-white hover:bg-slate-700 disabled:opacity-40"
                    >
                      {busy ? 'Running…' : result ? 'Run again' : 'Run'}
                    </button>
                  </div>
                  <p className="text-xs text-slate-600 mt-3 pt-3 border-t border-slate-100 leading-relaxed">
                    <span className="font-medium text-slate-700">What this proves: </span>
                    {s.provesThat}
                  </p>
                  {result && (
                    <div className="mt-3 flex gap-4">
                      {result.headlines.map((h: any) => (
                        <div key={h.label}>
                          <div className={`text-lg font-semibold ${TONE[h.tone]}`}>{h.value}</div>
                          <div className="text-[11px] text-slate-500">{h.label}</div>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}

        {run.isError && (
          <div className="card border-red-300 bg-red-50 px-5 py-3 text-sm text-red-800">
            {(run.error as any)?.message ?? 'Scenario failed to run.'}
          </div>
        )}

        {Object.values(results).map((r: any) => (
          <Card
            key={r.scenario}
            title={r.title}
            action={
              <div className="flex items-center gap-3 text-xs text-slate-500">
                <span>{(r.durationMs / 1000).toFixed(1)}s</span>
                <span className={`pill ${
                  r.outcome === 'success' ? 'bg-emerald-50 text-emerald-700 border border-emerald-200'
                    : 'bg-amber-50 text-amber-800 border border-amber-200'
                }`}>{r.outcome}</span>
              </div>
            }
          >
            <div className="grid grid-cols-3 gap-4 mb-5">
              {r.headlines.map((h: any) => (
                <div key={h.label} className="border border-slate-200 rounded px-4 py-3">
                  <div className="text-xs text-slate-500 uppercase tracking-wide">{h.label}</div>
                  <div className={`text-2xl font-semibold mt-0.5 ${TONE[h.tone]}`}>{h.value}</div>
                  {h.sub && <div className="text-xs text-slate-500 mt-0.5">{h.sub}</div>}
                </div>
              ))}
            </div>

            <ol className="space-y-3">
              {r.steps.map((step: any, i: number) => {
                const st = STATUS[step.status] ?? STATUS.info;
                return (
                  <li key={step.id} className="flex gap-3">
                    <div className={`shrink-0 w-6 h-6 rounded-full border flex items-center justify-center text-xs font-semibold ${st.cls}`}>
                      {st.icon}
                    </div>
                    <div className="min-w-0 flex-1 pb-3 border-b border-slate-100 last:border-0">
                      <div className="flex items-baseline justify-between gap-3">
                        <span className="font-medium text-sm">{i + 1}. {step.title}</span>
                        <span className="text-xs text-slate-400 shrink-0">{step.durationMs}ms</span>
                      </div>
                      {/* Narrative first — this is what you say out loud. */}
                      <p className="text-sm text-slate-600 mt-1 leading-relaxed">{step.narrative}</p>
                      <p className="text-xs text-slate-500 mt-1.5 mono">{step.detail}</p>
                      {step.actor && (
                        <p className="text-xs text-slate-400 mt-1">acting as {step.actor}</p>
                      )}
                      {step.evidence && Object.keys(step.evidence).length > 0 && (
                        <table className="mt-2 text-xs">
                          <tbody>
                            {Object.entries(step.evidence).map(([k, v]) => (
                              <tr key={k}>
                                <td className="text-slate-500 pr-3 py-0.5 align-top whitespace-nowrap">{k}</td>
                                <td className="mono text-slate-700 py-0.5">
                                  {typeof v === 'object' ? JSON.stringify(v) : String(v)}
                                </td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      )}
                    </div>
                  </li>
                );
              })}
            </ol>

            <div className="mt-5 pt-4 border-t border-slate-100">
              <div className="text-xs font-medium text-slate-700 mb-2">Data sources used</div>
              <div className="flex flex-wrap gap-2">
                {r.dataSources.map((s: any) => (
                  <span
                    key={s.connector}
                    className={`pill ${s.live
                      ? 'bg-emerald-50 text-emerald-700 border border-emerald-200'
                      : 'bg-slate-100 text-slate-600 border border-slate-200'}`}
                  >
                    {s.connector}: {s.live ? 'live system' : 'contract mock'} — {s.url}
                  </span>
                ))}
              </div>
              <p className="text-xs text-slate-500 mt-2">
                Sources marked <strong>contract mock</strong> implement the vendor API shapes so the
                scenario is executable without provisioning the real systems. Point the
                <span className="mono"> *_API_URL </span> variables at real deployments and these
                same scenarios run unchanged.
              </p>
            </div>
          </Card>
        ))}
      </div>
    </Shell>
  );
}

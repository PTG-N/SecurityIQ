'use client';

import { useState } from 'react';
import { useMutation, useQuery } from '@tanstack/react-query';
import { api } from '@/lib/api';
import { PageHeader, Shell } from '@/components/Shell';
import { Card, Empty, Loading } from '@/components/ui';

/**
 * Threat hunting (Phase 8).
 *
 * Two panes, kept visually distinct because they answer different questions:
 *
 *   HISTORIC  the existing `/api/v1/hunt` search over stored events, alerts,
 *             vulnerabilities and assets. Fast, complete, and as fresh as the
 *             last sync.
 *   LIVE      an approved query put to one endpoint right now. Slower, narrower,
 *             and only possible when the endpoint is awake.
 *
 * There is no free-text query box for the live pane, and that is the point:
 * the analyst picks from a catalogue. Nothing typed into this page reaches
 * osquery SQL or Velociraptor VQL.
 */
export default function ThreatHuntPage() {
  const [filters, setFilters] = useState<Record<string, string>>({});
  const [submitted, setSubmitted] = useState<Record<string, string> | null>(null);

  const [deviceId, setDeviceId] = useState('');
  const [queryKey, setQueryKey] = useState('');
  const [reason, setReason] = useState('');
  const [params, setParams] = useState<Record<string, string>>({});

  const facets = useQuery({
    queryKey: ['hunt-facets'], queryFn: () => api('/api/v1/hunt/facets'), retry: false,
  });

  const catalogue = useQuery({
    queryKey: ['query-catalogue'],
    queryFn: () => api('/api/v1/endpoint-security/queries'),
    retry: false,
  });

  const endpoints = useQuery({
    queryKey: ['endpoints-list'], queryFn: () => api('/api/v1/endpoints'), retry: false,
  });

  const results = useQuery({
    queryKey: ['hunt', submitted],
    queryFn: () => api(`/api/v1/hunt?${new URLSearchParams(submitted!).toString()}`),
    enabled: !!submitted,
    retry: false,
  });

  const runLive = useMutation({
    mutationFn: () => api('/api/v1/endpoint-security/live-query', {
      method: 'POST',
      body: JSON.stringify({ deviceId, queryKey, parameters: params, reason }),
    }),
  });

  const selected = catalogue.data?.items?.find((q: any) => q.key === queryKey);
  const backends = catalogue.data?.backends ?? {};

  const set = (k: string, v: string) =>
    setFilters((f) => ({ ...f, [k]: v }));

  return (
    <Shell>
      <PageHeader
        title="Threat hunting"
        subtitle="Search stored security data, or put an approved question to a single endpoint."
      />

      <div className="p-8 space-y-6">
        {/* ── Historic ─────────────────────────────────────────────────────── */}
        <Card title="Historic search">
          <div className="grid grid-cols-4 gap-3">
            {[
              ['q', 'Free text'], ['hostname', 'Hostname'], ['user', 'User'],
              ['process', 'Process / command line'], ['ip', 'IP address'],
              ['cve', 'CVE'], ['technique', 'MITRE technique'],
            ].map(([key, label]) => (
              <div key={key}>
                <label className="text-xs text-slate-500 uppercase tracking-wide">{label}</label>
                <input
                  className="w-full mt-1 px-2.5 py-1.5 text-sm border border-slate-300 rounded"
                  value={filters[key] ?? ''}
                  onChange={(e) => set(key, e.target.value)}
                />
              </div>
            ))}
            <div>
              <label className="text-xs text-slate-500 uppercase tracking-wide">Severity</label>
              <select
                className="w-full mt-1 px-2.5 py-1.5 text-sm border border-slate-300 rounded bg-white"
                value={filters.severity ?? ''}
                onChange={(e) => set('severity', e.target.value)}
              >
                <option value="">Any</option>
                {(facets.data?.severities ?? []).map((s: string) => (
                  <option key={s} value={s}>{s}</option>
                ))}
              </select>
            </div>
          </div>

          <button
            onClick={() => setSubmitted(
              Object.fromEntries(Object.entries(filters).filter(([, v]) => v !== '')),
            )}
            className="mt-4 text-sm px-3 py-1.5 rounded bg-slate-900 text-white hover:bg-slate-700"
          >
            Search
          </button>
        </Card>

        {results.isFetching && <Loading />}

        {results.data && (
          <div className="space-y-4">
            {(['events', 'alerts', 'vulnerabilities', 'assets'] as const).map((domain) => {
              const r = results.data[domain];
              const state = results.data.dataState[domain];
              return (
                <Card
                  key={domain}
                  title={domain[0].toUpperCase() + domain.slice(1)}
                  action={
                    <span className="text-xs text-slate-500">
                      {state} · {r.total} match{r.total === 1 ? '' : 'es'}
                    </span>
                  }
                >
                  {r.notApplicable?.length ? (
                    <Empty
                      message="Not applicable to this domain."
                      hint={`This domain has no column for: ${r.notApplicable.join(', ')}. It returned nothing rather than returning unfiltered rows that would read as matches.`}
                    />
                  ) : r.rows.length ? (
                    <div className="max-h-72 overflow-y-auto">
                      <table className="data">
                        <thead>
                          <tr>{Object.keys(r.rows[0]).slice(0, 7).map((k) => <th key={k}>{k}</th>)}</tr>
                        </thead>
                        <tbody>
                          {r.rows.map((row: any, i: number) => (
                            <tr key={i}>
                              {Object.keys(r.rows[0]).slice(0, 7).map((k) => (
                                <td key={k} className="text-xs break-all">
                                  {row[k] === null || row[k] === undefined
                                    ? <span className="text-slate-300">—</span>
                                    : String(row[k]).slice(0, 80)}
                                </td>
                              ))}
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  ) : <Empty message="No matches." />}
                </Card>
              );
            })}
          </div>
        )}

        {/* ── Live ─────────────────────────────────────────────────────────── */}
        <Card
          title="Live endpoint query"
          action={
            <span className="text-xs text-slate-500">
              osquery {backends.osquery ? '✓' : '✗'} · Velociraptor {backends.velociraptor ? '✓' : '✗'}
            </span>
          }
        >
          {catalogue.isError ? (
            <Empty
              message="You do not hold a capability that permits live endpoint queries."
              hint="endpoint:live_query is required. This is a permission boundary."
            />
          ) : (
            <>
              <p className="text-sm text-slate-600 mb-4">
                Queries are a closed catalogue. You choose a question; you do not write one. Every
                run is recorded with who asked, what was asked and why — before the endpoint is
                contacted.
              </p>

              <div className="grid grid-cols-3 gap-3">
                <div>
                  <label className="text-xs text-slate-500 uppercase tracking-wide">Endpoint</label>
                  <select
                    className="w-full mt-1 px-2.5 py-1.5 text-sm border border-slate-300 rounded bg-white"
                    value={deviceId}
                    onChange={(e) => setDeviceId(e.target.value)}
                  >
                    <option value="">Select…</option>
                    {(endpoints.data?.items ?? []).map((e: any) => (
                      <option key={e.deviceId} value={e.deviceId}>
                        {e.hostname} ({e.platform})
                      </option>
                    ))}
                  </select>
                </div>

                <div>
                  <label className="text-xs text-slate-500 uppercase tracking-wide">Question</label>
                  <select
                    className="w-full mt-1 px-2.5 py-1.5 text-sm border border-slate-300 rounded bg-white"
                    value={queryKey}
                    onChange={(e) => { setQueryKey(e.target.value); setParams({}); }}
                  >
                    <option value="">Select…</option>
                    {(catalogue.data?.items ?? []).map((q: any) => (
                      <option key={q.key} value={q.key}>
                        {q.title} — {q.backend}
                      </option>
                    ))}
                  </select>
                </div>

                <div>
                  <label className="text-xs text-slate-500 uppercase tracking-wide">Reason</label>
                  <input
                    className="w-full mt-1 px-2.5 py-1.5 text-sm border border-slate-300 rounded"
                    placeholder="Why are you asking?"
                    value={reason}
                    onChange={(e) => setReason(e.target.value)}
                  />
                </div>
              </div>

              {selected && (
                <div className="mt-4 bg-slate-50 border border-slate-200 rounded px-4 py-3">
                  <div className="text-sm text-slate-700">{selected.description}</div>
                  <div className="text-xs text-slate-500 mt-1">{selected.rationale}</div>
                  <div className="text-xs text-slate-400 mt-1">
                    Backend: {selected.backend} · requires {selected.capability} · platforms{' '}
                    {selected.platforms.join(', ')}
                  </div>

                  {selected.parameters?.length > 0 && (
                    <div className="grid grid-cols-3 gap-3 mt-3">
                      {selected.parameters.map((p: any) => (
                        <div key={p.name}>
                          <label className="text-xs text-slate-500 uppercase tracking-wide">
                            {p.name}{p.required ? ' *' : ''}
                          </label>
                          <input
                            className="w-full mt-1 px-2.5 py-1.5 text-sm border border-slate-300 rounded"
                            placeholder={p.description}
                            value={params[p.name] ?? ''}
                            onChange={(e) => setParams((v) => ({ ...v, [p.name]: e.target.value }))}
                          />
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              )}

              <button
                onClick={() => runLive.mutate()}
                disabled={!deviceId || !queryKey || runLive.isPending}
                className="mt-4 text-sm px-3 py-1.5 rounded bg-slate-900 text-white hover:bg-slate-700 disabled:opacity-40"
              >
                {runLive.isPending ? 'Asking the endpoint…' : 'Run query'}
              </button>

              {runLive.isError && (
                <div className="mt-4 card border-red-300 bg-red-50 px-4 py-3 text-sm text-red-800">
                  {(runLive.error as any)?.problem?.detail ?? String((runLive.error as any)?.message)}
                </div>
              )}

              {runLive.data && <LiveResult run={runLive.data} />}
            </>
          )}
        </Card>
      </div>
    </Shell>
  );
}

/**
 * A run result.
 *
 * Every non-completed status gets its own explanation, because "unavailable",
 * "partial" and "zero rows" mean completely different things to an
 * investigation and must never look the same on screen.
 */
function LiveResult({ run }: { run: any }) {
  const tone =
    run.status === 'completed' ? 'border-slate-200 bg-white'
    : run.status === 'partial' ? 'border-amber-300 bg-amber-50'
    : run.status === 'running' ? 'border-sky-300 bg-sky-50'
    : 'border-slate-300 bg-slate-50';

  return (
    <div className={`mt-4 card ${tone} px-4 py-3`}>
      <div className="flex items-center justify-between">
        <div className="text-sm font-medium">{run.queryTitle}</div>
        <div className="text-xs text-slate-500">
          {run.backend} · {run.status}
          {run.rowCount !== null && run.rowCount !== undefined ? ` · ${run.rowCount} row(s)` : ''}
        </div>
      </div>

      {run.error && (
        <p className="text-sm text-slate-700 mt-2">{run.error}</p>
      )}

      {run.status === 'running' && (
        <p className="text-sm text-slate-700 mt-2">
          Collection scheduled. Velociraptor answers asynchronously — this is a request, not yet a
          result. Refresh the run to collect it.
        </p>
      )}

      {run.status === 'completed' && run.rows?.length > 0 && (
        <div className="mt-3 max-h-80 overflow-auto">
          <table className="data">
            <thead>
              <tr>{Object.keys(run.rows[0]).filter((k) => !k.startsWith('_')).map((k) => (
                <th key={k}>{k}</th>
              ))}</tr>
            </thead>
            <tbody>
              {run.rows.map((row: any, i: number) => (
                <tr key={i}>
                  {Object.keys(run.rows[0]).filter((k) => !k.startsWith('_')).map((k) => (
                    <td key={k} className="text-xs break-all">
                      {row[k] === null || row[k] === '' ? <span className="text-slate-300">—</span>
                        : String(row[k]).slice(0, 120)}
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {run.status === 'completed' && run.rowCount === 0 && (
        <p className="text-sm text-slate-600 mt-2">
          The endpoint answered and returned no rows. This is a real negative result, not a failure
          to reach the machine.
        </p>
      )}
    </div>
  );
}

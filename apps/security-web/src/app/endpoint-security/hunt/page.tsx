'use client';

import { useState } from 'react';
import { useMutation, useQuery } from '@tanstack/react-query';
import { api } from '@/lib/api';
import { ADMIN } from '@/lib/fleet-core';
import { AGENT_QUERIES, TERMINAL_COMMAND_STATES } from '@/lib/agent-queries';
import { PageHeader, Shell } from '@/components/Shell';
import { Card, Empty, Loading } from '@/components/ui';

/**
 * Threat hunting (Phase 8).
 *
 * Two panes, kept visually distinct because they answer different questions:
 *
 *   HISTORIC  the `/api/v1/hunt` search over stored events (including the
 *             SecurityIQ agent's), alerts, vulnerabilities and assets.
 *   LIVE      RUN_APPROVED_QUERY to one device's SecurityIQ agent: a signed
 *             command naming a catalogue query id, issued through Agent Fleet.
 *
 * There is no free-text query box for the live pane, and that is the point:
 * the analyst picks a catalogue id. Nothing typed into this page reaches the
 * endpoint as query text (CLAUDE.md rule 1).
 */
export default function ThreatHuntPage() {
  const [filters, setFilters] = useState<Record<string, string>>({});
  const [submitted, setSubmitted] = useState<Record<string, string> | null>(null);

  const [deviceId, setDeviceId] = useState('');
  const [queryId, setQueryId] = useState('');
  const [commandId, setCommandId] = useState<string | null>(null);

  const facets = useQuery({
    queryKey: ['hunt-facets'], queryFn: () => api('/api/v1/hunt/facets'), retry: false,
  });

  const devices = useQuery({
    queryKey: ['agent-devices'], queryFn: () => api(`${ADMIN}/devices?limit=500`), retry: false,
  });

  const results = useQuery({
    queryKey: ['hunt', submitted],
    queryFn: () => api(`/api/v1/hunt?${new URLSearchParams(submitted!).toString()}`),
    enabled: !!submitted,
    retry: false,
  });

  const runLive = useMutation({
    mutationFn: () => api(`${ADMIN}/devices/${encodeURIComponent(deviceId)}/commands`, {
      method: 'POST',
      body: JSON.stringify({ type: 'RUN_APPROVED_QUERY', params: { queryId } }),
    }),
    onSuccess: (c: any) => setCommandId(c?.id ?? null),
  });

  // Poll the device's commands until this one finishes.
  const command = useQuery({
    queryKey: ['hunt-command', deviceId, commandId],
    queryFn: async () => {
      const r: any = await api(`${ADMIN}/devices/${encodeURIComponent(deviceId)}/commands?limit=100`);
      return (r.items ?? []).find((c: any) => c.id === commandId) ?? null;
    },
    enabled: !!commandId && !!deviceId,
    refetchInterval: (q) => (q.state.data && TERMINAL_COMMAND_STATES.includes(q.state.data.status) ? false : 3000),
    retry: false,
  });

  const selected = AGENT_QUERIES.find((q) => q.id === queryId);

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
          action={<span className="text-xs text-slate-500">SecurityIQ agent · collect module</span>}
        >
          {devices.isError ? (
            <Empty
              message="You cannot list agent devices."
              hint="Live queries need endpoint:read to list devices and agent_command:issue to run one. This is a permission boundary."
            />
          ) : (
            <>
              <p className="text-sm text-slate-600 mb-4">
                Queries are a closed catalogue in the agent. You choose a question; you do not write one. The
                command is signed, bound to the device, expires within 15 minutes and is recorded in the audit trail.
              </p>

              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="text-xs text-slate-500 uppercase tracking-wide">Device</label>
                  <select
                    className="w-full mt-1 px-2.5 py-1.5 text-sm border border-slate-300 rounded bg-white"
                    value={deviceId}
                    onChange={(e) => { setDeviceId(e.target.value); setCommandId(null); }}
                  >
                    <option value="">Select…</option>
                    {(devices.data?.items ?? []).filter((d: any) => d.status !== 'revoked').map((d: any) => (
                      <option key={d.device_id} value={d.device_id}>
                        {d.hostname} ({d.platform}){(d.states ?? []).includes('online') ? '' : ' — not online'}
                      </option>
                    ))}
                  </select>
                </div>

                <div>
                  <label className="text-xs text-slate-500 uppercase tracking-wide">Question</label>
                  <select
                    className="w-full mt-1 px-2.5 py-1.5 text-sm border border-slate-300 rounded bg-white"
                    value={queryId}
                    onChange={(e) => { setQueryId(e.target.value); setCommandId(null); }}
                  >
                    <option value="">Select…</option>
                    {AGENT_QUERIES.map((q) => <option key={q.id} value={q.id}>{q.id}</option>)}
                  </select>
                </div>
              </div>

              {selected && (
                <div className="mt-4 bg-slate-50 border border-slate-200 rounded px-4 py-3 text-sm text-slate-700">
                  {selected.description}
                  {selected.scheduledByDefault && (
                    <div className="text-xs text-slate-400 mt-1">Also runs on a schedule (every {selected.scheduledByDefault}) unless the query catalogue says otherwise.</div>
                  )}
                </div>
              )}

              <button
                onClick={() => runLive.mutate()}
                disabled={!deviceId || !queryId || runLive.isPending}
                className="mt-4 text-sm px-3 py-1.5 rounded bg-slate-900 text-white hover:bg-slate-700 disabled:opacity-40"
              >
                {runLive.isPending ? 'Sending…' : 'Run query'}
              </button>

              {runLive.isError && (
                <div className="mt-4 card border-red-300 bg-red-50 px-4 py-3 text-sm text-red-800">
                  {(runLive.error as any)?.problem?.detail ?? String((runLive.error as any)?.message)}
                </div>
              )}

              {commandId && <LiveResult command={command.data} queryId={queryId} />}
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
function LiveResult({ command, queryId }: { command: any; queryId: string }) {
  if (!command) return <div className="mt-4 text-sm text-slate-500">Command queued; waiting for the device…</div>;
  const rows: any[] = command.result?.output?.rows ?? [];
  const done = TERMINAL_COMMAND_STATES.includes(command.status);
  const tone = command.status === 'succeeded' ? 'border-slate-200 bg-white'
    : done ? 'border-amber-300 bg-amber-50' : 'border-sky-300 bg-sky-50';
  const cols = rows.length ? Object.keys(rows[0]).filter((k) => !k.startsWith('_')) : [];

  return (
    <div className={`mt-4 card ${tone} px-4 py-3`}>
      <div className="flex items-center justify-between">
        <div className="text-sm font-medium mono">{queryId}</div>
        <div className="text-xs text-slate-500">
          {command.status}{done && command.status === 'succeeded' ? ` · ${rows.length} row(s)` : ''}
        </div>
      </div>

      {command.result?.detail && <p className="text-sm text-slate-700 mt-2">{command.result.detail}</p>}

      {!done && (
        <p className="text-sm text-slate-700 mt-2">
          The device picks the command up at its next session poll. This is a request, not yet a result.
        </p>
      )}

      {command.status === 'succeeded' && rows.length > 0 && (
        <div className="mt-3 max-h-80 overflow-auto">
          <table className="data">
            <thead><tr>{cols.map((k) => <th key={k}>{k}</th>)}</tr></thead>
            <tbody>
              {rows.map((row: any, i: number) => (
                <tr key={i}>
                  {cols.map((k) => (
                    <td key={k} className="text-xs break-all">
                      {row[k] === null || row[k] === '' || row[k] === undefined ? <span className="text-slate-300">—</span>
                        : String(row[k]).slice(0, 120)}
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {command.status === 'succeeded' && rows.length === 0 && (
        <p className="text-sm text-slate-600 mt-2">
          The device answered and returned no rows. This is a real negative result, not a failure to reach the machine.
        </p>
      )}
    </div>
  );
}

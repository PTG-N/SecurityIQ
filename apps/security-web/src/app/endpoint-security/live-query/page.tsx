'use client';

import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useState } from 'react';
import { api } from '@/lib/api';
import { PageHeader, Shell } from '@/components/Shell';
import { Card } from '@/components/ui';
import { DataTable, ErrorLine, Pill, SecuritySubnav, fmt, inputClass, primaryButtonClass } from '@/components/detect/kit';

const ES = '/api/v1/endpoint-security';

export default function LiveQueryPage() {
  const qc = useQueryClient();
  const catalogue = useQuery({ queryKey: ['lq-catalogue'], queryFn: () => api(`${ES}/queries`) });
  const runs = useQuery({ queryKey: ['lq-runs'], queryFn: () => api(`${ES}/live-query`), refetchInterval: 5_000 });
  const devices = useQuery({ queryKey: ['av-endpoints'], queryFn: () => api(`${ES}/av/endpoints`) });
  const [form, setForm] = useState<{ deviceId: string; queryId: string; reason: string; filters: Record<string, string> }>(
    { deviceId: '', queryId: '', reason: '', filters: {} });
  const [selected, setSelected] = useState<string | null>(null);
  const result = useQuery({ queryKey: ['lq-run', selected], queryFn: () => api(`${ES}/live-query/${selected}`), enabled: !!selected,
    refetchInterval: (q) => (['pending', 'running'].includes((q.state.data as any)?.status) ? 3_000 : false) });
  const run = useMutation({ mutationFn: () => api(`${ES}/live-query`, { method: 'POST', body: JSON.stringify(form) }),
    onSuccess: (r: any) => { setSelected(r.runKey); qc.invalidateQueries({ queryKey: ['lq-runs'] }); } });
  const query = (catalogue.data?.items ?? []).find((q: any) => q.id === form.queryId);
  const res: any = result.data;
  const columns = res?.rows?.length ? Object.keys(res.rows[0]).slice(0, 10).map((k) => ({ key: k, label: k })) : [];

  return (
    <Shell>
      <PageHeader title="Live query" subtitle="Run an approved query on an endpoint. The catalogue is closed and typed: there is no query language, and only the query id reaches the device." />
      <SecuritySubnav />
      <div className="p-8 space-y-6">
        <Card title="Run">
          <div className="flex flex-wrap gap-2 items-end">
            <select className={inputClass} value={form.deviceId} onChange={(e) => setForm({ ...form, deviceId: e.target.value })}>
              <option value="">device…</option>
              {(devices.data?.items ?? []).filter((d: any) => d.installed).map((d: any) => <option key={d.deviceId} value={d.deviceId}>{d.hostname ?? d.deviceId} ({d.platform})</option>)}
            </select>
            <select className={inputClass} value={form.queryId} onChange={(e) => setForm({ ...form, queryId: e.target.value, filters: {} })}>
              <option value="">query…</option>
              {(catalogue.data?.items ?? []).map((q: any) => <option key={q.id} value={q.id}>{q.title}</option>)}
            </select>
            {query?.filters.map((f: any) => (
              <input key={f.name} className={inputClass} placeholder={`${f.name} (${f.description})`} value={form.filters[f.name] ?? ''}
                onChange={(e) => setForm({ ...form, filters: { ...form.filters, [f.name]: e.target.value } })} />
            ))}
            <input className={`${inputClass} flex-1`} placeholder="reason" value={form.reason} onChange={(e) => setForm({ ...form, reason: e.target.value })} />
            <button className={primaryButtonClass} disabled={!form.deviceId || !form.queryId || !form.reason || run.isPending} onClick={() => run.mutate()}>Run</button>
          </div>
          {query && <p className="text-xs text-slate-500 mt-2">{query.description}. Platforms: {query.platforms.join(', ')}.</p>}
          <ErrorLine error={run.error} />
        </Card>

        {res && (
          <Card title={`${res.title} on ${res.deviceId}`} action={<Pill value={res.status} />}>
            <p className="text-sm text-slate-600 mb-2">{res.rowCount === null ? 'Waiting for the agent…' : `${res.matchedRows} of ${res.rowCount} rows match.`} {res.note ?? ''}</p>
            <DataTable rows={res.rows} columns={columns} empty={res.status === 'completed' ? 'No matching rows.' : 'No rows yet.'} />
          </Card>
        )}

        <Card title="Recent runs">
          <DataTable rows={runs.data?.items} rowKey={(r) => r.runKey} empty="No live queries yet." columns={[
            { key: 'runKey', label: 'Run', render: (r) => <button className="text-sky-700" onClick={() => setSelected(r.runKey)}>{r.runKey}</button> },
            { key: 'deviceId', label: 'Device' }, { key: 'queryId', label: 'Query' }, { key: 'filters', label: 'Filters', render: (r) => fmt(r.filters) },
            { key: 'status', label: 'Status', render: (r) => <Pill value={r.status} /> }, { key: 'requestedBy', label: 'By' }, { key: 'reason', label: 'Reason' },
            { key: 'requestedAt', label: 'When' },
          ]} />
        </Card>
      </div>
    </Shell>
  );
}

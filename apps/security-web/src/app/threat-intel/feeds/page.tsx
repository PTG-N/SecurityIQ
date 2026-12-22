'use client';

import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Card, Empty } from '@/components/ui';
import { useCaps } from '@/components/fleet/FleetShell';
import { ErrorText, Notice, QueryState, btn, input, labelCls } from '@/components/fleet/parts';
import { HealthBadge, TiShell } from '@/components/ti/TiShell';
import { formatTime } from '@/lib/fleet-core';
import { get, post, put } from '@/lib/soc';
import { TIP } from '@/lib/ti';

/** Built-in feeds: licence, schedule, health, last import; switch on or off; sync now. Bundles and custom feeds stay on the SOC page. */
export default function FeedsPage() {
  const { can, loading } = useCaps();
  const qc = useQueryClient();
  const read = can('integration:read');
  const cat = useQuery({ queryKey: ['ti', 'catalogue'], queryFn: () => get(`${TIP}/feeds/catalogue`), enabled: read });
  const [edit, setEdit] = useState<any>(null);
  const [reason, setReason] = useState('');
  const [ack, setAck] = useState(false);
  const [conf, setConf] = useState<string>('');
  const save = useMutation({
    mutationFn: (enabled: boolean) => put(`${TIP}/feeds/${edit.feed_id}/settings`, { enabled, reason, licence_ack: ack || undefined, confidence: conf === '' ? undefined : Number(conf) }),
    onSuccess: () => { setEdit(null); setReason(''); setAck(false); setConf(''); qc.invalidateQueries({ queryKey: ['ti'] }); },
  });
  const sync = useMutation({ mutationFn: (id: string) => post(`${TIP}/feeds/${id}/sync`, {}), onSettled: () => qc.invalidateQueries({ queryKey: ['ti'] }) });
  const history = useQuery({ queryKey: ['ti', 'imports', edit?.feed_id], queryFn: () => get(`${TIP}/feeds/${edit.feed_id}/imports?limit=10`), enabled: !!edit });
  if (!loading && !read) return <TiShell title="Feeds"><Empty message="Feeds need integration:read." /></TiShell>;
  return (
    <TiShell title="Feeds" subtitle="Built-in public threat-data feeds. Each is a fixed file parsed by SecurityIQ, with its own schedule, confidence, expiry and size cap.">
      <QueryState q={cat} route={`${TIP}/feeds/catalogue`} capability="integration:read" />
      {cat.data && (
        <>
          {!cat.data.online_enabled && <Notice tone="warn">Online downloads are off on this server (air-gapped). Import signed bundles from the SOC threat-intelligence page.</Notice>}
          <Notice>{cat.data.note}</Notice>
          <Card title="Built-in feeds">
            <table className="w-full text-sm">
              <thead><tr className="text-left text-slate-500"><th className="py-1">Feed</th><th>Types</th><th>Licence</th><th>Every</th><th>Confidence</th><th>State</th><th>Indicators</th><th>Last import</th><th /></tr></thead>
              <tbody>{cat.data.items.map((f: any) => (
                <tr key={f.feed_id} className="border-t border-slate-100 align-top">
                  <td className="py-1"><div>{f.name}</div><div className="text-xs text-slate-500">{f.publisher} · <span className="mono">{f.feed_id}</span></div></td>
                  <td className="text-xs">{f.types.join(', ')}</td>
                  <td className="text-xs"><a className="text-sky-700" href={f.licence.url} target="_blank" rel="noreferrer">{f.licence.name}</a>
                    {f.licence.commercial === 'subscription' && <div className="text-amber-700">subscription for commercial use</div>}</td>
                  <td className="text-xs">{f.interval_hours} h</td><td>{f.confidence}</td><td><HealthBadge h={f.health} /></td><td>{f.indicators_active}</td>
                  <td className="text-xs">{f.last_import ? `${f.last_import.status} ${formatTime(f.last_import.finished_at ?? f.last_import.started_at)}: +${f.last_import.added} ~${f.last_import.updated} −${f.last_import.expired}, ${f.last_import.rejected} rejected, ${f.last_import.capped ?? 0} capped` : 'never'}
                    {f.last_error && <div className="text-red-700">{f.last_error}</div>}</td>
                  <td className="whitespace-nowrap">
                    {can('config:write') && <button className={btn} onClick={() => { setEdit(f); setConf(''); }}>Settings</button>}{' '}
                    {can('config:write') && f.enabled && cat.data.online_enabled && <button className={btn} disabled={sync.isPending} onClick={() => sync.mutate(f.feed_id)}>Sync now</button>}
                  </td>
                </tr>))}</tbody>
            </table>
            <ErrorText error={sync.error} />
            {sync.data && <p className="text-sm mt-2">Import {sync.data.status}: {sync.data.added} added, {sync.data.updated} updated, {sync.data.expired} expired{sync.data.error ? ` — ${sync.data.error}` : ''}.</p>}
          </Card>
          {edit && (
            <Card title={`Settings: ${edit.name}`}>
              <p className="text-sm text-slate-600 mb-2">{edit.licence.summary}{edit.licence.attribution ? ` ${edit.licence.attribution}` : ''}</p>
              <div className="grid md:grid-cols-3 gap-3 items-end">
                <label><span className={labelCls}>Confidence (default {edit.default_confidence})</span><input className={input} value={conf} placeholder={String(edit.confidence)} onChange={(e) => setConf(e.target.value)} /></label>
                <label className="md:col-span-2"><span className={labelCls}>Reason (audited)</span><input className={input} value={reason} onChange={(e) => setReason(e.target.value)} /></label>
              </div>
              {edit.licence.commercial === 'subscription' && !edit.enabled && (
                <label className="flex gap-2 items-center text-sm mt-3"><input type="checkbox" checked={ack} onChange={(e) => setAck(e.target.checked)} />
                  Our organisation holds the licence this feed needs for commercial use{edit.needs_auth_key && !edit.auth_key_configured ? ' (the server also needs TI_ABUSECH_AUTH_KEY)' : ''}.</label>)}
              <div className="flex gap-2 mt-3">
                <button className={btn} disabled={reason.length < 10 || save.isPending} onClick={() => save.mutate(!edit.enabled)}>{edit.enabled ? 'Switch off' : 'Switch on'}</button>
                <button className={btn} disabled={reason.length < 10 || save.isPending || conf === ''} onClick={() => save.mutate(edit.enabled)}>Save confidence</button>
                <button className={btn} onClick={() => setEdit(null)}>Close</button>
              </div>
              <ErrorText error={save.error} />
              <h3 className="text-sm font-medium mt-4">Recent imports</h3>
              {history.data?.items?.length ? (
                <ul className="text-xs mt-1 space-y-1">{history.data.items.map((i: any) => (
                  <li key={i.id}>{formatTime(i.started_at)} · {i.mode} · {i.status} · {i.records} rows, {i.rejected} rejected, {i.capped} capped {i.error ? `· ${i.error}` : ''}</li>))}</ul>
              ) : <p className="text-xs text-slate-500">None yet.</p>}
            </Card>
          )}
        </>
      )}
    </TiShell>
  );
}

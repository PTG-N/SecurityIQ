'use client';

import Link from 'next/link';
import { useEffect, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Card, Empty, Stat } from '@/components/ui';
import { useCaps } from '@/components/fleet/FleetShell';
import { ErrorText, QueryState, btn, btnPrimary, input, labelCls } from '@/components/fleet/parts';
import { Sev, SocShell } from '@/components/soc/SocShell';
import { formatTime } from '@/lib/fleet-core';
import { INCIDENT_STATUSES, V1, get, minutes, post, qs } from '@/lib/soc';

/** Incidents: list, metrics (MTTA, MTTC, MTTR) and one incident's workbench. */
export default function IncidentsPage() {
  const { can, loading } = useCaps();
  const [selected, setSelected] = useState<string | null>(null);
  const [status, setStatus] = useState('open');
  useEffect(() => {
    const k = new URLSearchParams(window.location.search).get('key');
    if (k) setSelected(k);
  }, []);
  const read = can('case:read');
  const list = useQuery({ queryKey: ['soc', 'incidents', status], queryFn: () => get(`${V1}/incidents${qs({ status, limit: 100 })}`), enabled: read });
  const metrics = useQuery({ queryKey: ['soc', 'incident-metrics'], queryFn: () => get(`${V1}/incidents/metrics?days=30`), enabled: read });
  if (!loading && !read) return <SocShell title="Incidents"><Empty message="Incidents need case:read." hint="This is a permission boundary." /></SocShell>;
  const m = metrics.data;
  return (
    <SocShell title="Incidents" subtitle="Alerts worked together as one case, with an append-only trail. Create one from the alert triage queue.">
      {m && (
        <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
          <Stat label="Incidents (30 d)" value={m.incidents} />
          <Stat label="MTTA" value={minutes(m.mtta_minutes)} sub="first alert → acknowledged" />
          <Stat label="MTTC" value={minutes(m.mttc_minutes)} sub="first alert → contained" />
          <Stat label="MTTR" value={minutes(m.mttr_minutes)} sub="first alert → resolved" />
        </div>
      )}
      <Card title="Incidents" action={
        <select aria-label="Status" className="text-sm border border-slate-300 rounded px-2 py-1" value={status} onChange={(e) => setStatus(e.target.value)}>
          <option value="open">Open</option>{INCIDENT_STATUSES.map((s) => <option key={s} value={s}>{s}</option>)}<option value="">All</option>
        </select>}>
        <QueryState q={list} route={`${V1}/incidents`} capability="case:read" />
        {list.data && (list.data.items.length === 0 ? <Empty message="No incidents." hint={'Select alerts in Alerts → Triage queue and choose "Create incident".'} /> : (
          <table className="w-full text-sm">
            <thead><tr className="text-left text-slate-500"><th className="py-1">Incident</th><th>Severity</th><th>Status</th><th>Alerts</th><th>Devices</th><th>Assignee</th><th>Created</th></tr></thead>
            <tbody>{list.data.items.map((i: any) => (
              <tr key={i.incident_key} className={`border-t border-slate-100 cursor-pointer ${selected === i.incident_key ? 'bg-sky-50' : 'hover:bg-slate-50'}`} onClick={() => setSelected(i.incident_key)}>
                <td className="py-1.5"><button className="text-left underline-offset-2 hover:underline" onClick={() => setSelected(i.incident_key)}><span className="mono text-xs">{i.incident_key}</span><div>{i.title}</div></button></td>
                <td><Sev s={i.severity} /></td><td>{i.status}</td><td>{i.alerts}</td><td>{i.devices}</td><td className="text-xs">{i.assigned_to ?? '—'}</td><td className="text-xs">{formatTime(i.created_at)}</td>
              </tr>))}</tbody>
          </table>
        ))}
      </Card>
      {selected && <Incident key={selected} incidentKey={selected} canWrite={can('case:write')} />}
    </SocShell>
  );
}

function Incident({ incidentKey, canWrite }: { incidentKey: string; canWrite: boolean }) {
  const qc = useQueryClient();
  const q = useQuery({ queryKey: ['soc', 'incident', incidentKey], queryFn: () => get(`${V1}/incidents/${incidentKey}`) });
  const people = useQuery({ queryKey: ['soc', 'assignees'], queryFn: () => get(`${V1}/alerts/assignees`), enabled: canWrite });
  const [note, setNote] = useState('');
  const [resolution, setResolution] = useState('');
  const [tagText, setTagText] = useState('');
  const [addIds, setAddIds] = useState('');
  const done = () => qc.invalidateQueries({ queryKey: ['soc'] });
  const act = useMutation({ mutationFn: ({ path, body }: { path: string; body: unknown }) => post(`${V1}/incidents/${incidentKey}/${path}`, body), onSuccess: done });
  const d = q.data;
  return (
    <Card title={`Incident ${incidentKey}`}>
      <QueryState q={q} route={`${V1}/incidents/:key`} />
      {d && (
        <div className="space-y-5 text-sm">
          <div className="flex flex-wrap gap-4 items-center">
            <span className="font-medium text-base">{d.title}</span><Sev s={d.severity} /><span className="pill bg-slate-100">{d.status}</span>
            <span>Assignee: {d.assigned_to ?? '—'}</span><span>Tags: {d.tags.join(', ') || '—'}</span>
          </div>
          {d.description && <p className="text-slate-600">{d.description}</p>}
          <p className="text-xs text-slate-500">To acknowledge {minutes(d.timings_minutes.to_acknowledge)} · to contain {minutes(d.timings_minutes.to_contain)} · to resolve {minutes(d.timings_minutes.to_resolve)}
            {d.resolution && <> · Resolution: {d.resolution}</>}</p>
          {canWrite && d.status !== 'closed' && (
            <div className="grid md:grid-cols-2 gap-4 border-t border-slate-200 pt-4">
              <div className="space-y-2">
                <span className={labelCls}>Move to</span>
                <input className={input} placeholder="Resolution (required to resolve or close)" value={resolution} onChange={(e) => setResolution(e.target.value)} />
                <div className="flex gap-2 flex-wrap">{d.allowed_transitions.map((s: string) => (
                  <button key={s} className={btn} disabled={act.isPending} onClick={() => act.mutate({ path: 'status', body: { status: s, resolution: resolution || undefined } })}>{s}</button>))}</div>
              </div>
              <div className="space-y-2">
                <label><span className={labelCls}>Assignee</span>
                  <select className={input} value={d.assigned_to ?? ''} onChange={(e) => act.mutate({ path: 'assign', body: { assignee: e.target.value || null } })}>
                    <option value="">Nobody</option>{(people.data?.items ?? []).map((u: any) => <option key={u.email} value={u.email}>{u.display_name}</option>)}</select></label>
                <form className="flex gap-2" onSubmit={(e) => { e.preventDefault(); act.mutate({ path: 'tags', body: { tags: tagText.split(',').map((t) => t.trim()).filter(Boolean) } }); }}>
                  <input className={input} placeholder="Tags, comma separated" value={tagText} onChange={(e) => setTagText(e.target.value)} /><button className={btn}>Set tags</button>
                </form>
                <form className="flex gap-2" onSubmit={(e) => { e.preventDefault(); act.mutate({ path: 'alerts', body: { alert_ids: addIds.split(/[\s,]+/).filter(Boolean) } }); setAddIds(''); }}>
                  <input className={input} placeholder="Alert ids to add" value={addIds} onChange={(e) => setAddIds(e.target.value)} /><button className={btn}>Add alerts</button>
                </form>
              </div>
            </div>
          )}
          <ErrorText error={act.error} />
          <div>
            <h3 className="font-medium mb-1">Alerts ({d.alerts.length}) on {d.devices.length} device(s)</h3>
            <table className="w-full">
              <thead><tr className="text-left text-slate-500"><th className="py-1">Alert</th><th>Severity</th><th>Status</th><th>Device</th><th>First seen</th><th></th></tr></thead>
              <tbody>{d.alerts.map((a: any) => (
                <tr key={a.id} className="border-t border-slate-100"><td className="py-1">{a.title}<div className="mono text-xs text-slate-500">{a.source_rule_id}</div></td><td><Sev s={a.severity} /></td><td>{a.status}</td>
                  <td className="mono text-xs">{a.device_id}</td><td className="text-xs">{formatTime(a.first_seen_at)}</td>
                  <td>{canWrite && d.status !== 'closed' && d.alerts.length > 1 && <button className="text-xs underline" onClick={() => act.mutate({ path: 'alerts/remove', body: { alert_ids: [a.id] } })}>Remove</button>}
                    {a.device_id && <Link className="text-xs underline ml-2" href={`/soc/attack-paths?device=${encodeURIComponent(a.device_id)}`}>reach</Link>}</td></tr>))}</tbody>
            </table>
          </div>
          <div>
            <h3 className="font-medium mb-1">Notes</h3>
            {d.notes.length === 0 ? <p className="text-slate-500">No notes yet.</p> : d.notes.map((n: any) => (
              <div key={n.id} className="border-l-2 border-slate-200 pl-3 mb-2"><div className="text-xs text-slate-500">{n.author} · {formatTime(n.created_at)}</div><div className="whitespace-pre-wrap">{n.body}</div></div>))}
            {canWrite && (
              <form className="flex gap-2 mt-2" onSubmit={(e) => { e.preventDefault(); act.mutate({ path: 'notes', body: { body: note } }); setNote(''); }}>
                <textarea className={input} rows={2} value={note} onChange={(e) => setNote(e.target.value)} placeholder="Add a note" maxLength={8000} />
                <button className={btnPrimary} disabled={!note.trim()}>Add</button>
              </form>
            )}
          </div>
          <div>
            <h3 className="font-medium mb-1">Trail</h3>
            <ol className="text-xs space-y-0.5">{d.trail.map((t: any) => (
              <li key={t.id}><span className="text-slate-500">{formatTime(t.at)}</span> · {t.actor} · <strong>{t.action.replace(/_/g, ' ')}</strong> <span className="text-slate-500">{JSON.stringify(t.detail)}</span></li>))}</ol>
          </div>
        </div>
      )}
    </Card>
  );
}

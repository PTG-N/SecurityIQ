'use client';

import { useEffect, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Card, Empty } from '@/components/ui';
import { useCaps } from '@/components/fleet/FleetShell';
import { Notice, QueryState, btnPrimary, input, labelCls } from '@/components/fleet/parts';
import { Sev, SocShell } from '@/components/soc/SocShell';
import { formatTime } from '@/lib/fleet-core';
import { V1, get, qs } from '@/lib/soc';

const TYPE_ORDER = ['user', 'process', 'detection', 'device', 'file', 'ip', 'domain', 'indicator', 'alert', 'incident', 'response'];
const TYPE_CLASS: Record<string, string> = {
  device: 'border-sky-400 bg-sky-50', user: 'border-violet-400 bg-violet-50', process: 'border-slate-400 bg-white', detection: 'border-red-400 bg-red-50',
  file: 'border-amber-400 bg-amber-50', ip: 'border-teal-400 bg-teal-50', domain: 'border-teal-400 bg-teal-50', indicator: 'border-red-300 bg-white',
  alert: 'border-orange-400 bg-orange-50', incident: 'border-fuchsia-400 bg-fuchsia-50', response: 'border-emerald-400 bg-emerald-50',
};
const HOP_LABEL: Record<string, string> = { connected_to: 'connected to', remote_logon: 'logged on remotely to', logged_on: 'logged on to', credential_exposure: 'exposed credentials of' };

/** Attack paths built in Postgres from observed agent relationships: detection stories, blast radius, shortest paths. */
export default function AttackPathsPage() {
  const { can, loading } = useCaps();
  const [detection, setDetection] = useState('');
  const [device, setDevice] = useState('');
  const [story, setStory] = useState('');
  const [blast, setBlast] = useState('');
  const [hops, setHops] = useState(3);
  const [path, setPath] = useState({ from: '', to: '' });
  const [pathQ, setPathQ] = useState<{ from: string; to: string } | null>(null);
  useEffect(() => {
    const p = new URLSearchParams(window.location.search);
    if (p.get('detection')) { setDetection(p.get('detection')!); setStory(p.get('detection')!); }
    if (p.get('device')) { setDevice(p.get('device')!); setBlast(p.get('device')!); }
  }, []);
  const ok = can('graph:query');
  const sq = useQuery({ queryKey: ['soc', 'story', story], queryFn: () => get(`${V1}/graph/detections/${encodeURIComponent(story)}/story`), enabled: ok && !!story, retry: false });
  const bq = useQuery({ queryKey: ['soc', 'blast', blast, hops], queryFn: () => get(`${V1}/graph/endpoints/${encodeURIComponent(blast)}/blast-radius?hops=${hops}`), enabled: ok && !!blast, retry: false });
  const pq = useQuery({ queryKey: ['soc', 'paths', pathQ], queryFn: () => get(`${V1}/graph/paths${qs({ from: pathQ!.from, to: pathQ!.to })}`), enabled: ok && !!pathQ, retry: false });
  if (!loading && !ok) return <SocShell title="Attack paths"><Empty message="Attack paths need graph:query." hint="This is a permission boundary." /></SocShell>;
  return (
    <SocShell title="Attack paths" subtitle="Built from what the SecurityIQ agent observed: logons, network connections, processes, files, detections and indicator matches. Every hop has a time and an event.">
      <Card title="Detection story">
        <form className="flex gap-2 items-end" onSubmit={(e) => { e.preventDefault(); setStory(detection.trim()); }}>
          <label className="flex-1"><span className={labelCls}>Detection key</span><input className={input} value={detection} onChange={(e) => setDetection(e.target.value)} placeholder="from Overview → Pipeline traces" /></label>
          <button className={btnPrimary} disabled={!detection.trim()}>Show story</button>
        </form>
        {story && <div className="mt-4"><QueryState q={sq} route={`${V1}/graph/detections/:detectionKey/story`} /></div>}
        {sq.data && <StoryGraph data={sq.data} />}
      </Card>

      <Card title="Endpoint blast radius">
        <form className="flex gap-2 items-end" onSubmit={(e) => { e.preventDefault(); setBlast(device.trim()); }}>
          <label className="flex-1"><span className={labelCls}>Device id</span><input className={input} value={device} onChange={(e) => setDevice(e.target.value)} /></label>
          <label><span className={labelCls}>Hops</span><select className={input} value={hops} onChange={(e) => setHops(Number(e.target.value))}>{[1, 2, 3, 4, 5].map((h) => <option key={h}>{h}</option>)}</select></label>
          <button className={btnPrimary} disabled={!device.trim()}>Show reach</button>
        </form>
        {blast && <div className="mt-4"><QueryState q={bq} route={`${V1}/graph/endpoints/:deviceId/blast-radius`} /></div>}
        {bq.data && (
          <div className="mt-4 space-y-3 text-sm">
            <Notice>{bq.data.note}</Notice>
            <p>Reaches {bq.data.summary.devices} device(s) and {bq.data.summary.users} user(s) in {bq.data.hops} hop(s); {bq.data.summary.compromised_devices_reachable} of those devices have open high alerts or recent IOC matches.
              Isolating it would cut reach by {bq.data.comparison.reductionPct}%{bq.data.summary.truncated ? ' (relationship cap reached: partial view)' : ''}.</p>
            {bq.data.reachable.length > 0 && <PathTable rows={bq.data.reachable.map((r: any) => ({ to: r, path: r.path }))} />}
          </div>
        )}
      </Card>

      <Card title="Shortest attack and impact paths">
        <form className="grid md:grid-cols-3 gap-2 items-end" onSubmit={(e) => { e.preventDefault(); setPathQ({ ...path }); }}>
          <label><span className={labelCls}>From (device:ID or user:NAME; empty = every compromised device)</span><input className={input} value={path.from} onChange={(e) => setPath({ ...path, from: e.target.value })} /></label>
          <label><span className={labelCls}>To (empty = everything reachable)</span><input className={input} value={path.to} onChange={(e) => setPath({ ...path, to: e.target.value })} /></label>
          <button className={btnPrimary} disabled={!path.from.trim() && !path.to.trim()}>Find paths</button>
        </form>
        {pathQ && <div className="mt-4"><QueryState q={pq} route={`${V1}/graph/paths`} /></div>}
        {pq.data && (
          <div className="mt-4 text-sm space-y-2">
            <p>Mode: {pq.data.mode} · {pq.data.total} path(s) over {pq.data.edges_considered} observed relationship(s) in {pq.data.window_days} days.</p>
            {pq.data.note && <p className="text-slate-500">{pq.data.note}</p>}
            {pq.data.paths.length > 0 && <PathTable rows={pq.data.paths.map((p: any) => ({ from: p.from, to: pq.data.nodes.find((n: any) => n.id === p.to) ?? { id: p.to, label: p.to }, path: p.path }))} />}
          </div>
        )}
      </Card>
    </SocShell>
  );
}

function PathTable({ rows }: { rows: Array<{ from?: string; to: any; path: any[] }> }) {
  return (
    <table className="w-full text-sm">
      <thead><tr className="text-left text-slate-500">{rows[0]?.from !== undefined && <th className="py-1">From</th>}<th className="py-1">Reaches</th><th>Hops</th><th>Path</th></tr></thead>
      <tbody>{rows.map((r, i) => (
        <tr key={i} className="border-t border-slate-100 align-top">
          {r.from !== undefined && <td className="py-1 mono text-xs">{r.from}</td>}
          <td className="py-1">{r.to.label}{r.to.compromised && <span className="pill bg-red-100 text-red-800 ml-1">compromised</span>}<div className="mono text-xs text-slate-500">{r.to.id}</div></td>
          <td>{r.path.length}</td>
          <td className="text-xs">{r.path.map((h: any, j: number) => <div key={j}>{h.from} <strong>{HOP_LABEL[h.kind] ?? h.kind}</strong> {h.to} <span className="text-slate-400">({formatTime(h.last_seen)})</span></div>)}</td>
        </tr>))}</tbody>
    </table>
  );
}

function StoryGraph({ data }: { data: any }) {
  const columns = TYPE_ORDER.map((t) => ({ t, nodes: data.nodes.filter((n: any) => n.type === t) })).filter((c) => c.nodes.length);
  const label = (id: string) => data.nodes.find((n: any) => n.id === id)?.label ?? id;
  return (
    <div className="mt-4 space-y-4">
      <p className="text-sm">{data.counts.events} agent event(s) within {data.window_minutes} minutes of {formatTime(data.anchor_at)} · {data.counts.processes} process(es) · {data.counts.indicators} indicator match(es) · {data.counts.alerts} alert(s) · {data.counts.incidents} incident(s) · {data.counts.responses} response(s)</p>
      <div className="flex gap-3 overflow-x-auto pb-2">
        {columns.map((c) => (
          <div key={c.t} className="min-w-[10rem] space-y-2">
            <div className="text-xs uppercase tracking-wide text-slate-500">{c.t}</div>
            {c.nodes.map((n: any) => (
              <div key={n.id} className={`border-l-4 rounded px-2 py-1 text-xs ${TYPE_CLASS[c.t] ?? 'border-slate-300'}`} title={n.id}>
                <div className="font-medium break-all">{n.label}</div>
                {n.severity && <Sev s={n.severity} />}{n.status && <span className="ml-1 text-slate-500">{n.status}</span>}
                {n.explanation && <div className="text-slate-500 mt-0.5">{n.explanation}</div>}
              </div>))}
          </div>))}
      </div>
      <details><summary className="text-sm cursor-pointer">Relationships ({data.edges.length})</summary>
        <ul className="text-xs mt-2 space-y-0.5">{data.edges.map((e: any, i: number) => <li key={i}>{label(e.from)} <strong>{e.kind.replace(/_/g, ' ')}</strong> {label(e.to)}{e.at ? <span className="text-slate-400"> ({formatTime(e.at)})</span> : null}</li>)}</ul>
      </details>
      <details><summary className="text-sm cursor-pointer">Timeline ({data.timeline.length})</summary>
        <ol className="text-xs mt-2 space-y-0.5">{data.timeline.map((t: any) => <li key={t.id}>{formatTime(t.at)} · {t.event_type} · {t.summary}</li>)}</ol>
      </details>
    </div>
  );
}

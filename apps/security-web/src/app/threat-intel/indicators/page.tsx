'use client';

import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Card, Empty } from '@/components/ui';
import { useCaps } from '@/components/fleet/FleetShell';
import { ErrorText, QueryState, btn, btnDanger, input, labelCls } from '@/components/fleet/parts';
import { TlpPill } from '@/components/soc/SocShell';
import { ModeBadge, TiShell } from '@/components/ti/TiShell';
import { formatTime } from '@/lib/fleet-core';
import { IOC, get, post, qs } from '@/lib/soc';
import { TIP, TI_INDICATOR_TYPES } from '@/lib/ti';

/** Indicator search and detail: provenance, score, sightings, matches, device events; false positive, revoke, bulk expire. */
export default function IndicatorsPage() {
  const { can, loading } = useCaps();
  const qc = useQueryClient();
  const read = can('behavior:read');
  const tune = can('detection:tune');
  const [f, setF] = useState({ q: '', type: '', source: '', state: 'live', min_score: '' });
  const [open, setOpen] = useState<string | null>(null);
  const list = useQuery({ queryKey: ['ti', 'search', f], queryFn: () => get(`${TIP}/indicators/search${qs({ ...f, min_score: f.min_score || undefined, limit: 100 })}`), enabled: read });
  const detail = useQuery({ queryKey: ['ti', 'detail', open], queryFn: () => get(`${TIP}/indicators/${open}/detail`), enabled: !!open });
  const [reason, setReason] = useState('');
  const [alsoAllow, setAlsoAllow] = useState(false);
  const done = () => { setReason(''); qc.invalidateQueries({ queryKey: ['ti'] }); };
  const fp = useMutation({ mutationFn: () => post(`${TIP}/indicators/${open}/false-positive`, { reason, allow: alsoAllow }), onSuccess: done });
  const clearFp = useMutation({ mutationFn: () => post(`${TIP}/indicators/${open}/false-positive/clear`, { reason }), onSuccess: done });
  const revoke = useMutation({ mutationFn: () => post(`${IOC}/indicators/${open}/revoke`, { reason }), onSuccess: done });
  const [bulk, setBulk] = useState({ action: 'expire', source: '', type: '', max_score: '', older_than_days: '', reason: '' });
  const bulkRun = useMutation({ mutationFn: () => post(`${TIP}/indicators/bulk`, { action: bulk.action, reason: bulk.reason, filter: {
    source: bulk.source || undefined, type: bulk.type || undefined, max_score: bulk.max_score === '' ? undefined : Number(bulk.max_score),
    older_than_days: bulk.older_than_days === '' ? undefined : Number(bulk.older_than_days) } }), onSuccess: () => qc.invalidateQueries({ queryKey: ['ti'] }) });
  if (!loading && !read) return <TiShell title="Indicators"><Empty message="Indicators need behavior:read." /></TiShell>;
  const d = detail.data;
  return (
    <TiShell title="Indicators" subtitle="Every hash, domain, address, network block and URL in the store, with its score: confidence × source weight × age, plus sightings.">
      <Card title="Search">
        <form className="grid md:grid-cols-6 gap-2 items-end mb-3" onSubmit={(e) => e.preventDefault()}>
          <label className="md:col-span-2"><span className={labelCls}>Value or description</span><input className={input} value={f.q} onChange={(e) => setF({ ...f, q: e.target.value })} /></label>
          <label><span className={labelCls}>Type</span><select className={input} value={f.type} onChange={(e) => setF({ ...f, type: e.target.value })}><option value="">Any</option>{TI_INDICATOR_TYPES.map((t) => <option key={t}>{t}</option>)}</select></label>
          <label><span className={labelCls}>Source</span><input className={input} value={f.source} onChange={(e) => setF({ ...f, source: e.target.value })} placeholder="feed id or manual" /></label>
          <label><span className={labelCls}>State</span><select className={input} value={f.state} onChange={(e) => setF({ ...f, state: e.target.value })}>
            {['live', 'expired', 'revoked', 'false_positive', 'all'].map((s) => <option key={s} value={s}>{s.replace('_', ' ')}</option>)}</select></label>
          <label><span className={labelCls}>Minimum score</span><input className={input} value={f.min_score} onChange={(e) => setF({ ...f, min_score: e.target.value })} /></label>
        </form>
        <QueryState q={list} route={`${TIP}/indicators/search`} />
        {list.data && (list.data.items.length === 0 ? <Empty message="No indicator matches." /> : (
          <>
            <p className="text-xs text-slate-500 mb-1">{list.data.total} indicator(s)</p>
            <table className="w-full text-sm">
              <thead><tr className="text-left text-slate-500"><th className="py-1">Value</th><th>Type</th><th>Score</th><th>TLP</th><th>Source</th><th>Matches</th><th>Listed</th><th>Valid until</th></tr></thead>
              <tbody>{list.data.items.map((i: any) => (
                <tr key={i.id} className={`border-t border-slate-100 cursor-pointer ${open === i.id ? 'bg-sky-50' : 'hover:bg-slate-50'}`} onClick={() => setOpen(i.id)}>
                  <td className="py-1 mono text-xs break-all">{i.withheld ? <span className="text-slate-400">withheld above TLP clearance</span> : i.value}{i.false_positive && <span className="pill bg-slate-100 text-slate-600 ml-1">false positive</span>}</td>
                  <td>{i.type}</td><td>{i.score}</td><td><TlpPill t={i.tlp} /></td><td className="text-xs">{i.source}</td><td>{i.matches}</td>
                  <td className="text-xs">{formatTime(i.listed_at)}</td><td className="text-xs">{i.live ? formatTime(i.valid_until) : 'inactive'}</td>
                </tr>))}</tbody>
            </table>
          </>))}
      </Card>
      {open && (
        <Card title="Indicator detail" action={<button className={btn} onClick={() => setOpen(null)}>Close</button>}>
          <QueryState q={detail} route={`${TIP}/indicators/${open}/detail`} />
          {d && (
            <div className="space-y-4 text-sm">
              <div className="grid md:grid-cols-2 gap-4">
                <div>
                  <div className="mono text-xs break-all">{d.withheld ? 'withheld above TLP clearance' : d.value}</div>
                  <div className="mt-1">{d.type} · <TlpPill t={d.tlp} /> · source {d.source} · score <strong>{d.score}</strong> (confidence {d.confidence})</div>
                  {d.description && <p className="text-slate-600 mt-1">{d.description}</p>}
                  <p className="text-xs text-slate-500 mt-1">{d.score_breakdown.formula}: weight {d.score_breakdown.source_weight}, {d.score_breakdown.sighting_devices} sighting device(s), listed {formatTime(d.score_breakdown.listed_at)}.</p>
                  {d.false_positive && <p className="text-amber-800 mt-1">False positive: {d.false_positive_detail.reason} ({d.false_positive_detail.by}, {formatTime(d.false_positive_detail.at)})</p>}
                  {d.allow_listed && <p className="text-emerald-800 mt-1">Allow-listed by: {d.allow_entries.map((a: any) => `${a.value} (${a.reason})`).join('; ')}</p>}
                </div>
                <div>
                  <div className="text-xs text-slate-500 uppercase tracking-wide">On devices</div>
                  <p>{d.device_protection.layer ? <>Layer {d.device_protection.layer}: <ModeBadge m={d.device_protection.mode} /> minimum {d.device_protection.min_confidence} — {d.device_protection.in_device_set ? 'in the indicator set' : 'not in the indicator set'}</> : d.device_protection.mode}</p>
                  <div className="text-xs text-slate-500 uppercase tracking-wide mt-2">Provenance</div>
                  <pre className="text-xs bg-slate-50 p-2 rounded overflow-x-auto">{JSON.stringify(d.provenance, null, 2)}</pre>
                </div>
              </div>
              <div>
                <h3 className="font-medium">Server matches ({d.matches.total} on {d.matches.devices} device(s))</h3>
                {d.matches.recent.length === 0 ? <p className="text-xs text-slate-500">None.</p> : (
                  <ul className="text-xs space-y-0.5">{d.matches.recent.slice(0, 20).map((m: any) => <li key={m.id}>{formatTime(m.occurred_at)} · {m.device_id} · {m.event_type} {m.matched_field} {m.matched_value ?? ''} ({m.mode})</li>)}</ul>)}
                <h3 className="font-medium mt-2">Device blocks and audits</h3>
                {d.device_events.length === 0 ? <p className="text-xs text-slate-500">None.</p> : (
                  <ul className="text-xs space-y-0.5">{d.device_events.map((e: any) => <li key={e.id}>{formatTime(e.occurred_at)} · {e.hostname ?? e.device_id} · {e.event_type} · {e.auto_quarantine?.status ?? e.response_status}</li>)}</ul>)}
              </div>
              {tune && (
                <div className="border-t border-slate-200 pt-3">
                  <label><span className={labelCls}>Reason (10–500 characters, audited)</span><input className={input} value={reason} onChange={(e) => setReason(e.target.value)} /></label>
                  <div className="flex flex-wrap gap-2 mt-2 items-center">
                    {!d.false_positive ? <>
                      <label className="text-xs flex items-center gap-1"><input type="checkbox" checked={alsoAllow} onChange={(e) => setAlsoAllow(e.target.checked)} />also allow-list the value</label>
                      <button className={btn} disabled={reason.length < 10 || fp.isPending} onClick={() => fp.mutate()}>Mark false positive</button>
                    </> : <button className={btn} disabled={reason.length < 10 || clearFp.isPending} onClick={() => clearFp.mutate()}>Clear false positive</button>}
                    {!d.revoked_at && <button className={btnDanger} disabled={reason.length < 10 || revoke.isPending} onClick={() => revoke.mutate()}>Revoke</button>}
                  </div>
                  <ErrorText error={fp.error ?? clearFp.error ?? revoke.error} />
                </div>)}
            </div>)}
        </Card>
      )}
      {tune && (
        <Card title="Bulk expire or revoke">
          <div className="grid md:grid-cols-6 gap-2 items-end">
            <label><span className={labelCls}>Action</span><select className={input} value={bulk.action} onChange={(e) => setBulk({ ...bulk, action: e.target.value })}><option>expire</option><option>revoke</option></select></label>
            <label><span className={labelCls}>Source</span><input className={input} value={bulk.source} onChange={(e) => setBulk({ ...bulk, source: e.target.value })} /></label>
            <label><span className={labelCls}>Type</span><select className={input} value={bulk.type} onChange={(e) => setBulk({ ...bulk, type: e.target.value })}><option value="">Any</option>{TI_INDICATOR_TYPES.map((t) => <option key={t}>{t}</option>)}</select></label>
            <label><span className={labelCls}>Score at most</span><input className={input} value={bulk.max_score} onChange={(e) => setBulk({ ...bulk, max_score: e.target.value })} /></label>
            <label><span className={labelCls}>Listed more than days ago</span><input className={input} value={bulk.older_than_days} onChange={(e) => setBulk({ ...bulk, older_than_days: e.target.value })} /></label>
            <label><span className={labelCls}>Reason</span><input className={input} value={bulk.reason} onChange={(e) => setBulk({ ...bulk, reason: e.target.value })} /></label>
          </div>
          <button className={`${btnDanger} mt-2`} disabled={bulk.reason.length < 10 || bulkRun.isPending} onClick={() => bulkRun.mutate()}>Apply to matching indicators</button>
          <ErrorText error={bulkRun.error} />
          {bulkRun.data && <p className="text-sm mt-2">{bulkRun.data.changed} indicator(s) {bulkRun.data.action === 'expire' ? 'expired' : 'revoked'}.</p>}
        </Card>)}
    </TiShell>
  );
}

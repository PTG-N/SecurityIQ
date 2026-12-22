'use client';

import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Card, Empty, Stat } from '@/components/ui';
import { useCaps } from '@/components/fleet/FleetShell';
import { ErrorText, Notice, QueryState, btn, btnPrimary, input, labelCls } from '@/components/fleet/parts';
import { SocShell, TlpPill } from '@/components/soc/SocShell';
import { formatTime } from '@/lib/fleet-core';
import { INDICATOR_TYPES, IOC, TI, TLPS, V1, fileBase64, get, post, put, qs } from '@/lib/soc';

const VIEWS = ['Indicators', 'Lookup', 'Retro-hunt', 'Campaigns and actors', 'Feeds', 'TLP clearance'] as const;
type View = (typeof VIEWS)[number];
const FEED_STATE: Record<string, string> = { fresh: 'bg-emerald-50 text-emerald-800', stale: 'bg-amber-50 text-amber-800', failing: 'bg-red-100 text-red-800', missing: 'bg-slate-100 text-slate-600', manual: 'bg-sky-50 text-sky-800' };

/** Threat intelligence: the in-house indicator store, feeds, lookups and IOC matching. */
export default function ThreatIntelPage() {
  const { can, loading } = useCaps();
  const [view, setView] = useState<View>('Indicators');
  const read = can('behavior:read');
  const sum = useQuery({ queryKey: ['soc', 'ti-summary'], queryFn: () => get(IOC), enabled: read, refetchInterval: 30_000 });
  if (!loading && !read) return <SocShell title="Threat intelligence"><Empty message="Threat intelligence needs behavior:read." hint="This is a permission boundary." /></SocShell>;
  const s = sum.data;
  return (
    <SocShell title="Threat intelligence" subtitle="SecurityIQ's own indicator store: imported data feeds, signed offline bundles and manual indicators, matched on the server against every agent event.">
      <QueryState q={sum} route={IOC} />
      {s && (
        <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
          <Stat label="Active indicators" value={s.indicators.active} sub={s.indicators.by_type.map((t: any) => `${t.type} ${t.active}`).join(' · ') || 'none'} />
          <Stat label="Matches (24 h)" value={s.matches.last_24h} sub={`${s.matches.last_7d} in 7 days on ${s.matches.devices_7d} device(s)`} tone={s.matches.last_24h ? 'warn' : 'default'} />
          <Stat label="Feeds" value={s.feed_status.replace('_', ' ')} sub={`${s.feeds.fresh} fresh · ${s.feeds.stale} stale · ${s.feeds.failing} failing`} tone={s.feed_status === 'degraded' ? 'bad' : 'default'} />
          <Stat label="Matcher lag" value={s.matching.lag_seconds === null ? '—' : `${s.matching.lag_seconds} s`} sub={s.last_retro_hunt ? `last retro-hunt ${formatTime(s.last_retro_hunt.requested_at)}` : 'no retro-hunt yet'} />
        </div>
      )}
      {s?.note && <Notice>{s.note}</Notice>}
      <Notice>Feeds with licences and health, the allow list, false positives, device-side blocking and matches have their own area: <a className="text-sky-700" href="/threat-intel">Threat Intelligence</a>.</Notice>
      <div role="tablist" aria-label="Threat intelligence views" className="flex gap-1 flex-wrap">
        {VIEWS.map((v) => (
          <button key={v} role="tab" aria-selected={view === v} onClick={() => setView(v)}
            className={`px-3 py-1.5 text-sm rounded ${view === v ? 'bg-slate-900 text-white' : 'bg-white border border-slate-300 hover:bg-slate-50'}`}>{v}</button>))}
      </div>
      {view === 'Indicators' && <Indicators canTune={can('detection:tune')} />}
      {view === 'Lookup' && <Lookup />}
      {view === 'Retro-hunt' && <RetroHunt canRun={can('case:write')} hunts={s?.retro_hunts ?? []} />}
      {view === 'Campaigns and actors' && <Campaigns canTune={can('detection:tune')} />}
      {view === 'Feeds' && <Feeds canSync={can('config:write')} canRead={can('integration:read')} />}
      {view === 'TLP clearance' && <Clearance canSet={can('config:write')} />}
    </SocShell>
  );
}

function Indicators({ canTune }: { canTune: boolean }) {
  const qc = useQueryClient();
  const [f, setF] = useState({ q: '', type: '', source: '', state: 'active' });
  const [open, setOpen] = useState<string | null>(null);
  const [form, setForm] = useState({ value: '', type: '', confidence: 80, tlp: 'amber', description: '', valid_days: 90 });
  const list = useQuery({ queryKey: ['soc', 'indicators', f], queryFn: () => get(`${IOC}/indicators${qs({ ...f, limit: 100 })}`) });
  const detail = useQuery({ queryKey: ['soc', 'indicator', open], queryFn: () => get(`${IOC}/indicators/${open}`), enabled: !!open });
  const add = useMutation({ mutationFn: () => post(`${IOC}/indicators`, { ...form, type: form.type || undefined, description: form.description || undefined }),
    onSuccess: (d: any) => { setForm({ ...form, value: '', description: '' }); setOpen(d.id); qc.invalidateQueries({ queryKey: ['soc'] }); } });
  const [reason, setReason] = useState('');
  const revoke = useMutation({ mutationFn: () => post(`${IOC}/indicators/${open}/revoke`, { reason }), onSuccess: () => { setReason(''); qc.invalidateQueries({ queryKey: ['soc'] }); } });
  return (
    <>
      <Card title="Indicators">
        <form className="grid md:grid-cols-5 gap-2 items-end mb-3" onSubmit={(e) => e.preventDefault()}>
          <label className="md:col-span-2"><span className={labelCls}>Search value or description</span><input className={input} value={f.q} onChange={(e) => setF({ ...f, q: e.target.value })} /></label>
          <label><span className={labelCls}>Type</span><select className={input} value={f.type} onChange={(e) => setF({ ...f, type: e.target.value })}><option value="">Any</option>{INDICATOR_TYPES.map((t) => <option key={t}>{t}</option>)}</select></label>
          <label><span className={labelCls}>Source</span><input className={input} value={f.source} onChange={(e) => setF({ ...f, source: e.target.value })} placeholder="manual, feed id" /></label>
          <label><span className={labelCls}>State</span><select className={input} value={f.state} onChange={(e) => setF({ ...f, state: e.target.value })}><option value="active">Active</option><option value="inactive">Expired or revoked</option><option value="all">All</option></select></label>
        </form>
        <QueryState q={list} route={`${IOC}/indicators`} />
        {list.data && (list.data.items.length === 0 ? <Empty message="No indicator matches." /> : (
          <table className="w-full text-sm">
            <thead><tr className="text-left text-slate-500"><th className="py-1">Value</th><th>Type</th><th>TLP</th><th>Confidence</th><th>Source</th><th>Campaign / actor</th><th>Matches</th><th>Valid until</th></tr></thead>
            <tbody>{list.data.items.map((i: any) => (
              <tr key={i.id} className={`border-t border-slate-100 cursor-pointer ${open === i.id ? 'bg-sky-50' : 'hover:bg-slate-50'}`} onClick={() => setOpen(i.id)}>
                <td className="py-1 mono text-xs break-all">{i.withheld ? <span className="text-slate-400">withheld above TLP clearance</span> : i.value}</td>
                <td>{i.type}</td><td><TlpPill t={i.tlp} /></td><td>{i.confidence}</td><td>{i.source}</td><td className="text-xs">{[i.campaign, i.actor].filter(Boolean).join(' / ') || '—'}</td>
                <td>{i.matches}</td><td className="text-xs">{i.live ? formatTime(i.valid_until) : 'inactive'}</td>
              </tr>))}</tbody>
          </table>
        ))}
      </Card>
      {open && (
        <Card title="Indicator detail">
          <QueryState q={detail} route={`${IOC}/indicators/:id`} />
          {detail.data && (
            <div className="text-sm space-y-2">
              <div className="mono break-all">{detail.data.withheld ? 'Value withheld above your TLP clearance' : detail.data.value}</div>
              <div>{detail.data.type} · confidence {detail.data.confidence} · {detail.data.severity} · <TlpPill t={detail.data.tlp} /> · source {detail.data.source} · {detail.data.live ? 'active' : 'inactive'}</div>
              {detail.data.description && <p>{detail.data.description}</p>}
              <div className="text-xs text-slate-500">Provenance: {Object.entries(detail.data.provenance ?? {}).map(([k, v]) => `${k}: ${String(v)}`).join(' · ')}</div>
              <h3 className="font-medium">Matches: {detail.data.matches.total} on {detail.data.matches.devices} device(s)</h3>
              {detail.data.matches.recent.length > 0 && (
                <table className="w-full"><thead><tr className="text-left text-slate-500"><th className="py-1">When</th><th>Device</th><th>Event</th><th>Field</th><th>Mode</th></tr></thead>
                  <tbody>{detail.data.matches.recent.map((m: any) => (
                    <tr key={m.id} className="border-t border-slate-100"><td className="py-1 text-xs">{formatTime(m.occurred_at)}</td><td className="mono text-xs">{m.device_id}</td><td>{m.event_type}</td><td>{m.matched_field}</td><td>{m.mode}</td></tr>))}</tbody></table>
              )}
              {canTune && detail.data.live && (
                <form className="flex gap-2 items-end" onSubmit={(e) => { e.preventDefault(); revoke.mutate(); }}>
                  <label className="flex-1"><span className={labelCls}>Revoke (reason, audited)</span><input className={input} value={reason} onChange={(e) => setReason(e.target.value)} /></label>
                  <button className={btn} disabled={reason.trim().length < 10 || revoke.isPending}>Revoke</button>
                </form>
              )}
              <ErrorText error={revoke.error} />
            </div>
          )}
        </Card>
      )}
      {canTune && (
        <Card title="Add a manual indicator">
          <form className="grid md:grid-cols-6 gap-2 items-end" onSubmit={(e) => { e.preventDefault(); add.mutate(); }}>
            <label className="md:col-span-2"><span className={labelCls}>Value</span><input className={input} value={form.value} onChange={(e) => setForm({ ...form, value: e.target.value })} required /></label>
            <label><span className={labelCls}>Type</span><select className={input} value={form.type} onChange={(e) => setForm({ ...form, type: e.target.value })}><option value="">Detect</option>{INDICATOR_TYPES.map((t) => <option key={t}>{t}</option>)}</select></label>
            <label><span className={labelCls}>Confidence</span><input className={input} type="number" min={0} max={100} value={form.confidence} onChange={(e) => setForm({ ...form, confidence: Number(e.target.value) })} /></label>
            <label><span className={labelCls}>TLP</span><select className={input} value={form.tlp} onChange={(e) => setForm({ ...form, tlp: e.target.value })}>{TLPS.map((t) => <option key={t}>{t}</option>)}</select></label>
            <label><span className={labelCls}>Valid days</span><input className={input} type="number" min={1} max={365} value={form.valid_days} onChange={(e) => setForm({ ...form, valid_days: Number(e.target.value) })} /></label>
            <label className="md:col-span-5"><span className={labelCls}>Description</span><input className={input} value={form.description} onChange={(e) => setForm({ ...form, description: e.target.value })} /></label>
            <button className={btnPrimary} disabled={!form.value.trim() || add.isPending}>Add</button>
          </form>
          <ErrorText error={add.error} />
        </Card>
      )}
    </>
  );
}

function Lookup() {
  const [value, setValue] = useState('');
  const [asked, setAsked] = useState('');
  const isHash = /^[0-9a-fA-F]{32}$|^[0-9a-fA-F]{40}$|^[0-9a-fA-F]{64}$/.test(asked);
  const q = useQuery({ queryKey: ['soc', 'lookup', asked], enabled: !!asked, retry: false,
    queryFn: () => get(isHash ? `${TI}/hash-lookup?hash=${encodeURIComponent(asked)}` : `${TI}/reputation?value=${encodeURIComponent(asked)}`) });
  const d = q.data;
  return (
    <Card title="Reputation and hash lookup">
      <form className="flex gap-2 items-end" onSubmit={(e) => { e.preventDefault(); setAsked(value.trim()); }}>
        <label className="flex-1"><span className={labelCls}>Hash, domain, IP or URL</span><input className={input} value={value} onChange={(e) => setValue(e.target.value)} /></label>
        <button className={btnPrimary} disabled={!value.trim()}>Look up</button>
      </form>
      {asked && <div className="mt-4"><QueryState q={q} route={isHash ? `${TI}/hash-lookup` : `${TI}/reputation`} /></div>}
      {d && (
        <div className="mt-4 text-sm space-y-2">
          <div className="text-lg"><span className={`pill ${d.verdict === 'malicious' ? 'bg-red-100 text-red-800' : d.verdict === 'suspicious' ? 'bg-amber-50 text-amber-800' : 'bg-slate-100 text-slate-700'}`}>{d.verdict}</span></div>
          {d.note && <p className="text-slate-500">{d.note}</p>}
          {d.indicators.length > 0 && <p>Listed by: {d.indicators.map((i: any) => `${i.source} (confidence ${i.confidence}${i.campaign ? `, ${i.campaign}` : ''})`).join('; ')}</p>}
          <p>Agent sightings (30 days): {d.sightings.searched === false ? d.sightings.reason : `${d.sightings.events} event(s) on ${d.sightings.devices} device(s)${d.sightings.last_seen ? `, last ${formatTime(d.sightings.last_seen)}` : ''}`}</p>
          {d.agent_detections?.length > 0 && <p>Agent detections: {d.agent_detections.map((x: any) => `${x.rule_id ?? x.event_type} on ${x.hostname ?? x.device_id}`).join('; ')}</p>}
          <p>Matches: {d.matches.matches} on {d.matches.devices} device(s)</p>
        </div>
      )}
    </Card>
  );
}

function RetroHunt({ canRun, hunts }: { canRun: boolean; hunts: any[] }) {
  const qc = useQueryClient();
  const [hashes, setHashes] = useState('');
  const [days, setDays] = useState(30);
  const run = useMutation({ mutationFn: (all: boolean) => post(`${V1}/endpoint-security/ngav/ioc-retro-hunt`, all ? { all_active_indicators: true, lookback_days: days }
    : { hashes: hashes.split(/[\s,]+/).filter(Boolean), lookback_days: days }), onSuccess: () => qc.invalidateQueries({ queryKey: ['soc'] }) });
  const r = run.data;
  return (
    <>
      {canRun && (
        <Card title="Retro-hunt SHA-256 hashes in stored agent events">
          <form className="space-y-2" onSubmit={(e) => { e.preventDefault(); run.mutate(false); }}>
            <textarea className={input} rows={3} placeholder="One SHA-256 per line (up to 1000)" value={hashes} onChange={(e) => setHashes(e.target.value)} />
            <div className="flex gap-2 items-end">
              <label><span className={labelCls}>Look back (days)</span><input className={input} type="number" min={1} max={90} value={days} onChange={(e) => setDays(Number(e.target.value))} /></label>
              <button className={btnPrimary} disabled={!hashes.trim() || run.isPending}>Hunt these hashes</button>
              <button type="button" className={btn} disabled={run.isPending} onClick={() => run.mutate(true)}>Hunt every active SHA-256 indicator</button>
            </div>
          </form>
          <ErrorText error={run.error} />
          {r && (
            <div className="mt-3 text-sm">
              <p>{r.events_matched} event(s) on {r.devices} device(s); {r.new_matches} new match(es), {r.alerts_raised} alert(s) raised; {r.not_found} hash(es) not seen.</p>
              {r.found.length > 0 && <table className="w-full mt-2"><thead><tr className="text-left text-slate-500"><th className="py-1">Hash</th><th>Events</th><th>Devices</th><th>Last seen</th><th>Indicator</th></tr></thead>
                <tbody>{r.found.map((x: any) => <tr key={x.hash} className="border-t border-slate-100"><td className="mono text-xs py-1">{x.hash}</td><td>{x.events}</td><td className="mono text-xs">{x.devices.join(', ')}</td><td className="text-xs">{formatTime(x.last_seen)}</td><td>{x.is_indicator ? 'yes' : 'no'}</td></tr>)}</tbody></table>}
              <p className="text-xs text-slate-500 mt-1">{r.note}</p>
            </div>
          )}
        </Card>
      )}
      <Card title="Recent retro-hunts">
        {hunts.length === 0 ? <Empty message="No retro-hunt has run." /> : (
          <table className="w-full text-sm"><thead><tr className="text-left text-slate-500"><th className="py-1">When</th><th>By</th><th>Status</th><th>Hashes</th><th>Days</th><th>Events</th><th>Devices</th><th>New matches</th></tr></thead>
            <tbody>{hunts.map((h) => <tr key={h.id} className="border-t border-slate-100"><td className="py-1 text-xs">{formatTime(h.requested_at)}</td><td>{h.requested_by}</td><td>{h.status}</td><td>{h.hashes}</td><td>{h.lookback_days}</td><td>{h.events_matched}</td><td>{h.devices}</td><td>{h.new_matches}</td></tr>)}</tbody></table>
        )}
      </Card>
    </>
  );
}

function Campaigns({ canTune }: { canTune: boolean }) {
  const qc = useQueryClient();
  const camps = useQuery({ queryKey: ['soc', 'campaigns'], queryFn: () => get(`${TI}/campaigns`) });
  const actors = useQuery({ queryKey: ['soc', 'actors'], queryFn: () => get(`${TI}/threat-actors`) });
  const [open, setOpen] = useState<{ kind: 'campaigns' | 'threat-actors'; id: string } | null>(null);
  const detail = useQuery({ queryKey: ['soc', 'ti-entity', open], queryFn: () => get(`${TI}/${open!.kind}/${open!.id}`), enabled: !!open });
  const [name, setName] = useState('');
  const [kind, setKind] = useState<'campaigns' | 'threat-actors'>('campaigns');
  const add = useMutation({ mutationFn: () => post(`${TI}/${kind}`, { name }), onSuccess: () => { setName(''); qc.invalidateQueries({ queryKey: ['soc'] }); } });
  const table = (items: any[], k: 'campaigns' | 'threat-actors') => items.length === 0 ? <Empty message="None yet." /> : (
    <table className="w-full text-sm"><thead><tr className="text-left text-slate-500"><th className="py-1">Name</th><th>TLP</th><th>Source</th><th>Indicators</th><th>Matches</th>{k === 'campaigns' && <th>Actor</th>}</tr></thead>
      <tbody>{items.map((c) => (
        <tr key={c.id} className="border-t border-slate-100 cursor-pointer hover:bg-slate-50" onClick={() => setOpen({ kind: k, id: c.id })}>
          <td className="py-1">{c.name}</td><td><TlpPill t={c.tlp} /></td><td>{c.source}</td><td>{c.indicators}</td><td>{c.matches}</td>{k === 'campaigns' && <td>{c.actor ?? '—'}</td>}
        </tr>))}</tbody></table>);
  return (
    <>
      <div className="grid md:grid-cols-2 gap-6">
        <Card title="Campaigns"><QueryState q={camps} route={`${TI}/campaigns`} />{camps.data && table(camps.data.items, 'campaigns')}</Card>
        <Card title="Threat actors"><QueryState q={actors} route={`${TI}/threat-actors`} />{actors.data && table(actors.data.items, 'threat-actors')}</Card>
      </div>
      {open && detail.data && (
        <Card title={detail.data.name}>
          <div className="text-sm space-y-2">
            {detail.data.description && <p>{detail.data.description}</p>}
            {detail.data.actor && <p>Attributed to {detail.data.actor}</p>}
            {detail.data.campaigns && <p>Campaigns: {detail.data.campaigns.map((c: any) => c.name).join(', ') || '—'}</p>}
            <p>Indicators: {detail.data.indicators_by_type.map((t: any) => `${t.type} ${t.n}`).join(' · ') || 'none'}</p>
            <p>Devices matched: {detail.data.devices_matched.map((d: any) => `${d.device_id} (${d.matches})`).join(', ') || 'none'}</p>
          </div>
        </Card>
      )}
      {canTune && (
        <Card title="Add">
          <form className="flex gap-2 items-end" onSubmit={(e) => { e.preventDefault(); add.mutate(); }}>
            <label><span className={labelCls}>Kind</span><select className={input} value={kind} onChange={(e) => setKind(e.target.value as any)}><option value="campaigns">Campaign</option><option value="threat-actors">Threat actor</option></select></label>
            <label className="flex-1"><span className={labelCls}>Name</span><input className={input} value={name} onChange={(e) => setName(e.target.value)} /></label>
            <button className={btnPrimary} disabled={name.trim().length < 2 || add.isPending}>Add</button>
          </form>
          <ErrorText error={add.error} />
        </Card>
      )}
    </>
  );
}

function Feeds({ canSync, canRead }: { canSync: boolean; canRead: boolean }) {
  const qc = useQueryClient();
  const feeds = useQuery({ queryKey: ['soc', 'feeds'], queryFn: () => get(`${TI}/feeds`), enabled: canRead });
  const status = useQuery({ queryKey: ['soc', 'ti-status'], queryFn: () => get(`${TI}/status`), enabled: canRead });
  const keys = useQuery({ queryKey: ['soc', 'bundle-keys'], queryFn: () => get(`${TI}/bundle-keys`), enabled: canRead });
  const done = () => qc.invalidateQueries({ queryKey: ['soc'] });
  const sync = useMutation({ mutationFn: (body: unknown) => post(`${TI}/sync`, body), onSuccess: done });
  const [pk, setPk] = useState({ public_key: '', label: '' });
  const addKey = useMutation({ mutationFn: () => post(`${TI}/bundle-keys`, pk), onSuccess: () => { setPk({ public_key: '', label: '' }); done(); } });
  const [files, setFiles] = useState<FileList | null>(null);
  const upload = async () => {
    const list = Array.from(files ?? []);
    const named = (n: string) => list.find((f) => f.name === n || (f as any).webkitRelativePath?.endsWith(`/${n}`));
    const manifest = named('manifest.json');
    const sig = named('manifest.sig');
    if (!manifest || !sig) throw new Error('choose the bundle folder: it needs manifest.json and manifest.sig');
    const rel = (f: File) => ((f as any).webkitRelativePath ? (f as any).webkitRelativePath.split('/').slice(1).join('/') : f.name);
    const data = await Promise.all(list.filter((f) => f !== manifest && f !== sig).map(async (f) => ({ path: rel(f), data: await fileBase64(f) })));
    return sync.mutateAsync({ upload: { manifest: await fileBase64(manifest), signature: (await sig.text()).trim(), files: data } });
  };
  const up = useMutation({ mutationFn: upload });
  if (!canRead) return <Empty message="Feed status needs integration:read." />;
  return (
    <>
      <Card title="Feeds and last sync">
        <QueryState q={feeds} route={`${TI}/feeds`} />
        {feeds.data && (
          <div className="space-y-3 text-sm">
            {feeds.data.config_errors.length > 0 && <Notice tone="bad" title="Feed configuration errors:">{feeds.data.config_errors.join('; ')}</Notice>}
            {feeds.data.note && <Notice>{feeds.data.note}</Notice>}
            {feeds.data.items.length > 0 && (
              <table className="w-full"><thead><tr className="text-left text-slate-500"><th className="py-1">Feed</th><th>Kind</th><th>State</th><th>Active</th><th>Last success</th><th>Last import</th></tr></thead>
                <tbody>{feeds.data.items.map((f: any) => (
                  <tr key={f.feed_id} className="border-t border-slate-100 align-top">
                    <td className="py-1"><span className="font-medium">{f.name}</span><div className="mono text-xs text-slate-500">{f.feed_id}</div></td><td>{f.kind}{f.format ? ` · ${f.format}` : ''}</td>
                    <td><span className={`pill ${FEED_STATE[f.state] ?? ''}`}>{f.state}</span>{f.last_error && <div className="text-xs text-red-700">{f.last_error}</div>}</td>
                    <td>{f.indicators_active}</td><td className="text-xs">{formatTime(f.last_success_at)}</td>
                    <td className="text-xs">{f.last_import ? `${f.last_import.status}: +${f.last_import.added} ~${f.last_import.updated} −${f.last_import.expired}, ${f.last_import.rejected} rejected` : '—'}</td>
                  </tr>))}</tbody></table>
            )}
            <p className="text-xs text-slate-500">Online feeds {feeds.data.online_enabled ? 'on' : 'off'} · bundle directory {feeds.data.bundle_dir_configured ? 'configured' : 'not configured'}{feeds.data.bundles.length ? `: ${feeds.data.bundles.join(', ')}` : ''}.</p>
            {canSync && (
              <div className="flex gap-2 flex-wrap">
                <button className={btn} disabled={sync.isPending || !feeds.data.online_enabled} onClick={() => sync.mutate({})}>Sync online feeds</button>
                {feeds.data.bundles.map((b: string) => <button key={b} className={btn} disabled={sync.isPending} onClick={() => sync.mutate({ bundle: b })}>Import bundle {b}</button>)}
              </div>
            )}
            {sync.data && <p className="text-xs">{sync.data.results.map((r: any) => `${r.feed_id}: ${r.status}${r.error ? ` (${r.error})` : ` +${r.added}`}`).join(' · ')}</p>}
            <ErrorText error={sync.error} />
          </div>
        )}
      </Card>
      {status.data && (
        <Card title="Matcher">
          <p className="text-sm">Overall {status.data.overall.replace('_', ' ')}. Matching: {status.data.matching.scope}. Last match {formatTime(status.data.matching.last_match)}; cursor {formatTime(status.data.matching.cursor_at)}.</p>
          <p className="text-xs text-slate-500 mt-1">{status.data.agent_side_blocking.reason}</p>
        </Card>
      )}
      <Card title="Signed offline bundles">
        <p className="text-sm text-slate-600 mb-3">A bundle is a folder with manifest.json (format securityiq.ti-bundle/v1, every file with its SHA-256), manifest.sig (an Ed25519 signature of manifest.json, base64) and the data files. Only bundles signed by a trusted publisher key are imported.</p>
        <QueryState q={keys} route={`${TI}/bundle-keys`} />
        {keys.data && (keys.data.items.length === 0 ? <Notice tone="warn">No publisher key is trusted, so every bundle is refused.</Notice> : (
          <ul className="text-sm mb-3">{keys.data.items.map((k: any) => <li key={k.key_id}><span className="mono">{k.key_id}</span> · {k.label} · {k.origin}{k.revoked_at ? ' · revoked' : ''}</li>)}</ul>
        ))}
        {canSync && (
          <div className="grid md:grid-cols-2 gap-6">
            <form className="space-y-2" onSubmit={(e) => { e.preventDefault(); addKey.mutate(); }}>
              <label><span className={labelCls}>Publisher public key (raw Ed25519, base64)</span><input className={input} value={pk.public_key} onChange={(e) => setPk({ ...pk, public_key: e.target.value })} /></label>
              <label><span className={labelCls}>Label</span><input className={input} value={pk.label} onChange={(e) => setPk({ ...pk, label: e.target.value })} /></label>
              <button className={btn} disabled={!pk.public_key || pk.label.length < 3 || addKey.isPending}>Trust key</button>
              <ErrorText error={addKey.error} />
            </form>
            <form className="space-y-2" onSubmit={(e) => { e.preventDefault(); up.mutate(); }}>
              <label><span className={labelCls}>Bundle folder (up to 180 KB)</span>
                <input className={input} type="file" multiple {...({ webkitdirectory: '' } as any)} onChange={(e) => setFiles(e.target.files)} /></label>
              <button className={btnPrimary} disabled={!files?.length || up.isPending}>Verify and import</button>
              <ErrorText error={up.error} />
            </form>
          </div>
        )}
      </Card>
    </>
  );
}

function Clearance({ canSet }: { canSet: boolean }) {
  const qc = useQueryClient();
  const q = useQuery({ queryKey: ['soc', 'tlp'], queryFn: () => get(`${TI}/tlp-clearance`) });
  const [tlp, setTlp] = useState('');
  const [reason, setReason] = useState('');
  const save = useMutation({ mutationFn: () => put(`${TI}/tlp-clearance`, { max_tlp: tlp, reason }), onSuccess: () => { setReason(''); setTlp(''); qc.invalidateQueries({ queryKey: ['soc'] }); } });
  return (
    <Card title="TLP clearance">
      <QueryState q={q} route={`${TI}/tlp-clearance`} />
      {q.data && (
        <div className="space-y-3 text-sm">
          <p>Highest TLP shown: <TlpPill t={q.data.max_tlp} /> {q.data.default ? '(default)' : `set by ${q.data.updated_by} ${formatTime(q.data.updated_at)}: ${q.data.reason}`}</p>
          <p>{q.data.indicators_withheld} of {q.data.indicators_active} active indicator(s) are withheld. {q.data.note}</p>
          {canSet && (
            <form className="flex gap-2 items-end" onSubmit={(e) => { e.preventDefault(); save.mutate(); }}>
              <label><span className={labelCls}>New clearance</span><select className={input} value={tlp} onChange={(e) => setTlp(e.target.value)}><option value="">Choose</option>{TLPS.map((t) => <option key={t}>{t}</option>)}</select></label>
              <label className="flex-1"><span className={labelCls}>Reason (audited)</span><input className={input} value={reason} onChange={(e) => setReason(e.target.value)} /></label>
              <button className={btnPrimary} disabled={!tlp || reason.trim().length < 10 || save.isPending}>Set</button>
            </form>
          )}
          <ErrorText error={save.error} />
        </div>
      )}
    </Card>
  );
}

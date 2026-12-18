'use client';

import { useEffect, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Card, Empty, Stat } from '@/components/ui';
import { useCaps } from '@/components/fleet/FleetShell';
import { ErrorText, Notice, QueryState, btn, btnPrimary, input, labelCls } from '@/components/fleet/parts';
import { ModeBadge, TiShell } from '@/components/ti/TiShell';
import { formatTime } from '@/lib/fleet-core';
import { get, post, put } from '@/lib/soc';
import { LAYER_LABEL, LAYER_MODES, TIP } from '@/lib/ti';

type Layer = { mode: string; min_confidence: number };

/** Device-side protection: the three layers, the published indicator sets and the version each device holds. */
export default function ProtectionPage() {
  const { can, loading } = useCaps();
  const qc = useQueryClient();
  const read = can('behavior:read');
  const cfg = useQuery({ queryKey: ['ti', 'protection'], queryFn: () => get(`${TIP}/protection`), enabled: read });
  const devs = useQuery({ queryKey: ['ti', 'devices'], queryFn: () => get(`${TIP}/protection/devices`), enabled: read, refetchInterval: 30_000 });
  const vers = useQuery({ queryKey: ['ti', 'versions'], queryFn: () => get(`${TIP}/protection/versions?limit=10`), enabled: read });
  const [layers, setLayers] = useState<Record<string, Layer> | null>(null);
  const [reason, setReason] = useState('');
  useEffect(() => { if (cfg.data && !layers) setLayers(cfg.data.layers); }, [cfg.data, layers]);
  const save = useMutation({ mutationFn: () => put(`${TIP}/protection`, { ...layers, reason }), onSuccess: () => { setReason(''); qc.invalidateQueries({ queryKey: ['ti'] }); } });
  const publish = useMutation({ mutationFn: () => post(`${TIP}/protection/publish`, { reason: 'published from the console' }), onSuccess: () => qc.invalidateQueries({ queryKey: ['ti'] }) });
  if (!loading && !read) return <TiShell title="Device protection"><Empty message="Device protection needs behavior:read." /></TiShell>;
  const c = cfg.data;
  const s = devs.data?.summary;
  return (
    <TiShell title="Device protection" subtitle="A signed indicator set is pushed to every agent. prevent checks file hashes, the web filter checks domains, the host firewall checks addresses — each layer off, audit-only or blocking, with its own minimum score.">
      <QueryState q={cfg} route={`${TIP}/protection`} />
      {c && layers && (
        <>
          {!c.publishing_available && <Notice tone="warn">This server has no artefact store, so indicator sets cannot be published.</Notice>}
          <Card title="Layers" action={can('config:write') ? <button className={btnPrimary} disabled={publish.isPending || !c.publishing_available} onClick={() => publish.mutate()}>Publish now</button> : undefined}>
            <table className="w-full text-sm">
              <thead><tr className="text-left text-slate-500"><th className="py-1">Layer</th><th>Mode</th><th>Minimum score</th><th>How it works</th></tr></thead>
              <tbody>{(['hash', 'domain', 'ip'] as const).map((l) => (
                <tr key={l} className="border-t border-slate-100 align-top">
                  <td className="py-1">{LAYER_LABEL[l]}</td>
                  <td>{can('config:write') ? <select className={input} value={layers[l].mode} onChange={(e) => setLayers({ ...layers, [l]: { ...layers[l], mode: e.target.value } })}>{LAYER_MODES.map((m) => <option key={m}>{m}</option>)}</select> : <ModeBadge m={layers[l].mode} />}</td>
                  <td>{can('config:write') ? <input className={input} type="number" min={0} max={100} value={layers[l].min_confidence} onChange={(e) => setLayers({ ...layers, [l]: { ...layers[l], min_confidence: Number(e.target.value) } })} /> : layers[l].min_confidence}</td>
                  <td className="text-xs text-slate-600">{c.notes[l]}</td>
                </tr>))}</tbody>
            </table>
            <p className="text-xs text-slate-500 mt-2">{c.notes.tlp} Caps: {c.max_hashes} hashes, {c.max_domains} domains, {c.max_ips} addresses. {c.auto_publish ? 'A changed set is published automatically.' : 'Automatic publishing is off.'}
              {c.updated_by ? ` Last changed by ${c.updated_by} (${formatTime(c.updated_at)}): ${c.reason}` : ' Defaults in use.'}</p>
            {can('config:write') && (
              <div className="grid md:grid-cols-4 gap-2 items-end mt-3">
                <label className="md:col-span-3"><span className={labelCls}>Reason (audited)</span><input className={input} value={reason} onChange={(e) => setReason(e.target.value)} /></label>
                <button className={btn} disabled={reason.length < 10 || save.isPending} onClick={() => save.mutate()}>Save layers</button>
              </div>)}
            <ErrorText error={save.error ?? publish.error} />
            {publish.data && <p className="text-sm mt-2">{publish.data.published ? `Published set ${publish.data.version} (${publish.data.size} bytes).` : `Not published: ${publish.data.reason}.`}</p>}
          </Card>
          {s && (
            <div className="grid grid-cols-2 md:grid-cols-5 gap-4">
              <Stat label="Latest set" value={devs.data.latest_version ?? '—'} sub={devs.data.latest_published_at ? formatTime(devs.data.latest_published_at) : 'never published'} />
              <Stat label="Devices current" value={s.current} tone={s.current < s.devices ? 'warn' : 'good'} />
              <Stat label="Behind" value={s.behind} tone={s.behind ? 'warn' : 'default'} />
              <Stat label="No set yet" value={s.none} />
              <Stat label="Install failed" value={s.failed} tone={s.failed ? 'bad' : 'default'} />
            </div>)}
          <Card title="Devices">
            <QueryState q={devs} route={`${TIP}/protection/devices`} />
            {devs.data && (devs.data.items.length === 0 ? <Empty message="No enrolled device." /> : (
              <table className="w-full text-sm">
                <thead><tr className="text-left text-slate-500"><th className="py-1">Device</th><th>Set held</th><th>Install</th><th>prevent</th><th>web filter</th><th>firewall</th></tr></thead>
                <tbody>{devs.data.items.map((d: any) => (
                  <tr key={d.device_id} className="border-t border-slate-100 align-top">
                    <td className="py-1">{d.hostname}<div className="text-xs text-slate-500">{d.platform} · {d.device_id}</div></td>
                    <td>{d.set_version ?? '—'} {d.current && <span className="pill bg-emerald-50 text-emerald-800">current</span>}</td>
                    <td className="text-xs">{d.update ? `${d.update.state}${d.update.detail ? `: ${d.update.detail}` : ''}` : '—'}</td>
                    {(['prevent', 'webfilter', 'firewall'] as const).map((m) => (
                      <td key={m} className="text-xs" title={d.modules[m]?.detail}>{d.modules[m] ? `${d.modules[m].state}${d.modules[m].indicator_set ? ` · ${d.modules[m].indicator_set}` : ' · no set'}` : '—'}</td>))}
                  </tr>))}</tbody>
              </table>))}
          </Card>
          <Card title="Published sets">
            {vers.data?.items?.length ? (
              <table className="w-full text-sm">
                <thead><tr className="text-left text-slate-500"><th className="py-1">Version</th><th>Published</th><th>By</th><th>Contents</th><th>Size</th></tr></thead>
                <tbody>{vers.data.items.map((v: any) => (
                  <tr key={v.version} className="border-t border-slate-100"><td className="py-1 mono text-xs">{v.version}</td><td className="text-xs">{formatTime(v.published_at)}</td><td className="text-xs">{v.published_by} ({v.trigger})</td>
                    <td className="text-xs">{Object.entries(v.counts).filter(([k]) => k !== 'dropped').map(([k, n]) => `${k} ${n}`).join(' · ')}</td><td className="text-xs">{v.size} B</td></tr>))}</tbody>
              </table>) : <Empty message="No indicator set has been published yet." />}
          </Card>
        </>)}
    </TiShell>
  );
}

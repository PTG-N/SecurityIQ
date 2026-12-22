'use client';

import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Card, Empty } from '@/components/ui';
import { useCaps } from '@/components/fleet/FleetShell';
import { QueryState, btn } from '@/components/fleet/parts';
import { TlpPill } from '@/components/soc/SocShell';
import { TiShell } from '@/components/ti/TiShell';
import { formatTime } from '@/lib/fleet-core';
import { TI, get } from '@/lib/soc';

/** Campaigns and threat actors (soc lane routes), with linked indicators and matched devices. Adding them stays on the SOC page. */
export default function CampaignsPage() {
  const { can, loading } = useCaps();
  const read = can('behavior:read');
  const camps = useQuery({ queryKey: ['ti', 'campaigns'], queryFn: () => get(`${TI}/campaigns`), enabled: read });
  const actors = useQuery({ queryKey: ['ti', 'actors'], queryFn: () => get(`${TI}/threat-actors`), enabled: read });
  const [open, setOpen] = useState<{ kind: 'campaigns' | 'threat-actors'; id: string } | null>(null);
  const detail = useQuery({ queryKey: ['ti', 'cdetail', open], queryFn: () => get(`${TI}/${open!.kind}/${open!.id}`), enabled: !!open });
  if (!loading && !read) return <TiShell title="Campaigns and actors"><Empty message="Campaigns need behavior:read." /></TiShell>;
  return (
    <TiShell title="Campaigns and actors" subtitle="Imported from STIX 2.1 bundles or added by analysts on the SOC threat-intelligence page.">
      <div className="grid md:grid-cols-2 gap-6">
        <Card title="Campaigns">
          <QueryState q={camps} route={`${TI}/campaigns`} />
          {camps.data && (camps.data.items.length === 0 ? <Empty message="No campaign yet." /> : (
            <ul className="text-sm divide-y divide-slate-100">{camps.data.items.map((c: any) => (
              <li key={c.id} className="py-1.5 flex justify-between gap-2"><span>{c.name} <TlpPill t={c.tlp} /> <span className="text-xs text-slate-500">{c.actor ?? ''}</span></span>
                <span className="text-xs">{c.indicators} indicators · {c.matches} matches · {c.devices} devices <button className={btn} onClick={() => setOpen({ kind: 'campaigns', id: c.id })}>Open</button></span></li>))}</ul>))}
        </Card>
        <Card title="Threat actors">
          <QueryState q={actors} route={`${TI}/threat-actors`} />
          {actors.data && (actors.data.items.length === 0 ? <Empty message="No threat actor yet." /> : (
            <ul className="text-sm divide-y divide-slate-100">{actors.data.items.map((a: any) => (
              <li key={a.id} className="py-1.5 flex justify-between gap-2"><span>{a.name} <TlpPill t={a.tlp} /> <span className="text-xs text-slate-500">{(a.aliases ?? []).join(', ')}</span></span>
                <span className="text-xs">{a.campaigns} campaigns · {a.indicators} indicators · {a.matches} matches <button className={btn} onClick={() => setOpen({ kind: 'threat-actors', id: a.id })}>Open</button></span></li>))}</ul>))}
        </Card>
      </div>
      {open && detail.data && (
        <Card title={detail.data.name} action={<button className={btn} onClick={() => setOpen(null)}>Close</button>}>
          {detail.data.description && <p className="text-sm text-slate-600">{detail.data.description}</p>}
          <p className="text-xs text-slate-500 mt-1">{detail.data.indicators_by_type.map((t: any) => `${t.type} ${t.n}`).join(' · ') || 'no linked indicators'}</p>
          <h3 className="text-sm font-medium mt-3">Devices with matches</h3>
          {detail.data.devices_matched.length === 0 ? <p className="text-xs text-slate-500">None.</p> : (
            <ul className="text-xs">{detail.data.devices_matched.map((d: any) => <li key={d.device_id}>{d.device_id}: {d.matches} matches, last {formatTime(d.last_match)}</li>)}</ul>)}
        </Card>)}
    </TiShell>
  );
}

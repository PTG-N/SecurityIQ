'use client';

import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Card, Empty, Stat } from '@/components/ui';
import { useCaps } from '@/components/fleet/FleetShell';
import { ErrorText, QueryState, btn, input, labelCls } from '@/components/fleet/parts';
import { TiShell } from '@/components/ti/TiShell';
import { formatTime } from '@/lib/fleet-core';
import { get, post, qs } from '@/lib/soc';
import { TIP } from '@/lib/ti';

/** Server-side matches and what agents blocked or reported on the device. */
export default function MatchesPage() {
  const { can, loading } = useCaps();
  const qc = useQueryClient();
  const read = can('behavior:read');
  const [f, setF] = useState({ days: '7', device: '' });
  const q = useQuery({ queryKey: ['ti', 'matches', f], queryFn: () => get(`${TIP}/matches${qs({ days: f.days, device: f.device || undefined, limit: 200 })}`), enabled: read, refetchInterval: 30_000 });
  const [reason, setReason] = useState('');
  const fp = useMutation({ mutationFn: (id: string) => post(`${TIP}/matches/${id}/false-positive`, { reason }), onSuccess: () => { setReason(''); qc.invalidateQueries({ queryKey: ['ti'] }); } });
  if (!loading && !read) return <TiShell title="Matches and blocks"><Empty message="Matches need behavior:read." /></TiShell>;
  const d = q.data;
  return (
    <TiShell title="Matches and blocks" subtitle={d?.note}>
      <form className="grid md:grid-cols-4 gap-2 items-end" onSubmit={(e) => e.preventDefault()}>
        <label><span className={labelCls}>Days</span><select className={input} value={f.days} onChange={(e) => setF({ ...f, days: e.target.value })}>{['1', '7', '30', '90'].map((x) => <option key={x}>{x}</option>)}</select></label>
        <label><span className={labelCls}>Device id</span><input className={input} value={f.device} onChange={(e) => setF({ ...f, device: e.target.value })} /></label>
      </form>
      <QueryState q={q} route={`${TIP}/matches`} />
      {d && (
        <>
          <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
            <Stat label="Server matches" value={d.server_matches.length} />
            <Stat label="Blocked on devices" value={d.device_counts.blocked} />
            <Stat label="Quarantined" value={d.device_counts.quarantined} />
            <Stat label="Audit only" value={d.device_counts.audited} />
          </div>
          <Card title="On the devices">
            {d.device_events.length === 0 ? <Empty message="No device blocked or reported an indicator in this period." /> : (
              <table className="w-full text-sm">
                <thead><tr className="text-left text-slate-500"><th className="py-1">When</th><th>Device</th><th>Layer</th><th>Event</th><th>What</th><th>Outcome</th><th>Set</th></tr></thead>
                <tbody>{d.device_events.map((e: any) => (
                  <tr key={e.id} className="border-t border-slate-100"><td className="py-1 text-xs">{formatTime(e.occurred_at)}</td><td>{e.hostname ?? e.device_id}</td><td>{e.layer}</td><td className="text-xs">{e.event_type}</td>
                    <td className="mono text-xs break-all">{e.domain ?? e.destination_ip ?? e.file_path}</td><td>{e.auto_quarantine?.status ?? e.response_status}</td><td className="text-xs">{e.threat_intel?.set_version ?? ''}</td></tr>))}</tbody>
              </table>)}
          </Card>
          <Card title="On the server">
            {can('detection:tune') && <label className="block mb-2"><span className={labelCls}>Reason for a false-positive mark (audited)</span><input className={input} value={reason} onChange={(e) => setReason(e.target.value)} /></label>}
            {d.server_matches.length === 0 ? <Empty message="No server-side match in this period." /> : (
              <table className="w-full text-sm">
                <thead><tr className="text-left text-slate-500"><th className="py-1">When</th><th>Device</th><th>Event</th><th>Field</th><th>Value</th><th>Indicator</th><th /></tr></thead>
                <tbody>{d.server_matches.map((m: any) => (
                  <tr key={m.id} className="border-t border-slate-100"><td className="py-1 text-xs">{formatTime(m.occurred_at)}</td><td>{m.device_id}</td><td className="text-xs">{m.event_type}</td><td className="text-xs">{m.matched_field}</td>
                    <td className="mono text-xs break-all">{m.withheld ? 'withheld' : m.matched_value}</td><td className="text-xs">{m.type} · {m.source} · {m.score}{m.false_positive ? ' · false positive' : ''}</td>
                    <td>{can('detection:tune') && !m.false_positive && <button className={btn} disabled={reason.length < 10 || fp.isPending} onClick={() => fp.mutate(m.id)}>False positive</button>}</td></tr>))}</tbody>
              </table>)}
            <ErrorText error={fp.error} />
          </Card>
        </>)}
    </TiShell>
  );
}

'use client';

import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Card, Empty } from '@/components/ui';
import { useCaps } from '@/components/fleet/FleetShell';
import { ErrorText, QueryState, btn, btnPrimary, input, labelCls } from '@/components/fleet/parts';
import { TiShell } from '@/components/ti/TiShell';
import { formatTime } from '@/lib/fleet-core';
import { get, post } from '@/lib/soc';
import { ALLOW_TYPES, TIP } from '@/lib/ti';

/** Known-good hashes, domains and addresses: never matched on the server, never blocked on a device. */
export default function AllowListPage() {
  const { can, loading } = useCaps();
  const qc = useQueryClient();
  const read = can('behavior:read');
  const tune = can('detection:tune');
  const list = useQuery({ queryKey: ['ti', 'allow'], queryFn: () => get(`${TIP}/allow-list`), enabled: read });
  const [form, setForm] = useState({ value: '', type: '', reason: '', expires_days: '' });
  const add = useMutation({ mutationFn: () => post(`${TIP}/allow-list`, { value: form.value, type: form.type || undefined, reason: form.reason,
    expires_days: form.expires_days === '' ? undefined : Number(form.expires_days) }), onSuccess: () => { setForm({ value: '', type: '', reason: '', expires_days: '' }); qc.invalidateQueries({ queryKey: ['ti'] }); } });
  const [rmReason, setRmReason] = useState('');
  const remove = useMutation({ mutationFn: (id: string) => post(`${TIP}/allow-list/${id}/remove`, { reason: rmReason }), onSuccess: () => { setRmReason(''); qc.invalidateQueries({ queryKey: ['ti'] }); } });
  if (!loading && !read) return <TiShell title="Allow list"><Empty message="The allow list needs behavior:read." /></TiShell>;
  return (
    <TiShell title="Allow list" subtitle="Values here never raise a server match and are pushed to devices as allow entries, so no layer blocks them. A domain covers its subdomains; a CIDR block covers its addresses.">
      {tune && (
        <Card title="Add an entry">
          <div className="grid md:grid-cols-5 gap-2 items-end">
            <label className="md:col-span-2"><span className={labelCls}>Hash, domain, IP address or CIDR block</span><input className={input} value={form.value} onChange={(e) => setForm({ ...form, value: e.target.value })} /></label>
            <label><span className={labelCls}>Type</span><select className={input} value={form.type} onChange={(e) => setForm({ ...form, type: e.target.value })}><option value="">Detect</option>{ALLOW_TYPES.map((t) => <option key={t}>{t}</option>)}</select></label>
            <label><span className={labelCls}>Expires after days (optional)</span><input className={input} value={form.expires_days} onChange={(e) => setForm({ ...form, expires_days: e.target.value })} /></label>
            <label><span className={labelCls}>Reason</span><input className={input} value={form.reason} onChange={(e) => setForm({ ...form, reason: e.target.value })} /></label>
          </div>
          <button className={`${btnPrimary} mt-2`} disabled={!form.value || form.reason.length < 10 || add.isPending} onClick={() => add.mutate()}>Add</button>
          <ErrorText error={add.error} />
        </Card>)}
      <Card title="Entries">
        <QueryState q={list} route={`${TIP}/allow-list`} />
        {list.data && (list.data.items.length === 0 ? <Empty message="The allow list is empty." /> : (
          <>
            <p className="text-xs text-slate-500 mb-1">{list.data.active} active of at most {list.data.max}</p>
            {tune && <label className="block mb-2"><span className={labelCls}>Reason for removing (audited)</span><input className={input} value={rmReason} onChange={(e) => setRmReason(e.target.value)} /></label>}
            <table className="w-full text-sm">
              <thead><tr className="text-left text-slate-500"><th className="py-1">Value</th><th>Type</th><th>Reason</th><th>Added</th><th>Expires</th><th>Suppresses</th><th /></tr></thead>
              <tbody>{list.data.items.map((a: any) => (
                <tr key={a.id} className="border-t border-slate-100"><td className="py-1 mono text-xs break-all">{a.value}</td><td>{a.type}</td><td className="text-xs">{a.reason}</td>
                  <td className="text-xs">{a.created_by} · {formatTime(a.created_at)}</td><td className="text-xs">{a.expires_at ? (a.expired ? 'expired' : formatTime(a.expires_at)) : 'never'}</td>
                  <td>{a.indicators_suppressed}</td>
                  <td>{tune && <button className={btn} disabled={rmReason.length < 10 || remove.isPending} onClick={() => remove.mutate(a.id)}>Remove</button>}</td></tr>))}</tbody>
            </table>
            <ErrorText error={remove.error} />
          </>))}
      </Card>
    </TiShell>
  );
}

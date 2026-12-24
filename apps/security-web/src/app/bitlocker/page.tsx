'use client';

import { useEffect, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { PageHeader, Shell } from '@/components/Shell';
import { Card, Empty, Loading, Stat } from '@/components/ui';
import { useCaps } from '@/components/fleet/FleetShell';
import { Dialog, ErrorText, HealthPill, Notice, StatusPill, btn, btnPrimary, input, labelCls } from '@/components/fleet/parts';
import { CAP, formatTime } from '@/lib/fleet-core';
import { api } from '@/lib/api';
import { BITLOCKER, type FleetDevice, type RecoveryRequest, type Revealed, bitlocker } from '@/lib/bitlocker';

const TABS = ['Devices', 'Recovery requests', 'Policy and settings'] as const;
type Tab = (typeof TABS)[number];
const RECOVER = 'bitlocker:recover';

const STATE_TONE: Record<string, string> = { pass: 'succeeded', fail: 'failed', unknown: 'queued', not_applicable: 'expired' };

/**
 * BitLocker: disk encryption with the recovery key escrowed (decision 17,
 * SME MGT-02.1; docs/agent/BITLOCKER-RANSOMWARE.md 2). Fleet status, the
 * MGT-02.1 control, escrow, turning BitLocker on (two people), and
 * recovery-key retrieval with a second person's approval, shown once.
 */
export default function BitLockerPage() {
  const { can, loading } = useCaps();
  const [tab, setTab] = useState<Tab>('Devices');
  if (loading) return <Shell><PageHeader title="BitLocker" /><div className="p-8"><Loading /></div></Shell>;
  if (!can(CAP.read)) {
    return <Shell><PageHeader title="BitLocker" /><div className="p-8"><Empty message="BitLocker needs endpoint:read." hint="This is a permission boundary." /></div></Shell>;
  }
  return (
    <Shell>
      <PageHeader title="BitLocker"
        subtitle="Disk encryption on every Windows laptop, with the recovery key escrowed in SecurityIQ. Recovery keys are shown once, to the person who asked, after a second person approves." />
      <div role="tablist" aria-label="BitLocker" className="px-8 bg-white border-b border-slate-200 flex gap-1 overflow-x-auto">
        {TABS.map((t) => (
          <button key={t} role="tab" aria-selected={tab === t} onClick={() => setTab(t)}
            className={`px-3 py-2.5 text-sm whitespace-nowrap border-b-2 focus:outline-none focus-visible:ring-2 focus-visible:ring-sky-500 ${
              tab === t ? 'border-sky-500 text-slate-900 font-medium' : 'border-transparent text-slate-500 hover:text-slate-900'}`}>{t}</button>
        ))}
      </div>
      <div className="p-8 space-y-6">
        {tab === 'Devices' && <DevicesTab canIssue={can(CAP.issueCommand)} canRecover={can(RECOVER)} canRespond={can(CAP.respond)} />}
        {tab === 'Recovery requests' && <RequestsTab canApprove={can(CAP.approve)} canRecover={can(RECOVER)} />}
        {tab === 'Policy and settings' && <PolicyTab canWrite={can(CAP.configWrite)} canIssue={can(CAP.issueCommand)} />}
      </div>
    </Shell>
  );
}

function DevicesTab({ canIssue, canRecover, canRespond }: { canIssue: boolean; canRecover: boolean; canRespond: boolean }) {
  const qc = useQueryClient();
  const q = useQuery({ queryKey: ['bitlocker', 'fleet'], queryFn: bitlocker.fleet, retry: false });
  const [asking, setAsking] = useState<FleetDevice | null>(null);
  const [msg, setMsg] = useState('');
  const escrow = useMutation({ mutationFn: (id: string) => bitlocker.escrow(id, {}), onSuccess: (r) => { setMsg(`ESCROW_BITLOCKER_KEY issued (${r.command_id}).`); qc.invalidateQueries({ queryKey: ['bitlocker'] }); } });
  const enable = useMutation({ mutationFn: (d: FleetDevice) => bitlocker.proposeEnable(d.device_id, d.os_volume ?? 'C:'),
    onSuccess: (r) => setMsg(`Turn on BitLocker proposed as response action ${r.actionKey}: a second person approves it in Response.`) });
  if (q.isLoading) return <Loading />;
  if (q.isError) return <ErrorText error={q.error} />;
  const f = q.data!;
  return (
    <>
      {!f.keys.configured && <Notice tone="warn" title="Escrow keys are not configured">{f.keys.detail} Escrow and recovery are refused until they are.</Notice>}
      <div className="grid grid-cols-2 md:grid-cols-5 gap-4">
        <Stat label="Windows devices" value={f.summary.devices - f.summary.not_applicable} sub={`${f.summary.not_applicable} not Windows`} />
        <Stat label="Encrypted" value={f.summary.encrypted} tone={f.summary.encrypted ? 'good' : 'default'} />
        <Stat label="Key escrowed" value={f.summary.escrowed} tone={f.summary.escrowed ? 'good' : 'default'} />
        <Stat label="MGT-02.1 pass" value={f.summary.compliant} sub={`${f.summary.non_compliant} fail, ${f.summary.unknown} unknown`} tone={f.summary.non_compliant ? 'bad' : 'good'} />
        <Stat label="Waiting for escrow" value={f.summary.pending_escrow} />
      </div>
      {msg && <p className="text-sm text-slate-700" aria-live="polite">{msg}</p>}
      <ErrorText error={escrow.error ?? enable.error} />
      <Card title="Disk encrypted and recovery key escrowed (MGT-02.1)"
        action={<a className={btn} href={`${BITLOCKER}/compliance?format=csv`}>Export CSV</a>}>
        {f.items.length === 0 ? <Empty message="No devices with a SecurityIQ agent yet." /> : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead><tr className="text-left text-slate-500"><th className="py-2">Device</th><th>Control</th><th>OS volume</th><th>Method</th><th>Protectors</th><th>Escrowed</th><th>Reported</th><th>Module</th><th /></tr></thead>
              <tbody>
                {f.items.map((d) => {
                  const os = d.volumes.find((v) => v.volume === d.os_volume);
                  return (
                    <tr key={d.device_id} className="border-t border-slate-100 align-top">
                      <td className="py-2"><div className="font-medium">{d.hostname}</div><div className="mono text-xs text-slate-500">{d.device_id}</div></td>
                      <td><StatusPill status={STATE_TONE[d.compliance.state]} /><div className="text-xs text-slate-500 max-w-xs">{d.compliance.reason}</div></td>
                      <td>{d.os_volume ?? '—'} {os ? <span className="text-xs text-slate-500">({os.protection}, {os.conversion}{os.conversion === 'encrypting' ? ` ${os.encryption_percentage}%` : ''})</span> : null}</td>
                      <td>{d.encryption_method ?? '—'}</td>
                      <td className="text-xs">{os ? os.protectors.map((p) => p.type).join(', ') || 'none' : '—'}{d.tpm ? <div className="text-slate-500">TPM {d.tpm.present ? (d.tpm.ready ? 'ready' : 'not ready') : 'absent'}</div> : null}</td>
                      <td className="text-xs">{d.escrowed.length ? d.escrowed.map((e) => <div key={e.id}>{e.volume} {formatTime(e.escrowed_at)}{e.view_count ? `, viewed ${e.view_count}×` : ''}</div>) : 'no'}</td>
                      <td className="text-xs">{formatTime(d.reported_at)}</td>
                      <td>{d.module_health ? <HealthPill state={d.module_health.state} title={d.module_health.detail} /> : '—'}</td>
                      <td className="space-y-1 whitespace-nowrap">
                        {canIssue && d.volumes.length ? <button className={btn} onClick={() => escrow.mutate(d.device_id)} disabled={escrow.isPending}>Escrow now</button> : null}
                        {canRespond && os && os.protection !== 'on' ? <button className={btn} onClick={() => enable.mutate(d)} disabled={enable.isPending} title="Two people: a second person approves in Response">Turn on…</button> : null}
                        {canRecover && d.escrowed.length ? <button className={btnPrimary} onClick={() => setAsking(d)}>Request key</button> : null}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </Card>
      <RequestDialog device={asking} onClose={() => setAsking(null)} />
    </>
  );
}

function RequestDialog({ device, onClose }: { device: FleetDevice | null; onClose: () => void }) {
  const qc = useQueryClient();
  const [reason, setReason] = useState('');
  const [ticket, setTicket] = useState('');
  const m = useMutation({
    mutationFn: () => bitlocker.request({ device_id: device!.device_id, volume: device!.os_volume ?? 'C:', reason, ticket: ticket || undefined }),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ['bitlocker'] }); setReason(''); setTicket(''); onClose(); },
  });
  return (
    <Dialog open={!!device} title={`Request the recovery key of ${device?.hostname ?? ''}`} onClose={onClose}>
      <p className="text-sm text-slate-600 mb-3">A second person with response:approve must approve. You can then view the key once, within 30 minutes. The view is audited and the key is rotated afterwards.</p>
      <label className={labelCls} htmlFor="bl-reason">Reason (required)</label>
      <textarea id="bl-reason" className={input} rows={3} value={reason} onChange={(e) => setReason(e.target.value)} />
      <label className={labelCls} htmlFor="bl-ticket">Ticket</label>
      <input id="bl-ticket" className={input} value={ticket} onChange={(e) => setTicket(e.target.value)} placeholder="INC-1234" />
      <ErrorText error={m.error} />
      <div className="flex gap-2 mt-4 justify-end">
        <button className={btn} onClick={onClose}>Cancel</button>
        <button className={btnPrimary} disabled={reason.trim().length < 10 || m.isPending} onClick={() => m.mutate()}>Request</button>
      </div>
    </Dialog>
  );
}

function RequestsTab({ canApprove, canRecover }: { canApprove: boolean; canRecover: boolean }) {
  const qc = useQueryClient();
  const me = useQuery({ queryKey: ['me'], queryFn: () => api<any>('/api/v1/auth/me') });
  const q = useQuery({ queryKey: ['bitlocker', 'requests'], queryFn: bitlocker.requests, retry: false });
  const [shown, setShown] = useState<Revealed | null>(null);
  const done = () => qc.invalidateQueries({ queryKey: ['bitlocker'] });
  const approve = useMutation({ mutationFn: (id: string) => bitlocker.approve(id, ''), onSuccess: done });
  const reject = useMutation({ mutationFn: (id: string) => bitlocker.reject(id, ''), onSuccess: done });
  const reveal = useMutation({ mutationFn: (id: string) => bitlocker.reveal(id), onSuccess: (r) => { setShown(r); done(); } });
  if (q.isLoading) return <Loading />;
  if (q.isError) return <ErrorText error={q.error} />;
  const userId = me.data?.userId;
  const items: RecoveryRequest[] = q.data ?? [];
  return (
    <Card title="Recovery requests">
      <ErrorText error={approve.error ?? reject.error ?? reveal.error} />
      {items.length === 0 ? <Empty message="No recovery requests." /> : (
        <table className="w-full text-sm">
          <thead><tr className="text-left text-slate-500"><th className="py-2">Device</th><th>Reason</th><th>Requested</th><th>Status</th><th>Approved by</th><th /></tr></thead>
          <tbody>
            {items.map((r) => (
              <tr key={r.id} className="border-t border-slate-100 align-top">
                <td className="py-2">{r.hostname ?? r.device_id} <span className="text-xs text-slate-500">{r.volume}</span></td>
                <td className="max-w-sm">{r.reason}{r.ticket ? <div className="text-xs text-slate-500">ticket {r.ticket}</div> : null}</td>
                <td className="text-xs">{r.requested_by}<div>{formatTime(r.requested_at)}</div></td>
                <td><StatusPill status={r.status === 'revealed' ? 'succeeded' : r.status === 'approved' ? 'accepted' : r.status === 'pending_approval' ? 'queued' : 'expired'} /> <span className="text-xs">{r.status}</span></td>
                <td className="text-xs">{r.approved_by ?? '—'}{r.revealed_at ? <div>viewed {formatTime(r.revealed_at)}</div> : null}{r.rotate_command_id ? <div>rotation {r.rotate_command_id.slice(0, 8)}…</div> : null}</td>
                <td className="space-x-1 whitespace-nowrap">
                  {canApprove && r.status === 'pending_approval' && r.requested_by !== userId ? <>
                    <button className={btnPrimary} onClick={() => approve.mutate(r.id)}>Approve</button>
                    <button className={btn} onClick={() => reject.mutate(r.id)}>Reject</button></> : null}
                  {canRecover && r.status === 'approved' && r.requested_by === userId ? <button className={btnPrimary} onClick={() => reveal.mutate(r.id)}>View key once</button> : null}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      <RevealDialog shown={shown} onClose={() => setShown(null)} />
    </Card>
  );
}

/** The key, masked until clicked; masked again after 60 s; forgotten on close. */
function RevealDialog({ shown, onClose }: { shown: Revealed | null; onClose: () => void }) {
  const [visible, setVisible] = useState(false);
  useEffect(() => {
    if (!visible) return;
    const t = setTimeout(() => setVisible(false), (shown?.mask_after_seconds ?? 60) * 1000);
    return () => clearTimeout(t);
  }, [visible, shown]);
  const close = () => { setVisible(false); onClose(); };
  const pw = shown?.recovery_password ?? '';
  return (
    <Dialog open={!!shown} title="Recovery key (shown once)" onClose={close}>
      <p className="text-sm text-slate-600">Device {shown?.device_id}, volume {shown?.volume}, protector <span className="mono">{shown?.protector_id}</span>.</p>
      <div className="mono text-lg my-3 p-3 rounded bg-slate-50 break-all" aria-live="polite">
        {visible ? pw : pw.replace(/[0-9]/g, '•')}
      </div>
      <p className="text-xs text-slate-500">This view is audited. {shown?.rotation.requested ? 'The key will be rotated on the device now.' : shown?.rotation.error ? `Rotation was not requested: ${shown.rotation.error}` : ''}</p>
      <div className="flex gap-2 mt-4 justify-end">
        <button className={btn} onClick={() => setVisible((v) => !v)}>{visible ? 'Hide' : 'Show'}</button>
        <button className={btnPrimary} onClick={close}>Done</button>
      </div>
    </Dialog>
  );
}

function PolicyTab({ canWrite, canIssue }: { canWrite: boolean; canIssue: boolean }) {
  const qc = useQueryClient();
  const pol = useQuery({ queryKey: ['bitlocker', 'policy'], queryFn: bitlocker.policy, retry: false });
  const set = useQuery({ queryKey: ['bitlocker', 'settings'], queryFn: bitlocker.settings, retry: false });
  const [enabled, setEnabled] = useState<boolean | null>(null);
  const [addProt, setAddProt] = useState<boolean | null>(null);
  const publish = useMutation({ mutationFn: () => bitlocker.publishPolicy({ enabled: enabled ?? pol.data?.section?.enabled === true,
    allow_add_protector: addProt ?? pol.data?.section?.allow_add_protector === true }), onSuccess: () => qc.invalidateQueries({ queryKey: ['bitlocker'] }) });
  const save = useMutation({ mutationFn: (s: { auto_escrow?: boolean; rotate_after_view?: boolean }) => bitlocker.saveSettings(s), onSuccess: () => qc.invalidateQueries({ queryKey: ['bitlocker'] }) });
  const auto = useMutation({ mutationFn: bitlocker.autoEscrow });
  if (pol.isLoading || set.isLoading) return <Loading />;
  const sec = pol.data?.section ?? {};
  return (
    <>
      <Card title="Agent policy (bitlocker section)">
        <p className="text-sm text-slate-600 mb-3">The escrow key is set by the server ({pol.data?.keys.provider ?? 'not configured'}{sec.escrow_key_id ? `, key ${sec.escrow_key_id}` : ''}); policy version {pol.data?.policy_version ?? '—'}.</p>
        <label className="flex items-center gap-2 text-sm"><input type="checkbox" checked={enabled ?? sec.enabled === true} onChange={(e) => setEnabled(e.target.checked)} disabled={!canWrite} /> Escrow recovery keys</label>
        <label className="flex items-center gap-2 text-sm mt-2"><input type="checkbox" checked={addProt ?? sec.allow_add_protector === true} onChange={(e) => setAddProt(e.target.checked)} disabled={!canWrite} /> Allow adding a recovery password protector (by signed command only)</label>
        <ErrorText error={publish.error} />
        {canWrite && <button className={`${btnPrimary} mt-3`} onClick={() => publish.mutate()} disabled={publish.isPending}>Publish</button>}
        {publish.data && <p className="text-xs text-slate-500 mt-2">Published as policy version {publish.data.version}.</p>}
      </Card>
      <Card title="Settings">
        <label className="flex items-center gap-2 text-sm"><input type="checkbox" checked={set.data?.auto_escrow ?? true} disabled={!canWrite} onChange={(e) => save.mutate({ auto_escrow: e.target.checked })} /> Escrow automatically when a device reports a key SecurityIQ does not hold</label>
        <label className="flex items-center gap-2 text-sm mt-2"><input type="checkbox" checked={set.data?.rotate_after_view ?? true} disabled={!canWrite} onChange={(e) => save.mutate({ rotate_after_view: e.target.checked })} /> Rotate a recovery key after it was viewed</label>
        <ErrorText error={save.error ?? auto.error} />
        {canIssue && <button className={`${btn} mt-3`} onClick={() => auto.mutate()}>Run automatic escrow now</button>}
        {auto.data && <p className="text-xs text-slate-500 mt-2">{auto.data.issued.length} escrow command(s) issued.</p>}
      </Card>
    </>
  );
}

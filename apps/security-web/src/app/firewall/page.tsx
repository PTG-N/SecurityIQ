'use client';

import { useMemo, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { PageHeader, Shell } from '@/components/Shell';
import { Card, Empty, Loading } from '@/components/ui';
import { useCaps } from '@/components/fleet/FleetShell';
import { ErrorText, HealthPill, Notice, QueryState, StatusPill, btn, btnPrimary, input, labelCls } from '@/components/fleet/parts';
import { CAP, formatTime } from '@/lib/fleet-core';
import { EXAMPLE_POLICY, FIREWALL, type FirewallDevice, type FirewallRollout, firewall, flattenRules } from '@/lib/firewall';

const TABS = ['Policies', 'Rollouts', 'Devices', 'Blocked connections'] as const;
type Tab = (typeof TABS)[number];
const APPROVE = 'response:approve';

const STATE_PILL: Record<FirewallDevice['state'], string> = {
  in_sync: 'succeeded', pending: 'queued', drift: 'failed', rolled_back: 'failed', failed: 'failed', refused: 'rejected',
  removed: 'expired', not_applied: 'expired',
};

const short = (h: string | null | undefined) => (h ? `${h.slice(0, 12)}…` : '—');

/**
 * Host Firewall: managed host-firewall policy for internal devices
 * (decision 14, batch F2; docs/agent/HOST-FIREWALL.md). Rules are enforced
 * by the SecurityIQ agent in its own WFP sublayer, nftables table or pf
 * anchor, only after a rollout issues the signed command.
 */
export default function FirewallPage() {
  const { can, loading } = useCaps();
  const [tab, setTab] = useState<Tab>('Policies');
  if (loading) return <Shell><PageHeader title="Host Firewall" /><div className="p-8"><Loading /></div></Shell>;
  if (!can(CAP.read)) {
    return (
      <Shell>
        <PageHeader title="Host Firewall" />
        <div className="p-8"><Empty message="Host Firewall needs endpoint:read." hint="This is a permission boundary." /></div>
      </Shell>
    );
  }
  return (
    <Shell>
      <PageHeader title="Host Firewall"
        subtitle="Managed firewall rules on internal devices, enforced by the SecurityIQ agent. Changes reach devices only through an approved rollout." />
      <div role="tablist" aria-label="Host Firewall" className="px-8 bg-white border-b border-slate-200 flex gap-1 overflow-x-auto">
        {TABS.map((t) => (
          <button key={t} role="tab" aria-selected={tab === t} onClick={() => setTab(t)}
            className={`px-3 py-2.5 text-sm whitespace-nowrap border-b-2 focus:outline-none focus-visible:ring-2 focus-visible:ring-sky-500 ${
              tab === t ? 'border-sky-500 text-slate-900 font-medium' : 'border-transparent text-slate-500 hover:text-slate-900'}`}>
            {t}
          </button>
        ))}
      </div>
      <div className="p-8 space-y-6">
        {tab === 'Policies' && <PoliciesTab canWrite={can(CAP.configWrite)} />}
        {tab === 'Rollouts' && <RolloutsTab canWrite={can(CAP.configWrite)} canApprove={can(APPROVE)} />}
        {tab === 'Devices' && <DevicesTab />}
        {tab === 'Blocked connections' && <BlocksTab />}
      </div>
    </Shell>
  );
}

function PoliciesTab({ canWrite }: { canWrite: boolean }) {
  const qc = useQueryClient();
  const q = useQuery({ queryKey: ['firewall', 'policies'], queryFn: firewall.policies, retry: false });
  const [key, setKey] = useState('');
  const [name, setName] = useState('');
  const [text, setText] = useState(JSON.stringify(EXAMPLE_POLICY, null, 2));
  const parsed = useMemo(() => { try { return { doc: JSON.parse(text) as Record<string, any>, error: null }; } catch (e) { return { doc: null, error: String(e) }; } }, [text]);
  const save = useMutation({
    mutationFn: () => firewall.savePolicy({ policy_key: key, name: name || undefined, document: parsed.doc }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['firewall'] }),
  });
  const edit = (p: { policy_key: string; name: string; document: Record<string, any> }) => {
    setKey(p.policy_key); setName(p.name); setText(JSON.stringify(p.document, null, 2));
  };
  return (
    <>
      <Notice tone="info" title="How rules apply">
        First match wins: the rules of each group in order, then the policy&apos;s own rules; unmatched inbound traffic gets the default
        inbound action. Every device always keeps loopback, DHCP, replies to its own connections and its connection to SecurityIQ; a rule
        that could block that connection is refused by the agent. Audit mode blocks nothing and reports what would have been blocked.
      </Notice>
      <Card title="Policies">
        <QueryState q={q} route={`GET ${FIREWALL}/policies`} capability={CAP.read} />
        {q.data && (q.data.length === 0 ? <Empty message="No firewall policies yet." /> : (
          <table className="w-full text-sm"><thead><tr className="text-left text-slate-500">
            <th className="py-1">Id</th><th>Name</th><th>Mode</th><th>Default inbound</th><th>Groups</th><th>Rules</th><th>Hash</th><th>Version</th><th>Updated</th><th /></tr></thead>
          <tbody>{q.data.map((p) => (
            <tr key={p.policy_key} className="border-t border-slate-100">
              <td className="py-1.5 mono">{p.policy_key}</td><td>{p.name}</td>
              <td>{p.summary?.mode ?? '—'}{p.summary && !p.summary.enabled ? ' (disabled)' : ''}</td>
              <td>{p.summary?.default_inbound ?? '—'}</td><td>{p.summary?.groups ?? '—'}</td><td>{p.summary?.rules ?? '—'}</td>
              <td className="mono" title={p.section_sha256}>{short(p.section_sha256)}</td><td>{p.version}</td>
              <td className="whitespace-nowrap">{formatTime(p.updated_at)} by {p.updated_by}</td>
              <td>{canWrite && <button className={btn} onClick={() => edit(p)}>Edit</button>}</td>
            </tr>))}</tbody></table>
        ))}
      </Card>
      {canWrite && (
        <Card title="Create or update a policy">
          <form className="space-y-3" onSubmit={(e) => { e.preventDefault(); save.mutate(); }}>
            <div className="grid grid-cols-3 gap-3">
              <div><label htmlFor="fw-key" className={labelCls}>Id</label>
                <input id="fw-key" className={`${input} mono`} value={key} onChange={(e) => setKey(e.target.value)} placeholder="baseline" required /></div>
              <div className="col-span-2"><label htmlFor="fw-name" className={labelCls}>Name</label>
                <input id="fw-name" className={input} value={name} onChange={(e) => setName(e.target.value)} placeholder="Baseline for internal laptops" /></div>
            </div>
            <div><label htmlFor="fw-doc" className={labelCls}>Policy (JSON)</label>
              <textarea id="fw-doc" className={`${input} mono text-xs h-80`} value={text} onChange={(e) => setText(e.target.value)} spellCheck={false} />
              {parsed.error && <p className="text-sm text-red-700 mt-1">{parsed.error}</p>}</div>
            <RulePreview doc={parsed.doc} />
            <ErrorText error={save.error} />
            {save.data && <Notice tone="good" title={`Saved ${save.data.policy_key} version ${save.data.version}`}>
              Hash {short(save.data.section_sha256)}. Request a rollout to apply it to devices.</Notice>}
            <button type="submit" className={btnPrimary} disabled={save.isPending || !parsed.doc}>Save policy</button>
          </form>
        </Card>
      )}
    </>
  );
}

function RulePreview({ doc }: { doc: Record<string, any> | null }) {
  const rules = flattenRules(doc);
  if (!rules.length) return null;
  const list = (v: unknown) => (Array.isArray(v) && v.length ? v.join(', ') : 'any');
  return (
    <table className="w-full text-xs"><thead><tr className="text-left text-slate-500">
      <th className="py-1">#</th><th>Group</th><th>Rule</th><th>Direction</th><th>Action</th><th>Protocol</th><th>Local ports</th><th>Remote ports</th><th>Remote addresses</th><th>Program</th><th>Profiles</th></tr></thead>
    <tbody>{rules.map((r, i) => (
      <tr key={`${r.id}-${i}`} className={`border-t border-slate-100 ${r.enabled === false || !r.groupEnabled ? 'text-slate-400' : ''}`}>
        <td className="py-1">{i + 1}</td><td>{r.group}</td><td className="mono">{String(r.id)}</td><td>{String(r.direction)}</td>
        <td><StatusPill status={r.action === 'allow' ? 'succeeded' : 'failed'} /> {String(r.action)}</td>
        <td>{r.protocol ?? 'any'}</td><td className="mono">{list(r.local_ports)}</td><td className="mono">{list(r.remote_ports)}</td>
        <td className="mono">{list(r.remote_addresses)}</td><td className="mono">{r.application?.path ?? r.application?.publisher ?? '—'}</td>
        <td>{list(r.profiles)}</td>
      </tr>))}</tbody></table>
  );
}

function RolloutsTab({ canWrite, canApprove }: { canWrite: boolean; canApprove: boolean }) {
  const qc = useQueryClient();
  const policies = useQuery({ queryKey: ['firewall', 'policies'], queryFn: firewall.policies, retry: false });
  const q = useQuery({ queryKey: ['firewall', 'rollouts'], queryFn: firewall.rollouts, retry: false, refetchInterval: 15_000 });
  const [f, setF] = useState({ action: 'apply' as 'apply' | 'remove', policy_key: '', device_group: '', reason: '' });
  const [noteText, setNote] = useState('');
  const done = () => qc.invalidateQueries({ queryKey: ['firewall'] });
  const request = useMutation({ mutationFn: () => firewall.requestRollout({ action: f.action, policy_key: f.action === 'apply' ? f.policy_key : undefined,
    device_group: f.device_group || null, reason: f.reason }), onSuccess: done });
  const approve = useMutation({ mutationFn: (id: string) => firewall.approve(id, noteText), onSuccess: done });
  const reject = useMutation({ mutationFn: (id: string) => firewall.reject(id, noteText), onSuccess: done });
  const redispatch = useMutation({ mutationFn: firewall.redispatch, onSuccess: done });
  return (
    <>
      <Notice tone="info" title="Two people for more than one device">
        A rollout to one device is issued at once. A rollout that reaches more devices waits until someone else with response:approve
        approves it. After a change every device probes its connection to SecurityIQ and rolls back by itself if it loses it within the
        policy&apos;s rollback window.
      </Notice>
      {canWrite && (
        <Card title="Request a rollout">
          <form className="grid grid-cols-6 gap-3" onSubmit={(e) => { e.preventDefault(); request.mutate(); }}>
            <div><label htmlFor="ro-act" className={labelCls}>Action</label>
              <select id="ro-act" className={input} value={f.action} onChange={(e) => setF({ ...f, action: e.target.value as 'apply' | 'remove' })}>
                <option value="apply">apply a policy</option><option value="remove">remove the rule set</option></select></div>
            <div><label htmlFor="ro-pol" className={labelCls}>Policy</label>
              <select id="ro-pol" className={input} value={f.policy_key} disabled={f.action === 'remove'} onChange={(e) => setF({ ...f, policy_key: e.target.value })}>
                <option value="">choose…</option>
                {(policies.data ?? []).map((p) => <option key={p.policy_key} value={p.policy_key}>{p.policy_key}</option>)}</select></div>
            <div><label htmlFor="ro-grp" className={labelCls}>Device group</label>
              <input id="ro-grp" className={`${input} mono`} value={f.device_group} onChange={(e) => setF({ ...f, device_group: e.target.value })} placeholder="tenant default" /></div>
            <div className="col-span-2"><label htmlFor="ro-why" className={labelCls}>Reason</label>
              <input id="ro-why" className={input} value={f.reason} onChange={(e) => setF({ ...f, reason: e.target.value })} placeholder="Change ticket, scope" /></div>
            <div className="flex items-end"><button type="submit" className={btnPrimary} disabled={request.isPending}>Request</button></div>
            <div className="col-span-6"><ErrorText error={request.error} />
              {request.data && <Notice tone={request.data.needs_approval ? 'info' : 'good'} title={request.data.needs_approval
                ? `Waiting for approval: ${request.data.target_devices} devices` : `Issued to ${request.data.dispatch_summary?.issued.length ?? 0} device(s)`}>
                Rollout {request.data.id}.</Notice>}</div>
          </form>
        </Card>
      )}
      <Card title="Rollouts">
        <QueryState q={q} route={`GET ${FIREWALL}/rollouts`} capability={CAP.read} />
        {canApprove && <div className="mb-3 max-w-md"><label htmlFor="ro-note" className={labelCls}>Decision note</label>
          <input id="ro-note" className={input} value={noteText} onChange={(e) => setNote(e.target.value)} placeholder="Change ticket" /></div>}
        <ErrorText error={approve.error ?? reject.error ?? redispatch.error} />
        {q.data && (q.data.length === 0 ? <Empty message="No rollouts yet." /> : (
          <table className="w-full text-sm"><thead><tr className="text-left text-slate-500">
            <th className="py-1">Requested</th><th>Action</th><th>Group</th><th>Devices</th><th>Status</th><th>Requested by</th><th>Approved by</th><th>Issued</th><th /></tr></thead>
          <tbody>{q.data.map((r: FirewallRollout) => (
            <tr key={r.id} className="border-t border-slate-100 align-top">
              <td className="py-1.5 whitespace-nowrap">{formatTime(r.requested_at)}</td>
              <td>{r.action === 'apply' ? <>apply <span className="mono">{r.policy_key}</span> <span className="mono text-slate-500" title={r.section_sha256 ?? ''}>{short(r.section_sha256)}</span></> : 'remove'}
                {r.reason && <div className="text-xs text-slate-500">{r.reason}</div>}</td>
              <td className="mono">{r.device_group ?? 'tenant default'}</td><td>{r.target_devices}</td>
              <td><StatusPill status={r.status === 'dispatched' ? 'succeeded' : r.status === 'rejected' ? 'rejected' : 'queued'} /> {r.status.replace('_', ' ')}</td>
              <td>{r.requested_by}</td><td>{r.approved_by ?? (r.target_devices <= 1 && r.status === 'dispatched' ? 'not needed' : '—')}</td>
              <td>{r.dispatch_summary ? `${r.dispatch_summary.issued.length} issued, ${r.dispatch_summary.refused.length} refused` : '—'}</td>
              <td className="space-x-2 whitespace-nowrap">
                {canApprove && r.status === 'pending_approval' && <>
                  <button className={btnPrimary} onClick={() => approve.mutate(r.id)} disabled={approve.isPending}>Approve</button>
                  <button className={btn} onClick={() => reject.mutate(r.id)} disabled={reject.isPending}>Reject</button></>}
                {canWrite && r.status === 'dispatched' && <button className={btn} onClick={() => redispatch.mutate(r.id)}>Re-apply</button>}
              </td>
            </tr>))}</tbody></table>
        ))}
      </Card>
    </>
  );
}

function DevicesTab() {
  const q = useQuery({ queryKey: ['firewall', 'devices'], queryFn: firewall.devices, retry: false, refetchInterval: 15_000 });
  return (
    <Card title="Devices">
      <QueryState q={q} route={`GET ${FIREWALL}/devices`} capability={CAP.read} />
      {q.data && (q.data.length === 0 ? <Empty message="No devices with the SecurityIQ agent." /> : (
        <table className="w-full text-sm"><thead><tr className="text-left text-slate-500">
          <th className="py-1">Device</th><th>Group</th><th>State</th><th>Applied</th><th>Expected</th><th>Mode</th><th>Rules</th><th>Drift / reason</th><th>Last rollback</th><th>Agent module</th></tr></thead>
        <tbody>{q.data.map((d) => (
          <tr key={d.device_id} className="border-t border-slate-100 align-top">
            <td className="py-1.5"><span className="mono">{d.device_id}</span><div className="text-xs text-slate-500">{d.hostname} · {d.platform}</div></td>
            <td className="mono">{d.device_group ?? '—'}</td>
            <td><StatusPill status={STATE_PILL[d.state]} /> {d.state.replace('_', ' ')}</td>
            <td className="mono" title={d.applied_sha256 ?? ''}>{short(d.applied_sha256)}</td>
            <td className="mono" title={d.expected?.sha256 ?? ''}>{d.expected ? (d.expected.action === 'remove' ? 'removed' : short(d.expected.sha256)) : '—'}</td>
            <td>{d.mode ?? '—'}{d.method ? ` · ${d.method}` : ''}</td>
            <td>{d.rules_applied ?? '—'}{d.rules_skipped.length ? <span className="text-xs text-amber-700" title={d.rules_skipped.map((s) => `${s.id}: ${s.reason}`).join('\n')}> ({d.rules_skipped.length} skipped)</span> : null}</td>
            <td className="text-xs">{d.drift ?? (d.state === 'refused' || d.state === 'failed' ? d.reason : '') ?? ''}</td>
            <td className="text-xs">{d.last_rollback ? <>{formatTime(d.last_rollback.at)}: {d.last_rollback.reason}</> : '—'}</td>
            <td>{d.health ? <HealthPill state={d.health.state} title={d.health.detail} /> : '—'}</td>
          </tr>))}</tbody></table>
      ))}
    </Card>
  );
}

function BlocksTab() {
  const q = useQuery({ queryKey: ['firewall', 'blocks'], queryFn: () => firewall.blocks(200), retry: false, refetchInterval: 10_000 });
  return (
    <Card title="Blocked connections">
      <p className="text-sm text-slate-600 mb-3">Reported by Linux devices from the kernel, and in audit mode on Windows and macOS from the
        agent&apos;s connection telemetry (would-be blocks). At most one event per rule, direction, remote address and port per minute.</p>
      <QueryState q={q} route={`GET ${FIREWALL}/blocks`} capability={CAP.read} />
      {q.data && (q.data.length === 0 ? <Empty message="Nothing blocked yet." /> : (
        <table className="w-full text-sm"><thead><tr className="text-left text-slate-500">
          <th className="py-1">Time</th><th>Device</th><th>Direction</th><th>Remote</th><th>Local port</th><th>Protocol</th><th>Rule</th><th>Outcome</th></tr></thead>
        <tbody>{q.data.map((e) => {
          const inbound = e.direction === 'inbound';
          const remote = inbound ? `${e.source_ip ?? ''}:${e.source_port ?? ''}` : `${e.destination_ip ?? ''}:${e.destination_port ?? ''}`;
          const local = inbound ? e.destination_port : e.source_port;
          return (
            <tr key={e.event_key} className="border-t border-slate-100">
              <td className="py-1.5 whitespace-nowrap">{formatTime(e.occurred_at)}</td>
              <td className="mono">{e.device_id}{e.hostname ? ` (${e.hostname})` : ''}</td>
              <td>{e.direction ?? '—'}</td><td className="mono">{remote}</td><td className="mono">{local ?? '—'}</td>
              <td>{e.protocol ?? '—'}</td><td className="mono">{e.rule_id ?? '—'}</td>
              <td>{e.response_status === 'detected' ? 'would block (audit)' : 'blocked'}</td>
            </tr>
          );
        })}</tbody></table>
      ))}
    </Card>
  );
}

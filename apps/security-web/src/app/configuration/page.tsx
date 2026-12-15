'use client';

import { useMemo, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { PageHeader, Shell } from '@/components/Shell';
import { Card, Empty, Loading } from '@/components/ui';
import { useCaps } from '@/components/fleet/FleetShell';
import { ErrorText, Notice, QueryState, btn, btnDanger, btnPrimary, input, labelCls } from '@/components/fleet/parts';
import { CAP, formatTime } from '@/lib/fleet-core';
import {
  CONFIG, MODE_LABEL, PLATFORM_LABEL, STATUS_TONE, type BaselineItem, type ConfigEvent, type ConfigMode, type ItemStatus,
  type Remediation, config,
} from '@/lib/config';

const TABS = ['Baselines', 'Assignments', 'Compliance', 'Results', 'Drift'] as const;
type Tab = (typeof TABS)[number];
const APPROVE = 'response:approve';

/**
 * Configuration: enforced security baselines (decision 14, batch F3;
 * docs/agent/CONFIG-ENFORCEMENT.md). An item counts as compliant only when
 * the agent's own post-change check passed.
 */
export default function ConfigurationPage() {
  const { can, loading } = useCaps();
  const [tab, setTab] = useState<Tab>('Baselines');
  if (loading) return <Shell><PageHeader title="Configuration" /><div className="p-8"><Loading /></div></Shell>;
  if (!can(CAP.read)) {
    return (
      <Shell>
        <PageHeader title="Configuration" />
        <div className="p-8"><Empty message="Configuration needs endpoint:read." hint="This is a permission boundary." /></div>
      </Shell>
    );
  }
  return (
    <Shell>
      <PageHeader title="Configuration"
        subtitle="Security settings enforced by the SecurityIQ agent from a fixed catalogue. Each change is checked by its posture check and can be reverted to the value found before it." />
      <div role="tablist" aria-label="Configuration" className="px-8 bg-white border-b border-slate-200 flex gap-1 overflow-x-auto">
        {TABS.map((t) => (
          <button key={t} role="tab" aria-selected={tab === t} onClick={() => setTab(t)}
            className={`px-3 py-2.5 text-sm whitespace-nowrap border-b-2 focus:outline-none focus-visible:ring-2 focus-visible:ring-sky-500 ${
              tab === t ? 'border-sky-500 text-slate-900 font-medium' : 'border-transparent text-slate-500 hover:text-slate-900'}`}>
            {t}
          </button>
        ))}
      </div>
      <div className="p-8 space-y-6">
        {tab === 'Baselines' && <BaselinesTab canWrite={can(CAP.configWrite)} />}
        {tab === 'Assignments' && <AssignmentsTab canWrite={can(CAP.configWrite)} canApprove={can(APPROVE)} />}
        {tab === 'Compliance' && <ComplianceTab canWrite={can(CAP.configWrite)} canPropose={can(CAP.respond)} />}
        {tab === 'Results' && <EventsTab kind="results" />}
        {tab === 'Drift' && <EventsTab kind="drift" />}
      </div>
    </Shell>
  );
}

function Status({ s }: { s: ItemStatus }) {
  return <span className={`inline-block text-xs px-1.5 py-0.5 rounded border ${STATUS_TONE[s]}`}>{s.replace('_', ' ')}</span>;
}

// ── Baselines ─────────────────────────────────────────────────────────────

function BaselinesTab({ canWrite }: { canWrite: boolean }) {
  const qc = useQueryClient();
  const cat = useQuery({ queryKey: ['config', 'catalogue'], queryFn: config.catalogue, retry: false });
  const list = useQuery({ queryKey: ['config', 'baselines'], queryFn: config.baselines, retry: false });
  const [editing, setEditing] = useState<{ baseline_key: string; name: string; description: string; items: BaselineItem[] } | null>(null);
  const save = useMutation({
    mutationFn: () => config.saveBaseline(editing!),
    onSuccess: () => { setEditing(null); qc.invalidateQueries({ queryKey: ['config'] }); },
  });
  const del = useMutation({ mutationFn: config.deleteBaseline, onSuccess: () => qc.invalidateQueries({ queryKey: ['config'] }) });
  const byId = useMemo(() => new Map((cat.data?.items ?? []).map((r) => [r.id, r])), [cat.data]);

  return (
    <>
      {canWrite && !editing && (
        <button className={btnPrimary} onClick={() => setEditing({ baseline_key: '', name: '', description: '', items: [] })}>New baseline</button>
      )}
      {editing && cat.data && (
        <BaselineEditor value={editing} onChange={setEditing} catalogue={cat.data.items}
          onSave={() => save.mutate()} onCancel={() => setEditing(null)} saving={save.isPending} error={save.error} />
      )}
      <Card title="Baselines">
        <QueryState q={list} route={`GET ${CONFIG}/baselines`} capability={CAP.read} />
        {list.data && (list.data.length === 0 ? <Empty message="No baselines yet." hint="A baseline lists catalogue items and how each is enforced." /> : (
          <table className="w-full text-sm"><thead><tr className="text-left text-slate-500">
            <th className="py-1">Key</th><th>Name</th><th>Version</th><th>Items</th><th>High impact</th><th>Updated</th><th /></tr></thead>
          <tbody>{list.data.map((b) => (
            <tr key={b.baseline_key} className="border-t border-slate-100 align-top">
              <td className="py-1.5 mono">{b.baseline_key}</td><td>{b.name}</td><td>{b.version}</td>
              <td>{b.items.map((i) => <div key={i.id} className="mono text-xs">{i.id} · {MODE_LABEL[i.mode]}</div>)}</td>
              <td>{b.items.filter((i) => i.mode !== 'audit' && byId.get(i.id)?.impact === 'high').map((i) => i.id).join(', ') || '—'}</td>
              <td className="text-xs">{formatTime(b.updated_at)}{b.updated_by ? ` · ${b.updated_by}` : ''}</td>
              <td className="whitespace-nowrap">{canWrite && <>
                <button className={btn} onClick={() => setEditing({ baseline_key: b.baseline_key, name: b.name, description: b.description, items: b.items })}>Edit</button>{' '}
                <button className={btn} onClick={() => del.mutate(b.baseline_key)}>Delete</button></>}</td>
            </tr>))}</tbody></table>
        ))}
        <ErrorText error={del.error} />
      </Card>
    </>
  );
}

function BaselineEditor({ value, onChange, catalogue, onSave, onCancel, saving, error }: {
  value: { baseline_key: string; name: string; description: string; items: BaselineItem[] };
  onChange: (v: { baseline_key: string; name: string; description: string; items: BaselineItem[] }) => void;
  catalogue: Remediation[]; onSave: () => void; onCancel: () => void; saving: boolean; error: unknown;
}) {
  const chosen = new Map(value.items.map((i) => [i.id, i]));
  const setItem = (id: string, next: BaselineItem | null) => {
    const items = value.items.filter((i) => i.id !== id);
    onChange({ ...value, items: next ? [...items, next] : items });
  };
  const platforms = ['windows', 'linux', 'darwin'] as const;
  return (
    <Card title={value.baseline_key ? `Edit baseline ${value.baseline_key}` : 'New baseline'}>
      <form className="space-y-4" onSubmit={(e) => { e.preventDefault(); onSave(); }}>
        <div className="grid grid-cols-3 gap-3">
          <div><label htmlFor="b-key" className={labelCls}>Key</label>
            <input id="b-key" className={`${input} mono`} value={value.baseline_key} placeholder="corp-workstations" required
              onChange={(e) => onChange({ ...value, baseline_key: e.target.value })} /></div>
          <div><label htmlFor="b-name" className={labelCls}>Name</label>
            <input id="b-name" className={input} value={value.name} onChange={(e) => onChange({ ...value, name: e.target.value })} /></div>
          <div><label htmlFor="b-desc" className={labelCls}>Description</label>
            <input id="b-desc" className={input} value={value.description} onChange={(e) => onChange({ ...value, description: e.target.value })} /></div>
        </div>
        <Notice title="High-impact items">
          Items marked high impact (account lockout, LSA protection, RDP NLA, SSH root login and passwords) are never sent directly: each
          device&apos;s baseline is proposed as a response action and needs a second person&apos;s approval.
        </Notice>
        {platforms.map((p) => (
          <fieldset key={p} className="border border-slate-200 rounded p-3">
            <legend className="text-sm font-medium px-1">{PLATFORM_LABEL[p]}</legend>
            <table className="w-full text-sm"><thead><tr className="text-left text-slate-500">
              <th className="py-1 w-8"><span className="sr-only">Include</span></th><th>Remediation</th><th>Check</th><th>Mode</th><th>Parameters</th></tr></thead>
            <tbody>{catalogue.filter((r) => r.platform === p).map((r) => {
              const it = chosen.get(r.id);
              return (
                <tr key={r.id} className="border-t border-slate-100 align-top">
                  <td className="py-1.5"><input type="checkbox" aria-label={`Include ${r.id}`} checked={!!it}
                    onChange={(e) => setItem(r.id, e.target.checked ? { id: r.id, mode: 'audit', params: Object.fromEntries(r.params.map((x) => [x.name, x.default])) } : null)} /></td>
                  <td><div className="mono text-xs">{r.id}</div><div className="text-slate-600">{r.title}
                    {r.impact === 'high' && <span className="ml-1 text-xs text-red-700">high impact</span>}</div></td>
                  <td className="mono text-xs">{r.check_id}</td>
                  <td>{it && (
                    <select aria-label={`Mode for ${r.id}`} className={input} value={it.mode}
                      onChange={(e) => setItem(r.id, { ...it, mode: e.target.value as ConfigMode })}>
                      {(r.report_only ? ['audit'] : ['audit', 'enforce_once', 'enforce_continuous']).map((m) =>
                        <option key={m} value={m}>{MODE_LABEL[m as ConfigMode]}</option>)}
                    </select>)}</td>
                  <td>{it && r.params.map((ps) => (
                    <label key={ps.name} className="block text-xs text-slate-600">{ps.name} ({ps.min}–{ps.max})
                      <input type="number" min={ps.min} max={ps.max} className={input} value={it.params?.[ps.name] ?? ps.default}
                        onChange={(e) => setItem(r.id, { ...it, params: { ...(it.params ?? {}), [ps.name]: Number(e.target.value) } })} />
                    </label>))}</td>
                </tr>);
            })}</tbody></table>
          </fieldset>
        ))}
        <ErrorText error={error} />
        <div className="flex gap-2">
          <button type="submit" className={btnPrimary} disabled={saving || value.items.length === 0}>Save baseline</button>
          <button type="button" className={btn} onClick={onCancel}>Cancel</button>
        </div>
      </form>
    </Card>
  );
}

// ── Assignments ───────────────────────────────────────────────────────────

function AssignmentsTab({ canWrite, canApprove }: { canWrite: boolean; canApprove: boolean }) {
  const qc = useQueryClient();
  const list = useQuery({ queryKey: ['config', 'assignments'], queryFn: config.assignments, retry: false });
  const baselines = useQuery({ queryKey: ['config', 'baselines'], queryFn: config.baselines, retry: false });
  const cat = useQuery({ queryKey: ['config', 'catalogue'], queryFn: config.catalogue, retry: false });
  const [f, setF] = useState({ device_group: '', baseline_key: '' });
  const refresh = () => qc.invalidateQueries({ queryKey: ['config'] });
  const assign = useMutation({ mutationFn: () => config.assign(f.device_group, f.baseline_key), onSuccess: refresh });
  const approve = useMutation({ mutationFn: config.approve, onSuccess: refresh });
  const unassign = useMutation({ mutationFn: config.unassign, onSuccess: refresh });
  const reconcile = useMutation({ mutationFn: config.reconcile, onSuccess: refresh });
  return (
    <>
      {canWrite && (
        <Card title="Assign a baseline to a device group">
          <form className="grid grid-cols-4 gap-3" onSubmit={(e) => { e.preventDefault(); assign.mutate(); }}>
            <div><label htmlFor="as-group" className={labelCls}>Device group</label>
              <input id="as-group" className={`${input} mono`} value={f.device_group} required placeholder="engineering-laptops"
                onChange={(e) => setF({ ...f, device_group: e.target.value })} /></div>
            <div><label htmlFor="as-base" className={labelCls}>Baseline</label>
              <select id="as-base" className={input} value={f.baseline_key} required onChange={(e) => setF({ ...f, baseline_key: e.target.value })}>
                <option value="">Choose…</option>
                {(baselines.data ?? []).map((b) => <option key={b.baseline_key} value={b.baseline_key}>{b.name} (v{b.version})</option>)}
              </select></div>
            <div className="col-span-2 flex items-end gap-2">
              <button type="submit" className={btnPrimary} disabled={assign.isPending}>Assign</button>
              <button type="button" className={btn} onClick={() => reconcile.mutate()} disabled={reconcile.isPending}>Dispatch now</button>
            </div>
            <div className="col-span-4 text-xs text-slate-500">
              Groups with more than {cat.data?.rollout_approval_threshold ?? 25} active devices wait for a second person&apos;s approval before anything is sent.
            </div>
            <div className="col-span-4"><ErrorText error={assign.error ?? reconcile.error} /></div>
          </form>
        </Card>
      )}
      <Card title="Assignments">
        <QueryState q={list} route={`GET ${CONFIG}/assignments`} capability={CAP.read} />
        {list.data && (list.data.length === 0 ? <Empty message="No assignments yet." /> : (
          <table className="w-full text-sm"><thead><tr className="text-left text-slate-500">
            <th className="py-1">Device group</th><th>Baseline</th><th>Devices</th><th>Approval</th><th>Requested</th><th /></tr></thead>
          <tbody>{list.data.map((a) => (
            <tr key={a.device_group} className="border-t border-slate-100">
              <td className="py-1.5 mono">{a.device_group}</td><td className="mono">{a.baseline_key} v{a.baseline_version}</td>
              <td>{a.device_count}</td>
              <td>{a.approval === 'pending_approval' ? <span className="text-amber-700">waiting for approval</span>
                : a.approval === 'approved' ? `approved by ${a.approved_by}` : 'not required'}
                {a.high_impact && <div className="text-xs text-red-700">high-impact items: each device needs an approved response action</div>}</td>
              <td className="text-xs">{a.requested_by} · {formatTime(a.requested_at)}</td>
              <td className="whitespace-nowrap">
                {canApprove && a.approval === 'pending_approval' && <button className={btnPrimary} onClick={() => approve.mutate(a.device_group)}>Approve rollout</button>}{' '}
                {canWrite && <button className={btn} onClick={() => unassign.mutate(a.device_group)}>Unassign</button>}
              </td>
            </tr>))}</tbody></table>
        ))}
        <ErrorText error={approve.error ?? unassign.error} />
      </Card>
    </>
  );
}

// ── Compliance ────────────────────────────────────────────────────────────

function ComplianceTab({ canWrite, canPropose }: { canWrite: boolean; canPropose: boolean }) {
  const list = useQuery({ queryKey: ['config', 'compliance'], queryFn: config.compliance, retry: false, refetchInterval: 30_000 });
  const [device, setDevice] = useState<string | null>(null);
  return (
    <>
      <Notice title="How compliance is counted">
        An item is compliant only when the agent changed (or found) the setting and its posture check then passed on the device. A command that
        was sent, or a change the check did not confirm, never counts.
      </Notice>
      <Card title="Devices">
        <QueryState q={list} route={`GET ${CONFIG}/compliance`} capability={CAP.read} />
        {list.data && (list.data.length === 0 ? <Empty message="No device is in an assigned group." /> : (
          <table className="w-full text-sm"><thead><tr className="text-left text-slate-500">
            <th className="py-1">Device</th><th>Group</th><th>Baseline</th><th>Compliance</th><th>Items</th><th>Next step</th><th /></tr></thead>
          <tbody>{list.data.map((d) => (
            <tr key={d.device_id} className="border-t border-slate-100">
              <td className="py-1.5"><div>{d.hostname}</div><div className="mono text-xs text-slate-500">{d.device_id} · {PLATFORM_LABEL[d.platform] ?? d.platform}</div></td>
              <td className="mono">{d.device_group}</td><td className="mono">{d.baseline_key} v{d.baseline_version}</td>
              <td>{d.compliance_percent === null ? '—' : `${d.compliance_percent}%`}</td>
              <td className="space-x-1">{Object.entries(d.counts).map(([s, n]) => <span key={s}><Status s={s as ItemStatus} /> {n}</span>)}</td>
              <td className="text-xs">{d.approval === 'pending_approval' ? 'rollout waiting for approval'
                : d.plan === 'needs_approval' ? 'needs an approved response action' : d.plan === 'issue' ? 'will be sent' : '—'}</td>
              <td><button className={btn} onClick={() => setDevice(d.device_id)}>Details</button></td>
            </tr>))}</tbody></table>
        ))}
      </Card>
      {device && <DeviceDetail id={device} canWrite={canWrite} canPropose={canPropose} onClose={() => setDevice(null)} />}
    </>
  );
}

function DeviceDetail({ id, canWrite, canPropose, onClose }: { id: string; canWrite: boolean; canPropose: boolean; onClose: () => void }) {
  const qc = useQueryClient();
  const q = useQuery({ queryKey: ['config', 'device', id], queryFn: () => config.device(id), retry: false });
  const [reason, setReason] = useState('');
  const revert = useMutation({ mutationFn: () => config.revert(id, reason), onSuccess: () => { setReason(''); qc.invalidateQueries({ queryKey: ['config'] }); } });
  const propose = useMutation({ mutationFn: () => config.propose(q.data!.approval_request!) });
  return (
    <Card title={`Device ${id}`} action={<button className={btn} onClick={onClose}>Close</button>}>
      <QueryState q={q} route={`GET ${CONFIG}/devices/${id}`} capability={CAP.read} />
      {q.data && (
        <div className="space-y-4">
          <div className="text-sm text-slate-600">{q.data.baseline ? `Baseline ${q.data.baseline.baseline_key} v${q.data.baseline.version}` : 'No baseline assigned'}
            {q.data.plan && ` · ${q.data.plan.reason}`}</div>
          {q.data.approval_request && (
            <Notice tone="warn" title="This baseline enforces a high-impact item">
              It is sent only as an approved response action. Propose it here; a second person approves it under Response actions.
              {canPropose && <div className="mt-2"><button className={btnPrimary} onClick={() => propose.mutate()} disabled={propose.isPending || propose.isSuccess}>
                {propose.isSuccess ? `Proposed (${propose.data?.actionKey})` : 'Propose for approval'}</button></div>}
              <ErrorText error={propose.error} />
            </Notice>
          )}
          <table className="w-full text-sm"><thead><tr className="text-left text-slate-500">
            <th className="py-1">Item</th><th>Mode</th><th>Check</th><th>Status</th><th>Last result</th></tr></thead>
          <tbody>{q.data.items.map((i) => (
            <tr key={i.id} className="border-t border-slate-100 align-top">
              <td className="py-1.5"><div className="mono text-xs">{i.id}</div><div className="text-slate-600">{i.title}</div></td>
              <td className="text-xs">{MODE_LABEL[i.mode]}</td><td className="mono text-xs">{i.check_id}</td><td><Status s={i.status} /></td>
              <td className="text-xs">{i.last_result ? `${i.last_result.outcome}, check ${i.last_result.post_check ?? '—'} · ${formatTime(i.last_result.occurred_at)}` : '—'}
                {i.last_result?.reason && <div className="text-slate-500">{i.last_result.reason}</div>}</td>
            </tr>))}</tbody></table>
          {canWrite && (
            <form className="flex items-end gap-2" onSubmit={(e) => { e.preventDefault(); revert.mutate(); }}>
              <div className="flex-1"><label htmlFor="rv-reason" className={labelCls}>Revert every change on this device (reason required)</label>
                <input id="rv-reason" className={input} value={reason} onChange={(e) => setReason(e.target.value)} minLength={3} required
                  placeholder="Change broke an application; restoring previous settings" /></div>
              <button type="submit" className={btnDanger} disabled={revert.isPending}>Revert</button>
            </form>
          )}
          {revert.isSuccess && <div className="text-sm text-emerald-700">REVERT_CONFIG {revert.data?.command_id} queued.</div>}
          <ErrorText error={revert.error} />
        </div>
      )}
    </Card>
  );
}

// ── Results and drift ─────────────────────────────────────────────────────

function EventsTab({ kind }: { kind: 'results' | 'drift' }) {
  const q = useQuery({ queryKey: ['config', kind], queryFn: () => (kind === 'drift' ? config.drift() : config.results()), retry: false, refetchInterval: 30_000 });
  return (
    <Card title={kind === 'drift' ? 'Drift history' : 'Enforcement results'}>
      <QueryState q={q} route={`GET ${CONFIG}/${kind}`} capability={CAP.read} />
      {q.data && (q.data.length === 0 ? <Empty message={kind === 'drift' ? 'No drift reported.' : 'No results yet.'} /> : (
        <table className="w-full text-sm"><thead><tr className="text-left text-slate-500">
          <th className="py-1">Time</th><th>Device</th><th>Item</th><th>Check</th>
          {kind === 'drift' ? <><th>Re-applied</th><th>Outcome</th></> : <><th>Outcome</th><th>Post-check</th></>}<th>Detail</th></tr></thead>
        <tbody>{q.data.map((e: ConfigEvent) => (
          <tr key={e.event_key} className="border-t border-slate-100 align-top">
            <td className="py-1.5 text-xs">{formatTime(e.occurred_at)}</td><td>{e.hostname ?? e.device_id}</td>
            <td className="mono text-xs">{e.raw_event?.remediation_id}</td><td className="mono text-xs">{e.rule_id}</td>
            {kind === 'drift'
              ? <><td>{e.raw_event?.reapplied ? 'yes' : 'no'}</td><td>{e.raw_event?.outcome ?? '—'}</td></>
              : <><td>{e.raw_event?.outcome}</td><td>{e.raw_event?.post_check ?? '—'}</td></>}
            <td className="text-xs text-slate-600">{e.raw_event?.reason ?? e.raw_event?.check_reason ?? ''}{e.raw_event?.trigger === 'drift' ? ' (drift re-apply)' : ''}</td>
          </tr>))}</tbody></table>
      ))}
    </Card>
  );
}

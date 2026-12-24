'use client';

import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { PageHeader, Shell } from '@/components/Shell';
import { Card, Empty, Loading } from '@/components/ui';
import { useCaps } from '@/components/fleet/FleetShell';
import { ErrorText, HealthPill, Notice, QueryState, StatusPill, btn, btnPrimary, input, labelCls } from '@/components/fleet/parts';
import { CAP, formatTime } from '@/lib/fleet-core';
import {
  APP_CONTROL, type AppControlDevice, type AppControlDocument, type AppControlRollout, type HashRule, type Mode, type PathRule,
  type PublisherRule, appControl, emptyDocument, normaliseDocument,
} from '@/lib/app-control';

const TABS = ['Policies', 'Rollouts', 'Devices', 'Events', 'Suggested rules'] as const;
type Tab = (typeof TABS)[number];
const APPROVE = 'response:approve';

const STATE_PILL: Record<AppControlDevice['state'], string> = {
  in_sync: 'succeeded', pending: 'queued', suspended: 'queued', failed: 'failed', refused: 'rejected', rolled_back: 'failed',
  lost: 'failed', removed: 'expired', not_applied: 'expired',
};

const short = (h: string | null | undefined) => (h ? `${h.slice(0, 12)}…` : '—');

/**
 * App Control: block unapproved programs before they run on Windows devices
 * (decision 17, SME EPP-01; docs/agent/APP-CONTROL.md). Rules are typed;
 * the server compiles them into Windows App Control policies, which the
 * SecurityIQ agent applies only after a rollout issues the signed command.
 * Audit mode first, then enforce.
 */
export default function AppControlPage() {
  const { can, loading } = useCaps();
  const [tab, setTab] = useState<Tab>('Policies');
  if (loading) return <Shell><PageHeader title="App Control" /><div className="p-8"><Loading /></div></Shell>;
  if (!can(CAP.read)) {
    return (
      <Shell>
        <PageHeader title="App Control" />
        <div className="p-8"><Empty message="App Control needs endpoint:read." hint="This is a permission boundary." /></div>
      </Shell>
    );
  }
  return (
    <Shell>
      <PageHeader title="App Control"
        subtitle="Allow approved programs on Windows devices and block the rest before they run. Start in audit mode, review what would have been blocked, then enforce." />
      <div role="tablist" aria-label="App Control" className="px-8 bg-white border-b border-slate-200 flex gap-1 overflow-x-auto">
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
        {tab === 'Events' && <EventsTab />}
        {tab === 'Suggested rules' && <SuggestionsTab canWrite={can(CAP.configWrite)} />}
      </div>
    </Shell>
  );
}

// ── Policies ──────────────────────────────────────────────────────────────

function PoliciesTab({ canWrite }: { canWrite: boolean }) {
  const qc = useQueryClient();
  const q = useQuery({ queryKey: ['app-control', 'policies'], queryFn: appControl.policies, retry: false });
  const [key, setKey] = useState('');
  const [name, setName] = useState('');
  const [doc, setDoc] = useState<AppControlDocument>(emptyDocument());
  const [showXml, setShowXml] = useState<string | null>(null);
  const compiled = useQuery({ queryKey: ['app-control', 'compiled', showXml], queryFn: () => appControl.compiled(showXml!), enabled: !!showXml, retry: false });
  const save = useMutation({
    mutationFn: () => appControl.savePolicy(key, { name: name || undefined, document: doc }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['app-control'] }),
  });
  const edit = (p: { policy_key: string; name: string; document: AppControlDocument }) => {
    setKey(p.policy_key); setName(p.name); setDoc(normaliseDocument(p.document));
  };
  return (
    <>
      <Notice tone="info" title="What is always allowed">
        Windows and every program signed by Microsoft, all drivers (kernel mode is never restricted) and the SecurityIQ agent are part of
        every policy and cannot be removed. Your rules add approved publishers, files and folders, and can deny known-bad publishers or files.
        Audit mode blocks nothing and records what would have been blocked; enforce mode blocks it. Scripts are not restricted.
      </Notice>
      <Card title="Policies">
        <QueryState q={q} route={`GET ${APP_CONTROL}/policies`} capability={CAP.read} />
        {q.data && (q.data.length === 0 ? <Empty message="No App Control policies yet." /> : (
          <table className="w-full text-sm"><thead><tr className="text-left text-slate-500">
            <th className="py-1">Id</th><th>Name</th><th>Mode</th><th>Allow (publishers / files / folders)</th><th>Deny (publishers / files)</th>
            <th>Policy version</th><th>Hash</th><th>Version</th><th>Updated</th><th /></tr></thead>
          <tbody>{q.data.map((p) => (
            <tr key={p.policy_key} className="border-t border-slate-100">
              <td className="py-1.5 mono">{p.policy_key}</td><td>{p.name}</td>
              <td><StatusPill status={p.mode === 'enforce' ? 'failed' : 'queued'} /> {p.mode}</td>
              <td>{p.rule_counts ? `${p.rule_counts.allow_publishers} / ${p.rule_counts.allow_hashes} / ${p.rule_counts.allow_paths}` : '—'}</td>
              <td>{p.rule_counts ? `${p.rule_counts.deny_publishers} / ${p.rule_counts.deny_hashes}` : '—'}</td>
              <td className="mono">{p.policy_version}</td>
              <td className="mono" title={p.section_sha256}>{short(p.section_sha256)}</td><td>{p.version}</td>
              <td className="whitespace-nowrap">{formatTime(p.updated_at)} by {p.updated_by}</td>
              <td className="space-x-2 whitespace-nowrap">
                {canWrite && <button className={btn} onClick={() => edit(p)}>Edit</button>}
                <button className={btn} onClick={() => setShowXml(showXml === p.policy_key ? null : p.policy_key)}>Compiled</button>
              </td>
            </tr>))}</tbody></table>
        ))}
      </Card>
      {showXml && (
        <Card title={`Compiled policy: ${showXml}`}>
          <QueryState q={compiled} route={`GET ${APP_CONTROL}/policies/${showXml}/compiled`} capability={CAP.read} />
          {compiled.data && (
            <div className="space-y-3">
              <p className="text-sm text-slate-600">Read-only. The agent checks this XML field by field, rewrites it and converts it with Windows&apos; own tools.
                Version {compiled.data.policy_version}, mode {compiled.data.mode}.</p>
              <div><div className={labelCls}>Base policy (template, deny rules, mode)</div>
                <pre className="mono text-xs bg-slate-50 border border-slate-200 rounded p-2 max-h-80 overflow-auto">{compiled.data.base_xml}</pre></div>
              <div><div className={labelCls}>Supplemental policy (allow rules)</div>
                <pre className="mono text-xs bg-slate-50 border border-slate-200 rounded p-2 max-h-80 overflow-auto">{compiled.data.supplemental_xml || '(none: no allow rules)'}</pre></div>
            </div>
          )}
        </Card>
      )}
      {canWrite && (
        <Card title="Create or update a policy">
          <form className="space-y-4" onSubmit={(e) => { e.preventDefault(); save.mutate(); }}>
            <div className="grid grid-cols-4 gap-3">
              <div><label htmlFor="ac-key" className={labelCls}>Id</label>
                <input id="ac-key" className={`${input} mono`} value={key} onChange={(e) => setKey(e.target.value)} placeholder="pilot-laptops" required /></div>
              <div className="col-span-2"><label htmlFor="ac-name" className={labelCls}>Name</label>
                <input id="ac-name" className={input} value={name} onChange={(e) => setName(e.target.value)} placeholder="People Tech pilot laptops" /></div>
              <div><label htmlFor="ac-mode" className={labelCls}>Mode</label>
                <select id="ac-mode" className={input} value={doc.mode} onChange={(e) => setDoc({ ...doc, mode: e.target.value as Mode })}>
                  <option value="audit">audit (record only)</option><option value="enforce">enforce (block)</option></select></div>
            </div>
            <PublisherEditor title="Allowed publishers" rules={doc.allow.publishers} onChange={(r) => setDoc({ ...doc, allow: { ...doc.allow, publishers: r } })} />
            <HashEditor title="Allowed files (by hash)" rules={doc.allow.hashes} onChange={(r) => setDoc({ ...doc, allow: { ...doc.allow, hashes: r } })} />
            <PathEditor rules={doc.allow.paths} onChange={(r) => setDoc({ ...doc, allow: { ...doc.allow, paths: r } })} />
            <PublisherEditor title="Denied publishers" rules={doc.deny.publishers} onChange={(r) => setDoc({ ...doc, deny: { ...doc.deny, publishers: r } })} />
            <HashEditor title="Denied files (by hash)" rules={doc.deny.hashes} onChange={(r) => setDoc({ ...doc, deny: { ...doc.deny, hashes: r } })} />
            <ErrorText error={save.error} />
            {save.data && <Notice tone="good" title={`Saved ${save.data.policy_key} version ${save.data.version}`}>
              Mode {save.data.mode}, hash {short(save.data.section_sha256)}. Request a rollout to apply it to devices.</Notice>}
            <button type="submit" className={btnPrimary} disabled={save.isPending || !key}>Save policy</button>
          </form>
        </Card>
      )}
    </>
  );
}

function RuleTable({ headers, rows, onRemove }: { headers: string[]; rows: Array<{ id: string; cells: string[] }>; onRemove: (id: string) => void }) {
  if (!rows.length) return <p className="text-sm text-slate-500">None.</p>;
  return (
    <table className="w-full text-xs mb-2"><thead><tr className="text-left text-slate-500">{['Id', ...headers, ''].map((h) => <th key={h} className="py-1">{h}</th>)}</tr></thead>
      <tbody>{rows.map((r) => (
        <tr key={r.id} className="border-t border-slate-100">
          <td className="py-1 mono">{r.id}</td>{r.cells.map((c, i) => <td key={i} className="mono break-all">{c || '—'}</td>)}
          <td><button type="button" className={btn} onClick={() => onRemove(r.id)}>Remove</button></td>
        </tr>))}</tbody></table>
  );
}

function PublisherEditor({ title, rules, onChange }: { title: string; rules: PublisherRule[]; onChange: (r: PublisherRule[]) => void }) {
  const blank = { id: '', publisher_cn: '', issuer_cn: '', issuer_tbs_sha256: '', file_name: '', product_name: '', min_version: '' };
  const [f, setF] = useState(blank);
  const add = () => {
    const r: PublisherRule = { id: f.id.trim(), publisher_cn: f.publisher_cn.trim(), issuer_cn: f.issuer_cn.trim(), issuer_tbs_sha256: f.issuer_tbs_sha256.trim().toLowerCase() };
    if (f.file_name.trim()) r.file_name = f.file_name.trim();
    if (f.product_name.trim()) r.product_name = f.product_name.trim();
    if (f.min_version.trim()) r.min_version = f.min_version.trim();
    onChange([...rules.filter((x) => x.id !== r.id), r]);
    setF(blank);
  };
  const field = (k: keyof typeof blank, label: string, ph: string) => (
    <div><label htmlFor={`${title}-${k}`} className={labelCls}>{label}</label>
      <input id={`${title}-${k}`} className={`${input} text-xs`} value={f[k]} placeholder={ph} onChange={(e) => setF({ ...f, [k]: e.target.value })} /></div>
  );
  return (
    <fieldset className="border border-slate-200 rounded p-3">
      <legend className="text-sm font-medium px-1">{title}</legend>
      <RuleTable headers={['Publisher', 'Issuer', 'Issuer TBS hash', 'File', 'Product', 'Min version']}
        rows={rules.map((r) => ({ id: r.id, cells: [r.publisher_cn, r.issuer_cn, short(r.issuer_tbs_sha256), r.file_name ?? '', r.product_name ?? '', r.min_version ?? ''] }))}
        onRemove={(id) => onChange(rules.filter((r) => r.id !== id))} />
      <div className="grid grid-cols-7 gap-2 items-end">
        {field('id', 'Id', 'zoom')}{field('publisher_cn', 'Publisher (certificate CN)', 'Zoom Video Communications, Inc.')}
        {field('issuer_cn', 'Issuer CN', 'DigiCert … CA1')}{field('issuer_tbs_sha256', 'Issuer TBS SHA-256', '64 hex (from an audit event)')}
        {field('file_name', 'File name', 'Zoom.exe')}{field('min_version', 'Min version', '5.0.0.0')}
        <button type="button" className={btn} onClick={add} disabled={!f.id || !f.publisher_cn || !f.issuer_tbs_sha256}>Add</button>
      </div>
      <p className="text-xs text-slate-500 mt-1">The issuer TBS hash identifies the signing CA as Windows sees it. The suggested rules fill it from audit events.</p>
    </fieldset>
  );
}

function HashEditor({ title, rules, onChange }: { title: string; rules: HashRule[]; onChange: (r: HashRule[]) => void }) {
  const [f, setF] = useState({ id: '', sha256: '', file_name: '', note: '' });
  const add = () => {
    const r: HashRule = { id: f.id.trim(), sha256: f.sha256.trim().toLowerCase() };
    if (f.file_name.trim()) r.file_name = f.file_name.trim();
    if (f.note.trim()) r.note = f.note.trim();
    onChange([...rules.filter((x) => x.id !== r.id), r]);
    setF({ id: '', sha256: '', file_name: '', note: '' });
  };
  return (
    <fieldset className="border border-slate-200 rounded p-3">
      <legend className="text-sm font-medium px-1">{title}</legend>
      <RuleTable headers={['Authenticode SHA-256', 'File', 'Note']} rows={rules.map((r) => ({ id: r.id, cells: [r.sha256, r.file_name ?? '', r.note ?? ''] }))}
        onRemove={(id) => onChange(rules.filter((r) => r.id !== id))} />
      <div className="grid grid-cols-5 gap-2 items-end">
        <div><label htmlFor={`${title}-id`} className={labelCls}>Id</label><input id={`${title}-id`} className={`${input} text-xs`} value={f.id} onChange={(e) => setF({ ...f, id: e.target.value })} placeholder="finance-tool" /></div>
        <div className="col-span-2"><label htmlFor={`${title}-sha`} className={labelCls}>Authenticode SHA-256</label><input id={`${title}-sha`} className={`${input} text-xs mono`} value={f.sha256} onChange={(e) => setF({ ...f, sha256: e.target.value })} placeholder="64 hex, as shown in an App Control event" /></div>
        <div><label htmlFor={`${title}-fn`} className={labelCls}>File name</label><input id={`${title}-fn`} className={`${input} text-xs`} value={f.file_name} onChange={(e) => setF({ ...f, file_name: e.target.value })} placeholder="tool.exe" /></div>
        <button type="button" className={btn} onClick={add} disabled={!f.id || !f.sha256}>Add</button>
      </div>
    </fieldset>
  );
}

function PathEditor({ rules, onChange }: { rules: PathRule[]; onChange: (r: PathRule[]) => void }) {
  const [f, setF] = useState({ id: '', path: '%OSDRIVE%\\Program Files\\' });
  return (
    <fieldset className="border border-slate-200 rounded p-3">
      <legend className="text-sm font-medium px-1">Allowed folders</legend>
      <RuleTable headers={['Path']} rows={rules.map((r) => ({ id: r.id, cells: [r.path] }))} onRemove={(id) => onChange(rules.filter((r) => r.id !== id))} />
      <div className="grid grid-cols-5 gap-2 items-end">
        <div><label htmlFor="path-id" className={labelCls}>Id</label><input id="path-id" className={`${input} text-xs`} value={f.id} onChange={(e) => setF({ ...f, id: e.target.value })} placeholder="pf-acme" /></div>
        <div className="col-span-3"><label htmlFor="path-p" className={labelCls}>Path</label><input id="path-p" className={`${input} text-xs mono`} value={f.path} onChange={(e) => setF({ ...f, path: e.target.value })} /></div>
        <button type="button" className={btn} disabled={!f.id || !f.path} onClick={() => { onChange([...rules.filter((x) => x.id !== f.id), { id: f.id.trim(), path: f.path.trim() }]); setF({ id: '', path: '%OSDRIVE%\\Program Files\\' }); }}>Add</button>
      </div>
      <p className="text-xs text-slate-500 mt-1">Only folders that only administrators can write: under %OSDRIVE%\Program Files, %OSDRIVE%\Program Files (x86) or %WINDIR%, optionally ending in \*. User folders, ProgramData and Temp are refused.</p>
    </fieldset>
  );
}

// ── Rollouts ──────────────────────────────────────────────────────────────

function RolloutsTab({ canWrite, canApprove }: { canWrite: boolean; canApprove: boolean }) {
  const qc = useQueryClient();
  const policies = useQuery({ queryKey: ['app-control', 'policies'], queryFn: appControl.policies, retry: false });
  const q = useQuery({ queryKey: ['app-control', 'rollouts'], queryFn: appControl.rollouts, retry: false, refetchInterval: 15_000 });
  const [f, setF] = useState({ action: 'apply' as 'apply' | 'remove', policy_key: '', device_group: '', reason: '' });
  const [noteText, setNote] = useState('');
  const done = () => qc.invalidateQueries({ queryKey: ['app-control'] });
  const request = useMutation({ mutationFn: () => appControl.requestRollout({ action: f.action, policy_key: f.action === 'apply' ? f.policy_key : undefined,
    device_group: f.device_group || null, reason: f.reason }), onSuccess: done });
  const approve = useMutation({ mutationFn: (id: string) => appControl.approve(id, noteText), onSuccess: done });
  const reject = useMutation({ mutationFn: (id: string) => appControl.reject(id, noteText), onSuccess: done });
  const redispatch = useMutation({ mutationFn: appControl.redispatch, onSuccess: done });
  return (
    <>
      <Notice tone="info" title="Two people for enforce mode">
        An audit rollout to up to five devices is issued at once. Enforce mode, on any number of devices, and any rollout to more than five
        devices wait until someone else with response:approve approves it. Protected devices refuse enforce mode unless a two-person override
        exists (Agent Fleet, Guardrails). Removing the policy returns devices to their previous App Control state.
      </Notice>
      {canWrite && (
        <Card title="Request a rollout">
          <form className="grid grid-cols-6 gap-3" onSubmit={(e) => { e.preventDefault(); request.mutate(); }}>
            <div><label htmlFor="acr-act" className={labelCls}>Action</label>
              <select id="acr-act" className={input} value={f.action} onChange={(e) => setF({ ...f, action: e.target.value as 'apply' | 'remove' })}>
                <option value="apply">apply a policy</option><option value="remove">remove the policy</option></select></div>
            <div><label htmlFor="acr-pol" className={labelCls}>Policy</label>
              <select id="acr-pol" className={input} value={f.policy_key} disabled={f.action === 'remove'} onChange={(e) => setF({ ...f, policy_key: e.target.value })}>
                <option value="">choose…</option>
                {(policies.data ?? []).map((p) => <option key={p.policy_key} value={p.policy_key}>{p.policy_key} ({p.mode})</option>)}</select></div>
            <div><label htmlFor="acr-grp" className={labelCls}>Device group</label>
              <input id="acr-grp" className={`${input} mono`} value={f.device_group} onChange={(e) => setF({ ...f, device_group: e.target.value })} placeholder="tenant default" /></div>
            <div className="col-span-2"><label htmlFor="acr-why" className={labelCls}>Reason</label>
              <input id="acr-why" className={input} value={f.reason} onChange={(e) => setF({ ...f, reason: e.target.value })} placeholder="Change ticket, scope" /></div>
            <div className="flex items-end"><button type="submit" className={btnPrimary} disabled={request.isPending}>Request</button></div>
            <div className="col-span-6"><ErrorText error={request.error} />
              {request.data && <Notice tone={request.data.needs_approval ? 'info' : 'good'} title={request.data.needs_approval
                ? `Waiting for approval: ${request.data.mode ?? 'remove'}, ${request.data.target_devices} devices` : `Issued to ${request.data.dispatch_summary?.issued.length ?? 0} device(s)`}>
                Rollout {request.data.id}.</Notice>}</div>
          </form>
        </Card>
      )}
      <Card title="Rollouts">
        <QueryState q={q} route={`GET ${APP_CONTROL}/rollouts`} capability={CAP.read} />
        {canApprove && <div className="mb-3 max-w-md"><label htmlFor="acr-note" className={labelCls}>Decision note</label>
          <input id="acr-note" className={input} value={noteText} onChange={(e) => setNote(e.target.value)} placeholder="Change ticket" /></div>}
        <ErrorText error={approve.error ?? reject.error ?? redispatch.error} />
        {q.data && (q.data.length === 0 ? <Empty message="No rollouts yet." /> : (
          <table className="w-full text-sm"><thead><tr className="text-left text-slate-500">
            <th className="py-1">Requested</th><th>Action</th><th>Mode</th><th>Group</th><th>Devices</th><th>Status</th><th>Requested by</th><th>Approved by</th><th>Issued</th><th /></tr></thead>
          <tbody>{q.data.map((r: AppControlRollout) => (
            <tr key={r.id} className="border-t border-slate-100 align-top">
              <td className="py-1.5 whitespace-nowrap">{formatTime(r.requested_at)}</td>
              <td>{r.action === 'apply' ? <>apply <span className="mono">{r.policy_key}</span> <span className="mono text-slate-500" title={r.section_sha256 ?? ''}>{short(r.section_sha256)}</span></> : 'remove'}
                {r.reason && <div className="text-xs text-slate-500">{r.reason}</div>}</td>
              <td>{r.mode ?? '—'}</td>
              <td className="mono">{r.device_group ?? 'tenant default'}</td><td>{r.target_devices}</td>
              <td><StatusPill status={r.status === 'dispatched' ? 'succeeded' : r.status === 'rejected' ? 'rejected' : 'queued'} /> {r.status.replace('_', ' ')}</td>
              <td>{r.requested_by}</td><td>{r.approved_by ?? (r.status === 'dispatched' ? 'not needed' : '—')}</td>
              <td title={r.dispatch_summary?.refused.map((x) => `${x.device_id}: ${x.reason}`).join('\n') ?? ''}>
                {r.dispatch_summary ? `${r.dispatch_summary.issued.length} issued, ${r.dispatch_summary.refused.length} refused` : '—'}</td>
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

// ── Devices, events, suggestions ──────────────────────────────────────────

function DevicesTab() {
  const q = useQuery({ queryKey: ['app-control', 'devices'], queryFn: appControl.devices, retry: false, refetchInterval: 15_000 });
  return (
    <Card title="Devices">
      <QueryState q={q} route={`GET ${APP_CONTROL}/devices`} capability={CAP.read} />
      {q.data && (q.data.length === 0 ? <Empty message="No devices with the SecurityIQ agent." /> : (
        <table className="w-full text-sm"><thead><tr className="text-left text-slate-500">
          <th className="py-1">Device</th><th>Group</th><th>State</th><th>Policy</th><th>Mode</th><th>Applied</th><th>Expected</th>
          <th>Would block / blocked (24 h)</th><th>Reason</th><th>Agent module</th></tr></thead>
        <tbody>{q.data.map((d) => (
          <tr key={d.device_id} className="border-t border-slate-100 align-top">
            <td className="py-1.5"><span className="mono">{d.device_id}</span><div className="text-xs text-slate-500">{d.hostname} · {d.platform}</div></td>
            <td className="mono">{d.device_group ?? '—'}</td>
            <td><StatusPill status={STATE_PILL[d.state]} /> {d.state.replace('_', ' ')}</td>
            <td className="mono">{d.policy_key ?? '—'}</td>
            <td>{d.mode ?? '—'}{d.method ? ` · ${d.method}` : ''}{d.restart_required ? ' · restart pending' : ''}</td>
            <td className="mono" title={d.applied_sha256 ?? ''}>{short(d.applied_sha256)}</td>
            <td className="mono" title={d.expected?.sha256 ?? ''}>{d.expected ? (d.expected.action === 'remove' ? 'removed' : `${short(d.expected.sha256)} ${d.expected.mode ?? ''}`) : '—'}</td>
            <td>{d.audits_24h} / {d.blocks_24h}</td>
            <td className="text-xs">{d.state === 'refused' || d.state === 'failed' || d.state === 'rolled_back' || d.state === 'lost' ? d.reason : ''}</td>
            <td>{d.health ? <HealthPill state={d.health.state} title={d.health.detail} /> : '—'}</td>
          </tr>))}</tbody></table>
      ))}
    </Card>
  );
}

function EventsTab() {
  const [mode, setMode] = useState<'' | Mode>('');
  const q = useQuery({ queryKey: ['app-control', 'events', mode], queryFn: () => appControl.events(mode, 200), retry: false, refetchInterval: 10_000 });
  return (
    <Card title="Events">
      <div className="flex gap-3 items-end mb-3">
        <div><label htmlFor="ace-mode" className={labelCls}>Show</label>
          <select id="ace-mode" className={input} value={mode} onChange={(e) => setMode(e.target.value as '' | Mode)}>
            <option value="">all</option><option value="audit">would have been blocked (audit)</option><option value="enforce">blocked (enforce)</option></select></div>
        <p className="text-sm text-slate-600">From the Windows CodeIntegrity log of each device, for SecurityIQ policies only.</p>
      </div>
      <QueryState q={q} route={`GET ${APP_CONTROL}/events`} capability={CAP.read} />
      {q.data && (q.data.length === 0 ? <Empty message="No App Control events yet." /> : (
        <table className="w-full text-sm"><thead><tr className="text-left text-slate-500">
          <th className="py-1">Time</th><th>Device</th><th>Program</th><th>Started by</th><th>Publisher</th><th>Outcome</th></tr></thead>
        <tbody>{q.data.map((e) => {
          const signer = Array.isArray(e.raw_event?.signers) && e.raw_event!.signers[0];
          return (
            <tr key={e.event_key} className="border-t border-slate-100 align-top">
              <td className="py-1.5 whitespace-nowrap">{formatTime(e.occurred_at)}</td>
              <td className="mono">{e.device_id}{e.hostname ? ` (${e.hostname})` : ''}</td>
              <td className="mono break-all">{e.file_path}<div className="text-xs text-slate-500">{e.raw_event?.original_file_name ?? ''} {e.raw_event?.file_version ?? ''}</div></td>
              <td className="mono text-xs">{e.process_name ?? '—'}</td>
              <td className="text-xs">{signer ? signer.publisher_cn : 'unsigned'}</td>
              <td><StatusPill status={e.outcome === 'blocked' ? 'failed' : 'queued'} /> {e.outcome === 'blocked' ? 'blocked' : 'would have been blocked'}</td>
            </tr>
          );
        })}</tbody></table>
      ))}
    </Card>
  );
}

function SuggestionsTab({ canWrite }: { canWrite: boolean }) {
  const qc = useQueryClient();
  const policies = useQuery({ queryKey: ['app-control', 'policies'], queryFn: appControl.policies, retry: false });
  const [policy, setPolicy] = useState('');
  const [days, setDays] = useState(14);
  const [chosen, setChosen] = useState<string[]>([]);
  const q = useQuery({ queryKey: ['app-control', 'suggestions', policy, days], queryFn: () => appControl.suggestions(policy, days), retry: false });
  const accept = useMutation({ mutationFn: () => appControl.accept(policy, chosen, days),
    onSuccess: () => { setChosen([]); qc.invalidateQueries({ queryKey: ['app-control'] }); } });
  const toggle = (k: string) => setChosen(chosen.includes(k) ? chosen.filter((x) => x !== k) : [...chosen, k]);
  return (
    <Card title="Suggested allow rules">
      <p className="text-sm text-slate-600 mb-3">Programs that audit mode would have blocked, grouped by publisher (signed files) or by hash (unsigned files).
        Nothing is allowed until you accept it into a policy and roll the new version out.</p>
      <div className="flex gap-3 items-end mb-3">
        <div><label htmlFor="acs-pol" className={labelCls}>Policy</label>
          <select id="acs-pol" className={input} value={policy} onChange={(e) => { setPolicy(e.target.value); setChosen([]); }}>
            <option value="">choose…</option>{(policies.data ?? []).map((p) => <option key={p.policy_key} value={p.policy_key}>{p.policy_key}</option>)}</select></div>
        <div><label htmlFor="acs-days" className={labelCls}>Look back (days)</label>
          <input id="acs-days" type="number" min={1} max={30} className={input} value={days} onChange={(e) => setDays(Number(e.target.value) || 14)} /></div>
        {canWrite && <button className={btnPrimary} disabled={!policy || !chosen.length || accept.isPending} onClick={() => accept.mutate()}>
          Add {chosen.length || ''} to {policy || 'policy'}</button>}
      </div>
      <ErrorText error={accept.error} />
      {accept.data && <Notice tone="good" title={`${accept.data.policy_key} is now version ${accept.data.version}`}>Request a rollout to apply it.</Notice>}
      <QueryState q={q} route={`GET ${APP_CONTROL}/suggestions`} capability={CAP.read} />
      {q.data && (q.data.items.length === 0 ? <Empty message={`No suggestions from ${q.data.audit_events} audit events.`} /> : (
        <table className="w-full text-sm"><thead><tr className="text-left text-slate-500">
          <th className="py-1" /><th>Kind</th><th>Rule</th><th>Devices</th><th>Events</th><th>Example paths</th></tr></thead>
        <tbody>{q.data.items.map((s) => {
          const r = s.rule as PublisherRule & HashRule;
          return (
            <tr key={s.key} className="border-t border-slate-100 align-top">
              <td className="py-1.5">{canWrite && policy && <input type="checkbox" aria-label={`choose ${r.id}`} checked={chosen.includes(s.key)} onChange={() => toggle(s.key)} />}</td>
              <td>{s.kind}</td>
              <td className="text-xs">{s.kind === 'publisher' ? <>{r.publisher_cn}{r.file_name ? ` · ${r.file_name}` : ''}<div className="text-slate-500">issuer {r.issuer_cn || short(r.issuer_tbs_sha256)}</div></>
                : <span className="mono break-all">{r.sha256}{r.file_name ? ` · ${r.file_name}` : ''}</span>}</td>
              <td>{s.devices}</td><td>{s.events}</td>
              <td className="mono text-xs break-all">{s.example_paths.join('\n')}</td>
            </tr>
          );
        })}</tbody></table>
      ))}
    </Card>
  );
}

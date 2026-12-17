'use client';

import { useEffect, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { PageHeader, Shell } from '@/components/Shell';
import { Card, Empty, Loading, Stat } from '@/components/ui';
import { useCaps } from '@/components/fleet/FleetShell';
import { ErrorText, Notice, QueryState, StatusPill, btn, btnPrimary, input, labelCls } from '@/components/fleet/parts';
import { CAP, formatTime } from '@/lib/fleet-core';
import { DATA_SECURITY, INT, dlp, splitList } from '@/lib/perimeter';

const TABS = ['Overview', 'Detectors', 'Test', 'Settings and rollout', 'Events', 'Data assets'] as const;
type Tab = (typeof TABS)[number];

/**
 * Data Protection (decision 15): endpoint DLP on removable media and watched
 * folders, run by the SecurityIQ agent. Counts only, never content.
 */
export default function DataProtectionPage() {
  const { can, loading } = useCaps();
  const [tab, setTab] = useState<Tab>('Overview');
  if (loading) return <Shell><PageHeader title="Data Protection" /><div className="p-8"><Loading /></div></Shell>;
  if (!can(CAP.read)) {
    return <Shell><PageHeader title="Data Protection" /><div className="p-8"><Empty message="Data Protection needs endpoint:read." hint="This is a permission boundary." /></div></Shell>;
  }
  return (
    <Shell>
      <PageHeader title="Data Protection"
        subtitle="Endpoint DLP: files copied to removable media and files in watched folders, inspected on the device. Reports detector counts, never content." />
      <div role="tablist" aria-label="Data Protection" className="px-8 bg-white border-b border-slate-200 flex gap-1 overflow-x-auto">
        {TABS.map((t) => (
          <button key={t} role="tab" aria-selected={tab === t} onClick={() => setTab(t)}
            className={`px-3 py-2.5 text-sm whitespace-nowrap border-b-2 focus:outline-none focus-visible:ring-2 focus-visible:ring-sky-500 ${
              tab === t ? 'border-sky-500 text-slate-900 font-medium' : 'border-transparent text-slate-500 hover:text-slate-900'}`}>
            {t}
          </button>
        ))}
      </div>
      <div className="p-8 space-y-6">
        {tab === 'Overview' && <Overview />}
        {tab === 'Detectors' && <Detectors canWrite={can(CAP.configWrite)} />}
        {tab === 'Test' && <TestTab />}
        {tab === 'Settings and rollout' && <SettingsTab canWrite={can(CAP.configWrite)} canPublish={can(CAP.publishPolicy)} canApprove={can('response:approve')} />}
        {tab === 'Events' && <Events />}
        {tab === 'Data assets' && <Assets />}
      </div>
    </Shell>
  );
}

function Overview() {
  const q = useQuery({ queryKey: ['dlp', 'status'], queryFn: dlp.status, refetchInterval: 30_000 });
  return (
    <>
      <QueryState q={q} route={`GET ${INT}/dlp/status`} capability={CAP.read} />
      {q.data && (
        <>
          <div className="grid grid-cols-5 gap-4">
            <Stat label="Detectors" value={q.data.detectors.enabled} sub={`${q.data.detectors.total} configured`} />
            <Stat label="Matches (24 h)" value={q.data.last_24h.matches} sub={`${q.data.last_24h.removable} removable, ${q.data.last_24h.watched_folders} folders`} />
            <Stat label="Blocked (24 h)" value={q.data.last_24h.blocked} tone={q.data.last_24h.block_failed ? 'warn' : 'default'} sub={`${q.data.last_24h.block_failed} block failed`} />
            <Stat label="Blocking armed" value={q.data.devices_blocking_armed} sub="devices (APPLY_DLP_POLICY)" />
            <Stat label="Mode" value={q.data.settings.enabled ? q.data.settings.removable_action : 'off'} sub="removable media" />
          </div>
          <Card title="Coverage">
            <p className="text-sm"><strong>Covers:</strong> {q.data.covers.join('; ')}.</p>
            <p className="text-sm mt-2"><strong>Not covered:</strong> {q.data.not_covered.join('; ')}.</p>
            <p className="text-sm mt-2 text-slate-600">{q.data.reports} {q.data.blocking}</p>
          </Card>
        </>
      )}
    </>
  );
}

function Detectors({ canWrite }: { canWrite: boolean }) {
  const qc = useQueryClient();
  const q = useQuery({ queryKey: ['dlp', 'detectors'], queryFn: dlp.detectors });
  const [f, setF] = useState({ id: '', kind: 'builtin', builtin: 'card_number', keywords: '', pattern: '', min_matches: '1', severity: 'medium', case_sensitive: false });
  const done = () => qc.invalidateQueries({ queryKey: ['dlp'] });
  const save = useMutation({
    mutationFn: () => dlp.saveDetector({ id: f.id, kind: f.kind, min_matches: Number(f.min_matches), severity: f.severity, case_sensitive: f.case_sensitive,
      ...(f.kind === 'builtin' ? { builtin: f.builtin } : f.kind === 'keywords' ? { keywords: splitList(f.keywords) } : { pattern: f.pattern }) }),
    onSuccess: () => { setF({ ...f, id: '' }); done(); },
  });
  const toggle = useMutation({ mutationFn: (x: { key: string; enabled: boolean }) => dlp.toggleDetector(x.key, x.enabled), onSuccess: done });
  const remove = useMutation({ mutationFn: dlp.deleteDetector, onSuccess: done });
  return (
    <Card title="Detectors">
      {canWrite && (
        <form className="grid grid-cols-6 gap-3 mb-4" onSubmit={(e) => { e.preventDefault(); save.mutate(); }}>
          <div><label htmlFor="d-id" className={labelCls}>Id</label><input id="d-id" className={`${input} mono`} value={f.id} onChange={(e) => setF({ ...f, id: e.target.value })} placeholder="cards" required /></div>
          <div><label htmlFor="d-kind" className={labelCls}>Kind</label><select id="d-kind" className={input} value={f.kind} onChange={(e) => setF({ ...f, kind: e.target.value })}>
            <option value="builtin">built-in classifier</option><option value="keywords">keyword list</option><option value="regex">expression (RE2)</option></select></div>
          <div className="col-span-2">
            {f.kind === 'builtin' && (<><label htmlFor="d-b" className={labelCls}>Classifier</label><select id="d-b" className={input} value={f.builtin} onChange={(e) => setF({ ...f, builtin: e.target.value })}>
              {(q.data?.builtins ?? []).map((b) => <option key={b.builtin} value={b.builtin}>{b.label}</option>)}</select></>)}
            {f.kind === 'keywords' && (<><label htmlFor="d-k" className={labelCls}>Keywords (comma separated)</label>
              <input id="d-k" className={input} value={f.keywords} onChange={(e) => setF({ ...f, keywords: e.target.value })} placeholder="Project Falcon, CONFIDENTIAL" /></>)}
            {f.kind === 'regex' && (<><label htmlFor="d-p" className={labelCls}>Expression (no lookaround or backreferences)</label>
              <input id="d-p" className={`${input} mono`} value={f.pattern} onChange={(e) => setF({ ...f, pattern: e.target.value })} placeholder="EMP-\d{6}" /></>)}
          </div>
          <div><label htmlFor="d-min" className={labelCls}>Min matches</label><input id="d-min" className={`${input} mono`} value={f.min_matches} onChange={(e) => setF({ ...f, min_matches: e.target.value })} /></div>
          <div><label htmlFor="d-sev" className={labelCls}>Severity</label><select id="d-sev" className={input} value={f.severity} onChange={(e) => setF({ ...f, severity: e.target.value })}>
            {['low', 'medium', 'high', 'critical'].map((s) => <option key={s}>{s}</option>)}</select></div>
          <div className="col-span-6"><ErrorText error={save.error} /><button type="submit" className={btnPrimary} disabled={save.isPending}>Save detector</button></div>
        </form>
      )}
      <QueryState q={q} route={`GET ${INT}/dlp/rules`} capability={CAP.read} />
      {q.data && (q.data.items.length === 0 ? <Empty message="No detectors yet." hint="Nothing is detected until a detector is configured and published." /> : (
        <table className="w-full text-sm"><thead><tr className="text-left text-slate-500"><th className="py-1">Id</th><th>Kind</th><th>Definition</th><th>Min</th><th>Severity</th><th>State</th><th /></tr></thead>
          <tbody>{q.data.items.map((d) => (
            <tr key={d.detector_key} className="border-t border-slate-100">
              <td className="py-1.5 mono">{d.detector_key}</td><td>{d.kind}</td>
              <td className="mono text-xs">{d.builtin ?? d.keywords?.join(', ') ?? d.pattern}</td><td>{d.min_matches}</td><td>{d.severity}</td>
              <td><StatusPill status={d.enabled ? 'active' : 'revoked'} /></td>
              <td className="text-right space-x-2">{canWrite && <>
                <button className={btn} onClick={() => toggle.mutate({ key: d.detector_key, enabled: !d.enabled })}>{d.enabled ? 'Disable' : 'Enable'}</button>
                <button className={btn} onClick={() => remove.mutate(d.detector_key)}>Delete</button></>}</td>
            </tr>))}</tbody></table>
      ))}
    </Card>
  );
}

function TestTab() {
  const [text, setText] = useState('');
  const t = useMutation({ mutationFn: () => dlp.test(text) });
  return (
    <Card title="Test the enabled detectors on sample text">
      <label htmlFor="t-text" className={labelCls}>Sample (at most 64 KiB; not stored)</label>
      <textarea id="t-text" className={`${input} mono h-40`} value={text} onChange={(e) => setText(e.target.value)} />
      <div className="mt-2"><button className={btnPrimary} onClick={() => t.mutate()} disabled={t.isPending || !text}>Test</button></div>
      <ErrorText error={t.error} />
      {t.data && (
        <div className="mt-3">
          <Notice tone={t.data.would_report ? 'warn' : 'good'} title={t.data.would_report ? 'The agent would report this.' : 'Nothing to report.'}>
            {t.data.total_matches} match(es){t.data.severity ? `, severity ${t.data.severity}` : ''}. {t.data.note}
          </Notice>
          <table className="w-full text-sm mt-2"><tbody>{t.data.results.map((r: any) => (
            <tr key={r.id} className="border-t border-slate-100"><td className="py-1.5 mono">{r.id}</td><td>{r.matches} match(es)</td>
              <td>{r.reported ? 'reported' : `below ${r.min_matches}`}</td></tr>))}</tbody></table>
        </div>
      )}
    </Card>
  );
}

function SettingsTab({ canWrite, canPublish, canApprove }: { canWrite: boolean; canPublish: boolean; canApprove: boolean }) {
  const qc = useQueryClient();
  const s = useQuery({ queryKey: ['dlp', 'settings'], queryFn: dlp.settings });
  const rollouts = useQuery({ queryKey: ['dlp', 'rollouts'], queryFn: dlp.rollouts });
  const [f, setF] = useState({ enabled: false, watched_folders: '', removable_enabled: true, removable_action: 'audit' });
  useEffect(() => {
    if (s.data) setF({ enabled: s.data.enabled, watched_folders: s.data.watched_folders.join('\n'), removable_enabled: s.data.removable_enabled, removable_action: s.data.removable_action });
  }, [s.data]);
  const [group, setGroup] = useState('');
  const save = useMutation({ mutationFn: () => dlp.saveSettings({ enabled: f.enabled, watched_folders: splitList(f.watched_folders),
    removable_media: { enabled: f.removable_enabled, action: f.removable_action } }), onSuccess: () => qc.invalidateQueries({ queryKey: ['dlp'] }) });
  const pub = useMutation({ mutationFn: () => dlp.publish(group) });
  const roll = useMutation({ mutationFn: (action: string) => dlp.requestRollout({ action, device_group: group || null }), onSuccess: () => qc.invalidateQueries({ queryKey: ['dlp', 'rollouts'] }) });
  const approve = useMutation({ mutationFn: dlp.approve, onSuccess: () => qc.invalidateQueries({ queryKey: ['dlp', 'rollouts'] }) });
  return (
    <>
      <Card title="Settings">
        <QueryState q={s} route={`GET ${INT}/dlp/settings`} capability={CAP.read} />
        <form className="grid grid-cols-3 gap-3" onSubmit={(e) => { e.preventDefault(); save.mutate(); }}>
          <label className="text-sm flex items-center gap-2"><input type="checkbox" checked={f.enabled} onChange={(e) => setF({ ...f, enabled: e.target.checked })} disabled={!canWrite} /> DLP on</label>
          <label className="text-sm flex items-center gap-2"><input type="checkbox" checked={f.removable_enabled} onChange={(e) => setF({ ...f, removable_enabled: e.target.checked })} disabled={!canWrite} /> Inspect removable media</label>
          <div><label htmlFor="s-act" className={labelCls}>Removable media action</label>
            <select id="s-act" className={input} value={f.removable_action} onChange={(e) => setF({ ...f, removable_action: e.target.value })} disabled={!canWrite}>
              <option value="audit">audit (report only)</option><option value="block">block (needs an approved rollout)</option></select></div>
          <div className="col-span-3"><label htmlFor="s-wf" className={labelCls}>Watched folders (one absolute local path per line)</label>
            <textarea id="s-wf" className={`${input} mono h-24`} value={f.watched_folders} onChange={(e) => setF({ ...f, watched_folders: e.target.value })} disabled={!canWrite}
              placeholder={'C:\\Users\\Public\\Finance\n/srv/exports'} /></div>
          {canWrite && <div className="col-span-3"><ErrorText error={save.error} /><button type="submit" className={btnPrimary} disabled={save.isPending}>Save settings</button></div>}
        </form>
      </Card>
      <Card title="Publish and enforce">
        <p className="text-sm text-slate-600 mb-3">Publishing sends the detectors and settings to the group; the agents audit. Blocking on removable media starts only when an
          enforcement rollout names that exact section; more than one device needs a second person. A block moves the copy into the agent quarantine after the copy (user mode).</p>
        <div className="grid grid-cols-4 gap-3">
          <div><label htmlFor="r-group" className={labelCls}>Device group</label><input id="r-group" className={`${input} mono`} value={group} onChange={(e) => setGroup(e.target.value)} placeholder="default" /></div>
          <div className="pt-5 col-span-3 space-x-2">
            {canPublish && <button className={btn} onClick={() => pub.mutate()} disabled={pub.isPending}>Publish</button>}
            {canWrite && <button className={btnPrimary} onClick={() => roll.mutate('apply')} disabled={roll.isPending}>Request enforcement</button>}
            {canWrite && <button className={btn} onClick={() => roll.mutate('remove')} disabled={roll.isPending}>Disarm blocking</button>}
          </div>
        </div>
        <ErrorText error={pub.error ?? roll.error ?? approve.error} />
        {pub.data && <Notice tone="good" title="Published.">Version {pub.data.version}, section {pub.data.sha256.slice(0, 12)}.</Notice>}
        <QueryState q={rollouts} route={`GET ${INT}/dlp/enforcement`} capability={CAP.read} />
        {rollouts.data && rollouts.data.length > 0 && (
          <table className="w-full text-sm mt-3"><thead><tr className="text-left text-slate-500"><th className="py-1">Requested</th><th>Action</th><th>Group</th><th>Devices</th><th>Status</th><th /></tr></thead>
            <tbody>{rollouts.data.map((r) => (
              <tr key={r.id} className="border-t border-slate-100"><td className="py-1.5">{formatTime(r.requested_at)} · {r.requested_by}</td><td>{r.action}</td>
                <td className="mono">{r.device_group ?? 'default'}</td><td>{r.target_devices}</td><td><StatusPill status={r.status} /></td>
                <td>{canApprove && r.status === 'pending_approval' && <button className={btn} onClick={() => approve.mutate(r.id)}>Approve</button>}</td></tr>))}</tbody></table>
        )}
      </Card>
    </>
  );
}

function Events() {
  const q = useQuery({ queryKey: ['dlp', 'events'], queryFn: dlp.events, refetchInterval: 30_000 });
  return (
    <Card title="Recent DLP matches">
      <QueryState q={q} route={`GET ${INT}/dlp/events`} capability={CAP.read} />
      {q.data && (q.data.length === 0 ? <Empty message="No matches reported." hint="Matches appear when a device with an enabled dlp policy finds sensitive data." /> : (
        <table className="w-full text-sm"><thead><tr className="text-left text-slate-500"><th className="py-1">When</th><th>Device</th><th>File</th><th>Channel</th><th>Detectors (counts)</th><th>Action</th></tr></thead>
          <tbody>{q.data.map((e) => (
            <tr key={e.event_key} className="border-t border-slate-100">
              <td className="py-1.5 whitespace-nowrap">{formatTime(e.occurred_at)}</td><td className="mono">{e.hostname ?? e.device_id}</td>
              <td className="mono text-xs">{e.file_path}</td><td>{e.raw_event?.channel}</td>
              <td className="mono text-xs">{Object.entries(e.raw_event?.detectors ?? {}).map(([k, v]) => `${k}: ${v}`).join(', ')}</td>
              <td><StatusPill status={e.raw_event?.action ?? 'audit'} /></td>
            </tr>))}</tbody></table>
      ))}
    </Card>
  );
}

function Assets() {
  const assets = useQuery({ queryKey: ['dlp', 'assets'], queryFn: dlp.assets });
  const movement = useQuery({ queryKey: ['dlp', 'movement'], queryFn: dlp.movement });
  return (
    <>
      <Card title="Where sensitive data was found">
        <QueryState q={assets} route={`GET ${DATA_SECURITY}/assets`} capability="endpoint:read" />
        {assets.data && (assets.data.discovered.length === 0 ? <Empty message={assets.data.note ?? 'Nothing found yet.'} /> : (
          <table className="w-full text-sm"><thead><tr className="text-left text-slate-500"><th className="py-1">Device</th><th>Location</th><th>Channel</th><th>Files</th><th>Detectors</th><th>Last seen</th></tr></thead>
            <tbody>{assets.data.discovered.map((a: any) => (
              <tr key={`${a.deviceId}|${a.location}`} className="border-t border-slate-100"><td className="py-1.5 mono">{a.hostname ?? a.deviceId}</td>
                <td className="mono text-xs">{a.location}</td><td>{a.channel}</td><td>{a.files}</td><td className="mono text-xs">{(a.detectors ?? []).join(', ')}</td>
                <td>{formatTime(a.lastSeenAt)}</td></tr>))}</tbody></table>
        ))}
      </Card>
      <Card title="Data movement by destination">
        <QueryState q={movement} route={`GET ${DATA_SECURITY}/movement`} capability="comms:read" />
        {movement.data && (movement.data.length === 0 ? <Empty message="No movement observed yet." /> : (
          <table className="w-full text-sm"><thead><tr className="text-left text-slate-500"><th className="py-1">Destination</th><th>Trust</th><th>Outcome</th><th>Count</th><th>Devices</th></tr></thead>
            <tbody>{movement.data.map((m: any, i: number) => (
              <tr key={`${m.destination}|${i}`} className="border-t border-slate-100"><td className="py-1.5 mono">{m.destination}</td><td>{m.trust_state}</td>
                <td>{m.outcome}</td><td>{m.connections}</td><td>{m.devices}</td></tr>))}</tbody></table>
        ))}
      </Card>
    </>
  );
}

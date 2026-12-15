'use client';

import { useEffect, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { PageHeader, Shell } from '@/components/Shell';
import { Card, Empty, Loading } from '@/components/ui';
import { useCaps } from '@/components/fleet/FleetShell';
import { ErrorText, Notice, QueryState, StatusPill, btn, btnDanger, btnPrimary, input, labelCls } from '@/components/fleet/parts';
import { CAP, formatTime } from '@/lib/fleet-core';
import {
  DC, DC_ACTIONS, DC_CLASSES, type DcAction, type DcPolicy, USB_DEVICE_RE, deviceControl, idLines, parseIdLines,
} from '@/lib/device-control';

const TABS = ['Devices', 'Blocks', 'Policy', 'Exceptions'] as const;
type Tab = (typeof TABS)[number];

/**
 * Device Control: USB and removable media (decision 14 F1, replacing Falcon
 * Device Control and Device Control Plus). docs/agent/DEVICE-CONTROL.md.
 */
export default function DeviceControlPage() {
  const { can, loading } = useCaps();
  const [tab, setTab] = useState<Tab>('Devices');
  if (loading) return <Shell><PageHeader title="Device Control" /><div className="p-8"><Loading /></div></Shell>;
  if (!can(CAP.read)) {
    return (
      <Shell>
        <PageHeader title="Device Control" />
        <div className="p-8"><Empty message="Device Control needs endpoint:read." hint="This is a permission boundary." /></div>
      </Shell>
    );
  }
  return (
    <Shell>
      <PageHeader title="Device Control"
        subtitle="USB and removable media on managed devices: what was connected, what was blocked, the policy and temporary exceptions." />
      <div role="tablist" aria-label="Device Control" className="px-8 bg-white border-b border-slate-200 flex gap-1 overflow-x-auto">
        {TABS.map((t) => (
          <button key={t} role="tab" aria-selected={tab === t} onClick={() => setTab(t)}
            className={`px-3 py-2.5 text-sm whitespace-nowrap border-b-2 focus:outline-none focus-visible:ring-2 focus-visible:ring-sky-500 ${
              tab === t ? 'border-sky-500 text-slate-900 font-medium' : 'border-transparent text-slate-500 hover:text-slate-900'}`}>
            {t}
          </button>
        ))}
      </div>
      <div className="p-8 space-y-6">
        <Notice tone="warn" title="What this does not do.">
          Windows and Linux are enforced in user mode. On macOS a blocked USB disk is ejected only after it has mounted (there is
          no pre-mount block without an Endpoint Security system extension), and other classes cannot be blocked there. No file
          content inspection. Not yet run on real machines.
        </Notice>
        {tab === 'Devices' && <DevicesTab canWrite={can(CAP.configWrite)} />}
        {tab === 'Blocks' && <BlocksTab />}
        {tab === 'Policy' && <PolicyTab canWrite={can(CAP.configWrite)} />}
        {tab === 'Exceptions' && <ExceptionsTab canRequest={can(CAP.respond)} canWrite={can(CAP.configWrite)} />}
      </div>
    </Shell>
  );
}

function DevicesTab({ canWrite }: { canWrite: boolean }) {
  const devs = useQuery({ queryKey: ['dc', 'devices'], queryFn: () => deviceControl.devices(), retry: false, refetchInterval: 15_000 });
  return (
    <>
      <Card title="Devices seen (last 30 days)">
        <QueryState q={devs} route={`GET ${DC}/devices`} capability={CAP.read} />
        {devs.data && (devs.data.length === 0 ? <Empty message="No USB or removable device reported yet." /> : (
          <table className="w-full text-sm"><thead><tr className="text-left text-slate-500">
            <th className="py-1">Endpoint</th><th>Device</th><th>Id</th><th>Class</th><th>User</th><th>Last seen</th><th>Blocks</th><th>Now</th></tr></thead>
          <tbody>{devs.data.map((d) => (
            <tr key={`${d.device_id}|${d.vendor_id}|${d.product_id}|${d.serial}`} className="border-t border-slate-100">
              <td className="py-1.5">{d.hostname ?? d.device_id}<div className="text-xs text-slate-400 mono">{d.device_id}</div></td>
              <td>{d.name || '—'}</td><td className="mono">{d.id ?? '—'}</td><td>{d.device_class}</td><td>{d.last_user ?? '—'}</td>
              <td>{formatTime(d.last_seen)}</td><td>{d.blocks}</td>
              <td><StatusPill status={d.last_event === 'device_disconnect' ? 'disconnected' : (d.last_status ?? 'seen')} /></td>
            </tr>))}</tbody></table>
        ))}
      </Card>
      {canWrite && <BreakGlass />}
    </>
  );
}

function BreakGlass() {
  const [dev, setDev] = useState('');
  const [reason, setReason] = useState('');
  const qc = useQueryClient();
  const go = useMutation({ mutationFn: () => deviceControl.breakGlass(dev.trim(), reason), onSuccess: () => qc.invalidateQueries({ queryKey: ['dc'] }) });
  const re = useMutation({ mutationFn: () => deviceControl.reapply(dev.trim()), onSuccess: () => qc.invalidateQueries({ queryKey: ['dc'] }) });
  return (
    <Card title="Break glass on one endpoint">
      <p className="text-sm text-slate-600 mb-3">Removes all device control enforcement from the endpoint at once (no approval: it only removes
        restrictions). It stays removed until a new policy is published or you re-apply. Audited with your reason.</p>
      <form className="grid grid-cols-6 gap-3" onSubmit={(e) => { e.preventDefault(); go.mutate(); }}>
        <div className="col-span-2"><label htmlFor="bg-dev" className={labelCls}>Endpoint device id</label>
          <input id="bg-dev" className={`${input} mono`} value={dev} onChange={(e) => setDev(e.target.value)} required /></div>
        <div className="col-span-3"><label htmlFor="bg-reason" className={labelCls}>Reason</label>
          <input id="bg-reason" className={input} value={reason} onChange={(e) => setReason(e.target.value)} required
            placeholder="Engineer locked out of a required device during an outage" /></div>
        <div className="col-span-6 flex gap-2">
          <button type="submit" className={btnDanger} disabled={go.isPending || !dev.trim() || !reason.trim()}>Break glass</button>
          <button type="button" className={btn} disabled={re.isPending || !dev.trim()} onClick={() => re.mutate()}>Re-apply policy</button>
        </div>
        <div className="col-span-6"><ErrorText error={go.error ?? re.error} />
          {go.isSuccess && <Notice tone="good">REMOVE_DEVICE_CONTROL queued for {dev}.</Notice>}
          {re.isSuccess && <Notice tone="good">Re-apply checked for {dev}.</Notice>}</div>
      </form>
    </Card>
  );
}

function BlocksTab() {
  const blocks = useQuery({ queryKey: ['dc', 'blocks'], queryFn: () => deviceControl.blocks(), retry: false, refetchInterval: 15_000 });
  return (
    <Card title="Recent blocks">
      <QueryState q={blocks} route={`GET ${DC}/blocks`} capability={CAP.read} />
      {blocks.data && (blocks.data.length === 0 ? <Empty message="Nothing blocked yet." /> : (
        <table className="w-full text-sm"><thead><tr className="text-left text-slate-500">
          <th className="py-1">When</th><th>Endpoint</th><th>Device</th><th>Class</th><th>User</th><th>Action</th><th>Outcome</th><th>Why</th></tr></thead>
        <tbody>{blocks.data.map((b) => (
          <tr key={b.event_key} className="border-t border-slate-100">
            <td className="py-1.5">{formatTime(b.occurred_at)}</td><td>{b.hostname ?? b.device_id}</td>
            <td className="mono">{b.device ? `${b.device.vendor_id ?? '?'}:${b.device.product_id ?? '?'}${b.device.serial ? `:${b.device.serial}` : ''}` : '—'}
              <div className="text-xs text-slate-400">{b.device?.name ?? ''}</div></td>
            <td>{b.device?.device_class ?? '—'}</td><td>{b.user_name ?? '—'}</td>
            <td>{String(b.raw_event?.action ?? '')}</td><td><StatusPill status={b.response_status} /></td>
            <td className="text-xs">{String(b.raw_event?.reason ?? '')}{b.raw_event?.mechanism ? ` · ${b.raw_event.mechanism}` : ''}
              {b.raw_event?.error ? <div className="text-red-700">{String(b.raw_event.error)}</div> : null}</td>
          </tr>))}</tbody></table>
      ))}
    </Card>
  );
}

interface Form {
  mode: 'enforce' | 'audit'; default_action: 'allow' | 'audit' | 'block'; classes: Record<string, DcAction | ''>;
  allow: string; encrypted: string; notify: string; maxHours: string; strict: boolean;
}

function toForm(p: DcPolicy | null | undefined): Form {
  const classes: Record<string, DcAction | ''> = {};
  for (const c of DC_CLASSES) classes[c.id] = p?.classes?.[c.id] ?? '';
  return {
    mode: p?.mode ?? 'enforce', default_action: p?.default_action ?? 'allow', classes,
    allow: idLines(p?.allow_list), encrypted: idLines(p?.encrypted_models), notify: p?.notify_text ?? '',
    maxHours: p?.max_exception_hours ? String(p.max_exception_hours) : '', strict: !!p?.linux_strict,
  };
}

function fromForm(f: Form, isOverride: boolean): DcPolicy {
  const p: DcPolicy = {};
  if (!isOverride || f.mode !== 'enforce') p.mode = f.mode;
  if (!isOverride || f.default_action !== 'allow') p.default_action = f.default_action;
  const classes: Record<string, DcAction> = {};
  for (const [k, v] of Object.entries(f.classes)) if (v) classes[k] = v;
  if (Object.keys(classes).length) p.classes = classes;
  const allow = parseIdLines(f.allow, 'note');
  if (allow.length) p.allow_list = allow as DcPolicy['allow_list'];
  const enc = parseIdLines(f.encrypted, 'name');
  if (enc.length) p.encrypted_models = enc as DcPolicy['encrypted_models'];
  if (f.notify.trim()) p.notify_text = f.notify.trim();
  if (f.maxHours.trim()) p.max_exception_hours = Number(f.maxHours);
  if (f.strict) p.linux_strict = true;
  return p;
}

function PolicyTab({ canWrite }: { canWrite: boolean }) {
  const qc = useQueryClient();
  const pol = useQuery({ queryKey: ['dc', 'policy'], queryFn: deviceControl.policy, retry: false });
  const [group, setGroup] = useState('');
  const current = group ? pol.data?.overrides.find((o) => o.device_group === group)?.policy : pol.data?.base;
  const [f, setF] = useState<Form>(toForm(null));
  useEffect(() => { setF(toForm(current)); }, [pol.data, group]); // eslint-disable-line react-hooks/exhaustive-deps
  const save = useMutation({ mutationFn: () => deviceControl.savePolicy(group, fromForm(f, !!group)), onSuccess: () => qc.invalidateQueries({ queryKey: ['dc'] }) });
  const pub = useMutation({ mutationFn: (all: boolean) => deviceControl.publish(group || null, all), onSuccess: () => qc.invalidateQueries({ queryKey: ['dc'] }) });
  const del = useMutation({ mutationFn: () => deviceControl.deleteOverride(group), onSuccess: () => { setGroup(''); qc.invalidateQueries({ queryKey: ['dc'] }); } });
  const groups = (pol.data?.overrides ?? []).map((o) => o.device_group);
  return (
    <>
      <QueryState q={pol} route={`GET ${DC}/policy`} capability={CAP.read} />
      <Card title={group ? `Override for device group ${group}` : 'Base policy (every device)'}>
        <div className="grid grid-cols-6 gap-3 mb-4">
          <div className="col-span-2"><label htmlFor="dc-group" className={labelCls}>Edit</label>
            <input id="dc-group" list="dc-groups" className={`${input} mono`} value={group} onChange={(e) => setGroup(e.target.value.trim())}
              placeholder="(blank: base policy) or a device group" />
            <datalist id="dc-groups">{groups.map((g) => <option key={g} value={g} />)}</datalist></div>
          <div><label htmlFor="dc-mode" className={labelCls}>Mode</label>
            <select id="dc-mode" className={input} value={f.mode} disabled={!canWrite} onChange={(e) => setF({ ...f, mode: e.target.value as Form['mode'] })}>
              <option value="enforce">enforce</option><option value="audit">audit (report only)</option></select></div>
          <div><label htmlFor="dc-def" className={labelCls}>Default for removable classes</label>
            <select id="dc-def" className={input} value={f.default_action} disabled={!canWrite} onChange={(e) => setF({ ...f, default_action: e.target.value as Form['default_action'] })}>
              <option value="allow">allow</option><option value="audit">audit</option><option value="block">block</option></select></div>
          <div><label htmlFor="dc-max" className={labelCls}>Max exception (hours)</label>
            <input id="dc-max" className={input} value={f.maxHours} disabled={!canWrite} onChange={(e) => setF({ ...f, maxHours: e.target.value })} placeholder="24" /></div>
          <div className="flex items-end"><label className="text-sm flex items-center gap-2">
            <input type="checkbox" checked={f.strict} disabled={!canWrite} onChange={(e) => setF({ ...f, strict: e.target.checked })} /> Linux strict mode</label></div>
        </div>
        <table className="w-full text-sm mb-4"><thead><tr className="text-left text-slate-500"><th className="py-1">Class</th><th>Action</th><th /></tr></thead>
          <tbody>{DC_CLASSES.map((c) => (
            <tr key={c.id} className="border-t border-slate-100">
              <td className="py-1.5"><label htmlFor={`dc-c-${c.id}`}>{c.label}</label> <span className="text-xs text-slate-400 mono">{c.id}</span></td>
              <td><select id={`dc-c-${c.id}`} className={input} value={f.classes[c.id]} disabled={!canWrite}
                onChange={(e) => setF({ ...f, classes: { ...f.classes, [c.id]: e.target.value as DcAction | '' } })}>
                <option value="">{group ? '(as base)' : c.followsDefault ? '(default)' : '(allow)'}</option>
                {DC_ACTIONS.filter((a) => a !== 'read_only' || c.readOnly).map((a) => <option key={a} value={a}>{a}</option>)}
              </select></td>
              <td className="text-xs text-slate-500">{c.followsDefault ? '' : 'never affected by the default'}</td>
            </tr>))}
            <tr className="border-t border-slate-100"><td className="py-1.5">Keyboards, mice, hubs</td><td colSpan={2} className="text-slate-500">always allowed</td></tr>
          </tbody></table>
        <div className="grid grid-cols-2 gap-3">
          <div><label htmlFor="dc-allow" className={labelCls}>Allow list (one per line: vvvv:pppp[:serial] note)</label>
            <textarea id="dc-allow" className={`${input} mono h-28`} value={f.allow} disabled={!canWrite} onChange={(e) => setF({ ...f, allow: e.target.value })}
              placeholder="0951:1666:AA11 backup disk of the finance team" /></div>
          <div><label htmlFor="dc-enc" className={labelCls}>Approved encrypted models (vvvv:pppp name)</label>
            <textarea id="dc-enc" className={`${input} mono h-28`} value={f.encrypted} disabled={!canWrite} onChange={(e) => setF({ ...f, encrypted: e.target.value })}
              placeholder="0951:1666 Kingston IronKey" /></div>
          <div className="col-span-2"><label htmlFor="dc-notify" className={labelCls}>User notification (Windows shows it; at most 500 characters)</label>
            <input id="dc-notify" className={input} value={f.notify} disabled={!canWrite} maxLength={500} onChange={(e) => setF({ ...f, notify: e.target.value })}
              placeholder="USB storage is blocked by Quest Global policy. Ask the service desk for an exception." /></div>
        </div>
        {canWrite && (
          <div className="mt-4 flex gap-2 flex-wrap">
            <button className={btnPrimary} disabled={save.isPending} onClick={() => save.mutate()}>Save</button>
            <button className={btn} disabled={pub.isPending} onClick={() => pub.mutate(false)}>Publish {group ? `to ${group}` : 'default'}</button>
            <button className={btn} disabled={pub.isPending} onClick={() => pub.mutate(true)}>Publish everywhere</button>
            {group && <button className={btn} disabled={del.isPending} onClick={() => del.mutate()}>Delete override</button>}
          </div>
        )}
        <ErrorText error={save.error ?? pub.error ?? del.error} />
        {pub.data && (
          <Notice tone="good" title="Published.">
            {pub.data.published.map((p) => `${p.device_group ?? 'default'} v${p.version} (${p.sha256.slice(0, 12)})`).join(', ')};
            {' '}{pub.data.commands.filter((c) => c.command_id).length} APPLY/REMOVE command(s) queued
            {pub.data.commands.some((c) => c.refused) ? `, ${pub.data.commands.filter((c) => c.refused).length} refused` : ''}.
          </Notice>
        )}
      </Card>
      <Card title="What devices receive">
        {(pol.data?.effective ?? []).length === 0 ? <Empty message="No device control policy saved yet: devices only report." /> : (
          <table className="w-full text-sm"><thead><tr className="text-left text-slate-500"><th className="py-1">Group</th><th>Section SHA-256</th><th>Section</th></tr></thead>
            <tbody>{pol.data!.effective.map((e) => (
              <tr key={e.device_group ?? ''} className="border-t border-slate-100 align-top">
                <td className="py-1.5">{e.device_group ?? 'default'}</td><td className="mono text-xs">{e.sha256.slice(0, 16)}…</td>
                <td><pre className="text-xs mono whitespace-pre-wrap">{JSON.stringify(e.section, null, 1)}</pre></td>
              </tr>))}</tbody></table>
        )}
        <p className="text-xs text-slate-500 mt-2">Publishing alone changes nothing on a device: each device enforces a section only when it receives a signed
          APPLY_DEVICE_CONTROL naming that section&apos;s SHA-256, which publishing sends.</p>
      </Card>
    </>
  );
}

function ExceptionsTab({ canRequest, canWrite }: { canRequest: boolean; canWrite: boolean }) {
  const qc = useQueryClient();
  const ex = useQuery({ queryKey: ['dc', 'exceptions'], queryFn: deviceControl.exceptions, retry: false, refetchInterval: 15_000 });
  const [f, setF] = useState({ endpoint: '', device: '', hours: '4' });
  const req = useMutation({ mutationFn: () => deviceControl.requestException(f.endpoint.trim(), f.device.trim(), Number(f.hours)),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['dc'] }) });
  const approve = useMutation({ mutationFn: deviceControl.approve, onSuccess: () => qc.invalidateQueries({ queryKey: ['dc'] }) });
  const exec = useMutation({ mutationFn: deviceControl.execute, onSuccess: () => qc.invalidateQueries({ queryKey: ['dc'] }) });
  const revoke = useMutation({ mutationFn: (x: { endpoint: string; device: string }) => deviceControl.revoke(x.endpoint, x.device, 'ended early from the console'),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['dc'] }) });
  const validDevice = USB_DEVICE_RE.test(f.device.trim());
  return (
    <>
      {canRequest && (
        <Card title="Request a temporary exception">
          <p className="text-sm text-slate-600 mb-3">One person requests, a different person approves; the approval is for exactly this device on
            this endpoint and is used once. The endpoint removes the exception at the expiry by itself, even offline.</p>
          <form className="grid grid-cols-6 gap-3" onSubmit={(e) => { e.preventDefault(); req.mutate(); }}>
            <div className="col-span-2"><label htmlFor="ex-ep" className={labelCls}>Endpoint device id</label>
              <input id="ex-ep" className={`${input} mono`} value={f.endpoint} onChange={(e) => setF({ ...f, endpoint: e.target.value })} required /></div>
            <div className="col-span-2"><label htmlFor="ex-dev" className={labelCls}>USB device (vvvv:pppp[:serial])</label>
              <input id="ex-dev" className={`${input} mono`} value={f.device} onChange={(e) => setF({ ...f, device: e.target.value })} required
                aria-invalid={!!f.device && !validDevice} placeholder="0781:5581:4C530001" /></div>
            <div><label htmlFor="ex-h" className={labelCls}>Hours</label>
              <input id="ex-h" type="number" min={1} max={168} className={input} value={f.hours} onChange={(e) => setF({ ...f, hours: e.target.value })} /></div>
            <div className="flex items-end"><button type="submit" className={btnPrimary} disabled={req.isPending || !validDevice}>Request</button></div>
            <div className="col-span-6"><ErrorText error={req.error} />
              {req.data && <Notice tone="good">Requested as response action {req.data.actionKey}; another person must approve it.</Notice>}</div>
          </form>
        </Card>
      )}
      <Card title="Exceptions">
        <QueryState q={ex} route={`GET ${DC}/exceptions`} capability={CAP.read} />
        <ErrorText error={approve.error ?? exec.error ?? revoke.error} />
        {exec.data?.dispatch && !exec.data.dispatch.dispatched && <Notice tone="bad">{exec.data.dispatch.detail}</Notice>}
        {ex.data && (ex.data.length === 0 ? <Empty message="No exceptions requested." /> : (
          <table className="w-full text-sm"><thead><tr className="text-left text-slate-500">
            <th className="py-1">Action</th><th>Endpoint</th><th>Device</th><th>Until</th><th>Requested by</th><th>Approved by</th><th>State</th><th /></tr></thead>
          <tbody>{ex.data.map((x) => (
            <tr key={x.action_key} className="border-t border-slate-100">
              <td className="py-1.5 mono">{x.action_key}</td><td className="mono">{x.device_id}</td><td className="mono">{x.device}</td>
              <td>{formatTime(x.expires_at)}</td><td>{x.requested_by}</td><td>{x.approved_by.join(', ') || '—'}</td>
              <td><StatusPill status={x.state} /></td>
              <td className="flex gap-1 py-1">
                {canRequest && x.state === 'awaiting_approval' && <button className={btn} onClick={() => approve.mutate(x.action_key)}>Approve</button>}
                {canRequest && x.state === 'approved_not_executed' && <button className={btn} onClick={() => exec.mutate(x.action_key)}>Send to endpoint</button>}
                {canWrite && x.state === 'active' && x.device && (
                  <button className={btn} onClick={() => revoke.mutate({ endpoint: x.device_id, device: x.device! })}>End now</button>)}
              </td>
            </tr>))}</tbody></table>
        ))}
      </Card>
    </>
  );
}

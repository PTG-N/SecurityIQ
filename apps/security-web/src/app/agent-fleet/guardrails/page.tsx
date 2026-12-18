'use client';

import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Card, Empty, Loading } from '@/components/ui';
import { FleetShell, useCaps } from '@/components/fleet/FleetShell';
import { ErrorText, Notice, QueryState, SecretOnce, StatusPill, btn, btnDanger, btnPrimary, input, labelCls } from '@/components/fleet/parts';
import { CAP, formatTime } from '@/lib/fleet-core';
import { FEATURES, FEATURE_LABELS, GUARD, REQUEST_KIND_LABELS, guard } from '@/lib/agent-guard';

const APPROVE = 'response:approve';

/**
 * Lane agentctl: the Guardrails page. Every guardrail decision, the settings
 * and their hard limits, kill switches, protected assets, two-person
 * requests, circuit breakers and tamper events.
 */
export default function GuardrailsPage() {
  const { can, loading } = useCaps();
  const canManage = can(CAP.manage);
  const canApprove = can(APPROVE);
  const qc = useQueryClient();
  const refresh = () => qc.invalidateQueries({ queryKey: ['guard'] });

  const settings = useQuery({ queryKey: ['guard', 'settings'], queryFn: guard.settings, retry: false });
  const kills = useQuery({ queryKey: ['guard', 'kills'], queryFn: guard.killSwitches, retry: false });
  const prot = useQuery({ queryKey: ['guard', 'protected'], queryFn: guard.protectedAssets, retry: false });
  const reqs = useQuery({ queryKey: ['guard', 'requests'], queryFn: () => guard.requests(), retry: false });
  const breakers = useQuery({ queryKey: ['guard', 'breakers'], queryFn: guard.breakers, retry: false });
  const decisions = useQuery({ queryKey: ['guard', 'decisions'], queryFn: () => guard.decisions({ limit: 100 }), retry: false });
  const tamper = useQuery({ queryKey: ['guard', 'tamper'], queryFn: () => guard.tamper(7), retry: false });

  const [settingsText, setSettingsText] = useState('');
  const [asset, setAsset] = useState({ kind: 'device', value: '', reason: '' });
  const [reqForm, setReqForm] = useState<Record<string, string>>({ kind: 'blast_radius', reason: '' });
  const [secret, setSecret] = useState<{ id: string; label: string; value: string } | null>(null);

  const save = useMutation({ mutationFn: () => guard.saveSettings(JSON.parse(settingsText || '{}')), onSuccess: () => { setSettingsText(''); refresh(); } });
  const addAsset = useMutation({ mutationFn: () => guard.addProtected(asset), onSuccess: () => { setAsset({ ...asset, value: '', reason: '' }); refresh(); } });
  const request = useMutation({ mutationFn: (b: Record<string, unknown>) => guard.createRequest(b), onSuccess: refresh });
  const approve = useMutation({
    mutationFn: (id: string) => guard.approve(id),
    onSuccess: (r: any) => {
      if (r?.result?.token) setSecret({ id: r.id, label: `Uninstall token for ${r.result.device_id} (until ${r.result.not_after})`, value: r.result.token });
      if (r?.result?.code) setSecret({ id: r.id, label: `Offline code ${r.result.generation} for ${r.result.device_id}`, value: r.result.code });
      refresh();
    },
  });
  const reject = useMutation({ mutationFn: (id: string) => guard.reject(id), onSuccess: refresh });
  const reveal = useMutation({
    mutationFn: (id: string) => guard.secret(id),
    onSuccess: (r: any) => setSecret({ id: r.id, label: r.kind === 'offline_code' ? `Offline code for ${r.device_id}` : `Uninstall token for ${r.device_id}`, value: r.token ?? r.code }),
  });
  const reset = useMutation({ mutationFn: (b: { device_id: string; module: string }) => guard.resetBreaker(b.device_id, b.module), onSuccess: refresh });

  if (loading) return <FleetShell title="Agent Fleet · Guardrails"><Loading /></FleetShell>;

  const engaged = (kills.data?.items ?? []).filter((k: any) => k.engaged);
  const pending = (reqs.data?.items ?? []).filter((r: any) => r.state === 'pending');

  return (
    <FleetShell title="Agent Fleet · Guardrails"
      subtitle="Safety guardrails enforced by the server and by every agent: kill switches, protected assets, blast radius, rate limits, circuit breakers. Changes that reduce protection need two people.">
      {engaged.length > 0 && (
        <Notice tone="warn" title={`${engaged.length} kill switch(es) engaged`}>
          {engaged.map((k: any) => FEATURE_LABELS[k.feature] ?? k.feature).join(', ')} — off on every device at its next check-in.
        </Notice>
      )}
      <Notice tone="info" title="What user-mode self-protection can and cannot do">
        A local administrator can still stop the agent. SecurityIQ makes it slow and noisy: the watchdog restarts it, every stop without
        an uninstall token is an alert, and an agent that goes silent without a planned stop raises an alert.
      </Notice>

      <Card title={`Two-person requests (${pending.length} pending)`}>
        <QueryState q={reqs} route={`GET ${GUARD}/requests`} capability={CAP.read} />
        {secret && <div className="mb-4"><SecretOnce label={secret.label} value={secret.value} /></div>}
        <table className="w-full text-sm">
          <thead><tr className="text-left text-slate-500"><th>Kind</th><th>Parameters</th><th>Reason</th><th>Requested</th><th>State</th><th /></tr></thead>
          <tbody>
            {(reqs.data?.items ?? []).map((r: any) => (
              <tr key={r.id} className="border-t border-slate-100 align-top">
                <td className="py-1.5">{REQUEST_KIND_LABELS[r.kind] ?? r.kind}</td>
                <td className="mono text-xs">{JSON.stringify(r.params)}</td>
                <td>{r.reason}</td>
                <td className="text-xs">{r.requested_by}<br />{formatTime(r.requested_at)}</td>
                <td><StatusPill status={r.state} />{r.decided_by ? <div className="text-xs text-slate-500">by {r.decided_by}</div> : null}</td>
                <td className="space-x-1 whitespace-nowrap">
                  {r.state === 'pending' && canApprove && (
                    <>
                      <button className={btnPrimary} onClick={() => approve.mutate(r.id)} disabled={approve.isPending}>Approve</button>
                      <button className={btn} onClick={() => reject.mutate(r.id)}>Reject</button>
                    </>
                  )}
                  {r.state === 'approved' && ['uninstall_token', 'offline_code'].includes(r.kind) && canManage && (
                    <button className={btn} onClick={() => reveal.mutate(r.id)}>Show</button>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        {!(reqs.data?.items ?? []).length && !reqs.isLoading && <Empty message="No requests." />}
        <ErrorText error={approve.error ?? reject.error ?? reveal.error} />
        {canManage && (
          <form className="grid grid-cols-6 gap-3 items-end mt-4" onSubmit={(e) => {
            e.preventDefault();
            const { kind, reason, ...rest } = reqForm;
            const params: Record<string, unknown> = { ...rest };
            for (const k of ['max_devices', 'wave_size', 'wave_interval_minutes', 'validity_minutes']) if (params[k] !== undefined && params[k] !== '') params[k] = Number(params[k]);
            if (params.engage !== undefined) params.engage = params.engage === 'true';
            request.mutate({ kind, reason, ...params });
          }}>
            <label className="col-span-2"><span className={labelCls}>Request</span>
              <select className={input} value={reqForm.kind} onChange={(e) => setReqForm({ kind: e.target.value, reason: reqForm.reason })}>
                {Object.entries(REQUEST_KIND_LABELS).map(([k, l]) => <option key={k} value={k}>{l}</option>)}
              </select>
            </label>
            {(['uninstall_token', 'offline_code', 'protected_override'].includes(reqForm.kind)) && (
              <label className="col-span-2"><span className={labelCls}>Device id</span>
                <input className={input} value={reqForm.device_id ?? ''} onChange={(e) => setReqForm({ ...reqForm, device_id: e.target.value })} /></label>
            )}
            {reqForm.kind === 'uninstall_token' && (
              <label><span className={labelCls}>Purpose</span>
                <select className={input} value={reqForm.purpose ?? 'uninstall'} onChange={(e) => setReqForm({ ...reqForm, purpose: e.target.value })}>
                  <option value="uninstall">uninstall</option><option value="stop">stop</option>
                </select></label>
            )}
            {(['protected_override', 'blast_radius'].includes(reqForm.kind)) && (
              <label><span className={labelCls}>Command type</span>
                <input className={input} value={reqForm.command_type ?? ''} placeholder="ISOLATE_ENDPOINT" onChange={(e) => setReqForm({ ...reqForm, command_type: e.target.value })} /></label>
            )}
            {reqForm.kind === 'blast_radius' && ['max_devices', 'wave_size', 'wave_interval_minutes'].map((k) => (
              <label key={k}><span className={labelCls}>{k.replace(/_/g, ' ')}</span>
                <input className={input} inputMode="numeric" value={reqForm[k] ?? ''} onChange={(e) => setReqForm({ ...reqForm, [k]: e.target.value })} /></label>
            ))}
            {reqForm.kind === 'kill_switch' && (
              <label><span className={labelCls}>Feature</span>
                <select className={input} value={reqForm.feature ?? ''} onChange={(e) => setReqForm({ ...reqForm, feature: e.target.value })}>
                  <option value="">choose…</option>{FEATURES.map((f) => <option key={f} value={f}>{FEATURE_LABELS[f]}</option>)}
                </select></label>
            )}
            {reqForm.kind === 'group_safe_mode' && (
              <label><span className={labelCls}>Device group</span>
                <input className={input} value={reqForm.device_group ?? ''} onChange={(e) => setReqForm({ ...reqForm, device_group: e.target.value })} /></label>
            )}
            {(['kill_switch', 'group_safe_mode'].includes(reqForm.kind)) && (
              <label><span className={labelCls}>Engage</span>
                <select className={input} value={reqForm.engage ?? 'true'} onChange={(e) => setReqForm({ ...reqForm, engage: e.target.value })}>
                  <option value="true">engage</option><option value="false">release</option>
                </select></label>
            )}
            {reqForm.kind === 'protected_removal' && (
              <label className="col-span-2"><span className={labelCls}>Asset id</span>
                <input className={input} value={reqForm.asset_id ?? ''} onChange={(e) => setReqForm({ ...reqForm, asset_id: e.target.value })} /></label>
            )}
            <label className="col-span-2"><span className={labelCls}>Reason (ticket)</span>
              <input className={input} value={reqForm.reason} onChange={(e) => setReqForm({ ...reqForm, reason: e.target.value })} /></label>
            <button className={btnPrimary} disabled={request.isPending}>Request</button>
            <ErrorText error={request.error} />
          </form>
        )}
      </Card>

      <Card title="Kill switches (fleet-wide, per enforcing feature)">
        <QueryState q={kills} route={`GET ${GUARD}/kill-switches`} capability={CAP.read} />
        <ul className="grid grid-cols-3 gap-2">
          {(kills.data?.items ?? []).map((k: any) => (
            <li key={k.feature} className={`rounded border px-3 py-2 text-sm ${k.engaged ? 'border-red-300 bg-red-50' : 'border-slate-200'}`}>
              <div className="font-medium">{FEATURE_LABELS[k.feature] ?? k.feature}</div>
              <div className="text-xs text-slate-500">{k.engaged ? `ENGAGED by ${k.changed_by}, approved by ${k.approved_by}` : 'enforcing'}</div>
              {canManage && (
                <button className={`${k.engaged ? btn : btnDanger} mt-1`} onClick={() => request.mutate({ kind: 'kill_switch', feature: k.feature, engage: !k.engaged,
                  reason: k.engaged ? 'release kill switch' : 'engage kill switch' })}>{k.engaged ? 'Request release' : 'Request kill'}</button>
              )}
            </li>
          ))}
        </ul>
      </Card>

      <Card title="Protected assets (never isolate, never block)">
        <QueryState q={prot} route={`GET ${GUARD}/protected-assets`} capability={CAP.read} />
        {prot.data && (
          <>
            <p className="text-sm text-slate-600">{prot.data.note}</p>
            <p className="text-sm mt-2">Protected tags: {prot.data.protected_tags.map((t: string) => <span key={t} className="pill bg-slate-100 mr-1 mono">{t}</span>)}</p>
            <p className="text-sm mt-1">Devices covered: {prot.data.protected_devices.length ? prot.data.protected_devices.join(', ') : 'none'}</p>
            <table className="w-full text-sm mt-3">
              <thead><tr className="text-left text-slate-500"><th>Kind</th><th>Value</th><th>Reason</th><th>Added</th><th /></tr></thead>
              <tbody>{prot.data.items.map((a: any) => (
                <tr key={a.id} className="border-t border-slate-100"><td>{a.kind}</td><td className="mono">{a.value}</td><td>{a.reason}</td>
                  <td className="text-xs">{a.created_by} · {formatTime(a.created_at)}</td>
                  <td>{canManage && <button className={btn} onClick={() => request.mutate({ kind: 'protected_removal', asset_id: a.id, reason: `remove ${a.kind} ${a.value}` })}>Request removal</button>}</td></tr>
              ))}</tbody>
            </table>
          </>
        )}
        {canManage && (
          <form className="grid grid-cols-6 gap-3 items-end mt-3" onSubmit={(e) => { e.preventDefault(); addAsset.mutate(); }}>
            <label><span className={labelCls}>Kind</span>
              <select className={input} value={asset.kind} onChange={(e) => setAsset({ ...asset, kind: e.target.value })}>
                {['device', 'tag', 'process', 'path'].map((k) => <option key={k}>{k}</option>)}
              </select></label>
            <label className="col-span-2"><span className={labelCls}>Value</span><input className={input} value={asset.value} onChange={(e) => setAsset({ ...asset, value: e.target.value })} /></label>
            <label className="col-span-2"><span className={labelCls}>Reason</span><input className={input} value={asset.reason} onChange={(e) => setAsset({ ...asset, reason: e.target.value })} /></label>
            <button className={btnPrimary} disabled={addAsset.isPending}>Protect</button>
            <ErrorText error={addAsset.error} />
          </form>
        )}
      </Card>

      <Card title={`Circuit breakers (${breakers.data?.tripped ?? 0} tripped)`}>
        <QueryState q={breakers} route={`GET ${GUARD}/breakers`} capability={CAP.read} />
        <table className="w-full text-sm">
          <thead><tr className="text-left text-slate-500"><th>Device</th><th>Module</th><th>State</th><th>Reason</th><th>At</th><th /></tr></thead>
          <tbody>{(breakers.data?.items ?? []).map((b: any) => (
            <tr key={`${b.device_id}|${b.module}`} className="border-t border-slate-100">
              <td>{b.hostname ?? b.device_id}</td><td className="mono">{b.module}</td><td><StatusPill status={b.state} /></td>
              <td>{b.reason}</td><td className="text-xs">{formatTime(b.at)}</td>
              <td>{b.state === 'tripped' && canManage && <button className={btn} onClick={() => reset.mutate({ device_id: b.device_id, module: b.module })}>Reset</button>}</td>
            </tr>
          ))}</tbody>
        </table>
        {!(breakers.data?.items ?? []).length && !breakers.isLoading && <Empty message="No circuit breaker has tripped in 30 days." />}
        <ErrorText error={reset.error} />
      </Card>

      <Card title="Settings and hard limits">
        <QueryState q={settings} route={`GET ${GUARD}/settings`} capability={CAP.read} />
        {settings.data && (
          <div className="grid grid-cols-2 gap-4">
            <div><div className={labelCls}>Settings</div><pre className="mono text-xs bg-slate-50 p-2 rounded overflow-auto">{JSON.stringify(settings.data.settings, null, 2)}</pre></div>
            <div><div className={labelCls}>Hard limits (refused beyond)</div><pre className="mono text-xs bg-slate-50 p-2 rounded overflow-auto">{JSON.stringify(settings.data.hard_limits, null, 2)}</pre>
              <p className="text-xs text-slate-500 mt-1">Offline codes: {settings.data.offline_codes.available ? settings.data.offline_codes.source : `not available (${settings.data.offline_codes.reason})`}</p></div>
          </div>
        )}
        {canManage && (
          <form className="mt-3" onSubmit={(e) => { e.preventDefault(); save.mutate(); }}>
            <label className={labelCls} htmlFor="guard-settings">Change (JSON, partial), e.g. {'{"blast_radius": {"max_devices": 20}}'}</label>
            <textarea id="guard-settings" className={`${input} mono h-20`} value={settingsText} onChange={(e) => setSettingsText(e.target.value)} />
            <button className={`${btnPrimary} mt-2`} disabled={save.isPending || !settingsText}>Save</button>
            <ErrorText error={save.error} />
          </form>
        )}
      </Card>

      <Card title="Guardrail decisions">
        <QueryState q={decisions} route={`GET ${GUARD}/decisions`} capability={CAP.read} />
        <table className="w-full text-sm">
          <thead><tr className="text-left text-slate-500"><th>At</th><th>Outcome</th><th>Rule</th><th>Command</th><th>Device</th><th>Actor</th><th>Detail</th></tr></thead>
          <tbody>{(decisions.data?.items ?? []).map((d: any) => (
            <tr key={d.id} className="border-t border-slate-100 align-top">
              <td className="text-xs whitespace-nowrap">{formatTime(d.at)}</td><td><StatusPill status={d.outcome} /></td>
              <td className="mono text-xs">{d.rule}</td><td className="mono text-xs">{d.command_type ?? ''}</td><td className="text-xs">{d.device_id ?? ''}</td>
              <td className="text-xs">{d.actor}</td><td className="text-xs max-w-md truncate" title={JSON.stringify(d.detail)}>{d.detail?.detail ?? JSON.stringify(d.detail).slice(0, 160)}</td>
            </tr>
          ))}</tbody>
        </table>
      </Card>

      <Card title="Tamper events (7 days)">
        <QueryState q={tamper} route={`GET ${GUARD}/tamper`} capability={CAP.read} />
        <table className="w-full text-sm">
          <thead><tr className="text-left text-slate-500"><th>At</th><th>Device</th><th>Kind</th><th>Severity</th><th>Detail</th></tr></thead>
          <tbody>{(tamper.data?.items ?? []).map((t: any) => (
            <tr key={t.event_key} className="border-t border-slate-100"><td className="text-xs whitespace-nowrap">{formatTime(t.occurred_at)}</td>
              <td>{t.hostname ?? t.device_id}</td><td className="mono">{t.kind}</td><td>{t.severity}</td>
              <td className="text-xs max-w-md truncate" title={JSON.stringify(t.raw_event)}>{t.raw_event?.detail ?? t.raw_event?.reason ?? ''}</td></tr>
          ))}</tbody>
        </table>
        {!(tamper.data?.items ?? []).length && !tamper.isLoading && <Empty message="No tamper events in 7 days." />}
      </Card>
    </FleetShell>
  );
}

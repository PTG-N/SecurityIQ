'use client';

import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Card, Empty, Loading } from '@/components/ui';
import { FleetShell, useCaps } from '@/components/fleet/FleetShell';
import { ErrorText, HealthPill, Notice, QueryState, StatusPill, btn, btnDanger, btnPrimary, input, labelCls } from '@/components/fleet/parts';
import { CAP, formatTime } from '@/lib/fleet-core';
import { GUARD, guard } from '@/lib/agent-guard';

/**
 * Lane agentctl: fleet control. Staged agent updates (rings, pins, pause,
 * halt, rollback), per-group module control, safe mode, and one device's
 * guard state. Uninstall tokens and offline codes are two-person requests
 * on the Guardrails page.
 */
export default function FleetControlPage() {
  const { can, loading } = useCaps();
  const canManage = can(CAP.manage);
  const qc = useQueryClient();
  const refresh = () => qc.invalidateQueries({ queryKey: ['guard'] });

  const rollouts = useQuery({ queryKey: ['guard', 'rollouts'], queryFn: guard.rollouts, retry: false });
  const [group, setGroup] = useState('');
  const modules = useQuery({ queryKey: ['guard', 'modules', group], queryFn: () => guard.modules(group), retry: false });
  const safe = useQuery({ queryKey: ['guard', 'safe'], queryFn: guard.safeMode, retry: false });

  const [ro, setRo] = useState({ version: '', soak_minutes: '60', pilot_groups: '' });
  const [pin, setPin] = useState({ device_group: '', version: '' });
  const [toggle, setToggle] = useState({ device_group: '', module: '', enabled: 'false' });
  const [sm, setSm] = useState({ device_id: '', state: 'on', reason: '' });
  const [lookup, setLookup] = useState('');
  const dev = useQuery({ queryKey: ['guard', 'device', lookup], queryFn: () => guard.deviceGuard(lookup), enabled: !!lookup, retry: false });

  const create = useMutation({
    mutationFn: () => guard.createRollout({ version: ro.version, soak_minutes: Number(ro.soak_minutes),
      pilot_groups: ro.pilot_groups.split(',').map((s) => s.trim()).filter(Boolean) }),
    onSuccess: refresh,
  });
  const act = useMutation({ mutationFn: (a: { id: string; action: string }) => guard.rolloutAction(a.id, a.action, `${a.action} from the console`), onSuccess: refresh });
  const evaluate = useMutation({ mutationFn: guard.evaluate, onSuccess: refresh });
  const savePin = useMutation({ mutationFn: () => guard.setPin({ device_group: pin.device_group, version: pin.version || null }), onSuccess: refresh });
  const saveToggle = useMutation({
    mutationFn: () => guard.setModules({ device_group: toggle.device_group,
      modules: { [toggle.module]: toggle.enabled === 'inherit' ? null : toggle.enabled === 'true' } }),
    onSuccess: refresh,
  });
  const safeMode = useMutation({ mutationFn: () => guard.setSafeMode(sm.device_id, sm.state as 'on' | 'off', sm.reason), onSuccess: refresh });

  if (loading) return <FleetShell title="Agent Fleet · Fleet control"><Loading /></FleetShell>;

  return (
    <FleetShell title="Agent Fleet · Fleet control"
      subtitle="Staged, signed agent updates with automatic rollback; module on/off per group; safe mode. Every change is signed policy or a signed command, and audited.">
      <Card title="Agent updates: staged rollouts" action={canManage && (
        <button className={btn} onClick={() => evaluate.mutate()} disabled={evaluate.isPending}>Evaluate ring health now</button>
      )}>
        <QueryState q={rollouts} route={`GET ${GUARD}/rollouts`} capability={CAP.read} />
        <p className="text-sm text-slate-600 mb-2">A version under a rollout is offered only to devices in its open rings. Crash rate, CPU over budget or lost
          heartbeats above the thresholds roll it back automatically: no device is offered it again, and devices that took it get ROLLBACK_AGENT_UPDATE.</p>
        <table className="w-full text-sm">
          <thead><tr className="text-left text-slate-500"><th>Version</th><th>State</th><th>Ring</th><th>Health</th><th>Created</th><th /></tr></thead>
          <tbody>{(rollouts.data?.items ?? []).map((r: any) => (
            <tr key={r.id} className="border-t border-slate-100 align-top">
              <td className="mono">{r.version}</td>
              <td><StatusPill status={r.state} />
                {r.state_reason && <div className="text-xs text-slate-500 max-w-xs">{r.state_reason}</div>}</td>
              <td>{r.current_ring_name} ({r.rings[r.current_ring]?.percent}%)<div className="text-xs text-slate-500">since {formatTime(r.ring_opened_at)}, soak {r.soak_minutes} min</div></td>
              <td className="text-xs">{r.health ? `${r.health.devices} device(s); crash ${Number(r.health.crash_rate ?? 0).toFixed(2)}/dev-h; CPU over ${Math.round((r.health.cpu_over_share ?? 0) * 100)}%; silent ${Math.round((r.health.silent_share ?? 0) * 100)}%` : 'not evaluated yet'}</td>
              <td className="text-xs">{r.created_by}<br />{formatTime(r.created_at)}</td>
              <td className="space-x-1 whitespace-nowrap">{canManage && (
                <>
                  {r.state === 'running' && <button className={btn} onClick={() => act.mutate({ id: r.id, action: 'pause' })}>Pause</button>}
                  {['paused', 'halted'].includes(r.state) && <button className={btn} onClick={() => act.mutate({ id: r.id, action: 'resume' })}>Resume</button>}
                  {['running', 'paused'].includes(r.state) && <button className={btnDanger} onClick={() => act.mutate({ id: r.id, action: 'halt' })}>Halt</button>}
                  {r.state !== 'rolled_back' && <button className={btnDanger} onClick={() => act.mutate({ id: r.id, action: 'rollback' })}>Roll back</button>}
                </>
              )}</td>
            </tr>
          ))}</tbody>
        </table>
        {!(rollouts.data?.items ?? []).length && !rollouts.isLoading && <Empty message="No rollouts. Without one, the newest published release is offered to every device (as before)." />}
        <ErrorText error={act.error ?? evaluate.error} />
        {canManage && (
          <form className="grid grid-cols-6 gap-3 items-end mt-4" onSubmit={(e) => { e.preventDefault(); create.mutate(); }}>
            <label><span className={labelCls}>Published version</span><input className={input} value={ro.version} onChange={(e) => setRo({ ...ro, version: e.target.value })} placeholder="2026.12.18.1" /></label>
            <label><span className={labelCls}>Soak per ring (min)</span><input className={input} inputMode="numeric" value={ro.soak_minutes} onChange={(e) => setRo({ ...ro, soak_minutes: e.target.value })} /></label>
            <label className="col-span-2"><span className={labelCls}>Pilot groups (comma separated)</span><input className={input} value={ro.pilot_groups} onChange={(e) => setRo({ ...ro, pilot_groups: e.target.value })} /></label>
            <button className={btnPrimary} disabled={create.isPending || !ro.version}>Start rollout (pilot 5% → early 25% → broad 100%)</button>
            <ErrorText error={create.error} />
          </form>
        )}
        <div className="mt-4">
          <div className={labelCls}>Version pins</div>
          <ul className="text-sm">{(rollouts.data?.pins ?? []).map((p: any) => <li key={p.device_group}>{p.device_group || '(tenant default)'} → <span className="mono">{p.version}</span> by {p.pinned_by}</li>)}</ul>
          {!(rollouts.data?.pins ?? []).length && <p className="text-sm text-slate-500">No group is pinned.</p>}
          {canManage && (
            <form className="flex gap-2 items-end mt-2" onSubmit={(e) => { e.preventDefault(); savePin.mutate(); }}>
              <label><span className={labelCls}>Device group</span><input className={input} value={pin.device_group} onChange={(e) => setPin({ ...pin, device_group: e.target.value })} /></label>
              <label><span className={labelCls}>Version (empty = unpin)</span><input className={input} value={pin.version} onChange={(e) => setPin({ ...pin, version: e.target.value })} /></label>
              <button className={btn} disabled={savePin.isPending}>Save pin</button>
              <ErrorText error={savePin.error} />
            </form>
          )}
        </div>
      </Card>

      <Card title="Module control per group">
        <div className="flex gap-2 items-end mb-3">
          <label><span className={labelCls}>Show devices of group ("-" = no group, empty = all)</span>
            <input className={input} value={group} onChange={(e) => setGroup(e.target.value)} /></label>
        </div>
        <QueryState q={modules} route={`GET ${GUARD}/modules`} capability={CAP.read} />
        {modules.data && (
          <>
            <div className="text-sm mb-2">Toggles: {modules.data.toggles.length ? modules.data.toggles.map((t: any) => (
              <span key={`${t.device_group}|${t.module}`} className={`pill mr-1 ${t.enabled ? 'bg-emerald-50' : 'bg-red-50'}`}>{t.device_group || 'default'}: {t.module} {t.enabled ? 'on' : 'off'}</span>
            )) : 'none (every module on)'}</div>
            <table className="w-full text-sm">
              <thead><tr className="text-left text-slate-500"><th>Device</th><th>Group</th><th>Modules (state reported in the heartbeat)</th></tr></thead>
              <tbody>{modules.data.devices.map((d: any) => (
                <tr key={d.device_id} className="border-t border-slate-100 align-top"><td>{d.hostname ?? d.device_id}</td><td>{d.device_group ?? ''}</td>
                  <td className="flex flex-wrap gap-1">{d.modules.map((m: any) => <HealthPill key={m.module} state={m.state} title={m.detail ?? ''} />)}
                    <span className="text-xs text-slate-500">{d.modules.map((m: any) => m.module).join(' · ')}</span></td></tr>
              ))}</tbody>
            </table>
          </>
        )}
        {canManage && (
          <form className="grid grid-cols-6 gap-3 items-end mt-3" onSubmit={(e) => { e.preventDefault(); saveToggle.mutate(); }}>
            <label><span className={labelCls}>Group (empty = default)</span><input className={input} value={toggle.device_group} onChange={(e) => setToggle({ ...toggle, device_group: e.target.value })} /></label>
            <label><span className={labelCls}>Module</span><input className={input} value={toggle.module} placeholder="telemetry" onChange={(e) => setToggle({ ...toggle, module: e.target.value })} /></label>
            <label><span className={labelCls}>State</span>
              <select className={input} value={toggle.enabled} onChange={(e) => setToggle({ ...toggle, enabled: e.target.value })}>
                <option value="false">off</option><option value="true">on</option><option value="inherit">inherit</option>
              </select></label>
            <button className={btnPrimary} disabled={saveToggle.isPending || !toggle.module}>Publish (signed policy)</button>
            <ErrorText error={saveToggle.error} />
          </form>
        )}
        <p className="text-xs text-slate-500 mt-2">Turning a module back on restarts the agent once (modules start once per process); agent, agentctl and posture cannot be turned off.</p>
      </Card>

      <Card title="Safe mode (monitoring only; isolation is kept)">
        <QueryState q={safe} route={`GET ${GUARD}/safe-mode`} capability={CAP.read} />
        <ul className="text-sm">{(safe.data?.items ?? []).map((s: any) => (
          <li key={`${s.scope}|${s.target}`}>{s.scope} <span className="mono">{s.target}</span>: {s.engaged ? 'ON' : 'off'} — {s.reason} ({s.changed_by}, {formatTime(s.changed_at)})</li>
        ))}</ul>
        {!(safe.data?.items ?? []).length && !safe.isLoading && <Empty message="No device or group in safe mode." />}
        {canManage && (
          <form className="grid grid-cols-6 gap-3 items-end mt-3" onSubmit={(e) => { e.preventDefault(); safeMode.mutate(); }}>
            <label className="col-span-2"><span className={labelCls}>Device id</span><input className={input} value={sm.device_id} onChange={(e) => setSm({ ...sm, device_id: e.target.value })} /></label>
            <label><span className={labelCls}>State</span>
              <select className={input} value={sm.state} onChange={(e) => setSm({ ...sm, state: e.target.value })}><option value="on">on</option><option value="off">off</option></select></label>
            <label className="col-span-2"><span className={labelCls}>Reason</span><input className={input} value={sm.reason} onChange={(e) => setSm({ ...sm, reason: e.target.value })} /></label>
            <button className={btnPrimary} disabled={safeMode.isPending}>Send SET_SAFE_MODE</button>
            <ErrorText error={safeMode.error} />
          </form>
        )}
        <Notice tone="info" title="Groups">A whole group goes into safe mode through a two-person request (Guardrails page, kind group_safe_mode).</Notice>
      </Card>

      <Card title="One device: guard state">
        <form className="flex gap-2 items-end" onSubmit={(e) => { e.preventDefault(); setLookup((document.getElementById('guard-dev') as HTMLInputElement).value.trim()); }}>
          <label><span className={labelCls}>Device id</span><input id="guard-dev" className={input} /></label>
          <button className={btn}>Show</button>
        </form>
        {lookup && <QueryState q={dev} route={`GET ${GUARD}/devices/:id/guard`} capability={CAP.read} />}
        {dev.data && <pre className="mono text-xs bg-slate-50 p-2 rounded overflow-auto mt-2">{JSON.stringify(dev.data, null, 2)}</pre>}
      </Card>
    </FleetShell>
  );
}

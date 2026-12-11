'use client';

import Link from 'next/link';
import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Card, Empty, Stat } from '@/components/ui';
import { FleetShell, useCaps } from '@/components/fleet/FleetShell';
import { Dialog, ErrorText, Notice, QueryState, StatusPill, btn, btnDanger, input, labelCls } from '@/components/fleet/parts';
import { fleet } from '@/lib/fleet';
import {
  ADMIN, CAP, ROTATION_GRACE_HOURS, ROTATION_LEAD_MAX_SECONDS, ROTATION_LEAD_MIN_SECONDS, formatTime, shortSha,
} from '@/lib/fleet-core';

export default function AgentFleetKeyRotationPage() {
  const { can } = useCaps();
  const canStart = can(CAP.configWrite) && can(CAP.manage);
  const qc = useQueryClient();
  const rotations = useQuery({ queryKey: ['fleet', 'rotations', 'full'], queryFn: () => fleet.listRotations(20), retry: false, refetchInterval: 60_000 });
  const active = rotations.data?.active ?? null;
  const pending = useQuery({
    queryKey: ['fleet', 'rotations', 'pending'], queryFn: fleet.rotationPendingDevices, retry: false, enabled: !!active,
  });
  const [open, setOpen] = useState(false);
  const [leadMinutes, setLeadMinutes] = useState('60');
  const [ack, setAck] = useState(false);
  const start = useMutation({
    mutationFn: (seconds: number) => fleet.startRotation(seconds),
    onSuccess: () => { setOpen(false); setAck(false); qc.invalidateQueries({ queryKey: ['fleet', 'rotations'] }); },
  });

  const leadSeconds = Math.round(Number(leadMinutes) * 60);
  const leadOk = Number.isFinite(leadSeconds) && leadSeconds >= ROTATION_LEAD_MIN_SECONDS && leadSeconds <= ROTATION_LEAD_MAX_SECONDS;
  const close = () => { setOpen(false); setAck(false); start.reset(); };

  return (
    <FleetShell title="Agent Fleet · Command-key rotation"
      subtitle="The tenant key that signs commands and policy (SR-22). One rotation at a time."
      actions={canStart ? (
        <button className={btnDanger} disabled={!!active || rotations.isLoading} onClick={() => setOpen(true)}
          title={active ? 'A rotation is already in progress' : undefined}>Start rotation…</button>
      ) : <span className="text-xs text-slate-400">Starting a rotation requires config:write and endpoint:agent_manage</span>}
    >
      <QueryState q={rotations} route={`GET ${ADMIN}/command-key/rotations`} capability={CAP.read} />
      {rotations.data && (active ? (
        <>
          <div className="grid grid-cols-4 gap-4">
            <Stat label="Switch at (not before)" value={<span className="text-lg">{formatTime(active.not_before)}</span>} />
            <Stat label="Old key accepted until" value={<span className="text-lg">{formatTime(active.grace_ends_at)}</span>} sub={`${ROTATION_GRACE_HOURS} h grace`} />
            <Stat label="Reporting new key" value={active.progress ? `${active.progress.reportingNewKey} / ${active.progress.devices}` : '—'}
              tone={active.progress && active.progress.reportingNewKey === active.progress.devices ? 'good' : 'warn'} />
            <Stat label="Need re-enrolment" value={active.progress?.needsReenrolment ?? '—'} tone={active.progress?.needsReenrolment ? 'bad' : 'good'} />
          </div>
          {active.progress && active.progress.resignQueued !== undefined && (
            <p className="text-xs text-slate-500">
              Re-signing held policy and artefacts: {active.progress.resignDone} done, {active.progress.resignInProgress} in progress,{' '}
              {active.progress.resignQueued} queued, {active.progress.resignAbandoned} abandoned.
            </p>
          )}
          <Card title="Devices not yet on the new key">
            <QueryState q={pending} route={`GET ${ADMIN}/command-key/rotations/active/devices`} capability={CAP.read}
              pendingWhat="The devices that have not reported the new key, so they can be brought online before the grace period ends." />
            {pending.data && (!pending.data.length ? <Empty message="Every device reports the new key." /> : (
              <table className="data">
                <thead><tr><th>Device</th><th>Reported key</th><th>Last heartbeat</th><th>State</th></tr></thead>
                <tbody>
                  {pending.data.map((d) => (
                    <tr key={d.device_id}>
                      <td><Link href={`/agent-fleet/devices/${encodeURIComponent(d.device_id)}`} className="text-sky-700 hover:underline">{d.hostname}</Link>
                        <div className="mono text-slate-400">{d.device_id}</div></td>
                      <td className="mono">{shortSha(d.reported_sha256)}</td>
                      <td className="text-xs text-slate-500">{formatTime(d.last_heartbeat_at)}</td>
                      <td>{d.needs_reenrolment ? <span className="pill bg-red-50 text-red-700">re-enrol</span> : <span className="pill bg-amber-50 text-amber-700">pending</span>}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            ))}
          </Card>
        </>
      ) : <Notice tone="info">No rotation in progress.</Notice>)}

      <Card title="History">
        {rotations.data && (!rotations.data.items.length ? <Empty message="The command key has never been rotated." /> : (
          <table className="data">
            <thead><tr><th>Started</th><th>State</th><th>Old → new key</th><th>Not before</th><th>Completed</th><th>Flagged</th></tr></thead>
            <tbody>
              {rotations.data.items.map((r) => (
                <tr key={r.id}>
                  <td className="text-xs text-slate-500">{formatTime(r.created_at)}<div>{r.created_by}</div></td>
                  <td><StatusPill status={r.state} /></td>
                  <td className="mono">{shortSha(r.old_key_sha256)} → {shortSha(r.new_key_sha256)}</td>
                  <td className="text-xs text-slate-500">{formatTime(r.not_before)}</td>
                  <td className="text-xs text-slate-500">{formatTime(r.completed_at)}</td>
                  <td>{r.devices_flagged ?? '—'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        ))}
      </Card>

      <Dialog open={open} title="Start a command-key rotation" onClose={close}>
        <form className="space-y-3 text-sm" onSubmit={(e) => { e.preventDefault(); if (leadOk && ack) start.mutate(leadSeconds); }}>
          <p>The key provider creates a NEW key. On their next poll, agents receive a notice signed by the current key. At
            <em> not before</em> the server starts signing with the new key.</p>
          <p><strong>Grace period:</strong> agents accept the old key for {ROTATION_GRACE_HOURS} hours after <em>not before</em>.
            A device that has not reported the new key by then is flagged for re-enrolment: it refuses commands and policy until
            it is re-enrolled with a fresh token. Rotate while the pilot devices are online.</p>
          <div>
            <label htmlFor="rot-lead" className={labelCls}>Switch in (minutes)</label>
            <input id="rot-lead" type="number" min={1} max={ROTATION_LEAD_MAX_SECONDS / 60} className={input} value={leadMinutes}
              onChange={(e) => setLeadMinutes(e.target.value)} aria-describedby="rot-lead-hint" />
            <p id="rot-lead-hint" className={`text-xs mt-1 ${leadOk ? 'text-slate-400' : 'text-red-700'}`}>1 minute to 30 days. Default 60.</p>
          </div>
          <label className="flex items-start gap-2">
            <input type="checkbox" checked={ack} onChange={(e) => setAck(e.target.checked)} className="mt-1" />
            <span>I understand devices offline for more than {ROTATION_GRACE_HOURS} hours after the switch will need re-enrolment.</span>
          </label>
          <ErrorText error={start.error} />
          <div className="flex justify-end gap-2">
            <button type="button" className={btn} onClick={close}>Cancel</button>
            <button type="submit" className={btnDanger} disabled={!leadOk || !ack || start.isPending}>
              {start.isPending ? 'Starting…' : 'Start rotation'}
            </button>
          </div>
        </form>
      </Dialog>
    </FleetShell>
  );
}

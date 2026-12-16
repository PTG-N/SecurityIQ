'use client';

import { useEffect, useRef, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { PageHeader, Shell } from '@/components/Shell';
import { Card, Empty, Loading } from '@/components/ui';
import { useCaps } from '@/components/fleet/FleetShell';
import { ErrorText, Notice, QueryState, StatusPill, btn, btnDanger, btnPrimary, input, labelCls } from '@/components/fleet/parts';
import { CAP, formatTime } from '@/lib/fleet-core';
import { ApiError } from '@/lib/api';
import { ASSIST, type AssistSession, assist, sessionState, sharedSeconds } from '@/lib/assist';

/**
 * Remote Assistance, view only (decision 14, batch D2; replacing the
 * Remote Control of the endpoint management suite).
 * docs/agent/REMOTE-ASSISTANCE.md. The user on the device must accept;
 * the technician sees the screen and nothing else.
 */
export default function AssistPage() {
  const { can, loading } = useCaps();
  const [viewing, setViewing] = useState<string | null>(null);
  if (loading) return <Shell><PageHeader title="Remote Assistance" /><div className="p-8"><Loading /></div></Shell>;
  if (!can(CAP.read)) {
    return (
      <Shell>
        <PageHeader title="Remote Assistance" />
        <div className="p-8"><Empty message="Remote Assistance needs endpoint:read." hint="This is a permission boundary." /></div>
      </Shell>
    );
  }
  return (
    <Shell>
      <PageHeader title="Remote Assistance"
        subtitle="View a user's screen, with their consent, to help them. View only: no keyboard, mouse, files or commands." />
      <div className="p-8 space-y-6">
        <Notice tone="warn" title="What this does not do.">
          View only: the technician cannot type, click, open files or run anything (remote control is not built). Every session needs
          the logged-in user to accept on the device; nobody logged on means no session. Windows only: macOS and Linux desktops are
          not supported. No recording. Not yet run on a real Windows laptop with the agent as a service.
        </Notice>
        {can(CAP.assist) && <RequestCard />}
        <SessionsCard canAssist={can(CAP.assist)} canApprove={can(CAP.approve)} onView={setViewing} />
        {viewing && <Viewer id={viewing} onClose={() => setViewing(null)} />}
        <SettingsCard canWrite={can(CAP.configWrite)} canPublish={can(CAP.publishPolicy)} />
      </div>
    </Shell>
  );
}

function RequestCard() {
  const [device, setDevice] = useState('');
  const [reason, setReason] = useState('');
  const [ticket, setTicket] = useState('');
  const [minutes, setMinutes] = useState('30');
  const qc = useQueryClient();
  const go = useMutation({
    mutationFn: () => assist.request({ device_id: device.trim(), reason: reason.trim(), ticket: ticket.trim() || undefined, minutes: Number(minutes) }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['assist'] }),
  });
  return (
    <Card title="Request a session">
      <p className="text-sm text-slate-600 mb-3">The user sees your e-mail address, the reason and the ticket, and decides. Write the reason
        for them: plain words, no links.</p>
      <form className="grid grid-cols-6 gap-3" onSubmit={(e) => { e.preventDefault(); go.mutate(); }}>
        <div className="col-span-2"><label htmlFor="as-dev" className={labelCls}>Device id</label>
          <input id="as-dev" className={`${input} mono`} value={device} onChange={(e) => setDevice(e.target.value)} required /></div>
        <div className="col-span-2"><label htmlFor="as-reason" className={labelCls}>Reason (shown to the user)</label>
          <input id="as-reason" className={input} value={reason} maxLength={200} onChange={(e) => setReason(e.target.value)} required
            placeholder="Outlook closes when you open the calendar" /></div>
        <div><label htmlFor="as-ticket" className={labelCls}>Ticket</label>
          <input id="as-ticket" className={input} value={ticket} maxLength={200} onChange={(e) => setTicket(e.target.value)} placeholder="INC0012345" /></div>
        <div><label htmlFor="as-min" className={labelCls}>Minutes</label>
          <input id="as-min" type="number" min={1} max={240} className={input} value={minutes} onChange={(e) => setMinutes(e.target.value)} /></div>
        <div className="col-span-6 flex gap-2 items-center">
          <button type="submit" className={btnPrimary} disabled={go.isPending || !device.trim() || !reason.trim()}>Ask the user</button>
          <ErrorText error={go.error} />
          {go.isSuccess && <span className="text-sm text-emerald-700">
            {go.data.status === 'awaiting_approval' ? 'Waiting for a second approver.' : 'Sent: the user is being asked.'}</span>}
        </div>
      </form>
    </Card>
  );
}

function SessionsCard({ canAssist, canApprove, onView }: { canAssist: boolean; canApprove: boolean; onView: (id: string) => void }) {
  const qc = useQueryClient();
  const sessions = useQuery({ queryKey: ['assist', 'sessions'], queryFn: () => assist.sessions(), retry: false, refetchInterval: 5_000 });
  const act = useMutation({
    mutationFn: ({ id, what }: { id: string; what: 'approve' | 'reject' | 'end' }) =>
      what === 'approve' ? assist.approve(id) : what === 'reject' ? assist.reject(id) : assist.end(id),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['assist'] }),
  });
  return (
    <Card title="Sessions">
      <QueryState q={sessions} route={`GET ${ASSIST}/sessions`} capability={CAP.read} />
      <ErrorText error={act.error} />
      {sessions.data && (sessions.data.length === 0 ? <Empty message="No remote-assistance session yet." /> : (
        <table className="w-full text-sm"><thead><tr className="text-left text-slate-500">
          <th className="py-1">Requested</th><th>Device</th><th>Technician</th><th>Reason</th><th>State</th><th>Consent</th><th>Shared</th>
          <th>Frames</th><th /></tr></thead>
        <tbody>{sessions.data.map((s: AssistSession) => {
          const secs = sharedSeconds(s);
          return (
            <tr key={s.id} className="border-t border-slate-100 align-top">
              <td className="py-1.5">{formatTime(s.requested_at)}</td>
              <td className="mono">{s.device_id}</td>
              <td>{s.technician}{s.approved_by && <div className="text-xs text-slate-400">approved by {s.approved_by}</div>}</td>
              <td>{s.reason}{s.ticket && <div className="text-xs text-slate-400">{s.ticket}</div>}</td>
              <td><StatusPill status={sessionState(s)} /></td>
              <td>{s.consent ?? '—'}</td>
              <td>{secs === null ? '—' : `${Math.floor(secs / 60)}m ${secs % 60}s`}</td>
              <td>{s.frames ?? (s.relay_stats as any)?.frames ?? '—'}</td>
              <td className="whitespace-nowrap space-x-1">
                {canApprove && s.status === 'awaiting_approval' && <>
                  <button className={btn} onClick={() => act.mutate({ id: s.id, what: 'approve' })}>Approve</button>
                  <button className={btn} onClick={() => act.mutate({ id: s.id, what: 'reject' })}>Refuse</button></>}
                {canAssist && ['issued', 'active'].includes(s.status) && <button className={btn} onClick={() => onView(s.id)}>View</button>}
                {canAssist && ['awaiting_approval', 'issued', 'active'].includes(s.status) &&
                  <button className={btnDanger} onClick={() => act.mutate({ id: s.id, what: 'end' })}>End</button>}
              </td>
            </tr>
          );
        })}</tbody></table>
      ))}
    </Card>
  );
}

/** Draws the tiles the relay holds onto a canvas, polling for changed ones. Viewing is audited on the server. */
function Viewer({ id, onClose }: { id: string; onClose: () => void }) {
  const canvas = useRef<HTMLCanvasElement | null>(null);
  const [state, setState] = useState('connecting');
  const [error, setError] = useState<unknown>(null);
  const [size, setSize] = useState<{ w: number; h: number } | null>(null);
  useEffect(() => {
    let stop = false;
    let after = 0;
    const loop = async () => {
      while (!stop) {
        try {
          const f = await assist.frames(id, after);
          setState(f.state === 'ended' ? `ended${f.end_reason ? ` (${f.end_reason})` : ''}` : f.state);
          if (f.width && f.height) setSize((s) => (s && s.w === f.width && s.h === f.height ? s : { w: f.width!, h: f.height! }));
          const ctx = canvas.current?.getContext('2d');
          for (const t of f.tiles) {
            const img = new Image();
            img.src = `data:image/png;base64,${t.png}`;
            await img.decode().catch(() => undefined);
            ctx?.drawImage(img, t.x, t.y, t.w, t.h);
            after = Math.max(after, t.seq);
          }
          if (f.state === 'ended' || ['ended', 'declined', 'failed', 'cancelled', 'rejected'].includes(f.status)) break;
          setError(null);
        } catch (e) {
          // 503 until the relay has polled the signed document that names
          // this session (a few seconds after it was issued): not an error.
          if (e instanceof ApiError && e.status === 503) {
            setState('waiting for the relay');
            setError(null);
          } else {
            setError(e);
          }
        }
        await new Promise((r) => setTimeout(r, 700));
      }
    };
    void loop();
    return () => { stop = true; };
  }, [id]);
  return (
    <Card title={`Viewer: session ${id.slice(0, 8)}`}>
      <div className="flex items-center gap-3 mb-3">
        <StatusPill status={state} />
        <span className="text-sm text-slate-500">View only. The user sees a bar with your name and can stop at any time.</span>
        <button className={btn} onClick={onClose}>Close viewer</button>
      </div>
      <ErrorText error={error} />
      <div className="overflow-auto border border-slate-200 rounded bg-slate-900" style={{ maxHeight: '70vh' }}>
        <canvas ref={canvas} width={size?.w ?? 640} height={size?.h ?? 360} aria-label="The user's screen (view only)"
          style={{ maxWidth: '100%', height: 'auto', display: 'block' }} />
      </div>
    </Card>
  );
}

function SettingsCard({ canWrite, canPublish }: { canWrite: boolean; canPublish: boolean }) {
  const qc = useQueryClient();
  const settings = useQuery({ queryKey: ['assist', 'settings'], queryFn: () => assist.settings(), retry: false });
  const relays = useQuery({ queryKey: ['assist', 'relays'], queryFn: () => assist.relays(), retry: false, refetchInterval: 15_000 });
  const [approver, setApprover] = useState<boolean | null>(null);
  const [max, setMax] = useState('');
  const [gw, setGw] = useState('');
  const [url, setUrl] = useState('');
  const [group, setGroup] = useState('');
  const save = useMutation({
    mutationFn: () => assist.saveSettings({ require_second_approver: approver ?? settings.data?.require_second_approver ?? false,
      max_session_minutes: Number(max || settings.data?.max_session_minutes || 60) }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['assist'] }),
  });
  const relay = useMutation({ mutationFn: () => assist.saveRelay({ gateway_key: gw.trim(), viewer_url: url.trim(), enabled: true }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['assist'] }) });
  const pub = useMutation({ mutationFn: () => assist.publish(group.trim() || null) });
  return (
    <Card title="Settings and relays">
      <QueryState q={settings} route={`GET ${ASSIST}/settings`} capability={CAP.read} />
      {settings.data && (
        <form className="grid grid-cols-6 gap-3 mb-6" onSubmit={(e) => { e.preventDefault(); save.mutate(); }}>
          <label className="col-span-3 flex items-center gap-2 text-sm">
            <input type="checkbox" disabled={!canWrite} checked={approver ?? settings.data.require_second_approver}
              onChange={(e) => setApprover(e.target.checked)} />
            A second person (response:approve) approves every session before the user is asked
          </label>
          <div><label htmlFor="as-max" className={labelCls}>Longest session (min)</label>
            <input id="as-max" type="number" min={1} max={240} disabled={!canWrite} className={input}
              value={max || String(settings.data.max_session_minutes)} onChange={(e) => setMax(e.target.value)} /></div>
          <div className="col-span-2 flex items-end gap-2">
            {canWrite && <button type="submit" className={btn} disabled={save.isPending}>Save settings</button>}
            <ErrorText error={save.error} />
          </div>
        </form>
      )}
      <QueryState q={relays} route={`GET ${ASSIST}/relays`} capability={CAP.read} />
      {relays.data && (relays.data.length === 0 ? <Empty message="No relay yet." hint="Use a registered access gateway (Access page) started with -assist-viewer-listen." /> : (
        <table className="w-full text-sm mb-4"><thead><tr className="text-left text-slate-500">
          <th className="py-1">Gateway</th><th>Devices dial</th><th>Viewer URL</th><th>Registered</th><th>State</th><th>Last poll</th></tr></thead>
        <tbody>{relays.data.map((r) => (
          <tr key={r.gateway_key} className="border-t border-slate-100">
            <td className="py-1.5 mono">{r.gateway_key}</td><td className="mono">{r.address ?? '—'}</td><td className="mono">{r.viewer_url}</td>
            <td>{r.registered ? 'yes' : 'no'}</td><td><StatusPill status={r.state} /></td><td>{r.last_seen_at ? formatTime(r.last_seen_at) : '—'}</td>
          </tr>))}</tbody></table>
      ))}
      {canWrite && (
        <form className="grid grid-cols-6 gap-3 mb-4" onSubmit={(e) => { e.preventDefault(); relay.mutate(); }}>
          <div className="col-span-2"><label htmlFor="as-gw" className={labelCls}>Access gateway</label>
            <input id="as-gw" className={`${input} mono`} value={gw} onChange={(e) => setGw(e.target.value)} placeholder="gw-1" required /></div>
          <div className="col-span-3"><label htmlFor="as-url" className={labelCls}>Viewer URL (reached by the control plane)</label>
            <input id="as-url" className={`${input} mono`} value={url} onChange={(e) => setUrl(e.target.value)} placeholder="https://gw-1.corp:8445" required /></div>
          <div className="flex items-end"><button type="submit" className={btn} disabled={relay.isPending}>Save relay</button></div>
          <div className="col-span-6"><ErrorText error={relay.error} /></div>
        </form>
      )}
      {canPublish && (
        <form className="grid grid-cols-6 gap-3" onSubmit={(e) => { e.preventDefault(); pub.mutate(); }}>
          <div className="col-span-2"><label htmlFor="as-group" className={labelCls}>Device group (empty: tenant default)</label>
            <input id="as-group" className={`${input} mono`} value={group} onChange={(e) => setGroup(e.target.value)} /></div>
          <div className="col-span-4 flex items-end gap-2">
            <button type="submit" className={btnPrimary} disabled={pub.isPending}>Publish the assist section</button>
            <ErrorText error={pub.error} />
            {pub.isSuccess && <span className="text-sm text-emerald-700">Policy version {pub.data.version} published.</span>}
          </div>
        </form>
      )}
    </Card>
  );
}

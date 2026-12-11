'use client';

/**
 * Actions on one enrolled device, from its Agent Fleet page:
 *
 * - Response actions through the normal response flow and its eight
 *   decision gates (POST /api/v1/response/actions, approve by ANOTHER
 *   person, preflight, execute): isolate (ISOLATE_ENDPOINT) and evidence
 *   collection (COLLECT_ARTEFACT). The release of an isolation stays under
 *   Reversals; the collected bundle appears under Evidence uploads.
 * - Commands that need no approval (agent_command:issue): an approved query
 *   (RUN_APPROVED_QUERY, its rows shown here) and a folder scan (SCAN_PATH).
 * - Automatic quarantines reported by the device, with Restore (decision 11:
 *   one person with response:execute and a reason).
 *
 * Every parameter is a catalogue id or a local path the server validates;
 * nothing here can name a program or a script.
 */
import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { api } from '@/lib/api';
import { Card, Empty } from '@/components/ui';
import { useCaps } from '@/components/fleet/FleetShell';
import { Dialog, ErrorText, Gate, Notice, StatusPill, btn, btnPrimary, input, labelCls } from '@/components/fleet/parts';
import { ADMIN, CAP, type DeviceCommand, formatTime } from '@/lib/fleet-core';
import { fleet } from '@/lib/fleet';

const R = '/api/v1/response';

/** Approved query ids (agent collect module, internal/modules/collect/spec.go). */
const QUERY_IDS = ['processes', 'listening_ports', 'network_connections', 'logged_in_users', 'users', 'local_admins',
  'installed_software', 'services', 'scheduled_tasks', 'startup_items', 'kernel_modules', 'usb_devices', 'dns_cache', 'browser_extensions'];
/** Approved artefact ids (same file). */
const ARTEFACT_IDS = ['triage', 'process_hashes', 'autoruns', 'network_connections', 'scheduled_tasks', 'dns_cache',
  'linux_auth_log', 'windows_event_logs', 'prefetch_listing'];

interface ResponseAction {
  id: string; actionKey: string; actionType: string; targetId: string; status: string;
  requestedBy: string; approvedBy: string[]; parameters: Record<string, string>;
  createdAt: string; outcome: { detail?: string } | null;
}
interface GateResult { gate: string; passed: boolean; detail: string }
interface Preflight { decision: { allowed: boolean; results: GateResult[]; blockedBy: string[] } }
interface Quarantine {
  id: string; quarantine_id: string; outcome: string; file: { path: string; sha256: string; size: number };
  detection: { name: string; severity: string }; occurred_at: string; restorable: boolean;
  restore: { command_id: string; status: string } | null;
}

export function DeviceActions({ deviceId, revoked }: { deviceId: string; revoked: boolean }) {
  return (
    <>
      <ResponseActionsCard deviceId={deviceId} revoked={revoked} />
      <div className="grid grid-cols-2 gap-6">
        <QueryCard deviceId={deviceId} revoked={revoked} />
        <ScanCard deviceId={deviceId} revoked={revoked} />
      </div>
      <QuarantinesCard deviceId={deviceId} revoked={revoked} />
    </>
  );
}

function useMe() {
  const { data } = useQuery({ queryKey: ['me'], queryFn: () => api('/api/v1/auth/me') });
  return data as { userId?: string; displayName?: string } | undefined;
}

function ResponseActionsCard({ deviceId, revoked }: { deviceId: string; revoked: boolean }) {
  const { can } = useCaps();
  const me = useMe();
  const qc = useQueryClient();
  const [kind, setKind] = useState<'ISOLATE_ENDPOINT' | 'COLLECT_ARTEFACT'>('ISOLATE_ENDPOINT');
  const [artefactId, setArtefactId] = useState('triage');
  const [preflight, setPreflight] = useState<{ key: string; data: Preflight } | null>(null);
  const [note, setNote] = useState<string | null>(null);

  const actions = useQuery({
    queryKey: ['fleet', 'response-actions'],
    queryFn: () => api<{ items: ResponseAction[] }>(`${R}/actions`),
    enabled: can(CAP.caseRead), retry: false,
    refetchInterval: 15_000,
  });
  const mine = (actions.data?.items ?? []).filter((a) => a.targetId === deviceId).slice(0, 20);
  const refresh = () => {
    qc.invalidateQueries({ queryKey: ['fleet', 'response-actions'] });
    qc.invalidateQueries({ queryKey: ['fleet', 'device', deviceId] });
  };

  const propose = useMutation({
    mutationFn: () => api<ResponseAction>(`${R}/actions`, { method: 'POST', body: JSON.stringify({
      actionType: kind, targetType: 'endpoint', targetId: deviceId, automationLevel: 'one_click_approve',
      parameters: kind === 'COLLECT_ARTEFACT' ? { artefactId } : {},
    }) }),
    onSuccess: (a) => { setNote(`Proposed ${a.actionKey}. Another person with response:approve must approve it before it can be executed.`); refresh(); },
  });
  const approve = useMutation({
    mutationFn: (key: string) => api(`${R}/actions/${encodeURIComponent(key)}/approve`, { method: 'POST' }),
    onSuccess: (_d, key) => { setNote(`Approved ${key}.`); refresh(); },
  });
  const check = useMutation({
    mutationFn: (key: string) => api<Preflight>(`${R}/actions/${encodeURIComponent(key)}/preflight`),
    onSuccess: (data, key) => setPreflight({ key, data }),
  });
  const execute = useMutation({
    mutationFn: (key: string) => api<{ dispatch?: { dispatched: boolean; detail: string } }>(`${R}/actions/${encodeURIComponent(key)}/execute`, { method: 'POST' }),
    onSuccess: (r, key) => { setNote(`${key}: ${r.dispatch?.detail ?? 'executed'}`); refresh(); },
  });
  const error = propose.error || approve.error || check.error || execute.error;
  // The agent does not report isolation in its heartbeat yet
  // (docs/agent/proposals/local-stack-heartbeat-isolated.md): derive it
  // from the newest succeeded isolate / release command.
  const commands = useCommands(deviceId);
  const lastIso = (commands.data ?? []).find((c) => ['ISOLATE_ENDPOINT', 'RELEASE_ISOLATION'].includes(c.type) && c.status === 'succeeded');

  return (
    <Card title="Response actions (approval flow)">
      <p className="text-xs text-slate-500 mb-3">
        Isolate the device or collect evidence from it through the response flow: one person proposes, <b>another person</b>{' '}
        with <span className="mono">response:approve</span> approves, then someone with <span className="mono">response:execute</span>{' '}
        executes once all eight decision gates pass. The command appears under Recent commands; undo an isolation under Reversals.
      </p>
      <form className="flex flex-wrap items-end gap-3 mb-4" onSubmit={(e) => { e.preventDefault(); setNote(null); propose.mutate(); }}>
        <div>
          <label htmlFor="ra-kind" className={labelCls}>Action</label>
          <select id="ra-kind" className={input} value={kind} onChange={(e) => setKind(e.target.value as typeof kind)}>
            <option value="ISOLATE_ENDPOINT">Isolate endpoint (network)</option>
            <option value="COLLECT_ARTEFACT">Collect evidence (artefact)</option>
          </select>
        </div>
        {kind === 'COLLECT_ARTEFACT' && (
          <div>
            <label htmlFor="ra-artefact" className={labelCls}>Artefact</label>
            <select id="ra-artefact" className={input} value={artefactId} onChange={(e) => setArtefactId(e.target.value)}>
              {ARTEFACT_IDS.map((a) => <option key={a} value={a}>{a}</option>)}
            </select>
          </div>
        )}
        <Gate allowed={can('response:recommend')} capability="response:recommend">
          <button type="submit" className={btnPrimary} disabled={revoked || propose.isPending}>
            {propose.isPending ? 'Proposing…' : 'Propose'}
          </button>
        </Gate>
      </form>
      {lastIso?.type === 'ISOLATE_ENDPOINT' && (
        <Notice tone="warn" title="Isolated (from its last command).">
          ISOLATE_ENDPOINT succeeded {formatTime(lastIso.finished_at ?? lastIso.issued_at)}: the device reaches only the control
          plane. Release it under Reversals below.
        </Notice>
      )}
      {note && <Notice tone="info">{note}</Notice>}
      <ErrorText error={error} />
      {!can(CAP.caseRead) ? <Empty message="Listing response actions needs case:read." /> : !mine.length ? (
        <Empty message="No response actions for this device yet." />
      ) : (
        <table className="data mt-3">
          <thead><tr><th>Action</th><th>Type</th><th>Status</th><th>Approved by</th><th>Outcome</th><th /></tr></thead>
          <tbody>
            {mine.map((a) => {
              const own = !!me?.userId && a.requestedBy === me.userId;
              const open = ['proposed', 'approved', 'awaiting_approval'].includes(a.status);
              return (
                <tr key={a.id}>
                  <td className="mono">{a.actionKey}<div className="text-slate-400">{formatTime(a.createdAt)}</div></td>
                  <td className="mono">{a.actionType}{a.parameters?.artefactId ? ` (${a.parameters.artefactId})` : ''}</td>
                  <td><StatusPill status={a.status} /></td>
                  <td className="text-xs">{a.approvedBy?.length ? `${a.approvedBy.length} approver(s)` : '—'}</td>
                  <td className="text-xs text-slate-600 max-w-xs">{a.outcome?.detail ?? '—'}</td>
                  <td className="text-right whitespace-nowrap space-x-1">
                    {open && (
                      <Gate allowed={can('response:approve')} capability="response:approve">
                        <button className={btn} disabled={own || approve.isPending} title={own ? 'You proposed it: approval must come from another person' : undefined}
                          onClick={() => { setNote(null); approve.mutate(a.actionKey); }}>Approve</button>
                      </Gate>
                    )}
                    <button className={btn} onClick={() => check.mutate(a.actionKey)}>Gates</button>
                    {open && (
                      <Gate allowed={can(CAP.respond)} capability={CAP.respond}>
                        <button className={btnPrimary} disabled={revoked || !a.approvedBy?.length || execute.isPending}
                          title={!a.approvedBy?.length ? 'Needs an approval first' : undefined}
                          onClick={() => { setNote(null); execute.mutate(a.actionKey); }}>Execute</button>
                      </Gate>
                    )}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      )}
      <Dialog open={!!preflight} title={`Decision gates · ${preflight?.key ?? ''}`} onClose={() => setPreflight(null)}>
        {preflight && (
          <div className="space-y-2 text-sm">
            <Notice tone={preflight.data.decision.allowed ? 'good' : 'warn'}>
              {preflight.data.decision.allowed ? 'All gates pass: it can be executed.' : `Blocked by: ${preflight.data.decision.blockedBy.join(', ')}`}
            </Notice>
            <ul className="space-y-1">
              {preflight.data.decision.results.map((g) => (
                <li key={g.gate}><span className={g.passed ? 'text-emerald-700' : 'text-red-700'}>{g.passed ? '✓' : '✗'}</span>{' '}
                  <span className="mono">{g.gate}</span>: <span className="text-slate-600">{g.detail}</span></li>
              ))}
            </ul>
            <div className="flex justify-end"><button className={btn} onClick={() => setPreflight(null)}>Close</button></div>
          </div>
        )}
      </Dialog>
    </Card>
  );
}

function useCommands(deviceId: string) {
  return useQuery({
    queryKey: ['fleet', 'device', deviceId, 'commands'], queryFn: () => fleet.deviceCommands(deviceId, 100), retry: false,
    refetchInterval: (q) => ((q.state.data ?? []) as DeviceCommand[]).some((c) => ['queued', 'delivered', 'accepted'].includes(c.status)) ? 5_000 : false,
  });
}

function issue(deviceId: string, type: string, params: Record<string, string>) {
  return api(`${ADMIN}/devices/${encodeURIComponent(deviceId)}/commands`, { method: 'POST', body: JSON.stringify({ type, params }) });
}

function QueryCard({ deviceId, revoked }: { deviceId: string; revoked: boolean }) {
  const { can } = useCaps();
  const qc = useQueryClient();
  const [queryId, setQueryId] = useState('processes');
  const commands = useCommands(deviceId);
  const run = useMutation({
    mutationFn: () => issue(deviceId, 'RUN_APPROVED_QUERY', { queryId }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['fleet', 'device', deviceId, 'commands'] }),
  });
  const last = (commands.data ?? []).find((c) => c.type === 'RUN_APPROVED_QUERY');
  const rows = ((last?.result?.output as { rows?: Record<string, unknown>[] } | undefined)?.rows ?? []);
  const cols = Array.from(new Set(rows.slice(0, 20).flatMap((r) => Object.keys(r)))).slice(0, 6);
  return (
    <Card title="Run an approved query">
      <form className="flex items-end gap-3 mb-3" onSubmit={(e) => { e.preventDefault(); run.mutate(); }}>
        <div className="flex-1">
          <label htmlFor="q-id" className={labelCls}>Query (approved catalogue)</label>
          <select id="q-id" className={input} value={queryId} onChange={(e) => setQueryId(e.target.value)}>
            {QUERY_IDS.map((q) => <option key={q} value={q}>{q}</option>)}
          </select>
        </div>
        <Gate allowed={can(CAP.issueCommand)} capability={CAP.issueCommand}>
          <button type="submit" className={btnPrimary} disabled={revoked || run.isPending}>{run.isPending ? 'Sending…' : 'Run query'}</button>
        </Gate>
      </form>
      <ErrorText error={run.error} />
      {!last ? <Empty message="No query run yet." /> : (
        <div className="text-xs space-y-2">
          <div><span className="mono">{last.params?.queryId}</span> · <StatusPill status={last.status} /> · {last.result?.detail ?? 'waiting for the device'}</div>
          {rows.length > 0 && (
            <div className="max-h-72 overflow-auto border border-slate-200 rounded">
              <table className="data">
                <thead><tr>{cols.map((c) => <th key={c}>{c}</th>)}</tr></thead>
                <tbody>
                  {rows.slice(0, 200).map((r, i) => (
                    <tr key={i}>{cols.map((c) => <td key={c} className="mono max-w-[14rem] truncate">{String(r[c] ?? '')}</td>)}</tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}
    </Card>
  );
}

function ScanCard({ deviceId, revoked }: { deviceId: string; revoked: boolean }) {
  const { can } = useCaps();
  const qc = useQueryClient();
  const [path, setPath] = useState('');
  const commands = useCommands(deviceId);
  const scan = useMutation({
    mutationFn: () => issue(deviceId, 'SCAN_PATH', { path: path.trim() }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['fleet', 'device', deviceId, 'commands'] }),
  });
  const last = (commands.data ?? []).find((c) => c.type === 'SCAN_PATH');
  return (
    <Card title="Scan a folder">
      <p className="text-xs text-slate-500 mb-3">
        Malware scan of one folder on the device (prevent module). With the pilot policy a high or critical detection is
        quarantined automatically and listed under Automatic quarantines.
      </p>
      <form className="flex items-end gap-3 mb-3" onSubmit={(e) => { e.preventDefault(); scan.mutate(); }}>
        <div className="flex-1">
          <label htmlFor="scan-path" className={labelCls}>Absolute folder path on the device</label>
          <input id="scan-path" className={`${input} mono`} placeholder="C:\siq-marker  or  /tmp/siq-marker" value={path}
            onChange={(e) => setPath(e.target.value)} maxLength={1024} required />
        </div>
        <Gate allowed={can(CAP.issueCommand)} capability={CAP.issueCommand}>
          <button type="submit" className={btnPrimary} disabled={revoked || !path.trim() || scan.isPending}>Scan</button>
        </Gate>
      </form>
      <ErrorText error={scan.error} />
      {last && <div className="text-xs"><span className="mono">{last.params?.path}</span> · <StatusPill status={last.status} /> · {last.result?.detail ?? 'waiting for the device'}</div>}
    </Card>
  );
}

function QuarantinesCard({ deviceId, revoked }: { deviceId: string; revoked: boolean }) {
  const { can } = useCaps();
  const qc = useQueryClient();
  const [target, setTarget] = useState<Quarantine | null>(null);
  const [reason, setReason] = useState('');
  const list = useQuery({
    queryKey: ['fleet', 'device', deviceId, 'quarantines'],
    queryFn: () => api<{ items: Quarantine[] }>(`${ADMIN}/devices/${encodeURIComponent(deviceId)}/quarantines`),
    retry: false, refetchInterval: 10_000,
  });
  const restore = useMutation({
    mutationFn: (q: Quarantine) => api(`${ADMIN}/devices/${encodeURIComponent(deviceId)}/quarantines/${encodeURIComponent(q.quarantine_id)}/restore`,
      { method: 'POST', body: JSON.stringify({ reason: reason.trim() }) }),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ['fleet', 'device', deviceId] }); setTarget(null); setReason(''); },
  });
  const items = list.data?.items ?? [];
  return (
    <Card title="Automatic quarantines">
      <ErrorText error={list.error} />
      {!items.length ? <Empty message="No file quarantined on this device." hint="Files the prevent module quarantined on its own appear here." /> : (
        <table className="data">
          <thead><tr><th>File</th><th>Detection</th><th>When</th><th>Outcome</th><th>Restore</th><th /></tr></thead>
          <tbody>
            {items.map((q) => (
              <tr key={q.id}>
                <td className="mono text-xs max-w-xs break-all">{q.file?.path}<div className="text-slate-400">{q.quarantine_id}</div></td>
                <td className="text-xs">{q.detection?.name} <span className="text-slate-400">{q.detection?.severity}</span></td>
                <td className="text-xs text-slate-500">{formatTime(q.occurred_at)}</td>
                <td><StatusPill status={q.outcome} /></td>
                <td>{q.restore ? <StatusPill status={q.restore.status} /> : '—'}</td>
                <td className="text-right">
                  {q.restorable && !q.restore && (
                    <Gate allowed={can(CAP.respond)} capability={CAP.respond}>
                      <button className={btn} disabled={revoked} onClick={() => setTarget(q)}>Restore…</button>
                    </Gate>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      <Dialog open={!!target} title="Restore quarantined file" onClose={() => { setTarget(null); restore.reset(); }}>
        {target && (
          <form className="space-y-3 text-sm" onSubmit={(e) => { e.preventDefault(); restore.mutate(target); }}>
            <p>Put <span className="mono break-all">{target.file?.path}</span> back where it was. Only for a false positive; audited with your reason.</p>
            <div>
              <label htmlFor="restore-reason" className={labelCls}>Reason (required)</label>
              <textarea id="restore-reason" className={input} rows={3} value={reason} onChange={(e) => setReason(e.target.value)} maxLength={500} required />
            </div>
            <ErrorText error={restore.error} />
            <div className="flex justify-end gap-2">
              <button type="button" className={btn} onClick={() => setTarget(null)}>Cancel</button>
              <button type="submit" className={btnPrimary} disabled={!reason.trim() || restore.isPending}>Restore file</button>
            </div>
          </form>
        )}
      </Dialog>
    </Card>
  );
}

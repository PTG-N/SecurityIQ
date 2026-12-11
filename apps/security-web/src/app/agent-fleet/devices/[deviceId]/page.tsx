'use client';

import Link from 'next/link';
import { useState } from 'react';
import { useParams } from 'next/navigation';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Card, Empty, Loading, Stat } from '@/components/ui';
import { FleetShell, useCaps } from '@/components/fleet/FleetShell';
import {
  Dialog, ErrorText, Gate, HealthPill, Notice, Problems, QueryState, StatePill, StatusPill,
  btn, btnDanger, btnPrimary, input, labelCls,
} from '@/components/fleet/parts';
import { EvidenceTable } from '@/components/fleet/EvidenceTable';
import { DeviceActions } from '@/components/fleet/DeviceActions';
import { fleet } from '@/lib/fleet';
import {
  ADMIN, CAP, type DeviceCommand, type DeviceRevoked, type ReversalCandidate, actionKeyMap, commandTimeline,
  deviceIsolation, deviceStates, errorStatus, formatBytes, isolationSummary, formatTime, reversalCandidates, shortSha, validateReversal,
} from '@/lib/fleet-core';

function safeDecode(s: string): string {
  try { return decodeURIComponent(s); } catch { return s; }
}

export default function AgentFleetDevicePage() {
  const { deviceId: raw } = useParams<{ deviceId: string }>();
  const deviceId = safeDecode(raw ?? '');
  const { can } = useCaps();
  const qc = useQueryClient();

  const device = useQuery({ queryKey: ['fleet', 'device', deviceId], queryFn: () => fleet.device(deviceId), retry: false });
  const commands = useQuery({
    queryKey: ['fleet', 'device', deviceId, 'commands'], queryFn: () => fleet.deviceCommands(deviceId, 100), retry: false,
    // Accepted commands finish later: keep polling while any is open.
    refetchInterval: (q) => ((q.state.data ?? []) as DeviceCommand[]).some((c) => ['queued', 'delivered', 'accepted'].includes(c.status)) ? 15_000 : false,
  });
  const actions = useQuery({
    queryKey: ['fleet', 'response-actions'], queryFn: fleet.responseActions, retry: false, enabled: can(CAP.caseRead),
  });

  const [revokeOpen, setRevokeOpen] = useState(false);
  const [reversal, setReversal] = useState<ReversalCandidate | 'manual' | null>(null);

  if (device.isLoading) return <FleetShell title="Agent Fleet · Device"><Loading /></FleetShell>;
  if (device.isError || !device.data) {
    return (
      <FleetShell title="Agent Fleet · Device" subtitle={deviceId}>
        {errorStatus(device.error) === 404
          ? <Empty message="This device has no enrolled SecurityIQ agent." hint="Check the device id, or look under Endpoints for devices reported by other agents." />
          : <QueryState q={device} route={`GET ${ADMIN}/devices/:deviceId`} capability={CAP.read} />}
      </FleetShell>
    );
  }

  const d = device.data;
  const hb = d.heartbeat;
  // The server's resolution: the agent's heartbeat report, else (agents that
  // do not report it) the newest succeeded isolate / release command.
  const isolation = deviceIsolation(d);
  const states = deviceStates(d);
  const cmds = commands.data ?? [];
  const candidates = reversalCandidates(cmds, actionKeyMap(actions.data));
  const revoked = d.agent.status === 'revoked';
  const refresh = () => qc.invalidateQueries({ queryKey: ['fleet', 'device', deviceId] });

  return (
    <FleetShell
      title={d.agent.hostname}
      subtitle={deviceId}
      actions={
        <div className="flex items-center gap-2">
          <Link href={`/endpoints/${encodeURIComponent(deviceId)}`} className={btn}>Events and risk</Link>
          {!revoked && (
            <Gate allowed={can(CAP.manage)} capability={CAP.manage}>
              <button className={btnDanger} onClick={() => setRevokeOpen(true)}>Revoke device</button>
            </Gate>
          )}
        </div>
      }
    >
      <div className="flex flex-wrap gap-2" aria-label="Device state">{states.map((s) => <StatePill key={s} state={s} />)}</div>

      {revoked && <Notice tone="warn" title="Revoked.">This device's calls are refused, its certificates are revoked and its key cannot re-enrol.</Notice>}
      {d.commandKey?.needsReenrolment && (
        <Notice tone="bad" title="Re-enrolment needed.">
          The device never reported the rotated command key within the 24-hour grace period. It refuses commands and policy
          signed with the new key until it is re-enrolled with a fresh token.
        </Notice>
      )}
      {isolation.isolated && (
        <Notice tone="warn" title="Isolated.">
          {isolationSummary(isolation)}
          {isolation.since && <> Since {formatTime(isolation.since)}.</>}{' '}
          {revoked ? (
            <>A revoked device can no longer receive RELEASE_ISOLATION: a local administrator must remove the isolation.</>
          ) : (
            <>The device reaches only the control plane and the allowed hosts. Release it under{' '}
              <a href="#reversals" className="underline">Reversals</a> below.</>
          )}
        </Notice>
      )}

      <div className="grid grid-cols-4 gap-4">
        <Stat label="Agent version" value={<span className="text-lg">{d.agent.agentVersion}</span>} sub={`${d.agent.platform} · key ${d.agent.keyBackend}`} />
        <Stat label="Last heartbeat" value={<span className="text-lg">{formatTime(hb?.receivedAt ?? d.agent.lastHeartbeatAt)}</span>} sub={`Enrolled ${formatTime(d.agent.enrolledAt)}`} />
        <Stat label="Policy" value={<span className="text-lg">{d.policy.applied ?? '—'} / {d.policy.latest ?? '—'}</span>}
          sub={`applied / target · group ${d.agent.deviceGroup ?? 'default'}`}
          tone={d.policy.errors && Object.keys(d.policy.errors).length ? 'bad' : d.policy.applied === d.policy.latest ? 'good' : 'warn'} />
        <Stat label="Resources" value={<span className="text-lg">{hb ? `${Number(hb.cpuPercent).toFixed(1)}% · ${formatBytes(hb.rssBytes)}` : '—'}</span>}
          sub={hb ? `spool ${hb.spoolDepth} · dropped ${hb.eventsDropped} · skew ${hb.clockSkewMs} ms` : 'No heartbeat yet'} />
      </div>

      {d.policy.aheadOfTarget && (
        <Notice tone="info">The device applied a higher policy version than its target; agents never go down a version. Publish a new policy for its group to move it.</Notice>
      )}
      {d.policy.errors && Object.keys(d.policy.errors).length > 0 && (
        <Notice tone="bad" title="Policy refused by modules:">
          {Object.entries(d.policy.errors).map(([m, e]) => <div key={m}><span className="mono">{m}</span>: {e}</div>)}
        </Notice>
      )}

      <div className="grid grid-cols-3 gap-6">
        <Card title="Module health" className="col-span-2">
          {!hb?.moduleHealth?.length ? <Empty message="No module health reported yet." /> : (
            <table className="data">
              <thead><tr><th>Module</th><th>State</th><th>Detail</th><th>Since</th></tr></thead>
              <tbody>
                {hb.moduleHealth.map((m) => (
                  <tr key={m.module}>
                    <td className="font-medium">{m.module}</td>
                    <td><HealthPill state={m.state} /></td>
                    <td className="text-xs text-slate-600">{m.detail || '—'}</td>
                    <td className="text-xs text-slate-500">{formatTime(m.since)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </Card>
        <Card title="Command key and releases">
          <dl className="text-sm space-y-2">
            <div className="flex justify-between gap-2"><dt className="text-slate-500">Reported key</dt><dd className="mono">{shortSha(d.commandKey?.reportedSha256)}</dd></div>
            <div className="flex justify-between gap-2"><dt className="text-slate-500">Needs re-enrolment</dt><dd>{d.commandKey?.needsReenrolment ? 'yes' : 'no'}</dd></div>
            {Object.entries(hb?.artifactsHeld ?? {}).map(([kind, v]) => (
              <div key={kind} className="flex justify-between gap-2">
                <dt className="text-slate-500 text-xs">{kind.replace('ARTIFACT_KIND_', '').toLowerCase()}</dt>
                <dd className="mono">{v.version}</dd>
              </div>
            ))}
          </dl>
        </Card>
      </div>

      <DeviceActions deviceId={deviceId} revoked={revoked} />

      <Card title="Reversals" className="scroll-mt-4" action={
        <Gate allowed={can(CAP.respond)} capability={CAP.respond}>
          <button className={btn} disabled={revoked} onClick={() => setReversal('manual')}>Reverse by action key…</button>
        </Gate>
      }>
        <div id="reversals" />
        <p className="text-xs text-slate-500 mb-3">
          Release isolation, unblock a hash or process, or restore a quarantined file: the undo of one earlier, approved response
          action on this device. One person with <span className="mono">response:execute</span> and a written reason (decision 11);
          audited as <span className="mono">agent.reversal_issued</span>. To isolate or take any other response action, use the{' '}
          <Link href="/endpoint-security" className="text-sky-700 hover:underline">response flow</Link> with its approval gates.
        </p>
        <QueryState q={commands} route={`GET ${ADMIN}/devices/:deviceId/commands`} capability={CAP.read} />
        {commands.data && (!candidates.length ? <Empty message="No reversible response actions on this device." /> : (
          <table className="data">
            <thead><tr><th>Original</th><th>Response action</th><th>Issued</th><th>Status</th><th>Reversal</th><th /></tr></thead>
            <tbody>
              {candidates.map((c) => (
                <tr key={c.original.id}>
                  <td className="mono">{c.original.type}</td>
                  <td className="mono">{c.actionKey ?? <span className="text-slate-400">unknown key</span>}</td>
                  <td className="text-xs text-slate-500">{formatTime(c.original.issued_at)}</td>
                  <td><StatusPill status={c.original.status} /></td>
                  <td>{c.existing ? <span className="text-xs">{c.existing.type} <StatusPill status={c.existing.status} /></span> : '—'}</td>
                  <td className="text-right">
                    {!c.existing && (
                      <Gate allowed={can(CAP.respond)} capability={CAP.respond}>
                        <button className={btnPrimary} disabled={revoked} onClick={() => setReversal(c)}>
                          {c.reversalType === 'RELEASE_ISOLATION' ? 'Release isolation' : c.reversalType.replace('_', ' ').toLowerCase()}
                        </button>
                      </Gate>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        ))}
      </Card>

      <Card title="Recent commands">
        <QueryState q={commands} route={`GET ${ADMIN}/devices/:deviceId/commands`} capability={CAP.read} />
        {commands.data && (!cmds.length ? <Empty message="No commands issued to this device." /> : (
          <table className="data">
            <thead><tr><th>Command</th><th>Status</th><th>Lifecycle</th><th>Result</th><th>Issued by</th></tr></thead>
            <tbody>
              {cmds.map((c) => (
                <tr key={c.id}>
                  <td><div className="mono">{c.type}</div><div className="mono text-slate-400">{c.id}</div></td>
                  <td><StatusPill status={c.status} /></td>
                  <td>
                    <ol className="text-xs space-y-0.5">
                      {commandTimeline(c).map((s) => (
                        <li key={s.step} className={s.done ? 'text-slate-700' : 'text-slate-400'}>
                          {s.done ? '●' : '○'} {s.step} {s.at ? <span className="text-slate-400">{formatTime(s.at)}</span> : null}
                        </li>
                      ))}
                      {c.status === 'accepted' && c.final_deadline_at && (
                        <li className="text-amber-700">final result due by {formatTime(c.final_deadline_at)}</li>
                      )}
                    </ol>
                  </td>
                  <td className="text-xs text-slate-600 max-w-xs">
                    {c.result?.detail || '—'}
                    {c.result?.module ? <div className="text-slate-400">module {c.result.module}</div> : null}
                  </td>
                  <td className="text-xs text-slate-500">{c.issued_by}</td>
                </tr>
              ))}
            </tbody>
          </table>
        ))}
      </Card>

      <Card title="Evidence uploads">
        <EvidenceTable deviceId={deviceId} />
      </Card>

      <Card title="Certificates">
        {!d.certificates.length ? <Empty message="No certificates." /> : (
          <table className="data">
            <thead><tr><th>Serial</th><th>Status</th><th>Valid</th><th>Revoked</th></tr></thead>
            <tbody>
              {d.certificates.map((c) => (
                <tr key={c.id}>
                  <td className="mono">{c.serial ?? '—'}<div className="text-slate-400">{shortSha(c.fingerprintSha256)}</div></td>
                  <td><StatusPill status={c.status} /></td>
                  <td className="text-xs text-slate-500">{formatTime(c.notBefore)} → {formatTime(c.notAfter)}</td>
                  <td className="text-xs text-slate-500">{c.revokedAt ? `${formatTime(c.revokedAt)}: ${c.revocationReason ?? ''}` : '—'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Card>

      <RevokeDialog open={revokeOpen} onClose={() => setRevokeOpen(false)} deviceId={deviceId}
        hostname={d.agent.hostname} isolated={isolation.isolated} onDone={refresh} />
      <ReversalDialog candidate={reversal} onClose={() => setReversal(null)} deviceId={deviceId} onDone={refresh} />
    </FleetShell>
  );
}

function RevokeDialog({ open, onClose, deviceId, hostname, isolated, onDone }: {
  open: boolean; onClose: () => void; deviceId: string; hostname: string; isolated: boolean; onDone: () => void;
}) {
  const [reason, setReason] = useState('');
  const [confirm, setConfirm] = useState('');
  const [result, setResult] = useState<DeviceRevoked | null>(null);
  const revoke = useMutation({
    mutationFn: () => fleet.revokeDevice(deviceId, reason.trim()),
    onSuccess: (r) => { setResult(r); onDone(); },
  });
  const close = () => { setReason(''); setConfirm(''); setResult(null); revoke.reset(); onClose(); };
  return (
    <Dialog open={open} title={`Revoke ${hostname}`} onClose={close}>
      {result ? (
        <div className="space-y-3 text-sm">
          <Notice tone="good">
            Revoked. {result.certificates_revoked} certificate(s) revoked, {result.commands_closed} open command(s) closed,{' '}
            {result.response_actions_failed} waiting response action(s) failed.
          </Notice>
          {result.warning && <Notice tone="warn">{result.warning}</Notice>}
          <div className="flex justify-end"><button className={btn} onClick={close}>Close</button></div>
        </div>
      ) : (
        <form className="space-y-3 text-sm" onSubmit={(e) => { e.preventDefault(); revoke.mutate(); }}>
          <p>For a lost or compromised device. Every call from it is refused, every certificate is revoked and its key can never
            enrol again, with any token. This cannot be undone: a reinstalled agent enrols as a new device.</p>
          {isolated && (
            <Notice tone="warn" title="The device is isolated.">
              A revoked device can no longer receive RELEASE_ISOLATION: it stays isolated until a local administrator removes it
              or the machine is reimaged. Release isolation first unless keeping it cut off is the intent.
            </Notice>
          )}
          <div>
            <label htmlFor="revoke-reason" className={labelCls}>Reason (audited)</label>
            <input id="revoke-reason" className={input} value={reason} onChange={(e) => setReason(e.target.value)} maxLength={500} required />
          </div>
          <div>
            <label htmlFor="revoke-confirm" className={labelCls}>Type the hostname to confirm</label>
            <input id="revoke-confirm" className={`${input} mono`} value={confirm} onChange={(e) => setConfirm(e.target.value)} autoComplete="off" />
          </div>
          <ErrorText error={revoke.error} />
          <div className="flex justify-end gap-2">
            <button type="button" className={btn} onClick={close}>Cancel</button>
            <button type="submit" className={btnDanger} disabled={!reason.trim() || confirm !== hostname || revoke.isPending}>
              {revoke.isPending ? 'Revoking…' : 'Revoke device'}
            </button>
          </div>
        </form>
      )}
    </Dialog>
  );
}

function ReversalDialog({ candidate, onClose, deviceId, onDone }: {
  candidate: ReversalCandidate | 'manual' | null; onClose: () => void; deviceId: string; onDone: () => void;
}) {
  const known = candidate && candidate !== 'manual' ? candidate : null;
  const [key, setKey] = useState('');
  const [reason, setReason] = useState('');
  const [errors, setErrors] = useState<string[]>([]);
  const effectiveKey = known?.actionKey ?? key;
  const reverse = useMutation({
    mutationFn: (v: { key: string; reason: string }) => fleet.reverse(deviceId, v.key, v.reason),
    onSuccess: () => onDone(),
  });
  const close = () => { setKey(''); setReason(''); setErrors([]); reverse.reset(); onClose(); };
  const title = known ? (known.reversalType === 'RELEASE_ISOLATION' ? 'Release isolation' : `Reverse ${known.original.type}`) : 'Reverse a response action';
  return (
    <Dialog open={!!candidate} title={title} onClose={close}>
      {reverse.data ? (
        <div className="space-y-3 text-sm">
          <Notice tone="good">
            {reverse.data.type} issued (command <span className="mono">{reverse.data.id}</span>, {reverse.data.status}). The agent's
            result appears under Recent commands.
          </Notice>
          <div className="flex justify-end"><button className={btn} onClick={close}>Close</button></div>
        </div>
      ) : (
        <form className="space-y-3 text-sm" onSubmit={(e) => {
          e.preventDefault();
          const v = validateReversal(effectiveKey, reason);
          if (!v.ok) { setErrors(v.errors); return; }
          setErrors([]);
          reverse.mutate(v.value);
        }}>
          {known ? (
            <p>Undo <span className="mono">{known.original.type}</span> (command <span className="mono">{known.original.id}</span>
              {known.actionKey ? <>, action <span className="mono">{known.actionKey}</span></> : null}). Parameters are taken from
              the original by the server, never from this form.</p>
          ) : (
            <p>Enter the key of the earlier approved response action on this device (isolate, block hash, block process or
              quarantine). Parameters are taken from the original by the server.</p>
          )}
          {(!known || !known.actionKey) && (
            <div>
              <label htmlFor="rev-key" className={labelCls}>Response action key</label>
              <input id="rev-key" className={`${input} mono`} value={key} onChange={(e) => setKey(e.target.value)} maxLength={64} required />
              {known && <p className="text-xs text-slate-500 mt-1">The key could not be looked up (needs case:read); copy it from the response flow.</p>}
            </div>
          )}
          <div>
            <label htmlFor="rev-reason" className={labelCls}>Reason (required)</label>
            <textarea id="rev-reason" className={input} rows={3} value={reason} onChange={(e) => setReason(e.target.value)} maxLength={500} required />
          </div>
          <Notice tone="info">
            Audit note: this is a single-person action under decision 11. Your name, the reason, the original action and the new
            command are recorded as <span className="mono">agent.reversal_issued</span>. No second approval is needed for the pilot.
          </Notice>
          <Problems errors={errors} />
          <ErrorText error={reverse.error} />
          <div className="flex justify-end gap-2">
            <button type="button" className={btn} onClick={close}>Cancel</button>
            <button type="submit" className={btnPrimary} disabled={reverse.isPending || !reason.trim()}>
              {reverse.isPending ? 'Issuing…' : title}
            </button>
          </div>
        </form>
      )}
    </Dialog>
  );
}

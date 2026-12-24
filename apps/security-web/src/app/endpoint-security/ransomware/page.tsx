'use client';

import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { PageHeader, Shell } from '@/components/Shell';
import { Card, Empty, Loading, Stat } from '@/components/ui';
import { SecuritySubnav } from '@/components/detect/kit';
import { useCaps } from '@/components/fleet/FleetShell';
import { ErrorText, HealthPill, Notice, StatusPill, btnPrimary, input, labelCls } from '@/components/fleet/parts';
import { CAP, formatTime } from '@/lib/fleet-core';
import { type GuardDetection, ransomware } from '@/lib/bitlocker';

const RULE_LABEL: Record<string, string> = {
  'ransomguard.mass_encryption': 'Mass encryption or renaming', 'ransomguard.shadow_copy_deletion': 'Shadow copy or backup deletion',
  'ransomguard.canary': 'Canary file changed',
};
const ms = (v: number | null) => (v === null ? '—' : v >= 1000 ? `${(v / 1000).toFixed(1)} s` : `${v} ms`);

/**
 * Endpoint Security → Ransomware: the SecurityIQ ransomware guard (decision
 * 17, SME EPP-04; docs/agent/BITLOCKER-RANSOMWARE.md 3). Detections with the
 * process tree it stopped, files changed before the stop and the measured
 * times, the guard's mode per device, and its policy.
 */
export default function RansomwarePage() {
  const { can, loading } = useCaps();
  const ov = useQuery({ queryKey: ['ransomware', 'overview'], queryFn: () => ransomware.overview(30), retry: false });
  const list = useQuery({ queryKey: ['ransomware', 'detections'], queryFn: () => ransomware.detections(30), retry: false });
  const devs = useQuery({ queryKey: ['ransomware', 'devices'], queryFn: ransomware.devices, retry: false });
  if (loading) return <Shell><PageHeader title="Ransomware" /><Loading /></Shell>;
  if (!can('behavior:read')) {
    return <Shell><PageHeader title="Ransomware" /><SecuritySubnav /><div className="p-8"><Empty message="Ransomware needs behavior:read." hint="This is a permission boundary." /></div></Shell>;
  }
  const o = ov.data;
  return (
    <Shell>
      <PageHeader title="Ransomware" subtitle="The SecurityIQ ransomware guard stops a process tree that encrypts or renames many files, deletes shadow copies or touches a canary file, quarantines its program, and can isolate the device." />
      <SecuritySubnav />
      <div className="p-8 space-y-6">
        {ov.isError && <ErrorText error={ov.error} />}
        {o && (
          <div className="grid grid-cols-2 md:grid-cols-5 gap-4">
            <Stat label="Detections" value={o.detections.total} tone={o.detections.total ? 'bad' : 'default'} sub={`${o.detections.devices} device(s), ${o.window_days} d`} />
            <Stat label="Stopped" value={o.detections.stopped} sub={`${o.detections.refused} refused by a guardrail, ${o.detections.detect_only} detect only`} />
            <Stat label="Stop time (median)" value={ms(o.measurements.stop_ms.median)} sub={`p95 ${ms(o.measurements.stop_ms.p95)}, max ${ms(o.measurements.stop_ms.max)}`} />
            <Stat label="Files seen before stop" value={o.measurements.files_seen_before_stop.median ?? '—'} sub={`max ${o.measurements.files_seen_before_stop.max ?? '—'}`} />
            <Stat label="Guard in protect mode" value={o.guard.protect} sub={`${o.guard.detect} detect, ${o.guard.not_reporting} not reporting, ${o.guard.degraded} degraded`} />
          </div>
        )}
        <Card title="Detections">
          {list.isLoading ? <Loading /> : (list.data ?? []).length === 0 ? <Empty message="No ransomware guard detections in 30 days." /> : (
            <div className="overflow-x-auto"><table className="w-full text-sm">
              <thead><tr className="text-left text-slate-500"><th className="py-2">When</th><th>Device</th><th>Detection</th><th>Process tree</th><th>Action</th><th>Files</th><th>Stop</th><th>Quarantine / isolation</th></tr></thead>
              <tbody>{(list.data ?? []).map((d: GuardDetection) => (
                <tr key={d.event_key} className="border-t border-slate-100 align-top">
                  <td className="py-2 text-xs">{formatTime(d.occurred_at)}</td>
                  <td>{d.hostname ?? d.device_id}</td>
                  <td>{RULE_LABEL[d.rule] ?? d.rule}<div className="text-xs text-slate-500">{d.pattern ?? (d.extensions.length ? `new extensions: ${d.extensions.join(', ')}` : '')}</div></td>
                  <td className="text-xs"><div className="mono">{d.process.name} ({d.process.pid ?? '?'})</div>{d.killed.length ? `${d.killed.filter((k) => k.outcome === 'terminated').length} of ${d.killed.length} stopped` : ''}</td>
                  <td><StatusPill status={d.stopped ? 'succeeded' : d.action === 'refused' ? 'rejected' : 'queued'} /> <span className="text-xs">{d.action}</span>{d.refusal ? <div className="text-xs text-slate-500 max-w-xs">{d.refusal}</div> : null}</td>
                  <td>{d.files_changed_before_stop ?? d.suspicious_files ?? '—'}</td>
                  <td className="text-xs">{ms(d.stop_ms)}<div className="text-slate-500">detect {ms(d.detect_ms)}</div></td>
                  <td className="text-xs">{d.quarantine ? `${d.quarantine.status}${d.quarantine.quarantine_id ? ` ${d.quarantine.quarantine_id}` : ''}` : '—'}<div>{d.isolation === 'recommended' ? 'isolation recommended: use Response → Isolate (two people)' : d.isolation}</div></td>
                </tr>))}
              </tbody></table></div>
          )}
        </Card>
        <Card title="Devices">
          {devs.isLoading ? <Loading /> : (
            <table className="w-full text-sm">
              <thead><tr className="text-left text-slate-500"><th className="py-2">Device</th><th>Guard</th><th>Mode</th><th>Last detection</th></tr></thead>
              <tbody>{(devs.data ?? []).map((d) => (
                <tr key={d.device_id} className="border-t border-slate-100">
                  <td className="py-2">{d.hostname} <span className="mono text-xs text-slate-500">{d.device_id}</span></td>
                  <td><HealthPill state={d.guard.state} title={d.guard.detail} /></td>
                  <td>{d.guard.mode ?? '—'}</td>
                  <td className="text-xs">{d.last_detection_at ? `${formatTime(d.last_detection_at)} ${RULE_LABEL[d.last_rule ?? ''] ?? ''}${d.last_stopped ? ' (stopped)' : ''}` : '—'}</td>
                </tr>))}
              </tbody>
            </table>
          )}
        </Card>
        <PolicyCard canWrite={can(CAP.configWrite)} />
      </div>
    </Shell>
  );
}

function PolicyCard({ canWrite }: { canWrite: boolean }) {
  const qc = useQueryClient();
  const q = useQuery({ queryKey: ['ransomware', 'policy'], queryFn: ransomware.policy, retry: false });
  const [text, setText] = useState<string | null>(null);
  const cur = q.data?.section ?? { enabled: false, mode: 'detect', window: '10s', min_files: 10, isolate: 'recommend', allow_processes: [] };
  const value = text ?? JSON.stringify(cur, null, 2);
  const publish = useMutation({ mutationFn: () => ransomware.publishPolicy(JSON.parse(value)), onSuccess: () => { setText(null); qc.invalidateQueries({ queryKey: ['ransomware'] }); } });
  return (
    <Card title="Guard policy (ransomguard section)">
      <Notice tone="info" title="Typed settings only">
        mode detect or protect; window 2-120 s; min_files 3-500; entropy_threshold 6.0-7.99; isolate off, recommend or auto (never on a protected device);
        allow_processes and allow_shadow_delete are absolute paths of backup, compression or build tools. Backup, 7-Zip, robocopy and build tools in their
        install folders are allowed already. Safe mode, the ransomware_guard kill switch and the circuit breaker leave the guard detecting only.
      </Notice>
      <label className={labelCls} htmlFor="rg-policy">Section (JSON)</label>
      <textarea id="rg-policy" className={`${input} mono`} rows={12} value={value} onChange={(e) => setText(e.target.value)} readOnly={!canWrite} />
      <ErrorText error={publish.error} />
      {canWrite && <button className={`${btnPrimary} mt-3`} onClick={() => publish.mutate()} disabled={publish.isPending}>Publish</button>}
      {publish.data && <p className="text-xs text-slate-500 mt-2">Published as policy version {publish.data.version}.</p>}
    </Card>
  );
}

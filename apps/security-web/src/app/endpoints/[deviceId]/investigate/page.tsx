'use client';

import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import Link from 'next/link';
import { useParams } from 'next/navigation';
import { useState } from 'react';
import { api, getToken } from '@/lib/api';
import { PageHeader, Shell } from '@/components/Shell';
import { Card, Loading } from '@/components/ui';
import { DataTable, ErrorLine, Pill, Tabs, buttonClass, fmt, inputClass, primaryButtonClass } from '@/components/detect/kit';

const BASE = process.env.NEXT_PUBLIC_API_URL || 'http://localhost:8000';
const TABS = [
  { id: 'timeline', label: 'Timeline' }, { id: 'detections', label: 'Detections' }, { id: 'events', label: 'Events' },
  { id: 'processes', label: 'Processes' }, { id: 'network', label: 'Network' }, { id: 'users', label: 'Users' },
  { id: 'persistence', label: 'Persistence' }, { id: 'iocs', label: 'IOCs' }, { id: 'malware', label: 'Malware' },
  { id: 'mitre', label: 'ATT&CK' }, { id: 'coverage', label: 'Coverage' }, { id: 'posture', label: 'Posture' }, { id: 'risk', label: 'Risk' },
  { id: 'response-capabilities', label: 'Response' }, { id: 'telemetry-profile', label: 'Telemetry profile' }, { id: 'agent-jobs', label: 'Agent jobs' },
];

function Raw({ data }: { data: unknown }) {
  return <pre className="text-xs bg-slate-50 border border-slate-200 rounded p-3 overflow-auto max-h-96">{JSON.stringify(data, null, 2)}</pre>;
}

export default function InvestigatePage() {
  const { deviceId } = useParams<{ deviceId: string }>();
  const qc = useQueryClient();
  const [tab, setTab] = useState('timeline');
  const base = `/api/v1/endpoints/${encodeURIComponent(deviceId)}`;
  const view = useQuery({ queryKey: ['inv', deviceId, tab], queryFn: () => api(`${base}/${tab}`) });
  const actions = useQuery({ queryKey: ['inv-actions', deviceId], queryFn: () => api('/api/v1/response/actions') });
  const d: any = view.data;
  const [exportErr, setExportErr] = useState<string | null>(null);

  async function download() {
    setExportErr(null);
    const res = await fetch(`${BASE}${base}/export`, { headers: { Authorization: `Bearer ${getToken() ?? ''}` } });
    if (!res.ok) { setExportErr(`Export failed (${res.status}): ${(await res.text()).slice(0, 300)}`); return; }
    const blob = await res.blob();
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = /filename="([^"]+)"/.exec(res.headers.get('content-disposition') ?? '')?.[1] ?? `${deviceId}.zip`;
    a.click();
    URL.revokeObjectURL(a.href);
  }

  // Agent jobs (read-only) and telemetry profile actions.
  const [job, setJob] = useState({ type: 'REFRESH_POLICY', queryId: 'processes', scope: 'quick', reason: '' });
  const queue = useMutation({ mutationFn: () => api(`${base}/agent-jobs`, { method: 'POST', body: JSON.stringify({ type: job.type, reason: job.reason,
    params: job.type === 'RUN_APPROVED_QUERY' ? { queryId: job.queryId } : job.type === 'SCAN_DEVICE' ? { scope: job.scope } : {} }) }),
  onSuccess: () => qc.invalidateQueries({ queryKey: ['inv', deviceId, 'agent-jobs'] }) });
  const check = useMutation({ mutationFn: () => api(`${base}/telemetry-profile/check`, { method: 'POST', body: '{}' }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['inv', deviceId, 'telemetry-profile'] }) });

  // Response action lifecycle: reject, cancel, resolve an unknown outcome.
  const [reason, setReason] = useState('');
  const lifecycle = useMutation({
    mutationFn: ({ key, op, outcome }: { key: string; op: string; outcome?: string }) => api(`/api/v1/response/actions/${key}/${op}`,
      { method: 'POST', body: JSON.stringify({ reason, ...(outcome ? { outcome } : {}) }) }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['inv-actions', deviceId] }),
  });
  const deviceActions = (actions.data?.items ?? []).filter((a: any) => a.targetId === deviceId);

  return (
    <Shell>
      <PageHeader title="Investigate" subtitle={`${deviceId}: everything the SecurityIQ agent on this device reported, and what was done.`}>
        <div className="flex gap-2">
          <Link className={buttonClass} href={`/endpoints/${deviceId}`}>Endpoint profile</Link>
          <button className={primaryButtonClass} onClick={download}>Export logs (ZIP)</button>
        </div>
      </PageHeader>
      <div className="p-8 space-y-6">
        {exportErr && <div className="text-sm text-red-700">{exportErr}</div>}
        <Tabs tabs={TABS} value={tab} onChange={setTab} />
        {view.isLoading && <Loading />}
        <ErrorLine error={view.error} />
        {d && tab === 'timeline' && <DataTable rows={d.items} columns={[{ key: 'at', label: 'When' }, { key: 'kind', label: 'Kind' }, { key: 'type', label: 'Type' },
          { key: 'severity', label: 'Severity', render: (r: any) => <Pill value={r.severity} /> }, { key: 'summary', label: 'Summary' }]} />}
        {d && tab === 'detections' && (<>
          <DataTable rows={d.items} columns={[{ key: 'at', label: 'When' }, { key: 'origin', label: 'Source' }, { key: 'rule', label: 'Rule' },
            { key: 'name', label: 'Name' }, { key: 'severity', label: 'Severity', render: (r: any) => <Pill value={r.severity} /> },
            { key: 'mitreTechnique', label: 'ATT&CK' },
            { key: 'x', label: '', render: (r: any) => <Link className="text-sky-700" href={`/endpoint-security/detections/${r.detectionKey}`}>Context</Link> }]} />
          <Card title="Correlated alerts"><DataTable rows={d.correlatedAlerts} columns={[{ key: 'alertKey', label: 'Alert' }, { key: 'title', label: 'Title' },
            { key: 'severity', label: 'Severity' }, { key: 'status', label: 'Status' }, { key: 'lastSeenAt', label: 'Last seen' }]} /></Card>
        </>)}
        {d && tab === 'events' && <DataTable rows={d.items} columns={[{ key: 'at', label: 'When' }, { key: 'type', label: 'Type' }, { key: 'module', label: 'Module' },
          { key: 'process', label: 'Process', render: (r: any) => r.process?.name ?? '—' }, { key: 'file', label: 'File', render: (r: any) => r.file?.path ?? '—' },
          { key: 'network', label: 'Network', render: (r: any) => (r.network ? `${r.network.domain ?? r.network.destinationIp ?? ''}:${r.network.destinationPort ?? ''}` : '—') },
          { key: 'user', label: 'User' }]} />}
        {d && tab === 'processes' && (<>
          <Card title="Running (started in the window)"><DataTable rows={d.running} columns={[{ key: 'pid', label: 'PID' }, { key: 'ppid', label: 'PPID' },
            { key: 'name', label: 'Name' }, { key: 'user', label: 'User' }, { key: 'commandLine', label: 'Command line' }, { key: 'startedAt', label: 'Started' }]} /></Card>
          <Card title="Posture snapshot"><DataTable rows={d.postureSnapshot} columns={[{ key: 'pid', label: 'PID' }, { key: 'name', label: 'Name' },
            { key: 'user', label: 'User' }, { key: 'observedAt', label: 'Observed' }]} /></Card>
          <p className="text-xs text-slate-500">{d.note}</p>
        </>)}
        {d && tab === 'network' && (<>
          <Card title="Remote endpoints"><DataTable rows={d.remotes} columns={[{ key: 'address', label: 'Address' }, { key: 'port', label: 'Port' },
            { key: 'count', label: 'Connections' }, { key: 'processes', label: 'Processes' }, { key: 'blocked', label: 'Blocked' }]} /></Card>
          <Card title="Domains"><DataTable rows={d.domains} columns={[{ key: 'domain', label: 'Domain' }, { key: 'count', label: 'Queries' }, { key: 'blocked', label: 'Blocked' }]} /></Card>
        </>)}
        {d && tab === 'users' && (<>
          <DataTable rows={d.users} columns={[{ key: 'user', label: 'User' }, { key: 'logons', label: 'Logons' }, { key: 'failures', label: 'Failures' },
            { key: 'lastLogon', label: 'Last logon' }, { key: 'lastFailure', label: 'Last failure' }, { key: 'sources', label: 'Sources' }]} />
          <Card title="Authentication"><DataTable rows={d.authentication} columns={[{ key: 'at', label: 'When' }, { key: 'type', label: 'Type' },
            { key: 'user', label: 'User' }, { key: 'outcome', label: 'Outcome' }, { key: 'sourceIp', label: 'From' }]} /></Card>
        </>)}
        {d && tab === 'persistence' && (<>
          <Card title="From telemetry"><DataTable rows={d.telemetry} columns={[{ key: 'at', label: 'When' }, { key: 'type', label: 'Type' },
            { key: 'x', label: 'Where', render: (r: any) => r.registry?.key ?? r.file?.path ?? '—' }, { key: 'p', label: 'Process', render: (r: any) => r.process?.name ?? '—' }]} /></Card>
          <Card title="Inventory changes"><DataTable rows={d.inventoryChanges} columns={[{ key: 'at', label: 'When' }, { key: 'change', label: 'Change' }, { key: 'item', label: 'Item' }]} /></Card>
          <Card title="Detections"><DataTable rows={d.detections} columns={[{ key: 'at', label: 'When' }, { key: 'name', label: 'Name' }, { key: 'severity', label: 'Severity' }]} /></Card>
        </>)}
        {d && tab === 'iocs' && (<>
          <p className="text-sm text-slate-600">Observed: {d.observed.hashes} hashes, {d.observed.ips} addresses, {d.observed.domains} domains.</p>
          <Card title="Threat-intelligence matches"><DataTable rows={d.threatIntelMatches} empty="No observed indicator matches the tenant's threat intelligence." columns={[
            { key: 'type', label: 'Type' }, { key: 'value', label: 'Value' }, { key: 'severity', label: 'Severity' }, { key: 'malware', label: 'Malware' }, { key: 'source', label: 'Source' }]} /></Card>
          <Card title="Hash-set matches"><DataTable rows={d.hashSetMatches} columns={[{ key: 'at', label: 'When' }, { key: 'path', label: 'File' }, { key: 'rule', label: 'Rule' }]} /></Card>
        </>)}
        {d && tab === 'malware' && (<>
          <DataTable rows={d.verdicts} columns={[{ key: 'at', label: 'When' }, { key: 'path', label: 'File' }, { key: 'verdict', label: 'Verdict', render: (r: any) => <Pill value={r.verdict} /> },
            { key: 'rule', label: 'Rule' }, { key: 'trigger', label: 'Trigger' }, { key: 'autoQuarantine', label: 'Auto-quarantine' }]} />
          <Card title="Quarantines"><DataTable rows={d.quarantines} columns={[{ key: 'at', label: 'When' }, { key: 'outcome', label: 'Outcome' }, { key: 'path', label: 'File' }, { key: 'quarantineId', label: 'Id' }]} /></Card>
        </>)}
        {d && tab === 'mitre' && <DataTable rows={d.techniques} columns={[{ key: 'techniqueId', label: 'Technique' }, { key: 'name', label: 'Name' },
          { key: 'tactic', label: 'Tactic' }, { key: 'hits', label: 'Hits' }, { key: 'lastSeen', label: 'Last seen' }]} />}
        {d && tab === 'coverage' && (<>
          <p className="text-sm">{d.coverage.healthy} of {d.coverage.expected} expected modules healthy ({d.coverage.percent}%).</p>
          <DataTable rows={d.modules} columns={[{ key: 'module', label: 'Module' }, { key: 'expected', label: 'Expected' },
            { key: 'state', label: 'State', render: (r: any) => <Pill value={r.state} /> }, { key: 'detail', label: 'Detail' }]} />
        </>)}
        {d && (tab === 'posture' || tab === 'risk') && <Raw data={d} />}
        {d && tab === 'response-capabilities' && <DataTable rows={d.items} columns={[{ key: 'type', label: 'Action' }, { key: 'module', label: 'Module' },
          { key: 'enforceable', label: 'Enforceable', render: (r: any) => <Pill value={r.enforceable ? 'healthy' : 'unavailable'} /> },
          { key: 'needsApproval', label: 'Needs approval' }, { key: 'reasons', label: 'Why not' }]} />}
        {d && tab === 'telemetry-profile' && (<>
          <div className="flex gap-2 items-center"><Pill value={d.state} />
            <span className="text-sm">{d.activeProfile ? `Profile v${d.activeProfile.version} ${d.activeProfile.name}` : 'No profile active for this group.'}</span>
            <button className={buttonClass} onClick={() => check.mutate()}>Check now</button></div>
          <ErrorLine error={check.error} />
          <Raw data={d} />
        </>)}
        {d && tab === 'agent-jobs' && (<>
          <div className="flex flex-wrap gap-2 items-end">
            <select className={inputClass} value={job.type} onChange={(e) => setJob({ ...job, type: e.target.value })}>
              <option value="REFRESH_POLICY">Status refresh</option><option value="RUN_APPROVED_QUERY">Approved query</option><option value="SCAN_DEVICE">Scan (quick/full)</option>
            </select>
            {job.type === 'RUN_APPROVED_QUERY' && <input className={inputClass} value={job.queryId} onChange={(e) => setJob({ ...job, queryId: e.target.value })} />}
            {job.type === 'SCAN_DEVICE' && <select className={inputClass} value={job.scope} onChange={(e) => setJob({ ...job, scope: e.target.value })}>
              <option value="quick">quick</option><option value="full">full</option></select>}
            <input className={`${inputClass} flex-1`} placeholder="reason" value={job.reason} onChange={(e) => setJob({ ...job, reason: e.target.value })} />
            <button className={primaryButtonClass} disabled={queue.isPending} onClick={() => queue.mutate()}>Queue read-only job</button>
          </div>
          <ErrorLine error={queue.error} />
          <DataTable rows={d.items} columns={[{ key: 'issuedAt', label: 'When' }, { key: 'type', label: 'Job' }, { key: 'params', label: 'Params', render: (r: any) => fmt(r.params) },
            { key: 'status', label: 'Status', render: (r: any) => <Pill value={r.status} /> }, { key: 'issuedBy', label: 'By' }, { key: 'detail', label: 'Detail' }]} />
        </>)}

        <Card title="Response actions on this device">
          <div className="flex gap-2 mb-3"><input className={`${inputClass} flex-1`} placeholder="reason (required for reject, cancel, resolve)" value={reason} onChange={(e) => setReason(e.target.value)} /></div>
          <ErrorLine error={lifecycle.error} />
          <DataTable rows={deviceActions} rowKey={(r) => r.actionKey} empty="No response actions for this device." columns={[
            { key: 'actionKey', label: 'Action' }, { key: 'actionType', label: 'Type' }, { key: 'status', label: 'Status', render: (r: any) => <Pill value={r.status} /> },
            { key: 'requestedBy', label: 'Requested by' }, { key: 'requestedAt', label: 'When' },
            { key: 'x', label: '', render: (r: any) => (
              <div className="flex gap-1">
                {['proposed', 'awaiting_approval', 'approved'].includes(r.status) && <button className={buttonClass} disabled={!reason} onClick={() => lifecycle.mutate({ key: r.actionKey, op: 'reject' })}>Reject</button>}
                {['proposed', 'awaiting_approval', 'approved', 'executing'].includes(r.status) && <button className={buttonClass} disabled={!reason} onClick={() => lifecycle.mutate({ key: r.actionKey, op: 'cancel' })}>Cancel</button>}
                {['executing', 'failed'].includes(r.status) && <>
                  <button className={buttonClass} disabled={!reason} onClick={() => lifecycle.mutate({ key: r.actionKey, op: 'dispatch/resolve', outcome: 'took_effect' })}>Took effect</button>
                  <button className={buttonClass} disabled={!reason} onClick={() => lifecycle.mutate({ key: r.actionKey, op: 'dispatch/resolve', outcome: 'did_not_take_effect' })}>Did not</button>
                </>}
              </div>) },
          ]} />
        </Card>
      </div>
    </Shell>
  );
}

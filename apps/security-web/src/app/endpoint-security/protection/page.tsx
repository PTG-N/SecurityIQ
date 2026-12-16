'use client';

import { useQuery } from '@tanstack/react-query';
import Link from 'next/link';
import { useState } from 'react';
import { api } from '@/lib/api';
import { PageHeader, Shell } from '@/components/Shell';
import { Card, Loading, Stat } from '@/components/ui';
import { DataTable, ErrorLine, Pill, SecuritySubnav, Tabs } from '@/components/detect/kit';

const ES = '/api/v1/endpoint-security';
const TABS = [
  { id: 'ngav', label: 'Next-gen AV' }, { id: 'status', label: 'Protection status' }, { id: 'ransomware', label: 'Ransomware' },
  { id: 'exploit', label: 'Exploit protection' }, { id: 'integrity', label: 'Sensor integrity' },
];
const PATH: Record<string, string> = { ngav: 'ngav', status: 'protection-status', ransomware: 'ransomware', exploit: 'exploit-protection', integrity: 'sensor-integrity' };

const detectionCols = [
  { key: 'detectedAt', label: 'When' }, { key: 'deviceId', label: 'Device', render: (r: any) => <Link className="text-sky-700" href={`/endpoints/${r.deviceId}/investigate`}>{r.hostname ?? r.deviceId}</Link> },
  { key: 'origin', label: 'Source' }, { key: 'rule', label: 'Rule' }, { key: 'name', label: 'Name' },
  { key: 'severity', label: 'Severity', render: (r: any) => <Pill value={r.severity} /> }, { key: 'mitreTechnique', label: 'ATT&CK' },
];
const postureCols = [
  { key: 'ruleId', label: 'Check' }, { key: 'control', label: 'Control' }, { key: 'pass', label: 'Pass' }, { key: 'fail', label: 'Fail' },
  { key: 'reported', label: 'Reported by agents' },
];

export default function ProtectionPage() {
  const [tab, setTab] = useState('ngav');
  const q = useQuery({ queryKey: ['protection', tab], queryFn: () => api(`${ES}/${PATH[tab]}`) });
  const d: any = q.data;
  return (
    <Shell>
      <PageHeader title="Protection" subtitle="Prevention, ransomware and exploit coverage and the health of every sensor, from what the SecurityIQ agents report." />
      <SecuritySubnav />
      <div className="p-8 space-y-6">
        <Tabs tabs={TABS} value={tab} onChange={setTab} />
        {q.isLoading && <Loading />}
        <ErrorLine error={q.error} />
        {d && tab === 'ngav' && (<>
          <div className="grid grid-cols-4 gap-4">
            <Stat label="Scanner detections" value={d.scanner.detections} sub={`${d.scanner.devices} device(s), ${d.windowDays} d`} />
            <Stat label="IOC (hash) matches" value={d.ioc.detections} sub={`${d.ioc.devices} device(s)`} />
            <Stat label="Behavioural detections" value={d.behavioural.detections} sub={`${d.behavioural.devices} device(s)`} />
            <Stat label="Auto-quarantined" value={d.autoQuarantine.quarantined} sub={`${d.autoQuarantine.failed} failed`} />
          </div>
          <Card title="Recent detections"><DataTable rows={d.recent} columns={detectionCols} /></Card>
          <Card title="Honest gaps"><ul className="list-disc pl-5 text-sm text-slate-600">{d.gaps.map((g: string) => <li key={g}>{g}</li>)}</ul></Card>
        </>)}
        {d && tab === 'status' && (<>
          <div className="grid grid-cols-4 gap-4">
            <Stat label="Protected" value={d.summary.protected} tone="good" /><Stat label="Degraded" value={d.summary.degraded} tone={d.summary.degraded ? 'warn' : 'default'} />
            <Stat label="Offline" value={d.summary.offline} tone={d.summary.offline ? 'warn' : 'default'} /><Stat label="Not installed" value={d.summary.notInstalled} />
          </div>
          <Card title="Devices"><DataTable rows={d.items} rowKey={(r) => r.deviceId} columns={[
            { key: 'hostname', label: 'Device', render: (r: any) => <Link className="text-sky-700" href={`/endpoints/${r.deviceId}/investigate`}>{r.hostname ?? r.deviceId}</Link> },
            { key: 'protection', label: 'Protection', render: (r: any) => <Pill value={r.protection} /> },
            { key: 'prevent', label: 'Prevent', render: (r: any) => <Pill value={r.prevent?.state} /> },
            { key: 'telemetry', label: 'Telemetry', render: (r: any) => <Pill value={r.telemetry?.state} /> },
            { key: 'respond', label: 'Respond', render: (r: any) => <Pill value={r.respond?.state} /> },
            { key: 'lastHeartbeatAt', label: 'Last heartbeat' }, { key: 'isolated', label: 'Isolated' },
          ]} /></Card>
        </>)}
        {d && tab === 'ransomware' && (<>
          <div className="grid grid-cols-3 gap-4">
            <Stat label="Canary monitoring" value={`${d.monitoring.canaries.devicesMonitoring}/${d.monitoring.canaries.devicesEnrolled}`} sub={d.monitoring.canaries.enabledByPolicy ? 'enabled by policy' : 'disabled by policy'} />
            <Stat label="Ransomware detections" value={d.detections.total} tone={d.detections.total ? 'bad' : 'default'} sub={`${d.detections.devices} device(s), ${d.windowDays} d`} />
            <Stat label="Automatic quarantine" value={d.monitoring.autoQuarantine.enabled ? 'on' : 'off'} sub={`min severity ${d.monitoring.autoQuarantine.minSeverity}`} />
          </div>
          <Card title="Detections"><DataTable rows={d.detections.recent} columns={detectionCols} /></Card>
          <Card title="Posture checks"><DataTable rows={d.posture} columns={postureCols} /></Card>
          <Card title="Honest gaps"><ul className="list-disc pl-5 text-sm text-slate-600">{d.gaps.map((g: string) => <li key={g}>{g}</li>)}</ul></Card>
        </>)}
        {d && tab === 'exploit' && (<>
          <Card title="Script and living-off-the-land detections">
            <DataTable rows={d.scriptAndLolbin.byRule} columns={[{ key: 'rule', label: 'Rule' }, { key: 'name', label: 'Name' },
              { key: 'mitreTechnique', label: 'ATT&CK' }, { key: 'detections', label: 'Detections' }, { key: 'devices', label: 'Devices' }]} />
            <p className="text-xs text-slate-500 mt-2">{d.scriptAndLolbin.rules}</p>
          </Card>
          <Card title="Recent"><DataTable rows={d.scriptAndLolbin.recent} columns={detectionCols} /></Card>
          <Card title="Attack-surface reduction (posture)"><DataTable rows={d.attackSurfaceReduction} columns={postureCols} /></Card>
          <Card title="Honest gaps"><ul className="list-disc pl-5 text-sm text-slate-600">{d.gaps.map((g: string) => <li key={g}>{g}</li>)}</ul></Card>
        </>)}
        {d && tab === 'integrity' && (<>
          <div className="grid grid-cols-3 gap-4">
            <Stat label="OK" value={d.summary.ok} tone="good" /><Stat label="Attention" value={d.summary.attention} tone={d.summary.attention ? 'warn' : 'default'} />
            <Stat label="Silent or tampered" value={d.summary.silentOrTampered} tone={d.summary.silentOrTampered ? 'bad' : 'default'} sub={`offline after ${d.summary.offlineAfterMinutes} min`} />
          </div>
          <Card title="Sensors"><DataTable rows={d.items} rowKey={(r) => r.deviceId} columns={[
            { key: 'hostname', label: 'Device', render: (r: any) => <Link className="text-sky-700" href={`/endpoints/${r.deviceId}/investigate`}>{r.hostname ?? r.deviceId}</Link> },
            { key: 'integrity', label: 'Integrity', render: (r: any) => <Pill value={r.integrity} /> },
            { key: 'lastHeartbeatAt', label: 'Last heartbeat' }, { key: 'lastEventAt', label: 'Last event' },
            { key: 'findings', label: 'Findings', render: (r: any) => r.findings.map((f: any) => f.detail).join(' ') || '—' },
          ]} /></Card>
          <p className="text-xs text-slate-500">{d.note}</p>
        </>)}
      </div>
    </Shell>
  );
}

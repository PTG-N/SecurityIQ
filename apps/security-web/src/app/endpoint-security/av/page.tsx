'use client';

import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import Link from 'next/link';
import { useState } from 'react';
import { api } from '@/lib/api';
import { PageHeader, Shell } from '@/components/Shell';
import { Card, Loading, Stat } from '@/components/ui';
import {
  DataTable, ErrorLine, Pill, SecuritySubnav, buttonClass, fmt, inputClass, primaryButtonClass,
} from '@/components/detect/kit';

const AV = '/api/v1/endpoint-security/av';

export default function AntivirusPage() {
  const qc = useQueryClient();
  const overview = useQuery({ queryKey: ['av-overview'], queryFn: () => api(`${AV}/overview`) });
  const endpoints = useQuery({ queryKey: ['av-endpoints'], queryFn: () => api(`${AV}/endpoints`) });
  const scans = useQuery({ queryKey: ['av-scans'], queryFn: () => api(`${AV}/scans`), refetchInterval: 10_000 });
  const detections = useQuery({ queryKey: ['av-detections'], queryFn: () => api(`${AV}/detections`) });
  const locations = useQuery({ queryKey: ['av-locations'], queryFn: () => api(`${AV}/locations`) });
  const refresh = () => ['av-overview', 'av-endpoints', 'av-scans', 'av-locations'].forEach((k) => qc.invalidateQueries({ queryKey: [k] }));

  const [form, setForm] = useState({ deviceId: '', kind: 'quick', locationIds: [] as string[], reason: '' });
  const start = useMutation({ mutationFn: () => api(`${AV}/scans`, { method: 'POST', body: JSON.stringify({
    deviceId: form.deviceId, kind: form.kind, reason: form.reason, ...(form.kind === 'custom' ? { locationIds: form.locationIds } : {}) }) }),
  onSuccess: refresh });
  const cancel = useMutation({ mutationFn: (scanId: string) => api(`${AV}/scans/${scanId}/cancel`, { method: 'POST',
    body: JSON.stringify({ reason: 'cancelled from the console' }) }), onSuccess: refresh });
  const check = useMutation({ mutationFn: (deviceId: string) => api(`${AV}/status-checks`, { method: 'POST', body: JSON.stringify({ deviceId }) }),
    onSuccess: refresh });
  const [loc, setLoc] = useState({ locationId: '', label: '', platform: 'windows', path: '' });
  const addLoc = useMutation({ mutationFn: () => api(`${AV}/locations`, { method: 'POST', body: JSON.stringify(loc) }), onSuccess: refresh });
  const delLoc = useMutation({ mutationFn: (id: string) => api(`${AV}/locations/${id}`, { method: 'DELETE' }), onSuccess: refresh });

  const o = overview.data;
  const devices: any[] = endpoints.data?.items ?? [];
  const device = devices.find((d) => d.deviceId === form.deviceId);
  const platformLocations = (locations.data?.items ?? []).filter((l: any) => !device || l.platform === device.platform);

  return (
    <Shell>
      <PageHeader title="Antivirus"
        subtitle="The SecurityIQ agent's prevent module: signed hash sets and YARA-subset rules, on-demand quick, full and custom scans, and what was done about each detection." />
      <SecuritySubnav />
      <div className="p-8 space-y-6">
        {overview.isLoading ? <Loading /> : o && (
          <div className="grid grid-cols-5 gap-4">
            <Stat label="Protected" value={`${o.coverage.protectedDevices}/${o.coverage.totalDevices}`} sub={o.coverage.percent === null ? 'no agents' : `${o.coverage.percent}% prevent healthy`}
              tone={o.coverage.percent === 100 ? 'good' : o.coverage.totalDevices ? 'warn' : 'default'} />
            <Stat label="YARA set" value={o.ruleSets.yara.published?.version ?? 'none'} sub={`${o.ruleSets.yara.devicesCurrent} device(s) current`} />
            <Stat label="Hash set" value={o.ruleSets.hashes.published?.version ?? 'none'} sub={`${o.ruleSets.hashes.devicesCurrent} device(s) current`} />
            <Stat label="Scans (7 d)" value={o.last7d.scans} sub={`${o.last7d.filesScanned} files`} />
            <Stat label="Detections (7 d)" value={o.last7d.detections} tone={o.last7d.detections ? 'bad' : 'default'}
              sub={`${o.autoQuarantine24h.quarantined} auto-quarantined (24 h)`} />
          </div>
        )}

        <Card title="Start a scan">
          <div className="flex flex-wrap gap-2 items-end">
            <label className="text-xs text-slate-500">Device<br />
              <select className={inputClass} value={form.deviceId} onChange={(e) => setForm({ ...form, deviceId: e.target.value, locationIds: [] })}>
                <option value="">choose…</option>
                {devices.filter((d) => d.installed).map((d) => <option key={d.deviceId} value={d.deviceId}>{d.hostname ?? d.deviceId} ({d.platform})</option>)}
              </select></label>
            <label className="text-xs text-slate-500">Scan<br />
              <select className={inputClass} value={form.kind} onChange={(e) => setForm({ ...form, kind: e.target.value })}>
                <option value="quick">Quick (drop locations)</option><option value="full">Full (all local volumes)</option>
                <option value="custom">Custom (approved locations)</option>
              </select></label>
            {form.kind === 'custom' && (
              <label className="text-xs text-slate-500">Approved locations<br />
                <select multiple className={`${inputClass} h-20`} value={form.locationIds}
                  onChange={(e) => setForm({ ...form, locationIds: Array.from(e.target.selectedOptions).map((x) => x.value) })}>
                  {platformLocations.map((l: any) => <option key={l.locationId} value={l.locationId}>{l.label} — {l.path}</option>)}
                </select></label>
            )}
            <label className="text-xs text-slate-500 flex-1">Reason<br />
              <input className={`${inputClass} w-full`} value={form.reason} onChange={(e) => setForm({ ...form, reason: e.target.value })} /></label>
            <button className={primaryButtonClass} disabled={!form.deviceId || !form.reason || start.isPending} onClick={() => start.mutate()}>Scan</button>
          </div>
          <p className="text-xs text-slate-500 mt-2">A custom scan covers only locations from the approved list below; no free path is accepted.</p>
          <ErrorLine error={start.error} />
        </Card>

        <Card title="Scans">
          <ErrorLine error={cancel.error} />
          <DataTable rows={scans.data?.items} rowKey={(r) => r.scanId} empty="No on-demand scans yet." columns={[
            { key: 'scanId', label: 'Scan' }, { key: 'deviceId', label: 'Device' }, { key: 'kind', label: 'Kind' },
            { key: 'status', label: 'Status', render: (r) => <Pill value={r.status} /> },
            { key: 'totals', label: 'Result', render: (r) => r.totals ? `${r.totals.filesScanned} files, ${r.totals.malicious} malicious, ${r.totals.suspicious} suspicious` : '—' },
            { key: 'requestedBy', label: 'By' }, { key: 'requestedAt', label: 'When' },
            { key: 'x', label: '', render: (r) => r.status === 'pending'
              ? <button className={buttonClass} onClick={() => cancel.mutate(r.scanId)}>Cancel</button> : null },
          ]} />
        </Card>

        <Card title="Endpoints">
          <ErrorLine error={check.error} />
          <DataTable rows={devices} rowKey={(r) => r.deviceId} columns={[
            { key: 'hostname', label: 'Device', render: (r) => <Link className="text-sky-700" href={`/endpoints/${r.deviceId}/investigate`}>{r.hostname ?? r.deviceId}</Link> },
            { key: 'online', label: 'Online' },
            { key: 'prevent', label: 'Prevent', render: (r) => <Pill value={r.prevent?.state ?? 'not reported'} /> },
            { key: 'yara', label: 'YARA set (age h)', render: (r) => r.ruleSets.yara ? `${r.ruleSets.yara.version} (${r.ruleSets.yara.ageHours})` : 'none' },
            { key: 'hashes', label: 'Hash set (age h)', render: (r) => r.ruleSets.hashes ? `${r.ruleSets.hashes.version} (${r.ruleSets.hashes.ageHours})` : 'none' },
            { key: 'lastScan', label: 'Last scan', render: (r) => r.lastScan ? `${fmt(r.lastScan.at)} · ${r.lastScan.kind} · ${r.lastScan.filesScanned} files` : 'never' },
            { key: 'x', label: '', render: (r) => <button className={buttonClass} onClick={() => check.mutate(r.deviceId)}>Status check</button> },
          ]} />
        </Card>

        <Card title="Detections and remediation">
          <DataTable rows={detections.data?.items} rowKey={(r) => r.detectionKey} empty="No antivirus detections." columns={[
            { key: 'detectedAt', label: 'When' }, { key: 'hostname', label: 'Device' }, { key: 'rule', label: 'Rule' },
            { key: 'severity', label: 'Severity', render: (r) => <Pill value={r.severity} /> }, { key: 'filePath', label: 'File' },
            { key: 'remediation', label: 'Remediation', render: (r) => <Pill value={r.remediation} /> },
            { key: 'x', label: '', render: (r) => <Link className="text-sky-700" href={`/endpoint-security/detections/${r.detectionKey}`}>Context</Link> },
          ]} />
        </Card>

        <Card title="Approved scan locations">
          <div className="flex flex-wrap gap-2 items-end mb-3">
            <input className={inputClass} placeholder="id (e.g. srv-data)" value={loc.locationId} onChange={(e) => setLoc({ ...loc, locationId: e.target.value })} />
            <input className={inputClass} placeholder="label" value={loc.label} onChange={(e) => setLoc({ ...loc, label: e.target.value })} />
            <select className={inputClass} value={loc.platform} onChange={(e) => setLoc({ ...loc, platform: e.target.value })}>
              <option value="windows">windows</option><option value="linux">linux</option><option value="darwin">macOS</option>
            </select>
            <input className={`${inputClass} flex-1`} placeholder="absolute local path" value={loc.path} onChange={(e) => setLoc({ ...loc, path: e.target.value })} />
            <button className={buttonClass} disabled={addLoc.isPending} onClick={() => addLoc.mutate()}>Add</button>
          </div>
          <ErrorLine error={addLoc.error ?? delLoc.error} />
          <DataTable rows={locations.data?.items} rowKey={(r) => r.locationId} empty="No approved locations: custom scans are not possible until one is added (config:write)." columns={[
            { key: 'locationId', label: 'Id' }, { key: 'label', label: 'Label' }, { key: 'platform', label: 'Platform' }, { key: 'path', label: 'Path' },
            { key: 'createdBy', label: 'Added by' },
            { key: 'x', label: '', render: (r) => <button className={buttonClass} onClick={() => delLoc.mutate(r.locationId)}>Remove</button> },
          ]} />
        </Card>
      </div>
    </Shell>
  );
}

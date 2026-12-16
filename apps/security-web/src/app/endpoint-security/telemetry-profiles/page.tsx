'use client';

import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import Link from 'next/link';
import { useState } from 'react';
import { api } from '@/lib/api';
import { PageHeader, Shell } from '@/components/Shell';
import { Card, Stat } from '@/components/ui';
import { DataTable, ErrorLine, Pill, SecuritySubnav, buttonClass, inputClass, primaryButtonClass } from '@/components/detect/kit';

const TP = '/api/v1/telemetry-profiles';
const TYPES = ['process_start', 'process_exit', 'image_load', 'file_create', 'file_modify', 'file_delete', 'file_rename', 'fim_change',
  'network_connect', 'network_listen', 'dns_query', 'registry_set', 'registry_delete', 'logon', 'logoff'];
const DEFAULTS = ['process_start', 'process_exit', 'network_connect', 'network_listen', 'dns_query', 'file_create', 'file_delete',
  'file_rename', 'fim_change', 'logon', 'logoff'];
const lines = (s: string) => s.split('\n').map((x) => x.trim()).filter(Boolean);

export default function TelemetryProfilesPage() {
  const qc = useQueryClient();
  const list = useQuery({ queryKey: ['tp-list'], queryFn: () => api(`${TP}/configs`) });
  const devices = useQuery({ queryKey: ['tp-devices'], queryFn: () => api(`${TP}/devices`), refetchInterval: 15_000 });
  const refresh = () => ['tp-list', 'tp-devices'].forEach((k) => qc.invalidateQueries({ queryKey: [k] }));
  const [name, setName] = useState('');
  const [types, setTypes] = useState<string[]>(DEFAULTS);
  const [exclude, setExclude] = useState('');
  const [fim, setFim] = useState('');
  const [eps, setEps] = useState('200');
  const publish = useMutation({ mutationFn: () => api(`${TP}/configs`, { method: 'POST', body: JSON.stringify({ name, document: {
    event_types: types,
    ...(lines(exclude).length ? { exclude_process_names: lines(exclude) } : {}),
    ...(lines(fim).length ? { fim: { paths: lines(fim) } } : {}),
    rate_limit: { events_per_second: Number(eps) || 200 },
  } }) }), onSuccess: refresh });
  const [act, setAct] = useState({ version: '', deviceGroup: '', reason: '' });
  const activate = useMutation({ mutationFn: () => api(`${TP}/configs/${act.version}/activate`, { method: 'POST',
    body: JSON.stringify({ deviceGroup: act.deviceGroup || null, reason: act.reason }) }), onSuccess: refresh });
  const s = devices.data?.summary;

  return (
    <Shell>
      <PageHeader title="Telemetry profiles"
        subtitle="Versioned, signed choices of which telemetry the agent collects. Activating a version (or rolling back) publishes a signed policy for the group and sends each device a verified refresh." />
      <SecuritySubnav />
      <div className="p-8 space-y-6">
        {s && (
          <div className="grid grid-cols-5 gap-4">
            <Stat label="In sync" value={s.inSync} tone="good" sub={devices.data.compliancePercent === null ? '' : `${devices.data.compliancePercent}%`} />
            <Stat label="Pending" value={s.pending} tone={s.pending ? 'warn' : 'default'} />
            <Stat label="Drift" value={s.drift} tone={s.drift ? 'bad' : 'default'} />
            <Stat label="Error" value={s.error} tone={s.error ? 'bad' : 'default'} />
            <Stat label="Unknown" value={s.unknown} />
          </div>
        )}

        <Card title="Publish a new version">
          <div className="space-y-3">
            <input className={`${inputClass} w-96`} placeholder="name" value={name} onChange={(e) => setName(e.target.value)} />
            <div className="flex flex-wrap gap-3">
              {TYPES.map((t) => (
                <label key={t} className="text-sm flex items-center gap-1">
                  <input type="checkbox" checked={types.includes(t)} onChange={(e) => setTypes(e.target.checked ? [...types, t] : types.filter((x) => x !== t))} />{t}
                </label>
              ))}
            </div>
            <div className="grid grid-cols-3 gap-3">
              <label className="text-xs text-slate-500">Excluded process names (one per line)<textarea className={`${inputClass} w-full h-20`} value={exclude} onChange={(e) => setExclude(e.target.value)} /></label>
              <label className="text-xs text-slate-500">File integrity paths (absolute, one per line)<textarea className={`${inputClass} w-full h-20`} value={fim} onChange={(e) => setFim(e.target.value)} /></label>
              <label className="text-xs text-slate-500">Events per second (1-5000)<input className={`${inputClass} w-full`} value={eps} onChange={(e) => setEps(e.target.value)} /></label>
            </div>
            <button className={primaryButtonClass} disabled={!name || !types.length || publish.isPending} onClick={() => publish.mutate()}>Publish version</button>
            <ErrorLine error={publish.error} />
          </div>
        </Card>

        <Card title="Versions">
          <DataTable rows={list.data?.items} rowKey={(r) => String(r.version)} empty="No telemetry profile published yet; agents use their policy's telemetry section." columns={[
            { key: 'version', label: 'Version' }, { key: 'name', label: 'Name' }, { key: 'eventTypes', label: 'Event types' },
            { key: 'sha256', label: 'SHA-256', render: (r) => <span className="mono">{String(r.sha256).slice(0, 16)}…</span> },
            { key: 'activeFor', label: 'Active for' }, { key: 'createdBy', label: 'By' }, { key: 'createdAt', label: 'When' },
            { key: 'x', label: '', render: (r) => <button className={buttonClass} onClick={() => setAct({ ...act, version: String(r.version) })}>Activate / roll back</button> },
          ]} />
          {act.version && (
            <div className="flex gap-2 items-end mt-4">
              <span className="text-sm">Version {act.version} for</span>
              <input className={inputClass} placeholder="device group (empty = default)" value={act.deviceGroup} onChange={(e) => setAct({ ...act, deviceGroup: e.target.value })} />
              <input className={`${inputClass} flex-1`} placeholder="reason" value={act.reason} onChange={(e) => setAct({ ...act, reason: e.target.value })} />
              <button className={primaryButtonClass} disabled={!act.reason || activate.isPending} onClick={() => activate.mutate()}>Activate</button>
            </div>
          )}
          <ErrorLine error={activate.error} />
          {activate.data && <p className="text-sm text-slate-600 mt-2">Policy {(activate.data as any).policyVersion} published; refresh sent to {(activate.data as any).refreshCommands} device(s).</p>}
        </Card>

        <Card title="Devices">
          <DataTable rows={devices.data?.items} rowKey={(r) => r.deviceId} columns={[
            { key: 'hostname', label: 'Device', render: (r) => <Link className="text-sky-700" href={`/endpoints/${r.deviceId}/investigate`}>{r.hostname ?? r.deviceId}</Link> },
            { key: 'deviceGroup', label: 'Group' }, { key: 'state', label: 'State', render: (r) => <Pill value={r.state} /> },
            { key: 'activeProfile', label: 'Active profile', render: (r) => (r.activeProfile ? `v${r.activeProfile.version} ${r.activeProfile.name}` : '—') },
            { key: 'targetPolicy', label: 'Target policy', render: (r) => r.targetPolicy?.version ?? '—' },
            { key: 'appliedPolicy', label: 'Applied policy', render: (r) => r.appliedPolicy?.version ?? '—' },
            { key: 'telemetryError', label: 'Error' },
          ]} />
        </Card>
      </div>
    </Shell>
  );
}

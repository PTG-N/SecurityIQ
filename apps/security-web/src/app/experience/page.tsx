'use client';

import { useMemo, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { CartesianGrid, Legend, Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { PageHeader, Shell } from '@/components/Shell';
import { Card, Empty, Loading, Stat } from '@/components/ui';
import { useCaps } from '@/components/fleet/FleetShell';
import { ErrorText, Notice, QueryState, btn, btnPrimary, input, labelCls } from '@/components/fleet/parts';
import { CAP, formatTime } from '@/lib/fleet-core';
import {
  EXAMPLE_POLICY, EXPERIENCE, SERIES, type DeviceScore, type GroupRow, type ScoreBand, experience, pivot,
} from '@/lib/experience';

const TABS = ['Overview', 'Devices', 'Apps and probes', 'Alerts', 'Policy'] as const;
type Tab = (typeof TABS)[number];

const BAND_LABEL: Record<ScoreBand, string> = { good: 'Good', fair: 'Fair', poor: 'Poor', no_data: 'No data' };
const BAND_CLASS: Record<ScoreBand, string> = {
  good: 'bg-emerald-50 text-emerald-800', fair: 'bg-amber-50 text-amber-800', poor: 'bg-red-50 text-red-800', no_data: 'bg-slate-100 text-slate-600',
};
const ALERT_LABEL: Record<string, string> = { probe_degraded: 'Probe failing', probe_slow: 'Probe slow', score_degraded: 'Score degraded' };
const hourLabel = (h: string) => new Date(h).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });

function BandPill({ band, score }: { band: ScoreBand; score?: number | null }) {
  return <span className={`pill ${BAND_CLASS[band]}`}>{score ?? '—'} · {BAND_LABEL[band]}</span>;
}

/**
 * Experience: digital experience monitoring of internal devices (decision
 * 14, batch D1; docs/agent/EXPERIENCE.md). Aggregates only: no window
 * titles, browsed URLs, keystrokes, screenshots, file names or per-user
 * usage are collected.
 */
export default function ExperiencePage() {
  const { can, loading } = useCaps();
  const [tab, setTab] = useState<Tab>('Overview');
  const [device, setDevice] = useState<string | null>(null);
  if (loading) return <Shell><PageHeader title="Experience" /><div className="p-8"><Loading /></div></Shell>;
  if (!can(CAP.read)) {
    return (
      <Shell>
        <PageHeader title="Experience" />
        <div className="p-8"><Empty message="Experience needs endpoint:read." hint="This is a permission boundary." /></div>
      </Shell>
    );
  }
  const open = (id: string) => { setDevice(id); setTab('Devices'); };
  return (
    <Shell>
      <PageHeader title="Experience"
        subtitle="Device health, network and application experience on internal devices, measured by the SecurityIQ agent. Aggregates only; no user activity is recorded." />
      <div role="tablist" aria-label="Experience" className="px-8 bg-white border-b border-slate-200 flex gap-1 overflow-x-auto">
        {TABS.map((t) => (
          <button key={t} role="tab" aria-selected={tab === t} onClick={() => setTab(t)}
            className={`px-3 py-2.5 text-sm whitespace-nowrap border-b-2 focus:outline-none focus-visible:ring-2 focus-visible:ring-sky-500 ${
              tab === t ? 'border-sky-500 text-slate-900 font-medium' : 'border-transparent text-slate-500 hover:text-slate-900'}`}>
            {t}
          </button>
        ))}
      </div>
      <div className="p-8 space-y-6">
        {tab === 'Overview' && <OverviewTab onDevice={open} />}
        {tab === 'Devices' && <DevicesTab selected={device} onSelect={setDevice} />}
        {tab === 'Apps and probes' && <AppsTab />}
        {tab === 'Alerts' && <AlertsTab />}
        {tab === 'Policy' && <PolicyTab canWrite={can(CAP.configWrite)} />}
      </div>
    </Shell>
  );
}

function GroupTable({ title, rows, label }: { title: string; rows: GroupRow[]; label: string }) {
  return (
    <Card title={title}>
      {rows.length === 0 ? <Empty message="No devices report experience data yet." /> : (
        <table className="w-full text-sm"><thead><tr className="text-left text-slate-500">
          <th className="py-1">{label}</th><th>Devices</th><th>Average score</th><th>Poor</th></tr></thead>
        <tbody>{rows.map((r) => (
          <tr key={r.key} className="border-t border-slate-100">
            <td className="py-1.5 mono">{r.key}</td><td>{r.devices}</td><td>{r.avg_score ?? '—'}</td><td>{r.poor}</td>
          </tr>))}</tbody></table>
      )}
    </Card>
  );
}

function OverviewTab({ onDevice }: { onDevice: (id: string) => void }) {
  const q = useQuery({ queryKey: ['experience', 'overview'], queryFn: experience.overview, retry: false, refetchInterval: 60_000 });
  const trend = useQuery({ queryKey: ['experience', 'trend'], queryFn: () => experience.trend(24), retry: false });
  if (!q.data) return <QueryState q={q} route={`GET ${EXPERIENCE}/overview`} capability={CAP.read} />;
  const o = q.data;
  return (
    <>
      <div className="grid grid-cols-2 md:grid-cols-5 gap-4">
        <Stat label="Fleet score" value={o.fleet.avg_score ?? '—'} sub={`${o.fleet.scored} of ${o.fleet.devices} devices scored`}
          tone={o.fleet.avg_score === null ? 'default' : o.fleet.avg_score >= 80 ? 'good' : o.fleet.avg_score >= 60 ? 'warn' : 'bad'} />
        <Stat label="Good" value={o.fleet.bands.good} sub="score 80 or more" />
        <Stat label="Fair" value={o.fleet.bands.fair} sub="60 to 79" />
        <Stat label="Poor" value={o.fleet.bands.poor} sub="below 60" tone={o.fleet.bands.poor ? 'bad' : 'default'} />
        <Stat label="Open alerts" value={o.open_alerts} tone={o.open_alerts ? 'warn' : 'default'} />
      </div>
      <Card title="Worst devices (last hour)">
        {o.worst.length === 0 ? <Empty message="No scored devices." hint="Turn experience monitoring on for a device group in the Policy tab." /> : (
          <table className="w-full text-sm"><thead><tr className="text-left text-slate-500">
            <th className="py-1">Device</th><th>Site</th><th>Network</th><th>OS build</th><th>Score</th><th>Weakest component</th></tr></thead>
          <tbody>{o.worst.map((d) => {
            const weak = [...d.components].sort((a, b) => a.score - b.score)[0];
            return (
              <tr key={d.device_id} className="border-t border-slate-100">
                <td className="py-1.5"><button className="text-sky-700 hover:underline" onClick={() => onDevice(d.device_id)}>{d.hostname}</button></td>
                <td>{d.site}</td><td className="mono">{d.gateway_subnet ?? '—'}</td><td>{d.os_build ?? d.platform}</td>
                <td><BandPill band={d.band} score={d.score} /></td><td>{weak ? `${weak.name} (${weak.score})` : '—'}</td>
              </tr>);
          })}</tbody></table>
        )}
      </Card>
      <div className="grid md:grid-cols-3 gap-6">
        <GroupTable title="By site (device group)" rows={o.by_site} label="Site" />
        <GroupTable title="By network (gateway /24)" rows={o.by_network} label="Network" />
        <GroupTable title="By OS build" rows={o.by_os_build} label="OS build" />
      </div>
      <Card title="Fleet device health, last 24 hours">
        {trend.data && trend.data.length > 0 ? (
          <>
            <div className="h-56" role="img" aria-label="Average CPU and memory in use across the fleet, per hour">
              <ResponsiveContainer width="100%" height="100%">
                <LineChart data={trend.data} margin={{ top: 8, right: 16, bottom: 0, left: 0 }}>
                  <CartesianGrid stroke="#eef0f3" vertical={false} />
                  <XAxis dataKey="hour" tickFormatter={hourLabel} tick={{ fontSize: 11, fill: '#666666' }} />
                  <YAxis domain={[0, 100]} unit="%" tick={{ fontSize: 11, fill: '#666666' }} width={44} />
                  <Tooltip labelFormatter={(h) => formatTime(String(h))} formatter={(v: any) => (v === null ? '—' : `${Number(v).toFixed(1)} %`)} />
                  <Legend wrapperStyle={{ fontSize: 12 }} />
                  <Line type="monotone" dataKey="cpu_avg" name="CPU busy" stroke={SERIES[0]} strokeWidth={2} dot={false} connectNulls />
                  <Line type="monotone" dataKey="mem_avg" name="Memory in use" stroke={SERIES[1]} strokeWidth={2} dot={false} connectNulls />
                </LineChart>
              </ResponsiveContainer>
            </div>
            <details className="mt-2 text-sm"><summary className="cursor-pointer text-slate-500">Table view</summary>
              <table className="w-full mt-2"><thead><tr className="text-left text-slate-500"><th>Hour</th><th>Devices</th><th>CPU %</th><th>Memory %</th>
                <th>Gateway ms</th><th>DNS ms</th><th>Crashes</th><th>Hangs</th></tr></thead>
              <tbody>{trend.data.map((t) => (
                <tr key={t.hour} className="border-t border-slate-100"><td>{formatTime(t.hour)}</td><td>{t.devices}</td>
                  <td>{t.cpu_avg?.toFixed(1) ?? '—'}</td><td>{t.mem_avg?.toFixed(1) ?? '—'}</td><td>{t.gateway_rtt_ms?.toFixed(1) ?? '—'}</td>
                  <td>{t.dns_ms?.toFixed(1) ?? '—'}</td><td>{t.crashes}</td><td>{t.hangs}</td></tr>))}</tbody></table>
            </details>
          </>
        ) : <Empty message="No hourly data yet." />}
      </Card>
    </>
  );
}

function DevicesTab({ selected, onSelect }: { selected: string | null; onSelect: (id: string | null) => void }) {
  const q = useQuery({ queryKey: ['experience', 'devices'], queryFn: () => experience.devices(), retry: false });
  return (
    <>
      <Card title="Devices">
        <QueryState q={q} route={`GET ${EXPERIENCE}/devices`} capability={CAP.read} />
        {q.data && (q.data.length === 0 ? <Empty message="No device reports experience data yet." /> : (
          <table className="w-full text-sm"><thead><tr className="text-left text-slate-500">
            <th className="py-1">Device</th><th>Site</th><th>Platform / build</th><th>Network</th><th>Last sample</th><th>Score</th></tr></thead>
          <tbody>{[...q.data].sort((a, b) => (a.score ?? 101) - (b.score ?? 101)).map((d) => (
            <tr key={d.device_id} className={`border-t border-slate-100 ${selected === d.device_id ? 'bg-sky-50' : ''}`}>
              <td className="py-1.5"><button className="text-sky-700 hover:underline" onClick={() => onSelect(d.device_id)}>{d.hostname}</button>
                <div className="text-xs text-slate-400 mono">{d.device_id}</div></td>
              <td>{d.site}</td><td>{d.os_build ?? d.platform}</td>
              <td>{d.network_kind ?? '—'} <span className="mono text-xs">{d.gateway_subnet ?? ''}</span></td>
              <td className="whitespace-nowrap">{formatTime(d.last_sample_at)}</td><td><BandPill band={d.band} score={d.score} /></td>
            </tr>))}</tbody></table>
        ))}
      </Card>
      {selected && <DeviceDetailCard id={selected} onClose={() => onSelect(null)} />}
    </>
  );
}

function Components({ d }: { d: DeviceScore }) {
  return (
    <table className="w-full text-sm"><thead><tr className="text-left text-slate-500">
      <th className="py-1">Component</th><th>Weight</th><th>Score</th><th>Inputs</th><th>How it is scored</th></tr></thead>
    <tbody>{d.components.map((c) => (
      <tr key={c.name} className="border-t border-slate-100 align-top">
        <td className="py-1.5 font-medium">{c.name}</td><td>{c.weight}</td><td>{c.score}</td>
        <td className="mono text-xs">{Object.entries(c.inputs).map(([k, v]) => `${k} ${v ?? '—'}`).join(', ')}</td>
        <td className="text-xs text-slate-500">{c.detail}</td>
      </tr>))}
      {d.missing.length > 0 && <tr className="border-t border-slate-100"><td colSpan={5} className="py-1.5 text-xs text-slate-500">
        Not measured on this device (left out, other weights scaled up): {d.missing.join(', ')}</td></tr>}
    </tbody></table>
  );
}

function DeviceDetailCard({ id, onClose }: { id: string; onClose: () => void }) {
  const q = useQuery({ queryKey: ['experience', 'device', id], queryFn: () => experience.device(id), retry: false });
  return (
    <Card title={q.data ? `${q.data.hostname}: experience detail` : 'Device detail'} action={<button className={btn} onClick={onClose}>Close</button>}>
      <QueryState q={q} route={`GET ${EXPERIENCE}/devices/:id`} capability={CAP.read} />
      {q.data && (
        <div className="space-y-5">
          <div className="flex items-center gap-3 text-sm"><BandPill band={q.data.band} score={q.data.score} />
            <span className="text-slate-500">from the last hour: {q.data.samples_last_hour} sample(s)</span></div>
          <Components d={q.data} />
          <div>
            <h3 className={labelCls}>Samples (24 hours)</h3>
            <table className="w-full text-sm mt-1"><thead><tr className="text-left text-slate-500"><th>Window end</th><th>CPU %</th><th>Memory %</th>
              <th>Disk %</th><th>Queue</th><th>Gateway ms</th><th>DNS ms</th><th>Wi-Fi %</th><th>Crashes / hangs</th><th>Boot s</th></tr></thead>
            <tbody>{q.data.samples.slice(0, 48).map((s) => (
              <tr key={s.event_key} className="border-t border-slate-100"><td className="whitespace-nowrap">{formatTime(s.window_end)}</td>
                <td>{s.cpu_avg_pct ?? '—'}</td><td>{s.mem_avg_pct ?? '—'}</td><td>{s.disk_used_pct ?? '—'}</td><td>{s.disk_queue_avg ?? '—'}</td>
                <td>{s.gateway_rtt_ms ?? '—'}</td><td>{s.dns_ok === false ? 'failed' : s.dns_ms ?? '—'}</td><td>{s.wifi_signal_pct ?? '—'}</td>
                <td>{s.crashes} / {s.hangs}</td><td>{s.boot_ms ? (s.boot_ms / 1000).toFixed(1) : '—'}</td></tr>))}</tbody></table>
          </div>
          <div>
            <h3 className={labelCls}>Probe results (24 hours)</h3>
            <table className="w-full text-sm mt-1"><thead><tr className="text-left text-slate-500"><th>Time</th><th>Target</th><th>Path</th><th>Result</th>
              <th>DNS</th><th>Connect</th><th>TLS</th><th>First byte</th><th>Total (ms)</th></tr></thead>
            <tbody>{q.data.probes.slice(0, 100).map((p) => (
              <tr key={`${p.observed_at}-${p.target_id}`} className="border-t border-slate-100"><td className="whitespace-nowrap">{formatTime(p.observed_at)}</td>
                <td>{p.target_id} <span className="text-xs text-slate-400">{p.host}</span></td><td>{p.via === 'access_gateway' ? 'access gateway' : 'direct'}</td>
                <td>{p.ok ? `${p.status}${p.slow ? ' (slow)' : ''}` : <span className="text-red-700">{p.error ?? 'failed'} {p.status || ''}</span>}</td>
                <td>{p.dns_ms ?? '—'}</td><td>{p.connect_ms ?? '—'}</td><td>{p.tls_ms ?? '—'}</td><td>{p.ttfb_ms ?? '—'}</td><td>{p.total_ms ?? '—'}</td></tr>))}</tbody></table>
          </div>
        </div>
      )}
    </Card>
  );
}

function AppsTab() {
  const probes = useQuery({ queryKey: ['experience', 'probes'], queryFn: () => experience.probes(24), retry: false });
  const apps = useQuery({ queryKey: ['experience', 'apps'], queryFn: () => experience.apps(24), retry: false });
  const targets = useMemo(() => Array.from(new Set((probes.data ?? []).map((p) => p.target_id))).sort(), [probes.data]);
  const charted = targets.slice(0, SERIES.length);
  const series = useMemo(() => pivot(probes.data ?? [], (p) => p.target_id, (p) => (p.n ? Math.round((1000 * p.ok) / p.n) / 10 : null)), [probes.data]);
  const appTotals = useMemo(() => {
    const m = new Map<string, { app: string; crashes: number; hangs: number; devices: number }>();
    for (const a of apps.data ?? []) {
      const t = m.get(a.app) ?? { app: a.app, crashes: 0, hangs: 0, devices: 0 };
      t.crashes += a.crashes; t.hangs += a.hangs; t.devices = Math.max(t.devices, a.devices);
      m.set(a.app, t);
    }
    return Array.from(m.values()).sort((a, b) => b.crashes + b.hangs - (a.crashes + a.hangs));
  }, [apps.data]);
  return (
    <>
      <Card title="Probe success by target, last 24 hours">
        <QueryState q={probes} route={`GET ${EXPERIENCE}/probes`} capability={CAP.read} />
        {probes.data && (targets.length === 0 ? <Empty message="No probe results yet." hint="Add probe targets in the Policy tab." /> : (
          <>
            <div className="h-64" role="img" aria-label="Share of successful probe requests per target, per hour">
              <ResponsiveContainer width="100%" height="100%">
                <LineChart data={series} margin={{ top: 8, right: 16, bottom: 0, left: 0 }}>
                  <CartesianGrid stroke="#eef0f3" vertical={false} />
                  <XAxis dataKey="hour" tickFormatter={hourLabel} tick={{ fontSize: 11, fill: '#666666' }} />
                  <YAxis domain={[0, 100]} unit="%" tick={{ fontSize: 11, fill: '#666666' }} width={44} />
                  <Tooltip labelFormatter={(h) => formatTime(String(h))} formatter={(v: any) => (v === null ? '—' : `${v} %`)} />
                  <Legend wrapperStyle={{ fontSize: 12 }} />
                  {charted.map((t, i) => <Line key={t} type="monotone" dataKey={t} name={t} stroke={SERIES[i]} strokeWidth={2} dot={false} connectNulls />)}
                </LineChart>
              </ResponsiveContainer>
            </div>
            {targets.length > charted.length && <p className="text-xs text-slate-500 mt-1">{targets.length - charted.length} more target(s) in the table only.</p>}
            <table className="w-full text-sm mt-3"><thead><tr className="text-left text-slate-500"><th className="py-1">Target</th><th>Requests</th>
              <th>Succeeded</th><th>Slow</th><th>Avg first byte (ms)</th><th>Max first byte (ms)</th></tr></thead>
            <tbody>{targets.map((t) => {
              const rows = (probes.data ?? []).filter((p) => p.target_id === t);
              const n = rows.reduce((a, r) => a + r.n, 0), ok = rows.reduce((a, r) => a + r.ok, 0), slow = rows.reduce((a, r) => a + r.slow, 0);
              const ttfb = rows.filter((r) => r.ttfb_avg_ms !== null);
              return (
                <tr key={t} className="border-t border-slate-100"><td className="py-1.5 mono">{t}</td><td>{n}</td>
                  <td>{n ? `${((100 * ok) / n).toFixed(1)} %` : '—'}</td><td>{slow}</td>
                  <td>{ttfb.length ? (ttfb.reduce((a, r) => a + Number(r.ttfb_avg_ms), 0) / ttfb.length).toFixed(0) : '—'}</td>
                  <td>{ttfb.length ? Math.max(...ttfb.map((r) => Number(r.ttfb_max_ms ?? 0))).toFixed(0) : '—'}</td></tr>);
            })}</tbody></table>
          </>
        ))}
      </Card>
      <Card title="Application crashes and hangs, last 24 hours">
        <QueryState q={apps} route={`GET ${EXPERIENCE}/apps`} capability={CAP.read} />
        {apps.data && (appTotals.length === 0 ? <Empty message="No crashes or hangs reported." /> : (
          <table className="w-full text-sm"><thead><tr className="text-left text-slate-500"><th className="py-1">Application</th><th>Crashes</th>
            <th>Hangs</th><th>Devices (most in one hour)</th></tr></thead>
          <tbody>{appTotals.map((a) => (
            <tr key={a.app} className="border-t border-slate-100"><td className="py-1.5 mono">{a.app}</td><td>{a.crashes}</td><td>{a.hangs}</td><td>{a.devices}</td></tr>))}</tbody></table>
        ))}
      </Card>
    </>
  );
}

function AlertsTab() {
  const q = useQuery({ queryKey: ['experience', 'alerts'], queryFn: () => experience.alerts(), retry: false, refetchInterval: 30_000 });
  return (
    <Card title="Alerts">
      <p className="text-sm text-slate-500 mb-3">
        Evaluated every 30 seconds per device group: a probe target fails (or is slow) for half or more of the group&apos;s devices in the last
        15 minutes, or the group&apos;s average score falls below 60 (resolved at 65).
      </p>
      <QueryState q={q} route={`GET ${EXPERIENCE}/alerts`} capability={CAP.read} />
      {q.data && (q.data.length === 0 ? <Empty message="No experience alerts." /> : (
        <table className="w-full text-sm"><thead><tr className="text-left text-slate-500"><th className="py-1">State</th><th>Alert</th><th>Site</th>
          <th>Subject</th><th>Detail</th><th>Opened</th><th>Resolved</th></tr></thead>
        <tbody>{q.data.map((a) => (
          <tr key={a.id} className="border-t border-slate-100 align-top">
            <td className="py-1.5"><span className={`pill ${a.state === 'open' ? 'bg-red-50 text-red-800' : 'bg-slate-100 text-slate-600'}`}>{a.state}</span></td>
            <td>{ALERT_LABEL[a.kind] ?? a.kind}</td><td>{a.group_key || 'default'}</td><td className="mono">{a.subject || '—'}</td>
            <td className="text-xs mono">{JSON.stringify(a.detail)}</td><td className="whitespace-nowrap">{formatTime(a.opened_at)}</td>
            <td className="whitespace-nowrap">{a.resolved_at ? `${formatTime(a.resolved_at)} (${a.resolution})` : '—'}</td>
          </tr>))}</tbody></table>
      ))}
    </Card>
  );
}

function PolicyTab({ canWrite }: { canWrite: boolean }) {
  const qc = useQueryClient();
  const [group, setGroup] = useState('');
  const q = useQuery({ queryKey: ['experience', 'policy', group], queryFn: () => experience.policy(group), retry: false });
  const [text, setText] = useState('');
  const current = q.data?.section ? JSON.stringify(q.data.section, null, 2) : JSON.stringify(EXAMPLE_POLICY, null, 2);
  const shown = text || current;
  const parsed = useMemo(() => { try { return { doc: JSON.parse(shown), error: null }; } catch (e) { return { doc: null, error: String(e) }; } }, [shown]);
  const save = useMutation({
    mutationFn: () => experience.publish(group || null, parsed.doc),
    onSuccess: () => { setText(''); qc.invalidateQueries({ queryKey: ['experience'] }); },
  });
  return (
    <>
      <Notice tone="info" title="What is collected.">
        CPU, memory, disk and battery aggregates, boot and logon times, crash and hang counts per application name, gateway and DNS
        response times, Wi-Fi signal, and the results of requests to the https targets listed here. Never window titles, browsed URLs,
        keystrokes, screenshots, file names or per-user usage. The full list is in docs/agent/EXPERIENCE.md.
      </Notice>
      <Card title="Experience policy">
        <div className="grid grid-cols-3 gap-3 mb-3">
          <div><label htmlFor="exp-group" className={labelCls}>Device group (empty = tenant default)</label>
            <input id="exp-group" className={`${input} mono`} value={group} onChange={(e) => { setGroup(e.target.value.trim()); setText(''); }} placeholder="local-pilot" /></div>
          <div className="col-span-2 text-sm text-slate-500 self-end">
            {q.data ? (q.data.section ? `Published in agent policy ${q.data.policy_version}: ${q.data.summary.enabled ? 'on' : 'off'}, `
              + `${q.data.summary.targets.length} target(s).` : 'No experience section yet: nothing is collected for this group.') : null}
          </div>
        </div>
        <QueryState q={q} route={`GET ${EXPERIENCE}/policy`} capability={CAP.read} />
        <form className="space-y-3" onSubmit={(e) => { e.preventDefault(); save.mutate(); }}>
          <label htmlFor="exp-doc" className={labelCls}>Section (JSON)</label>
          <textarea id="exp-doc" className={`${input} mono text-xs h-72`} value={shown} onChange={(e) => setText(e.target.value)}
            spellCheck={false} readOnly={!canWrite} />
          {parsed.error && <p className="text-sm text-red-700">{parsed.error}</p>}
          <p className="text-xs text-slate-500">Targets: https only, GET or HEAD, at most 32. Certificates are always verified; redirects are
            followed only on the same host. Set <span className="mono">via_access</span> to measure the path through the access gateway.</p>
          <ErrorText error={save.error} />
          {save.data && <Notice tone="good" title={`Published agent policy ${save.data.version}.`}>Devices apply it at their next poll; changed targets are probed at once.</Notice>}
          {canWrite ? <button type="submit" className={btnPrimary} disabled={save.isPending || !parsed.doc}>Publish to devices</button>
            : <p className="text-sm text-slate-500">Publishing needs config:write.</p>}
        </form>
      </Card>
    </>
  );
}

'use client';

import Link from 'next/link';
import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Card, Empty, Stat } from '@/components/ui';
import { useCaps } from '@/components/fleet/FleetShell';
import { QueryState, btn, input, labelCls } from '@/components/fleet/parts';
import { DataState, Sev, SocShell } from '@/components/soc/SocShell';
import { formatTime } from '@/lib/fleet-core';
import { V1, get } from '@/lib/soc';

const DOMAIN_LABEL: Record<string, string> = {
  endpoints: 'Endpoints', telemetry: 'Agent telemetry (24 h)', alerts: 'Alerts', incidents: 'Incidents', vulnerabilities: 'Vulnerabilities',
  threat_intel: 'Threat intelligence', posture: 'Posture', response: 'Response', risk: 'Risk cases',
};
const STATUS_LABEL: Record<string, string> = { running: 'Running', built_no_data: 'Built, no data yet', not_software: 'Not software' };
const STATUS_CLASS: Record<string, string> = { running: 'bg-emerald-50 text-emerald-800', built_no_data: 'bg-amber-50 text-amber-800', not_software: 'bg-slate-100 text-slate-600' };

/** SOC overview: every domain at a glance, the Falcon feature map and pipeline traces. */
export default function SocOverviewPage() {
  const { can, loading } = useCaps();
  const read = can('behavior:read');
  const ov = useQuery({ queryKey: ['soc', 'overview'], queryFn: () => get(`${V1}/security/overview`), enabled: read, refetchInterval: 30_000 });
  const fm = useQuery({ queryKey: ['soc', 'feature-map'], queryFn: () => get(`${V1}/security/feature-map`), enabled: read });
  const wf = useQuery({ queryKey: ['soc', 'workflows'], queryFn: () => get(`${V1}/security/workflows?limit=25`), enabled: read, refetchInterval: 30_000 });
  const [device, setDevice] = useState('');
  const [shown, setShown] = useState('');
  const ep = useQuery({ queryKey: ['soc', 'endpoint', shown], queryFn: () => get(`${V1}/security/endpoints/${encodeURIComponent(shown)}`), enabled: read && !!shown, retry: false });

  if (!loading && !read) {
    return <SocShell title="SOC"><Empty message="The SOC views need behavior:read." hint="This is a permission boundary." /></SocShell>;
  }
  const d = ov.data?.domains ?? {};
  return (
    <SocShell title="SOC" subtitle="Alerts, incidents, threat intelligence and attack paths from the SecurityIQ agent and control plane.">
      <QueryState q={ov} route={`${V1}/security/overview`} capability="behavior:read" />
      {ov.data && (
        <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
          <Stat label="Open alerts" value={d.alerts?.open ?? 0} sub={`${d.alerts?.critical ?? 0} critical · ${d.alerts?.unassigned ?? 0} unassigned`} tone={d.alerts?.critical ? 'bad' : 'default'} />
          <Stat label="Open incidents" value={d.incidents?.open ?? 0} sub={`${d.incidents?.contained ?? 0} contained`} />
          <Stat label="Endpoints online" value={`${d.endpoints?.online ?? 0} / ${d.endpoints?.enrolled ?? 0}`} sub={`${d.endpoints?.isolated ?? 0} isolated`} />
          <Stat label="IOC matches (24 h)" value={d.threat_intel?.matches_24h ?? 0} sub={`${d.threat_intel?.indicators ?? 0} active indicators`} tone={d.threat_intel?.matches_24h ? 'warn' : 'default'} />
        </div>
      )}
      {ov.data && (
        <Card title="Domains">
          <table className="w-full text-sm">
            <thead><tr className="text-left text-slate-500"><th className="py-1">Domain</th><th>Figures</th><th>State</th></tr></thead>
            <tbody>{Object.entries(d).map(([k, v]: [string, any]) => (
              <tr key={k} className="border-t border-slate-100">
                <td className="py-1.5 font-medium">{DOMAIN_LABEL[k] ?? k}</td>
                <td className="text-slate-600">{Object.entries(v).filter(([kk]) => kk !== 'data_state').map(([kk, vv]) => `${kk.replace(/_/g, ' ')}: ${vv ?? '—'}`).join(' · ')}</td>
                <td>{v.data_state === 'LIVE' ? <span className="pill bg-emerald-50 text-emerald-800">Live</span> : <DataState s={v.data_state} />}</td>
              </tr>))}
            </tbody>
          </table>
        </Card>
      )}

      <Card title="Endpoint risk">
        <form className="flex items-end gap-2" onSubmit={(e) => { e.preventDefault(); setShown(device.trim()); }}>
          <label className="flex-1 max-w-md"><span className={labelCls}>Device id</span>
            <input className={input} value={device} onChange={(e) => setDevice(e.target.value)} placeholder="DEV-…" /></label>
          <button className={btn} type="submit" disabled={!device.trim()}>Show</button>
        </form>
        {shown && <div className="mt-4"><QueryState q={ep} route={`${V1}/security/endpoints/:deviceId`} /></div>}
        {ep.data && (
          <div className="mt-4 grid md:grid-cols-2 gap-4 text-sm">
            <div>
              <div className="text-2xl font-semibold">{ep.data.risk.score} <span className="text-base text-slate-500">{ep.data.risk.band}</span></div>
              <div className="text-xs text-slate-500">Basis: {ep.data.risk.basis === 'risk_case' ? `risk case ${ep.data.risk.risk_case.case_key}` : 'live signals'}</div>
              <ul className="mt-2 space-y-0.5">
                {Object.entries(ep.data.risk.signals).map(([k, v]) => <li key={k}>{k.replace('_', ' ')}: {String(v)}</li>)}
              </ul>
            </div>
            <div className="space-y-1">
              <div>{ep.data.device.hostname} · {ep.data.device.platform} · agent {ep.data.device.agent_version}</div>
              <div>Open alerts: {ep.data.alerts.counts.open} · incidents: {ep.data.incidents.length} · CVEs open: {ep.data.vulnerabilities.open} (KEV {ep.data.vulnerabilities.kev})</div>
              <div>IOC matches (30 d): {ep.data.threat_intel.matches_30d} · posture failures: {ep.data.posture_failures.length}</div>
              {ep.data.blast_radius && <div>Reach: {ep.data.blast_radius.devices} device(s), {ep.data.blast_radius.users} user(s) · <Link className="underline" href={`/soc/attack-paths?device=${encodeURIComponent(shown)}`}>attack paths</Link></div>}
            </div>
          </div>
        )}
      </Card>

      <Card title="Falcon feature map">
        <QueryState q={fm} route={`${V1}/security/feature-map`} />
        {fm.data && (
          <table className="w-full text-sm">
            <thead><tr className="text-left text-slate-500"><th className="py-1">Falcon</th><th>SecurityIQ</th><th>Status</th><th>Limits</th></tr></thead>
            <tbody>{fm.data.items.map((f: any) => (
              <tr key={f.falcon} className="border-t border-slate-100 align-top">
                <td className="py-1.5 font-medium">{f.falcon}</td>
                <td>{f.securityiq}{f.module_health.length > 0 && <div className="text-xs text-slate-500">{f.module_health.map((m: any) => `${m.module}: ${m.healthy}/${m.devices} healthy`).join(' · ')}</div>}</td>
                <td><span className={`pill ${STATUS_CLASS[f.status]}`}>{STATUS_LABEL[f.status] ?? f.status}</span></td>
                <td className="text-xs text-slate-500">{f.limits ?? ''}</td>
              </tr>))}</tbody>
          </table>
        )}
      </Card>

      <Card title="Pipeline traces">
        <QueryState q={wf} route={`${V1}/security/workflows`} />
        {wf.data && (wf.data.items.length === 0 ? <Empty message="No detection has gone through the pipeline yet." /> : (
          <>
            <p className="text-xs text-slate-500 mb-2">Pipeline cursor {formatTime(wf.data.pipeline.cursor_at)} · last run {formatTime(wf.data.pipeline.last_run_at)}
              {wf.data.pipeline.last_error && <span className="text-red-700"> · last error: {wf.data.pipeline.last_error}</span>}</p>
            <table className="w-full text-sm">
              <thead><tr className="text-left text-slate-500"><th className="py-1">Detection</th><th>Device</th><th>Stages reached</th><th>Device → server</th><th>Server → alert</th><th></th></tr></thead>
              <tbody>{wf.data.items.map((i: any) => (
                <tr key={i.detection_key} className="border-t border-slate-100">
                  <td className="py-1.5"><Sev s={i.severity} /> {i.name}</td>
                  <td className="mono text-xs">{i.device_id}</td>
                  <td className="text-xs">{i.reached.join(' → ')}</td>
                  <td>{i.latency_seconds.device_to_server ?? '—'} s</td>
                  <td>{i.latency_seconds.server_to_alert ?? '—'} s</td>
                  <td><Link className="underline text-xs" href={`/soc/attack-paths?detection=${encodeURIComponent(i.detection_key)}`}>story</Link></td>
                </tr>))}</tbody>
            </table>
          </>
        ))}
      </Card>
    </SocShell>
  );
}

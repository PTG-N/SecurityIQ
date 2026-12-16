'use client';

import { useQuery } from '@tanstack/react-query';
import Link from 'next/link';
import {
  Bar, BarChart, CartesianGrid, Cell, Legend, ResponsiveContainer, Tooltip, XAxis, YAxis,
} from 'recharts';
import { api } from '@/lib/api';
import { PageHeader, Shell } from '@/components/Shell';
import { Band, Card, Empty, Loading, Stat } from '@/components/ui';
import { CapabilityScore } from '@/components/CapabilityScore';
import { SecuritySubnav } from '@/components/detect/kit';

const SEVERITY_COLOR: Record<string, string> = {
  critical: '#dc2626', high: '#ea580c', medium: '#d97706', low: '#64748b',
};

export default function EndpointSecurityPage() {
  const { data, isLoading, isError, error } = useQuery({
    queryKey: ['endpoint-security-overview'],
    queryFn: () => api('/api/v1/endpoint-security/overview'),
    retry: false,
  });

  if (isLoading) return <Shell><Loading /></Shell>;

  if (isError) {
    const denied = (error as any)?.status === 403;
    return (
      <Shell>
        <PageHeader title="Endpoint Security" />
        <div className="p-8">
          <Empty
            message={denied ? 'Your role does not hold behavior:read.' : 'Could not load endpoint security posture.'}
            hint={denied
              ? 'This is a permission boundary, not an empty estate. Nothing here is hidden because there is nothing to show.'
              : String((error as any)?.message ?? '')}
          />
        </div>
      </Shell>
    );
  }

  const s = data.summary;
  const state = data.dataState ?? {};

  return (
    <Shell>
      <PageHeader
        title="Endpoint Security"
        subtitle="What the SecurityIQ agent sees and does: telemetry, detection (signatures, YARA rules, archives, hash sets), response (isolate, kill, block, quarantine, automatic quarantine) and investigation (approved queries, evidence bundles)."
      >
        <Link
          href="/endpoint-security/hunt"
          className="text-sm px-3 py-1.5 rounded border border-slate-300 hover:bg-slate-50"
        >
          Threat hunting
        </Link>
      </PageHeader>
      <SecuritySubnav />

      <div className="p-8 space-y-6">
        {/*
          The capability statement leads the page on purpose. Someone landing on
          an "Endpoint Security" console will otherwise assume commercial NGAV
          parity, and the honest scores are the first thing they should read.
        */}
        <div className="grid grid-cols-2 gap-6">
          <CapabilityScore assessment={data.capability.edr} tone="edr" />
          <CapabilityScore assessment={data.capability.prevention} tone="prevention" />
        </div>

        <div className="grid grid-cols-4 gap-4">
          <Stat label="Total endpoints" value={s.totalEndpoints}
            sub={`${s.totalEndpoints - s.noAgent} with a SecurityIQ agent, ${s.noAgent} without`} />
          <Stat label="Healthy" value={s.healthy} tone={s.healthy ? 'good' : 'default'}
            sub={`Heartbeating now${s.isolated ? `; ${s.isolated} isolated` : ''}${s.outdated ? `; ${s.outdated} outdated` : ''}`} />
          <Stat
            label="Disconnected"
            value={s.disconnected}
            tone={s.disconnected ? 'warn' : 'default'}
            sub={`No agent heartbeat for ${s.offlineAfterMinutes} min${s.revoked ? `; ${s.revoked} revoked` : ''}`}
          />
          <Stat label="Critical endpoints" value={s.critical} tone={s.critical ? 'bad' : 'good'}
            sub="With critical or high detections" />
        </div>

        <div className="grid grid-cols-4 gap-4">
          <Stat label="High-risk identity" value={s.highRisk}
            tone={s.highRisk ? 'warn' : 'good'} sub="Below PROVISIONAL confidence" />
          <Stat label="Active threats" value={s.activeThreats}
            tone={s.activeThreats ? 'bad' : 'good'} sub="Open critical / high detections (agent: last 7 days)" />
          <Stat label="Auto-quarantined" value={s.autoQuarantined24h}
            tone={s.autoQuarantineFailed24h ? 'warn' : 'default'}
            sub={`Last 24 h${s.autoQuarantineFailed24h ? `; ${s.autoQuarantineFailed24h} failed` : ''}`} />
          <Stat label="Missing OS patches" value={s.devicesMissingPatches}
            tone={s.devicesMissingPatches ? 'warn' : 'default'}
            sub={s.devicesPatchAssessed ? `Devices (${s.missingPatches} updates); ${s.devicesPatchAssessed} assessed` : 'No patch assessment has arrived'} />
        </div>

        <Card title="Detection trend — 14 days">
          {data.detectionTrend?.some((d: any) => d.total > 0) ? (
            <div style={{ height: 260 }}>
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={data.detectionTrend}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" vertical={false} />
                  <XAxis dataKey="day" tick={{ fontSize: 11 }} stroke="#94a3b8" />
                  <YAxis allowDecimals={false} tick={{ fontSize: 11 }} stroke="#94a3b8" />
                  <Tooltip />
                  <Legend wrapperStyle={{ fontSize: 12 }} />
                  <Bar dataKey="critical" stackId="s" fill={SEVERITY_COLOR.critical} />
                  <Bar dataKey="high" stackId="s" fill={SEVERITY_COLOR.high} />
                  <Bar dataKey="medium" stackId="s" fill={SEVERITY_COLOR.medium} />
                  <Bar dataKey="low" stackId="s" fill={SEVERITY_COLOR.low} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          ) : (
            <Empty
              message="No detections in the last 14 days."
              hint="Days with no detections are plotted as zero rather than omitted, so a gap in the chart would mean missing data, not a quiet day."
            />
          )}
        </Card>

        <div className="grid grid-cols-2 gap-6">
          <Card title="Threat severity">
            {data.threatSeverity?.length ? (
              <table className="data">
                <thead>
                  <tr><th>Severity</th><th>Status</th><th>Source</th><th className="text-right">Count</th></tr>
                </thead>
                <tbody>
                  {data.threatSeverity.map((r: any, i: number) => (
                    <tr key={i}>
                      <td><Band value={r.severity} scale="state" /></td>
                      <td className="text-slate-600">{r.status}</td>
                      <td className="text-slate-500 text-xs">{r.origin === 'agent' ? 'SecurityIQ agent' : 'Detection engine'}</td>
                      <td className="text-right font-medium">{r.count}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            ) : <Empty message="No detections recorded." />}
          </Card>

          <Card title="Top MITRE ATT&CK techniques">
            {data.topTechniques?.length ? (
              <table className="data">
                <thead>
                  <tr>
                    <th>Technique</th><th>Tactic</th>
                    <th className="text-right">Detections</th><th className="text-right">Endpoints</th>
                  </tr>
                </thead>
                <tbody>
                  {data.topTechniques.map((t: any) => (
                    <tr key={t.technique}>
                      <td className="mono">{t.technique}</td>
                      <td className="text-slate-600">{t.tactic ?? '—'}</td>
                      <td className="text-right font-medium">{t.detections}</td>
                      <td className="text-right text-slate-600">{t.endpoints}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            ) : (
              <Empty
                message="No MITRE-mapped detections."
                hint={data.notes?.mitre ?? 'Only detections whose rule carries an ATT&CK technique tag are mapped. None are inferred.'}
              />
            )}
          </Card>
        </div>

        <Card title="Top affected endpoints">
          {data.topAffectedEndpoints?.length ? (
            <table className="data">
              <thead>
                <tr>
                  <th>Endpoint</th><th>Criticality</th>
                  <th className="text-right">Detections</th><th className="text-right">Critical / high</th>
                  <th>Last detection</th>
                </tr>
              </thead>
              <tbody>
                {data.topAffectedEndpoints.map((e: any) => (
                  <tr key={e.device_id}>
                    <td>
                      <Link href={`/endpoints/${e.device_id}`} className="text-sky-700 hover:underline">
                        {e.hostname ?? e.device_id}
                      </Link>
                      <div className="mono text-slate-400">{e.device_id}</div>
                    </td>
                    <td><Band value={e.business_criticality} scale="state" /></td>
                    <td className="text-right font-medium">{e.detections}</td>
                    <td className={`text-right font-medium ${Number(e.severe) ? 'text-red-600' : 'text-slate-500'}`}>
                      {e.severe}
                    </td>
                    <td className="text-slate-500 text-xs">
                      {e.last_detection ? new Date(e.last_detection).toLocaleString() : '—'}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          ) : <Empty message="No endpoint has a recorded detection." />}
        </Card>

        <Card
          title="Recent detections"
          action={<span className="text-xs text-slate-500">{state.detections}</span>}
        >
          {data.recentDetections?.length ? (
            <table className="data">
              <thead>
                <tr>
                  <th>Detection</th><th>Endpoint</th><th>Severity</th>
                  <th>Technique</th><th>Status</th><th>Detected</th>
                </tr>
              </thead>
              <tbody>
                {data.recentDetections.map((d: any) => (
                  <tr key={`${d.origin}-${d.detection_key}`}>
                    <td>
                      {d.origin === 'engine' ? (
                        <Link
                          href={`/endpoint-security/detections/${encodeURIComponent(d.detection_key)}`}
                          className="text-sky-700 hover:underline font-medium"
                        >
                          {d.name}
                        </Link>
                      ) : <span className="font-medium">{d.name}</span>}
                      <div className="text-xs text-slate-400">{d.origin === 'agent' ? 'SecurityIQ agent' : 'Detection engine'}</div>
                      {!d.actionable && (
                        <span className="ml-2 pill bg-slate-100 text-slate-600 border border-slate-200">
                          shadow
                        </span>
                      )}
                    </td>
                    <td className="text-slate-600">{d.hostname ?? d.device_id}</td>
                    <td><Band value={d.severity} scale="state" /></td>
                    <td className="mono">{d.mitre_technique ?? '—'}</td>
                    <td className="text-slate-600">{d.status}</td>
                    <td className="text-slate-500 text-xs">
                      {new Date(d.detected_at).toLocaleString()}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          ) : <Empty message="No detections yet." />}
        </Card>

        <Card
          title="Prevention (prevent module)"
          action={<span className="text-xs text-slate-500">{data.prevent.label}</span>}
        >
          <div className="grid grid-cols-4 gap-4 mb-4">
            <div>
              <div className="text-xs text-slate-500 uppercase tracking-wide">Detections, 7 days</div>
              <div className={`text-2xl font-semibold mt-1 ${data.prevent.detections7d ? 'text-red-600' : 'text-slate-900'}`}>
                {data.prevent.detections7d}
              </div>
            </div>
            <div>
              <div className="text-xs text-slate-500 uppercase tracking-wide">Scan results, 7 days</div>
              <div className="text-2xl font-semibold mt-1">{data.prevent.scanResults7d}</div>
              <div className="text-xs text-slate-500 mt-1">From {data.prevent.devicesReporting7d} device(s)</div>
            </div>
            <div>
              <div className="text-xs text-slate-500 uppercase tracking-wide">Auto-quarantined, 24 h</div>
              <div className="text-2xl font-semibold mt-1">{data.prevent.autoQuarantined24h}</div>
            </div>
            <div>
              <div className="text-xs text-slate-500 uppercase tracking-wide">Quarantine failures, 24 h</div>
              <div className={`text-2xl font-semibold mt-1 ${data.prevent.autoQuarantineFailed24h ? 'text-amber-600' : 'text-slate-900'}`}>
                {data.prevent.autoQuarantineFailed24h}
              </div>
            </div>
          </div>
          <p className="text-xs text-slate-500 border-t border-slate-100 pt-3">
            Signature and rule based: a file is flagged only when a published hash set or rule describes it. A device
            that reports no scan results has not been shown clean. Quarantined files are listed and restored in
            Agent Fleet → Devices.
          </p>
        </Card>

        <Card title="Response enforceability">
          <p className="text-sm text-slate-600 mb-3">
            Every endpoint response is a signed command to the device&apos;s SecurityIQ agent, after the
            eight decision gates. It takes effect only on a device whose agent is online and whose respond
            module is healthy; otherwise the action is recorded and gated but not enforced.
          </p>
          <table className="data">
            <thead>
              <tr><th>Action</th><th>Agent command</th><th>Windows</th><th>Linux</th><th>macOS</th></tr>
            </thead>
            <tbody>
              {data.responseCapability?.actions?.map((a: any) => (
                <tr key={a.actionType}>
                  <td className="mono">{a.actionType}</td>
                  <td className="mono text-slate-500">{a.command ?? '—'}</td>
                  <td className="text-xs text-slate-600">{a.support?.windows ?? 'no'}</td>
                  <td className="text-xs text-slate-600">{a.support?.linux ?? 'no'}</td>
                  <td className="text-xs text-slate-600">{a.support?.macos ?? 'no'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </Card>
      </div>
    </Shell>
  );
}

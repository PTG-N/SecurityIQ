'use client';

import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import Link from 'next/link';
import { api } from '@/lib/api';
import { PageHeader, Shell } from '@/components/Shell';
import { Band, Card, Empty, Loading, Stat } from '@/components/ui';
import { AgentPill } from '@/components/AgentPill';

export default function EndpointManagementPage() {
  const [filters, setFilters] = useState<Record<string, string>>({});
  const [offset, setOffset] = useState(0);

  const overview = useQuery({
    queryKey: ['em-overview'],
    queryFn: () => api('/api/v1/endpoint-management/overview'),
    retry: false,
  });
  const facets = useQuery({
    queryKey: ['em-facets'],
    queryFn: () => api('/api/v1/endpoint-management/facets'),
    retry: false,
  });

  const params = new URLSearchParams(
    Object.entries({ ...filters, offset: String(offset), limit: '50' })
      .filter(([, v]) => v !== '' && v !== undefined) as [string, string][],
  );
  const endpoints = useQuery({
    queryKey: ['em-endpoints', filters, offset],
    queryFn: () => api(`/api/v1/endpoint-management/endpoints?${params}`),
    retry: false,
  });
  const anomalies = useQuery({
    queryKey: ['em-anomalies'],
    queryFn: () => api('/api/v1/endpoint-management/anomalies'),
    retry: false,
  });

  if (overview.isLoading) return <Shell><Loading /></Shell>;

  if (overview.isError) {
    const denied = (overview.error as any)?.status === 403;
    return (
      <Shell>
        <PageHeader title="Endpoint Management" />
        <div className="p-8">
          <Empty
            message={denied ? 'Your role does not hold endpoint:read.' : 'Could not load the fleet.'}
            hint={denied
              ? 'This is a permission boundary, not an empty estate.'
              : String((overview.error as any)?.message ?? '')}
          />
        </div>
      </Shell>
    );
  }

  const s = overview.data.summary;
  const set = (k: string, v: string) => { setOffset(0); setFilters((f) => ({ ...f, [k]: v })); };

  return (
    <Shell>
      <PageHeader
        title="Endpoint Management"
        subtitle="Employees, devices and their SecurityIQ agents. Agent status comes from enrolment, heartbeats and module health; enrolment, policy and response are in Agent Fleet."
      >
        <div className="flex items-center gap-2">
          <Link href="/endpoint-management/reports"
            className="text-sm px-3 py-1.5 rounded border border-slate-300 hover:bg-slate-50">
            Reports
          </Link>
          <Link href="/agent-fleet/tokens"
            className="text-sm px-3 py-1.5 rounded bg-slate-900 text-white hover:bg-slate-700">
            Enrol devices
          </Link>
        </div>
      </PageHeader>

      <div className="p-8 space-y-6">
        {/*
          Employees, devices and managed endpoints are three different
          populations. Showing them as three numbers rather than one is the
          whole point of the domain distinction.
        */}
        <div className="grid grid-cols-4 gap-4">
          <Stat label="Employees" value={s.employees}
            sub={`${s.activeEmployees} active in the directory`} />
          <Stat label="Total devices" value={s.totalDevices}
            sub="Every device SecurityIQ knows about" />
          <Stat label="With a SecurityIQ agent" value={s.withAgent}
            tone={s.coveragePercent !== null && s.coveragePercent >= 90 ? 'good' : 'warn'}
            sub={s.coveragePercent === null ? 'No devices recorded' : `${s.coveragePercent}% protected now`} />
          <Stat label="No agent" value={s.noAgent}
            tone={s.noAgent ? 'bad' : 'good'}
            sub="In the inventory, no enrolled agent" />
        </div>

        <div className="grid grid-cols-4 gap-4">
          <Stat label="Healthy agents" value={s.healthy} tone={s.healthy ? 'good' : 'default'}
            sub={`Heartbeating${s.modulesDegraded ? `; ${s.modulesDegraded} with a module not healthy` : ''}`} />
          <Stat label="Offline agents" value={s.offline}
            tone={s.offline ? 'bad' : 'good'}
            sub={`No heartbeat for ${overview.data.thresholds?.offlineAfterMinutes ?? '?'} min`} />
          <Stat label="Outdated agents" value={overview.data.thresholds?.minimumVersionConfigured ? s.outdated : '—'}
            tone={s.outdated ? 'warn' : 'default'}
            sub={overview.data.thresholds?.minimumVersionConfigured
              ? `Below ${overview.data.thresholds.minimumAgentVersion}` : 'No minimum version configured'} />
          <Stat label="Isolated / revoked" value={`${s.isolated} / ${s.revoked}`}
            tone={s.isolated ? 'warn' : 'default'} sub="Network isolation in force / agent revoked" />
        </div>

        {overview.data.thresholds?.note && (
          <div className="card border-sky-300 bg-sky-50 px-5 py-3 text-sm text-sky-900">
            {overview.data.thresholds.note}
          </div>
        )}

        {anomalies.data && (
          <div className="grid grid-cols-3 gap-4">
            {([
              ['missingAgents', 'No agent'],
              ['offlineAgents', 'Offline agents'],
              ['neverReported', 'Never reported'],
              ['outdatedAgents', 'Outdated agents'],
              ['degradedModules', 'Modules not healthy'],
              ['duplicateAgents', 'Duplicate enrolments'],
            ] as const).map(([key, label]) => {
              const a = anomalies.data[key];
              if (!a) return null;
              return (
                <div key={key} className="card px-5 py-4">
                  <div className="flex items-baseline justify-between">
                    <div className="text-xs text-slate-500 uppercase tracking-wide">{label}</div>
                    <div className={`text-xl font-semibold ${a.count ? 'text-red-600' : 'text-emerald-600'}`}>
                      {a.count}
                    </div>
                  </div>
                  <p className="text-xs text-slate-500 mt-2 leading-relaxed">{a.meaning}</p>
                </div>
              );
            })}
          </div>
        )}

        <Card
          title="Endpoints"
          action={<span className="text-xs text-slate-500">
            {endpoints.data ? `${endpoints.data.total} device(s)` : ''}
          </span>}
        >
          <div className="grid grid-cols-6 gap-3 mb-4">
            <div className="col-span-2">
              <label className="text-xs text-slate-500 uppercase tracking-wide">Search</label>
              <input
                className="w-full mt-1 px-2.5 py-1.5 text-sm border border-slate-300 rounded"
                placeholder="Hostname, device id, employee…"
                value={filters.q ?? ''}
                onChange={(e) => set('q', e.target.value)}
              />
            </div>
            {([
              ['department', 'Department', facets.data?.departments ?? []],
              ['platform', 'OS', facets.data?.platforms ?? []],
              ['deviceClass', 'Class', facets.data?.deviceClasses ?? []],
              ['agentStatus', 'Agent status', facets.data?.agentStatuses ?? []],
            ] as [string, string, string[]][]).map(([key, label, options]) => (
              <div key={key}>
                <label className="text-xs text-slate-500 uppercase tracking-wide">{label}</label>
                <select
                  className="w-full mt-1 px-2.5 py-1.5 text-sm border border-slate-300 rounded bg-white"
                  value={filters[key] ?? ''}
                  onChange={(e) => set(key, e.target.value)}
                >
                  <option value="">Any</option>
                  {options.map((o) => <option key={o} value={o}>{o}</option>)}
                </select>
              </div>
            ))}
          </div>

          {endpoints.isFetching ? <Loading /> : endpoints.data?.items?.length ? (
            <>
              <div className="overflow-x-auto">
                <table className="data">
                  <thead>
                    <tr>
                      <th>Employee</th><th>Device</th><th>OS</th>
                      <th>Agent</th><th>Status</th><th>Last heartbeat</th><th>Risk</th>
                    </tr>
                  </thead>
                  <tbody>
                    {endpoints.data.items.map((e: any) => (
                      <tr key={e.deviceId}>
                        <td>
                          {e.ownerResolved ? (
                            <>
                              <div className="font-medium">{e.ownerName}</div>
                              <div className="text-xs text-slate-500">{e.ownerDepartment ?? '—'}</div>
                            </>
                          ) : (
                            <span className="text-slate-400 italic text-xs">
                              Not linked to a directory principal
                            </span>
                          )}
                        </td>
                        <td>
                          <Link
                            href={`/endpoint-management/${encodeURIComponent(e.deviceId)}`}
                            className="text-sky-700 hover:underline font-medium"
                          >
                            {e.hostname}
                          </Link>
                          <div className="text-xs text-slate-400">{e.deviceClass}</div>
                        </td>
                        <td className="text-slate-600 text-xs">
                          {e.platform}
                          {e.osVersion && <div className="text-slate-400">{e.osVersion}</div>}
                        </td>
                        <td className="text-xs">
                          {e.agentVersion ? (
                            <>
                              <span className="mono">{e.agentVersion}</span>
                              {e.modulesNotHealthy > 0 && (
                                <div className="text-amber-700">{e.modulesNotHealthy} module(s) not healthy</div>
                              )}
                            </>
                          ) : <span className="text-slate-400">—</span>}
                        </td>
                        <td><AgentPill status={e.agentStatus} /></td>
                        <td className="text-slate-500 text-xs">
                          {e.lastHeartbeatAt ? new Date(e.lastHeartbeatAt).toLocaleString() : e.agentVersion ? 'never' : '—'}
                        </td>
                        <td><Band value={e.confidenceBand} scale="identity" /></td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>

              <div className="flex items-center justify-between mt-4 text-sm">
                <span className="text-slate-500">
                  {offset + 1}–{Math.min(offset + 50, endpoints.data.total)} of {endpoints.data.total}
                </span>
                <div className="flex gap-2">
                  <button onClick={() => setOffset(Math.max(0, offset - 50))} disabled={offset === 0}
                    className="px-3 py-1 rounded border border-slate-300 disabled:opacity-40 hover:bg-slate-50">
                    Previous
                  </button>
                  <button onClick={() => setOffset(offset + 50)}
                    disabled={offset + 50 >= endpoints.data.total}
                    className="px-3 py-1 rounded border border-slate-300 disabled:opacity-40 hover:bg-slate-50">
                    Next
                  </button>
                </div>
              </div>
            </>
          ) : <Empty message="No devices match these filters." />}
        </Card>

        <div className="grid grid-cols-2 gap-6">
          <Card title="Devices by department">
            {overview.data.byDepartment?.length ? (
              <table className="data">
                <thead>
                  <tr><th>Department</th><th className="text-right">Devices</th><th className="text-right">With agent</th></tr>
                </thead>
                <tbody>
                  {overview.data.byDepartment.map((d: any) => (
                    <tr key={d.department}>
                      <td>{d.department}</td>
                      <td className="text-right font-medium">{d.devices}</td>
                      <td className={`text-right ${Number(d.with_agent) < Number(d.devices)
                        ? 'text-amber-600' : 'text-emerald-600'}`}>{d.with_agent}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            ) : <Empty message="No department data." />}
          </Card>

          <Card title="Devices by platform">
            {overview.data.byPlatform?.length ? (
              <table className="data">
                <thead><tr><th>Platform</th><th className="text-right">Devices</th></tr></thead>
                <tbody>
                  {overview.data.byPlatform.map((p: any) => (
                    <tr key={p.platform}>
                      <td>{p.platform}</td>
                      <td className="text-right font-medium">{p.count}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            ) : <Empty message="No platform data." />}
          </Card>
        </div>
      </div>
    </Shell>
  );
}

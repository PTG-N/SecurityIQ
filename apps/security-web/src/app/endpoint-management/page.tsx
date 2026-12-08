'use client';

import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import Link from 'next/link';
import { api } from '@/lib/api';
import { PageHeader, Shell } from '@/components/Shell';
import { Band, Card, Empty, Loading, Stat } from '@/components/ui';
import { AgentPill } from '@/components/AgentPill';

export default function EndpointManagementPage() {
  const queryClient = useQueryClient();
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

  const sync = useMutation({
    mutationFn: () => api('/api/v1/endpoint-management/sync', { method: 'POST' }),
    onSuccess: () => {
      for (const key of ['em-overview', 'em-endpoints', 'em-anomalies']) {
        queryClient.invalidateQueries({ queryKey: [key] });
      }
    },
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
  const canSync = (sync.error as any)?.status !== 403;

  return (
    <Shell>
      <PageHeader
        title="Endpoint Management"
        subtitle="Employees, devices and security agents across the estate. SecurityIQ is the control plane; Wazuh is the endpoint-security engine."
      >
        <div className="flex items-center gap-2">
          <Link href="/endpoint-management/reports"
            className="text-sm px-3 py-1.5 rounded border border-slate-300 hover:bg-slate-50">
            Reports
          </Link>
          <button
            onClick={() => sync.mutate()}
            disabled={sync.isPending}
            className="text-sm px-3 py-1.5 rounded bg-slate-900 text-white hover:bg-slate-700 disabled:opacity-40"
          >
            {sync.isPending ? 'Syncing…' : 'Sync agents'}
          </button>
        </div>
      </PageHeader>

      <div className="p-8 space-y-6">
        {overview.data.wazuhNote && (
          <div className="card border-amber-300 bg-amber-50 px-5 py-3 text-sm text-amber-900">
            <strong>Wazuh manager unreachable.</strong> {overview.data.wazuhNote}
          </div>
        )}

        {sync.isError && (
          <div className="card border-red-300 bg-red-50 px-5 py-3 text-sm text-red-800">
            {canSync
              ? (sync.error as any)?.problem?.detail ?? String((sync.error as any)?.message)
              : 'Your role does not hold endpoint:agent_manage, so you cannot trigger a sync.'}
          </div>
        )}

        {sync.data && (
          <div className={`card px-5 py-3 text-sm ${sync.data.skipped
            ? 'border-amber-300 bg-amber-50 text-amber-900'
            : 'border-emerald-300 bg-emerald-50 text-emerald-900'}`}>
            {sync.data.detail}
          </div>
        )}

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
          <Stat label="Managed endpoints" value={s.managedEndpoints}
            tone={s.coveragePercent !== null && s.coveragePercent >= 90 ? 'good' : 'warn'}
            sub={s.coveragePercent === null ? 'No devices recorded' : `${s.coveragePercent}% coverage`} />
          <Stat label="Unmanaged devices" value={s.unmanagedDevices}
            tone={s.unmanagedDevices ? 'bad' : 'good'}
            sub={s.unassessedDevices
              ? `${s.unassessedDevices} more never assessed`
              : 'All devices assessed'} />
        </div>

        <div className="grid grid-cols-4 gap-4">
          <Stat label="Healthy agents" value={s.healthyAgents} tone="good" sub="Connected and reporting" />
          <Stat label="Offline agents" value={s.offlineAgents}
            tone={s.offlineAgents ? 'bad' : 'good'} sub="No recent heartbeat" />
          <Stat label="Upgrade required" value={s.upgradeRequired}
            tone={s.upgradeRequired ? 'warn' : 'good'} sub="Below the minimum version" />
          <Stat label="High-risk devices" value={s.atRiskDevices}
            tone={s.atRiskDevices ? 'warn' : 'good'} sub="Weak or unresolved identity" />
        </div>

        {overview.data.projection?.note && (
          <div className="card border-sky-300 bg-sky-50 px-5 py-3 text-sm text-sky-900">
            {overview.data.projection.note}
          </div>
        )}

        {anomalies.data && (
          <div className="grid grid-cols-3 gap-4">
            {([
              ['missingAgents', 'Missing agents'],
              ['offlineAgents', 'Offline agents'],
              ['neverConnected', 'Never connected'],
              ['outdatedAgents', 'Outdated agents'],
              ['duplicateAgents', 'Duplicate agents'],
              ['unassessedDevices', 'Unassessed devices'],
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
                placeholder="Hostname, employee, agent id…"
                value={filters.q ?? ''}
                onChange={(e) => set('q', e.target.value)}
              />
            </div>
            {([
              ['department', 'Department', facets.data?.departments ?? []],
              ['platform', 'OS', facets.data?.platforms ?? []],
              ['managementState', 'Management', facets.data?.managementStates ?? []],
              ['lifecycle', 'Agent', facets.data?.lifecycleStates ?? []],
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
                      <th>Agent</th><th>Status</th><th>Last seen</th><th>Risk</th>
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
                          {e.wazuhAgentId ? (
                            <>
                              <span className="mono">#{e.wazuhAgentId}</span>
                              <div className="text-slate-400">{e.wazuhAgentVersion ?? '—'}</div>
                            </>
                          ) : <span className="text-slate-400">—</span>}
                        </td>
                        <td><AgentPill state={e.agentLifecycleState} /></td>
                        <td className="text-slate-500 text-xs">
                          {e.wazuhLastKeepalive
                            ? new Date(e.wazuhLastKeepalive).toLocaleString()
                            : e.lastSeenAt ? new Date(e.lastSeenAt).toLocaleString() : '—'}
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
                  <tr><th>Department</th><th className="text-right">Devices</th><th className="text-right">Managed</th></tr>
                </thead>
                <tbody>
                  {overview.data.byDepartment.map((d: any) => (
                    <tr key={d.department}>
                      <td>{d.department}</td>
                      <td className="text-right font-medium">{d.devices}</td>
                      <td className={`text-right ${Number(d.managed) < Number(d.devices)
                        ? 'text-amber-600' : 'text-emerald-600'}`}>{d.managed}</td>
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

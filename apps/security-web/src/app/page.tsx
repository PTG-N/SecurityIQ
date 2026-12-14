'use client';

import { useQuery } from '@tanstack/react-query';
import Link from 'next/link';
import { api } from '@/lib/api';
import { ADMIN } from '@/lib/fleet-core';
import { Shell, PageHeader } from '@/components/Shell';
import { Band, Card, Empty, Loading, Stat } from '@/components/ui';

export default function OverviewPage() {
  // retry:false so a 403 surfaces immediately as "not permitted" rather than
  // being retried into a spinner and then rendered as zeroes.
  const posture = useQuery({
    queryKey: ['posture'], queryFn: () => api('/api/v1/reporting/risk-posture'), retry: false,
  });
  const scorecard = useQuery({
    queryKey: ['scorecard'], queryFn: () => api('/api/v1/reporting/scorecard'), retry: false,
  });
  // Agent fleet health (decision 13): the SecurityIQ agent is the only
  // endpoint integration, so its fleet is what "integration health" means.
  const fleet = useQuery({
    queryKey: ['fleet-overview'], queryFn: () => api(`${ADMIN}/fleet/overview`), retry: false,
  });
  const readiness = useQuery({
    queryKey: ['fleet-readiness'], queryFn: () => api(`${ADMIN}/readiness`), retry: false,
  });

  /**
   * A security console must never render "0" for data the viewer simply cannot
   * see. Zero endpoints and no-permission-to-count-endpoints are completely
   * different facts, and conflating them is how someone concludes the estate is
   * clean when they are merely unauthorised.
   */
  const postureDenied = posture.isError && (posture.error as any)?.status === 403;

  const confidence = posture.data?.identityConfidence ?? [];
  const totalEndpoints = confidence.reduce((t: number, c: any) => t + Number(c.count), 0);
  const trusted = confidence
    .filter((c: any) => ['TRUSTED', 'HIGH'].includes(c.band))
    .reduce((t: number, c: any) => t + Number(c.count), 0);

  const agents = posture.data?.agentInventory ?? [];
  const shadowAgents = agents
    .filter((a: any) => ['shadow', 'unowned'].includes(a.state))
    .reduce((t: number, a: any) => t + Number(a.count), 0);

  const openCases = (posture.data?.priorities ?? []).reduce((t: number, p: any) => t + Number(p.count), 0);
  const p1p2 = (posture.data?.priorities ?? [])
    .filter((p: any) => ['P1', 'P2'].includes(p.priority))
    .reduce((t: number, p: any) => t + Number(p.count), 0);

  const f: any = fleet.data;
  const active = f ? f.total - (f.states?.revoked ?? 0) : 0;
  const online = f?.states?.online ?? 0;
  const moduleRows = (f?.modules ?? []).map((m: any) => {
    const states: Record<string, number> = m.states ?? {};
    const total = Object.values(states).reduce((t, n) => t + Number(n), 0);
    const healthy = Number(states.healthy ?? 0);
    const notApplicable = Number(states.disabled ?? 0) + Number(states.unsupported ?? 0);
    return { module: m.module as string, states, healthy, notHealthy: total - healthy - notApplicable };
  });
  const r: any = readiness.data;

  return (
    <Shell>
      <PageHeader
        title="Overview"
        subtitle="Continuous security intelligence across endpoints, AI agents, relationships, risk and change, from the SecurityIQ agent."
      />

      <div className="p-8 space-y-6">
        {postureDenied && (
          <div className="card border-sky-300 bg-sky-50 px-5 py-3 text-sm text-sky-900">
            Your role does not hold <span className="mono">dashboard:exec</span>, so the executive risk
            posture panels are hidden. This is a permission boundary, not an empty estate.
          </div>
        )}

        {!postureDenied && (
          <div className="grid grid-cols-4 gap-4">
            <Stat
              label="Endpoints"
              value={totalEndpoints}
              sub={`${trusted} at HIGH or TRUSTED identity confidence`}
              tone={totalEndpoints && trusted / totalEndpoints >= 0.95 ? 'good' : 'warn'}
            />
            <Stat
              label="Open risk cases"
              value={openCases}
              sub={`${p1p2} at P1 or P2`}
              tone={p1p2 > 0 ? 'bad' : 'good'}
            />
            <Stat
              label="AI agents"
              value={agents.reduce((t: number, a: any) => t + Number(a.count), 0)}
              sub={`${shadowAgents} shadow or unowned`}
              tone={shadowAgents > 0 ? 'warn' : 'good'}
            />
            <Stat
              label="SecurityIQ agents online"
              value={fleet.isError ? '—' : f ? `${online}/${active}` : '…'}
              sub={fleet.isError
                ? 'Your role does not hold endpoint:read'
                : `${f?.states?.stale ?? 0} not heartbeating · ${f?.states?.isolated ?? 0} isolated`}
              tone={!f ? 'default' : active && online === active ? 'good' : 'warn'}
            />
          </div>
        )}

        {!postureDenied && (
          <div className="grid grid-cols-2 gap-6">
            <Card title="Identity confidence distribution">
              {posture.isLoading ? <Loading /> : confidence.length === 0 ? (
                <Empty
                  message="No endpoints reporting yet."
                  hint="Enrol a SecurityIQ agent with a token from Agent Fleet. Its first posture report creates the endpoint."
                />
              ) : (
                <div className="space-y-2">
                  {confidence.map((c: any) => (
                    <div key={c.band} className="flex items-center gap-3">
                      <div className="w-32"><Band value={c.band} scale="identity" /></div>
                      <div className="flex-1 h-2 bg-slate-100 rounded overflow-hidden">
                        <div
                          className="h-full bg-slate-400"
                          style={{ width: `${(Number(c.count) / Math.max(totalEndpoints, 1)) * 100}%` }}
                        />
                      </div>
                      <div className="w-10 text-right text-sm font-medium">{c.count}</div>
                    </div>
                  ))}
                  <p className="text-xs text-slate-500 pt-2 border-t border-slate-100 mt-3">
                    Identity confidence gates automation. Nothing below HIGH may be acted on automatically.
                  </p>
                </div>
              )}
            </Card>

            <Card title="AI agent inventory">
              {agents.length === 0 ? (
                <Empty message="No AI agents registered." />
              ) : (
                <div className="space-y-2">
                  {agents.map((a: any) => (
                    <div key={a.state} className="flex items-center justify-between py-1.5">
                      <Band value={a.state} scale="state" />
                      <span className="text-sm font-medium">{a.count}</span>
                    </div>
                  ))}
                  <p className="text-xs text-slate-500 pt-2 border-t border-slate-100 mt-3">
                    Shadow agents were discovered but never registered. Unowned agents run with no accountable human.
                  </p>
                </div>
              )}
            </Card>
          </div>
        )}

        <Card
          title="KPI scorecard"
          action={<span className="text-xs text-slate-400">targets are configurable, never guaranteed</span>}
        >
          {scorecard.isLoading ? <Loading /> : scorecard.isError ? (
            <Empty message="Your role does not hold report:read." />
          ) : (
            <table className="data">
              <thead>
                <tr><th>Indicator</th><th>Measured</th><th>Target</th><th>Status</th><th>Detail</th></tr>
              </thead>
              <tbody>
                {(scorecard.data?.kpis ?? []).map((k: any) => (
                  <tr key={k.key}>
                    <td className="font-medium">{k.label}</td>
                    <td>{k.measured === null ? '—' : `${k.measured}${k.unit}`}</td>
                    <td className="text-slate-500">
                      {k.direction === 'gte' ? '≥' : '≤'} {k.target}{k.unit}
                    </td>
                    <td>
                      {k.met === null
                        ? <span className="pill bg-slate-100 text-slate-500">no data</span>
                        : k.met
                          ? <span className="pill bg-emerald-50 text-emerald-700 border border-emerald-200">met</span>
                          : <span className="pill bg-red-50 text-red-700 border border-red-200">below target</span>}
                    </td>
                    <td className="text-xs text-slate-500">{k.detail}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </Card>

        <Card
          title="Agent fleet health"
          action={<Link href="/agent-fleet" className="text-xs text-sky-600 hover:underline">Agent Fleet →</Link>}
        >
          {fleet.isLoading ? <Loading /> : fleet.isError ? (
            <Empty message="Your role does not hold endpoint:read." hint="This is a permission boundary, not an empty fleet." />
          ) : !f?.total ? (
            <Empty message="No SecurityIQ agent is enrolled yet." hint="Create an enrolment token in Agent Fleet and install the agent." />
          ) : (
            <div className="space-y-5">
              <div className="grid grid-cols-5 gap-3 text-sm">
                {([
                  ['Enrolled', f.total], ['Online', online], ['Not heartbeating', f.states?.stale ?? 0],
                  ['Isolated', f.states?.isolated ?? 0], ['Revoked', f.states?.revoked ?? 0],
                ] as Array<[string, number]>).map(([label, n]) => (
                  <div key={label} className="border border-slate-200 rounded px-3 py-2">
                    <div className="text-xs text-slate-500">{label}</div>
                    <div className="text-lg font-semibold">{n}</div>
                  </div>
                ))}
              </div>

              {moduleRows.length === 0 ? (
                <Empty message="No module health reported yet." hint="Module health arrives with the first heartbeat." />
              ) : (
                <table className="data">
                  <thead>
                    <tr><th>Agent module</th><th>Healthy</th><th>Not healthy</th><th>States reported</th></tr>
                  </thead>
                  <tbody>
                    {moduleRows.map((m: any) => (
                      <tr key={m.module}>
                        <td className="font-medium mono">{m.module}</td>
                        <td className="text-emerald-700">{m.healthy}</td>
                        <td className={m.notHealthy > 0 ? 'text-amber-700 font-medium' : 'text-slate-400'}>{m.notHealthy}</td>
                        <td className="text-xs text-slate-500">
                          {Object.entries(m.states).map(([st, n]) => `${st} ${n}`).join(' · ')}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}

              <div className="grid grid-cols-2 gap-6 text-sm">
                <div>
                  <div className="text-xs text-slate-500 uppercase tracking-wide mb-1">Agent versions</div>
                  {(f.agent_versions ?? []).map((v: any) => (
                    <div key={v.version} className="flex justify-between py-0.5">
                      <span className="mono">{v.version}</span><span>{v.devices}</span>
                    </div>
                  ))}
                </div>
                <div>
                  <div className="text-xs text-slate-500 uppercase tracking-wide mb-1">Control-plane readiness</div>
                  {readiness.isError ? (
                    <p className="text-xs text-slate-500">The readiness check needs endpoint:agent_manage.</p>
                  ) : readiness.isLoading ? <Loading /> : (
                    <>
                      <p className={`text-sm ${r?.ready ? 'text-emerald-700' : 'text-amber-800'}`}>
                        {r?.ready ? 'Ready' : 'Not ready'}: {(r?.problems ?? []).length} problem(s)
                      </p>
                      <ul className="text-xs text-slate-500 mt-1 space-y-0.5 max-h-32 overflow-y-auto">
                        {(r?.problems ?? []).map((p: any, i: number) => (
                          <li key={i}>
                            <span className={p.severity === 'error' ? 'text-red-600' : 'text-amber-700'}>{p.severity}</span> {p.detail}
                          </li>
                        ))}
                      </ul>
                    </>
                  )}
                </div>
              </div>
            </div>
          )}
        </Card>
      </div>
    </Shell>
  );
}

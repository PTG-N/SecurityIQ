'use client';

import { useQuery } from '@tanstack/react-query';
import Link from 'next/link';
import { api } from '@/lib/api';
import { Shell, PageHeader } from '@/components/Shell';
import { Band, Card, Empty, Loading, Stat } from '@/components/ui';

export default function OverviewPage() {
  // retry:false so a 403 surfaces immediately as "not permitted" rather than
  // being retried into a spinner and then rendered as zeroes.
  /**
   * "Open Dashboard" goes through the API, not straight to the tool.
   *
   * The API signs in server-side and redirects, so the browser arrives with a
   * session already established and no login prompt. Credentials stay in the
   * API process: putting them in NEXT_PUBLIC_* would compile them into this
   * bundle for anyone to read, and putting them in a URL would leave them in
   * history, proxy logs and the Referer header.
   *
   * Tools SecurityIQ cannot sign in to still open — the user just meets that
   * tool's own login form, which `dashboards` reports up front via `autoLogin`.
   */
  const API = process.env.NEXT_PUBLIC_API_URL || 'http://localhost:8000';
  const dashboards = useQuery({
    queryKey: ['dashboards'], queryFn: () => api('/api/v1/integrations/dashboards'), retry: false,
  });
  const dashboardFor = (key: string) =>
    (dashboards.data?.items ?? []).find((d: any) => d.key === key) ?? null;

  /**
   * Open a tool console, signed in.
   *
   * The tab is opened SYNCHRONOUSLY on the click and navigated afterwards.
   * Opening it after the await instead would make it a programmatic popup,
   * which browsers block — the sign-in would succeed and nothing would appear.
   *
   * `credentials: 'include'` matters: the response carries the tool's session
   * cookie, and without it the browser discards that cookie and the console
   * still asks for a password.
   */
  const openConsole = async (key: string) => {
    const tab = window.open('', '_blank');
    try {
      const res = await fetch(
        `${API}/api/v1/integrations/dashboards/${key}/open`,
        {
          credentials: 'include',
          cache: 'no-store',
          headers: {
            ...(typeof window !== 'undefined' && localStorage.getItem('securityiq.token')
              ? { Authorization: `Bearer ${localStorage.getItem('securityiq.token')}` }
              : {}),
          },
        },
      );
      const body = await res.json();
      if (!res.ok || !body?.url) {
        if (tab) tab.close();
        window.alert(body?.detail ?? `Could not open the ${key} console.`);
        return;
      }
      if (tab) tab.location.href = body.url;
      else window.open(body.url, '_blank', 'noopener,noreferrer');
    } catch (err: any) {
      if (tab) tab.close();
      window.alert(`Could not reach the API to open the ${key} console: ${err?.message ?? err}`);
    }
  };

  const posture = useQuery({
    queryKey: ['posture'], queryFn: () => api('/api/v1/reporting/risk-posture'), retry: false,
  });
  const scorecard = useQuery({
    queryKey: ['scorecard'], queryFn: () => api('/api/v1/reporting/scorecard'), retry: false,
  });
  const health = useQuery({
    queryKey: ['integration-health'], queryFn: () => api('/api/v1/integrations/health'), retry: false,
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

  return (
    <Shell>
      <PageHeader
        title="Overview"
        subtitle="Continuous security intelligence across endpoints, AI agents, relationships, risk and change."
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
              label="Integrations"
              value={health.isError ? '—' : `${(health.data ?? []).filter((h: any) => h.health === 'healthy').length}/${(health.data ?? []).length}`}
              sub="Wazuh · GVM · AWX reachable"
              tone={!health.isError && (health.data ?? []).every((h: any) => h.health === 'healthy') ? 'good' : 'warn'}
            />
          </div>
        )}

        {!postureDenied && (
          <div className="grid grid-cols-2 gap-6">
            <Card title="Identity confidence distribution">
              {posture.isLoading ? <Loading /> : confidence.length === 0 ? (
                <Empty
                  message="No endpoints reporting yet."
                  hint="Run the agent with `npm run agent:run`, or configure the Wazuh connector to pull the existing estate."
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

        <Card title="Integration health" action={<Link href="/compliance" className="text-xs text-sky-600 hover:underline">coverage map →</Link>}>
          {health.isLoading ? <Loading /> : health.isError ? (
            <Empty message="Your role does not hold integration:read." />
          ) : (
            <table className="data">
              <thead>
                <tr>
                  <th>Connector</th>
                  <th>Purpose</th>
                  <th>Health</th>
                  <th>Detail</th>
                  <th>Action</th>
                </tr>
              </thead>
              <tbody>
                {(health.data ?? []).map((h: any) => (
                  <tr key={h.metadata.key}>
                    <td className="font-medium">{h.metadata.name}</td>
                    <td className="text-xs text-slate-500 max-w-md">{h.metadata.purpose}</td>
                    <td>
                      <span className={`pill ${h.health === 'healthy' ? 'bg-emerald-50 text-emerald-700 border border-emerald-200'
                        : h.health === 'not_configured' ? 'bg-slate-100 text-slate-600 border border-slate-200'
                          : 'bg-amber-50 text-amber-800 border border-amber-200'
                        }`}>{h.health.replace(/_/g, ' ')}</span>
                    </td>
                    <td className="text-xs text-slate-500">{h.detail}</td>

                    <td>
                      {(() => {
                        const d = dashboardFor(h.metadata.key);
                        if (!d?.url) {
                          return <span className="text-xs text-slate-400">Not available</span>;
                        }
                        return (
                          <button
                            onClick={() => openConsole(h.metadata.key)}
                            title={d.detail}
                            className="text-xs text-sky-600 hover:underline whitespace-nowrap"
                          >
                            Open Dashboard ↗
                            {d.autoLogin && (
                              <span className="ml-1 text-emerald-600" title="Signed in automatically">
                                ●
                              </span>
                            )}
                          </button>
                        );
                      })()}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </Card>
      </div>
    </Shell>
  );
}

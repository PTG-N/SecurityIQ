'use client';

import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useParams } from 'next/navigation';
import { api } from '@/lib/api';
import { PageHeader, Shell } from '@/components/Shell';
import { Band, Card, Empty, Loading, ScoreBreakdown } from '@/components/ui';

export default function EndpointDetailPage() {
  const { deviceId } = useParams<{ deviceId: string }>();
  const queryClient = useQueryClient();

  const { data, isLoading } = useQuery({
    queryKey: ['endpoint', deviceId],
    queryFn: () => api(`/api/v1/endpoints/${deviceId}`),
  });

  const assess = useMutation({
    mutationFn: () => api(`/api/v1/risk/assess/${deviceId}`, { method: 'POST' }),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['endpoint', deviceId] }),
  });

  if (isLoading) return <Shell><Loading /></Shell>;
  if (!data) return <Shell><Empty message="Endpoint not found." /></Shell>;

  const { endpoint, agent, automation, compliance, ruleResults, posture } = data;
  const breakdown = endpoint.confidenceBreakdown;

  return (
    <Shell>
      <PageHeader title={endpoint.hostname} subtitle={endpoint.deviceId}>
        <a href={`/endpoints/${endpoint.deviceId}/investigate`}
          className="text-sm px-3 py-1.5 rounded border border-slate-300 hover:bg-slate-50 mr-2">
          Investigate
        </a>
        <button
          onClick={() => assess.mutate()}
          disabled={assess.isPending}
          className="text-sm px-3 py-1.5 rounded border border-slate-300 hover:bg-slate-50 disabled:opacity-50"
        >
          {assess.isPending ? 'Assessing…' : 'Assess risk'}
        </button>
      </PageHeader>

      <div className="p-8 space-y-6">
        {agent?.silent && (
          <div className="card border-amber-300 bg-amber-50 px-5 py-3 text-sm text-amber-900">
            <strong>Agent silent.</strong> No heartbeat since{' '}
            {agent.lastHeartbeatAt ? new Date(agent.lastHeartbeatAt).toLocaleString() : 'enrolment'}.
            A silent agent is the strongest tamper signal available without OS-enforced anti-tamper —
            treat it as a finding, not an outage.
          </div>
        )}

        <div className="grid grid-cols-3 gap-6">
          <Card title="Identity confidence" className="col-span-2">
            {breakdown ? (
              <>
                <div className="flex items-baseline gap-3 mb-4">
                  <span className="text-3xl font-semibold">{breakdown.score}</span>
                  <Band value={breakdown.band} scale="identity" />
                  <span className="text-xs text-slate-500">{breakdown.meaning}</span>
                </div>
                <ScoreBreakdown
                  contributions={breakdown.contributions}
                  base={breakdown.baseScore}
                  adjustments={breakdown.adjustments}
                  final={breakdown.score}
                />
              </>
            ) : <Empty message="No confidence score yet." />}
          </Card>

          <div className="space-y-6">
            <Card title="Automation eligibility">
              <div className="space-y-2 text-sm">
                <div className="flex justify-between">
                  <span className="text-slate-600">May automate</span>
                  <span className={automation.mayAutomate ? 'text-emerald-600' : 'text-red-600'}>
                    {automation.mayAutomate ? 'yes' : 'no'}
                  </span>
                </div>
                <div className="flex justify-between">
                  <span className="text-slate-600">May auto-contain</span>
                  <span className={automation.mayAutoContain ? 'text-emerald-600' : 'text-red-600'}>
                    {automation.mayAutoContain ? 'yes' : 'no'}
                  </span>
                </div>
                <p className="text-xs text-slate-500 pt-2 border-t border-slate-100">{automation.reason}</p>
              </div>
            </Card>

            <Card title="Business context">
              <dl className="text-sm space-y-1.5">
                <Row k="Criticality" v={endpoint.businessCriticality} />
                <Row k="Classification" v={endpoint.dataClassification} />
                <Row k="Management" v={endpoint.managementSystem ?? 'unmanaged'} />
                <Row k="OS" v={endpoint.osVersion} />
                <Row k="Serial" v={endpoint.serial} />
                <Row k="Lifecycle" v={endpoint.identityState} />
              </dl>
            </Card>
          </div>
        </div>

        <Card
          title="Control validation"
          action={
            <span className="text-xs text-slate-500">
              {compliance.pass} pass · {compliance.fail} fail · {compliance.error} error · {compliance.notApplicable} n/a
            </span>
          }
        >
          <table className="data">
            <thead>
              <tr><th>State</th><th>Rule</th><th>Severity</th><th>Reason</th><th>Lifecycle</th></tr>
            </thead>
            <tbody>
              {(ruleResults ?? []).map((r: any) => (
                <tr key={r.rule_id}>
                  <td><Band value={r.state} scale="state" /></td>
                  <td>
                    <div className="font-medium text-sm">{r.name}</div>
                    <div className="mono text-slate-400">{r.rule_id}</div>
                  </td>
                  <td><Band value={r.severity} scale="state" /></td>
                  <td className="text-xs text-slate-600 max-w-lg">{r.reason}</td>
                  <td className="text-xs">
                    {r.actionable
                      ? <span className="text-slate-600">active</span>
                      : <span className="text-slate-400">shadow — measured, not actioned</span>}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          <p className="text-xs text-slate-500 mt-4 pt-3 border-t border-slate-100">
            <strong>error</strong> is not <strong>fail</strong>. A control the agent could not read has not been
            proven non-compliant, and is excluded from the compliance rate rather than counted either way.
          </p>
        </Card>

        {posture && (
          <Card
            title="Telemetry quality"
            action={<span className="text-xs text-slate-400">collected {new Date(posture.collectedAt).toLocaleString()}</span>}
          >
            <div className="grid grid-cols-5 gap-4 text-sm">
              {Object.entries(posture.quality ?? {}).map(([k, v]) => (
                <div key={k}>
                  <div className="text-xs text-slate-500">{k.replace(/([A-Z])/g, ' $1').toLowerCase()}</div>
                  <div className="font-medium">{String(v)}</div>
                </div>
              ))}
            </div>
          </Card>
        )}
      </div>
    </Shell>
  );
}

function Row({ k, v }: { k: string; v?: string | null }) {
  return (
    <div className="flex justify-between">
      <dt className="text-slate-500">{k}</dt>
      <dd className="font-medium">{v ?? '—'}</dd>
    </div>
  );
}

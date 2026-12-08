'use client';

import { useQuery } from '@tanstack/react-query';
import Link from 'next/link';
import { api } from '@/lib/api';
import { PageHeader, Shell } from '@/components/Shell';
import { Band, Card, Empty, Loading } from '@/components/ui';

export default function EndpointsPage() {
  const { data, isLoading } = useQuery({
    queryKey: ['endpoints'],
    queryFn: () => api('/api/v1/endpoints'),
  });

  return (
    <Shell>
      <PageHeader
        title="Endpoints"
        subtitle="Lowest identity confidence first — those are the devices whose evidence needs attention, not the ones with the most alerts."
      />
      <div className="p-8">
        <Card>
          {isLoading ? <Loading /> : !data?.items?.length ? (
            <Empty
              message="No endpoints have reported yet."
              hint="Run `npm run agent:run` to enrol this machine, or configure WAZUH_API_URL to pull the existing estate."
            />
          ) : (
            <table className="data">
              <thead>
                <tr>
                  <th>Device</th><th>Platform</th><th>Confidence</th><th>Band</th>
                  <th>Lifecycle</th><th>Compliance</th><th>Last seen</th>
                </tr>
              </thead>
              <tbody>
                {data.items.map((e: any) => {
                  const c = e.complianceSummary;
                  return (
                    <tr key={e.deviceId}>
                      <td>
                        <Link href={`/endpoints/${e.deviceId}`} className="text-sky-700 hover:underline font-medium">
                          {e.hostname}
                        </Link>
                        <div className="mono text-slate-400">{e.deviceId}</div>
                      </td>
                      <td className="text-slate-600">{e.platform}</td>
                      <td className="font-medium">{Number(e.identityConfidence).toFixed(2)}</td>
                      <td><Band value={e.confidenceBand} scale="identity" /></td>
                      <td className="text-slate-600 text-xs">{e.agentLifecycleState ?? '—'}</td>
                      <td className="text-xs">
                        {c ? (
                          <span>
                            <span className="text-emerald-600">{c.pass} pass</span>
                            {c.fail > 0 && <span className="text-red-600"> · {c.fail} fail</span>}
                            {c.error > 0 && <span className="text-amber-600"> · {c.error} error</span>}
                            {c.not_applicable > 0 && <span className="text-slate-400"> · {c.not_applicable} n/a</span>}
                          </span>
                        ) : '—'}
                      </td>
                      <td className="text-xs text-slate-500">
                        {e.lastSeenAt && new Date(e.lastSeenAt).getFullYear() < 9999
                          ? new Date(e.lastSeenAt).toLocaleString()
                          : '—'}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          )}
        </Card>
      </div>
    </Shell>
  );
}

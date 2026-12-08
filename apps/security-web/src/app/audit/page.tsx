'use client';

import { useQuery } from '@tanstack/react-query';
import { api } from '@/lib/api';
import { PageHeader, Shell } from '@/components/Shell';
import { Card, Empty, Loading } from '@/components/ui';

export default function AuditPage() {
  const trail = useQuery({ queryKey: ['audit'], queryFn: () => api('/api/v1/admin/audit?limit=100'), retry: false });
  const verify = useQuery({ queryKey: ['audit-verify'], queryFn: () => api('/api/v1/admin/audit/verify'), retry: false });

  return (
    <Shell>
      <PageHeader
        title="Audit"
        subtitle="Append-only and hash-chained. Altering or removing any record breaks verification from that point forward — which is what tamper-evident means, and what an auditor actually asks for."
      />

      <div className="p-8 space-y-6">
        {verify.data && (
          <div className={`card px-5 py-4 ${verify.data.valid ? 'border-emerald-300 bg-emerald-50' : 'border-red-300 bg-red-50'}`}>
            <div className="flex items-center justify-between">
              <div>
                <div className={`font-semibold text-sm ${verify.data.valid ? 'text-emerald-800' : 'text-red-800'}`}>
                  {verify.data.valid ? 'Chain verified' : 'CHAIN BROKEN'}
                </div>
                <div className="text-xs text-slate-600 mt-0.5">
                  {verify.data.records} record(s) checked
                  {!verify.data.valid && ` — first break at index ${verify.data.brokenAtIndex}: ${verify.data.reason}`}
                </div>
              </div>
              <div className="text-xs text-slate-500">
                UPDATE and DELETE are revoked on this table at the database level.
              </div>
            </div>
          </div>
        )}

        <Card title="Audit trail">
          {trail.isLoading ? <Loading /> : trail.isError ? (
            <Empty message="You do not hold the audit:read capability." hint="Sign in as Compliance / Audit or CISO." />
          ) : !trail.data?.items?.length ? <Empty message="No audit records yet." /> : (
            <table className="data">
              <thead>
                <tr><th>Seq</th><th>When</th><th>Actor</th><th>Action</th><th>Target</th><th>Hash</th></tr>
              </thead>
              <tbody>
                {trail.data.items.map((a: any) => (
                  <tr key={a.sequence}>
                    <td className="mono text-slate-400">{a.sequence}</td>
                    <td className="text-xs text-slate-500">{new Date(a.occurred_at).toLocaleString()}</td>
                    <td className="text-xs">{a.actor}</td>
                    <td className="text-sm font-medium">{a.action}</td>
                    <td className="mono text-slate-500">{a.target_type}/{a.target_id}</td>
                    <td className="mono text-slate-300">{a.hash?.slice(0, 12)}…</td>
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

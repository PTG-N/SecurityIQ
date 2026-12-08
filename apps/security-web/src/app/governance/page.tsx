'use client';

import { useQuery } from '@tanstack/react-query';
import { api } from '@/lib/api';
import { PageHeader, Shell } from '@/components/Shell';
import { Band, Card, Empty, Loading } from '@/components/ui';

export default function GovernancePage() {
  const rules = useQuery({
    queryKey: ['rules'], queryFn: () => api('/api/v1/rules'), retry: false,
  });
  const bundle = useQuery({ queryKey: ['bundle'], queryFn: () => api('/api/v1/rules/bundle') });
  const rbac = useQuery({ queryKey: ['rbac'], queryFn: () => api('/api/v1/admin/rbac-matrix') });

  return (
    <Shell>
      <PageHeader
        title="Governance"
        subtitle="A rule is trustworthy when its inputs, logic, version, tests and operating quality are visible. A rule reaches active only after shadow has measured its real false-positive rate."
      />

      <div className="p-8 space-y-6">
        <Card title="Detection rule lifecycle">
          {rules.isLoading ? <Loading /> : rules.isError ? (
            <Empty message="You do not hold the rule:author capability." hint="Sign in as Detection Engineering to view rules." />
          ) : !rules.data?.items?.length ? <Empty message="No rules defined." /> : (
            <>
              <table className="data">
                <thead>
                  <tr><th>Rule</th><th>Domain</th><th>Severity</th><th>Status</th><th>Shadow FPR</th><th>Tests</th><th>Author / approver</th></tr>
                </thead>
                <tbody>
                  {rules.data.items.map((r: any) => (
                    <tr key={r.ruleKey}>
                      <td>
                        <div className="font-medium text-sm">{r.name}</div>
                        <div className="mono text-slate-400">{r.ruleKey} v{r.version}</div>
                      </td>
                      <td className="text-slate-600">{r.domain}</td>
                      <td><Band value={r.severity} scale="state" /></td>
                      <td>
                        <span className={`pill ${
                          r.status === 'active' ? 'bg-emerald-50 text-emerald-700 border border-emerald-200'
                          : r.status === 'shadow' ? 'bg-sky-50 text-sky-700 border border-sky-200'
                          : 'bg-slate-100 text-slate-600 border border-slate-200'
                        }`}>{r.status}</span>
                      </td>
                      <td className="text-xs">{r.shadowFpr === null ? '—' : `${(r.shadowFpr * 100).toFixed(1)}%`}</td>
                      <td className="text-xs text-slate-500">{r.testsPassing}/{r.testsTotal}</td>
                      <td className="text-xs text-slate-500">
                        {r.createdBy}
                        {r.approvedBy && <div className="text-slate-400">approved by {r.approvedBy}</div>}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
              <p className="text-xs text-slate-500 mt-4 pt-3 border-t border-slate-100">
                Separation of duties is enforced in code and by a database constraint: the identity that
                authors a rule cannot approve it.
              </p>
            </>
          )}
        </Card>

        <div className="grid grid-cols-2 gap-6">
          <Card title="Rule bundle served to agents">
            {bundle.isLoading ? <Loading /> : (
              <div className="text-sm space-y-2">
                <div className="flex justify-between">
                  <span className="text-slate-500">Bundle</span>
                  <span className="mono">{bundle.data?.bundle_id} v{bundle.data?.version}</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-slate-500">Rules served</span>
                  <span className="font-medium">{bundle.data?.rules?.length ?? 0}</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-slate-500">Content hash</span>
                  <span className="mono text-xs">{bundle.data?.content_hash?.slice(0, 24)}…</span>
                </div>
                <p className="text-xs text-slate-500 pt-2 border-t border-slate-100">
                  Draft and deprecated rules are stripped before serving — an agent never holds a rule it
                  must not evaluate. The hash lets the agent refuse a tampered or downgraded bundle.
                </p>
              </div>
            )}
          </Card>

          <Card title="Capability model">
            {rbac.isLoading ? <Loading /> : (
              <div className="text-sm">
                <p className="text-xs text-amber-800 bg-amber-50 border border-amber-200 rounded p-2 mb-3">
                  {rbac.data?.note}
                </p>
                <div className="space-y-1.5 max-h-64 overflow-y-auto">
                  {(rbac.data?.roles ?? []).map((r: any) => (
                    <div key={r.role} className="flex justify-between text-xs">
                      <span className="text-slate-700">{r.label}</span>
                      <span className="text-slate-400">{r.capabilities.length} capabilities</span>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </Card>
        </div>
      </div>
    </Shell>
  );
}

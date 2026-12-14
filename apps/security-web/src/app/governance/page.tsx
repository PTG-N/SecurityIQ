'use client';

import { useQuery } from '@tanstack/react-query';
import { api } from '@/lib/api';
import { ADMIN, ARTIFACT_KIND_LABELS } from '@/lib/fleet-core';
import { PageHeader, Shell } from '@/components/Shell';
import { Band, Card, Empty, Loading } from '@/components/ui';

export default function GovernancePage() {
  const rules = useQuery({
    queryKey: ['rules'], queryFn: () => api('/api/v1/rules'), retry: false,
  });
  const bundle = useQuery({ queryKey: ['bundle'], queryFn: () => api('/api/v1/rules/bundle'), retry: false });
  // Signed artefact releases (agent-control): what SecurityIQ agents actually receive.
  const releases = useQuery({ queryKey: ['agent-releases'], queryFn: () => api(`${ADMIN}/artifacts`), retry: false });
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

        <Card
          title="Signed releases served to SecurityIQ agents"
          action={<span className="text-xs text-slate-500">published in Agent Fleet → Releases</span>}
        >
          {releases.isLoading ? <Loading /> : releases.isError ? (
            <Empty message="You cannot list agent releases." hint="Listing releases needs endpoint:read." />
          ) : !releases.data?.items?.length ? (
            <Empty
              message="No signed release has been published."
              hint="Rule bundles, YARA and hash sets, patch and query catalogues and agent binaries reach agents only as signed releases."
            />
          ) : (
            <table className="data">
              <thead>
                <tr><th>Kind</th><th>Version</th><th>Platform</th><th>SHA-256</th><th className="text-right">Size</th><th>Published</th></tr>
              </thead>
              <tbody>
                {releases.data.items.map((r: any) => (
                  <tr key={`${r.kind}-${r.version}-${r.platform}-${r.arch}`}>
                    <td className="text-sm">{(ARTIFACT_KIND_LABELS as Record<string, string>)[r.kind] ?? r.kind}</td>
                    <td className="mono text-xs">{r.version}</td>
                    <td className="text-xs text-slate-600">{r.platform}/{r.arch}</td>
                    <td className="mono text-xs" title={r.sha256}>{String(r.sha256 ?? '').slice(0, 16)}…</td>
                    <td className="text-right text-xs">{Number(r.size).toLocaleString()} B</td>
                    <td className="text-xs text-slate-500">
                      {r.created_at ? new Date(r.created_at).toLocaleString() : '—'}
                      {r.created_by && <div className="text-slate-400">{r.created_by}</div>}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
          <p className="text-xs text-slate-500 mt-4 pt-3 border-t border-slate-100">
            Every release is signed by the tenant&apos;s key. Agents verify the signature and refuse a tampered or older
            version; posture rules reach agents as rule-bundle releases.
          </p>
        </Card>

        <div className="grid grid-cols-2 gap-6">
          <Card title="Server rules engine bundle (legacy, not served to SecurityIQ agents)">
            {bundle.isLoading ? <Loading /> : bundle.isError ? (
              <Empty message="The server rules engine bundle is not available." />
            ) : (
              <div className="text-sm space-y-2">
                <div className="flex justify-between">
                  <span className="text-slate-500">Bundle</span>
                  <span className="mono">{bundle.data?.bundle_id || '—'}{bundle.data?.version ? ` v${bundle.data.version}` : ''}</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-slate-500">Rules</span>
                  <span className="font-medium">{bundle.data?.rules?.length ?? 0}</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-slate-500">Content hash</span>
                  <span className="mono text-xs">{bundle.data?.content_hash ? `${bundle.data.content_hash.slice(0, 24)}…` : '—'}</span>
                </div>
                <p className="text-xs text-slate-500 pt-2 border-t border-slate-100">
                  The rule lifecycle above (draft, shadow, active) runs in the server&apos;s rules engine. Its bundle was
                  served to the earlier report-only agent, which is switched off; SecurityIQ agents take their rules
                  only from the signed releases above.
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

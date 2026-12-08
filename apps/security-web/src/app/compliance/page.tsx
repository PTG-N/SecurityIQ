'use client';

import { useQuery } from '@tanstack/react-query';
import { api } from '@/lib/api';
import { PageHeader, Shell } from '@/components/Shell';
import { Band, Card, Empty, Loading, Stat } from '@/components/ui';

const STATUS_STYLE: Record<string, string> = {
  covered: 'bg-emerald-50 text-emerald-700 border border-emerald-200',
  partial: 'bg-amber-50 text-amber-800 border border-amber-200',
  staffing_required: 'bg-sky-50 text-sky-700 border border-sky-200',
  gap: 'bg-red-50 text-red-700 border border-red-200',
  not_applicable: 'bg-slate-100 text-slate-500 border border-slate-200',
};

export default function CompliancePage() {
  const fleet = useQuery({ queryKey: ['fleet'], queryFn: () => api('/api/v1/endpoints/fleet-compliance') });
  const coverage = useQuery({ queryKey: ['coverage'], queryFn: () => api('/api/v1/integrations/coverage') });

  const s = coverage.data?.summary;

  return (
    <Shell>
      <PageHeader
        title="Compliance & Coverage"
        subtitle="Control compliance across the fleet, and how the open-source stack maps against the commercial tools it replaces."
      />

      <div className="p-8 space-y-6">
        <Card title="Fleet control compliance">
          {fleet.isLoading ? <Loading /> : !fleet.data?.length ? (
            <Empty message="No rule results yet." />
          ) : (
            <>
              <table className="data">
                <thead>
                  <tr><th>Rule</th><th>Severity</th><th>Pass</th><th>Fail</th><th>Error</th><th>N/A</th><th>Compliance</th></tr>
                </thead>
                <tbody>
                  {fleet.data.map((r: any) => (
                    <tr key={r.ruleId}>
                      <td>
                        <div className="font-medium text-sm">{r.name}</div>
                        <div className="mono text-slate-400">
                          {r.ruleId}
                          {!r.actionable && <span className="ml-2 text-slate-400">shadow</span>}
                        </div>
                      </td>
                      <td><Band value={r.severity} scale="state" /></td>
                      <td className="text-emerald-600">{r.pass}</td>
                      <td className={r.fail ? 'text-red-600 font-medium' : 'text-slate-400'}>{r.fail}</td>
                      <td className={r.error ? 'text-amber-600' : 'text-slate-400'}>{r.error}</td>
                      <td className="text-slate-400">{r.notApplicable}</td>
                      <td className="font-medium">
                        {r.complianceRate === null ? '—' : `${r.complianceRate}%`}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
              <p className="text-xs text-slate-500 mt-4 pt-3 border-t border-slate-100">
                Compliance rate excludes <strong>error</strong> and <strong>not applicable</strong>.
                Counting an unreadable control as compliant would be a lie; counting it as non-compliant
                would be a different one.
              </p>
            </>
          )}
        </Card>

        {s && (
          <>
            <div className="grid grid-cols-5 gap-4">
              <Stat label="Modules mapped" value={s.totalModules} />
              <Stat label="Fully covered" value={s.covered} tone="good" />
              <Stat label="Partial" value={s.partial} sub="accepted trade-off" tone="warn" />
              <Stat label="Staffing required" value={s.staffingRequired} sub="not a tooling gap" />
              <Stat label="Genuine gap" value={s.gap} tone={s.gap ? 'bad' : 'good'} />
            </div>

            <Card title="Incumbent → open-source coverage map">
              <p className="text-sm text-slate-600 mb-4">{coverage.data.note}</p>
              <table className="data">
                <thead>
                  <tr><th>Incumbent module</th><th>Function</th><th>Open-source alternative</th><th>Status</th><th>Shortfall</th></tr>
                </thead>
                <tbody>
                  {coverage.data.mappings.map((m: any) => (
                    <tr key={`${m.incumbent}-${m.module}`}>
                      <td>
                        <div className="font-medium text-sm">{m.module}</div>
                        <div className="text-xs text-slate-400">{m.incumbent}</div>
                      </td>
                      <td className="text-xs text-slate-600">{m.monitoringFunction}</td>
                      <td className="text-xs">{m.openSourceAlternative}</td>
                      <td>
                        <span className={`pill ${STATUS_STYLE[m.status]}`}>
                          {m.status.replace(/_/g, ' ')}
                        </span>
                        {m.dimension && <div className="text-xs text-slate-400 mt-1">{m.dimension}</div>}
                      </td>
                      <td className="text-xs text-slate-500 max-w-sm">{m.shortfall}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </Card>

            <Card title="What SecurityIQ adds on top">
              <p className="text-sm text-slate-600 mb-4">
                SecurityIQ is the correlation and governance layer above Wazuh, GVM and AWX — the unified
                console the strategy identifies as a Phase-2 enhancement. It replaces none of them.
              </p>
              <table className="data">
                <thead><tr><th>Capability</th><th>Addresses</th><th>How</th></tr></thead>
                <tbody>
                  {coverage.data.securityIqContribution.map((c: any) => (
                    <tr key={c.capability}>
                      <td className="font-medium text-sm">{c.capability}</td>
                      <td className="text-xs text-slate-600">{c.addresses}</td>
                      <td className="text-xs text-slate-500">{c.detail}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </Card>
          </>
        )}
      </div>
    </Shell>
  );
}

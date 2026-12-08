'use client';

import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import Link from 'next/link';
import { api } from '@/lib/api';
import { PageHeader, Shell } from '@/components/Shell';
import { Card, Empty, Loading } from '@/components/ui';

/**
 * The endpoint report set (§10).
 *
 * Renders whatever shape the report returns rather than hard-coding a table per
 * report — a report is rows plus a stated meaning, and the meaning is displayed
 * as prominently as the numbers. A coverage figure without its denominator is a
 * figure somebody will quote having guessed what it counts.
 */
function Rows({ rows }: { rows: any[] }) {
  if (!rows?.length) return <Empty message="No rows." />;
  const columns = Object.keys(rows[0]);
  return (
    <div className="overflow-x-auto">
      <table className="data">
        <thead>
          <tr>{columns.map((c) => (
            <th key={c}>{c.replace(/([A-Z])/g, ' $1').replace(/_/g, ' ')}</th>
          ))}</tr>
        </thead>
        <tbody>
          {rows.map((r, i) => (
            <tr key={i}>
              {columns.map((c) => (
                <td key={c} className="text-xs">
                  {r[c] === null || r[c] === undefined
                    ? <span className="text-slate-300">—</span>
                    : Array.isArray(r[c]) ? r[c].join(', ')
                    : typeof r[c] === 'string' && /^\d{4}-\d{2}-\d{2}T/.test(r[c])
                      ? new Date(r[c]).toLocaleString()
                      : String(r[c])}
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export default function EndpointReportsPage() {
  const [selected, setSelected] = useState('coverage');

  const catalogue = useQuery({
    queryKey: ['em-report-catalogue'],
    queryFn: () => api('/api/v1/endpoint-management/reports'),
    retry: false,
  });

  const report = useQuery({
    queryKey: ['em-report', selected],
    queryFn: () => api(`/api/v1/endpoint-management/reports/${selected}`),
    retry: false,
  });

  if (catalogue.isError) {
    return (
      <Shell>
        <PageHeader title="Endpoint reports" />
        <div className="p-8">
          <Empty
            message={(catalogue.error as any)?.status === 403
              ? 'Your role does not hold report:read.'
              : 'Could not load the report catalogue.'}
            hint="This is a permission boundary, not an empty estate."
          />
        </div>
      </Shell>
    );
  }

  const active = catalogue.data?.items?.find((r: any) => r.key === selected);

  return (
    <Shell>
      <PageHeader title="Endpoint reports" subtitle="Coverage, inventory, agent health and posture across the estate.">
        <Link href="/endpoint-management" className="text-sm text-sky-700 hover:underline">
          ← Endpoint Management
        </Link>
      </PageHeader>

      <div className="p-8 space-y-6">
        <div className="flex flex-wrap gap-2">
          {(catalogue.data?.items ?? []).map((r: any) => (
            <button
              key={r.key}
              onClick={() => setSelected(r.key)}
              className={`text-sm px-3 py-1.5 rounded border transition-colors ${
                selected === r.key
                  ? 'bg-slate-900 text-white border-slate-900'
                  : 'border-slate-300 hover:bg-slate-50'
              }`}
            >
              {r.name}
            </button>
          ))}
        </div>

        {active && <p className="text-sm text-slate-600">{active.description}</p>}

        {report.isFetching ? <Loading /> : report.isError ? (
          <Empty message="Could not run this report."
            hint={String((report.error as any)?.message ?? '')} />
        ) : report.data ? (
          <div className="space-y-6">
            {report.data.meaning && (
              <div className="card border-sky-300 bg-sky-50 px-5 py-3 text-sm text-sky-900">
                <strong>What this counts.</strong> {report.data.meaning}
              </div>
            )}

            {report.data.totals && (
              <div className="grid grid-cols-6 gap-4">
                {Object.entries(report.data.totals).map(([k, v]) => (
                  <div key={k} className="card px-4 py-3">
                    <div className="text-xs text-slate-500 uppercase tracking-wide">
                      {k.replace(/([A-Z])/g, ' $1')}
                    </div>
                    <div className="text-xl font-semibold mt-1">
                      {v === null ? <span className="text-slate-400">—</span> : String(v)}
                    </div>
                  </div>
                ))}
              </div>
            )}

            {/* Version compliance carries a measured-vs-unmeasured caveat. */}
            {report.data.configured === false && (
              <div className="card border-amber-300 bg-amber-50 px-5 py-3 text-sm text-amber-900">
                <strong>Unmeasured.</strong> {report.data.meaning}
              </div>
            )}

            {Array.isArray(report.data.rows) && (
              <Card title="Rows" action={
                <span className="text-xs text-slate-500">{report.data.rows.length}</span>
              }>
                <Rows rows={report.data.rows} />
              </Card>
            )}

            {/* Reports that return several named groups rather than one row set. */}
            {Object.entries(report.data)
              .filter(([k, v]) =>
                Array.isArray(v) && k !== 'rows' && (v as any[]).length > 0)
              .map(([k, v]) => (
                <Card key={k} title={k.replace(/([A-Z])/g, ' $1')}>
                  <Rows rows={v as any[]} />
                </Card>
              ))}

            {report.data.heartbeatAge && (
              <Card title="Heartbeat age">
                <Rows rows={[report.data.heartbeatAge]} />
              </Card>
            )}
          </div>
        ) : null}
      </div>
    </Shell>
  );
}

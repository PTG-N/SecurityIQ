'use client';

import Link from 'next/link';
import { useQuery } from '@tanstack/react-query';
import { Card, Empty, Stat } from '@/components/ui';
import { FleetShell, useCaps } from '@/components/fleet/FleetShell';
import { HealthPill, QueryState, btn } from '@/components/fleet/parts';
import { fleet } from '@/lib/fleet';
import { ADMIN, CAP, DEVICE_STATE_LABELS, type DeviceState, formatTime } from '@/lib/fleet-core';

const STATE_TONE: Record<DeviceState, (n: number) => 'default' | 'good' | 'warn' | 'bad'> = {
  online: () => 'good',
  stale: (n) => (n ? 'warn' : 'good'),
  isolated: (n) => (n ? 'warn' : 'default'),
  revoked: () => 'default',
  reenrolment_needed: (n) => (n ? 'bad' : 'good'),
};

export default function AgentFleetOverviewPage() {
  const { can } = useCaps();
  const canManage = can(CAP.manage);

  const readiness = useQuery({ queryKey: ['fleet', 'readiness'], queryFn: fleet.readiness, retry: false, enabled: canManage });
  const overview = useQuery({ queryKey: ['fleet', 'overview'], queryFn: fleet.fleetOverview, retry: false });
  const rotations = useQuery({ queryKey: ['fleet', 'rotations'], queryFn: () => fleet.listRotations(5), retry: false });

  const ov = overview.data;
  const problems = readiness.data?.problems ?? [];
  const errors = problems.filter((p) => p.severity === 'error');
  const warnings = problems.filter((p) => p.severity === 'warning');

  return (
    <FleetShell
      title="Agent Fleet"
      subtitle="The SecurityIQ endpoint agent's control plane: enrolled devices, their health, policy, releases and keys."
      actions={canManage ? (
        <button className={btn} onClick={() => readiness.refetch()} disabled={readiness.isFetching}>
          {readiness.isFetching ? 'Checking…' : 'Re-run readiness'}
        </button>
      ) : undefined}
    >
      {/* Readiness first: a server that is not ready makes every other number misleading. */}
      <Card title="Server readiness" action={readiness.data && (
        <span className={`pill ${readiness.data.ready ? 'bg-emerald-50 text-emerald-700' : 'bg-red-50 text-red-700'}`}>
          {readiness.data.ready ? 'Ready' : 'Not ready'}
        </span>
      )}>
        {!canManage ? (
          <Empty message="The readiness check needs endpoint:agent_manage." />
        ) : (
          <>
            <QueryState q={readiness} route={`GET ${ADMIN}/readiness`} capability={CAP.manage} />
            {readiness.data && (
              <div className="space-y-4">
                {problems.length > 0 && (
                  <ul className="space-y-2" aria-label="Readiness problems">
                    {[...errors, ...warnings].map((p, i) => (
                      <li key={i} className={`rounded border px-4 py-2.5 text-sm ${p.severity === 'error'
                        ? 'border-red-300 bg-red-50 text-red-900' : 'border-amber-300 bg-amber-50 text-amber-900'}`}>
                        <span className="font-semibold uppercase text-xs mr-2">{p.severity}</span>
                        <span className="mono mr-2">{p.check}</span>
                        {p.detail}
                      </li>
                    ))}
                  </ul>
                )}
                {!problems.length && <p className="text-sm text-emerald-700">No problems. The server is configured for the pilot.</p>}
                <div className="flex flex-wrap gap-2">
                  {readiness.data.checks.map((c) => (
                    <span key={c.check} className={`pill ${c.ok ? 'bg-emerald-50 text-emerald-700' : 'bg-red-50 text-red-700'}`}>
                      {c.ok ? '✓' : '✗'} {c.check}
                    </span>
                  ))}
                </div>
                <p className="text-xs text-slate-500">Checked {formatTime(readiness.data.checked_at)}</p>
              </div>
            )}
          </>
        )}
      </Card>

      <section aria-labelledby="fleet-state-h" className="space-y-4">
        <h2 id="fleet-state-h" className="text-sm font-semibold text-slate-900">Devices by state</h2>
        <QueryState q={overview} route={`GET ${ADMIN}/fleet/overview`} capability={CAP.read}
          pendingWhat="Counts of online, stale, isolated, revoked and re-enrolment-needed devices, module health across the fleet and agent versions." />
        {ov && (
          <>
            <div className="grid grid-cols-5 gap-4">
              {(Object.keys(DEVICE_STATE_LABELS) as DeviceState[]).map((s) => (
                <Link key={s} href={`/agent-fleet/devices?state=${s}`} className="block focus:outline-none focus-visible:ring-2 focus-visible:ring-sky-500 rounded-lg">
                  <Stat label={DEVICE_STATE_LABELS[s]} value={ov.states[s] ?? 0} tone={STATE_TONE[s](ov.states[s] ?? 0)}
                    sub={s === 'stale' ? `No heartbeat for ${ov.stale_after_seconds}s` : undefined} />
                </Link>
              ))}
            </div>
            <div className="grid grid-cols-3 gap-6">
              <Card title="Module health across the fleet" className="col-span-2">
                {!ov.modules.length ? <Empty message="No module health reported yet." /> : (
                  <table className="data">
                    <thead><tr><th>Module</th><th>States (devices)</th></tr></thead>
                    <tbody>
                      {ov.modules.map((m) => (
                        <tr key={m.module}>
                          <td className="font-medium">{m.module}</td>
                          <td className="space-x-2">
                            {Object.entries(m.states).map(([state, n]) => (
                              <span key={state} className="inline-flex items-center gap-1"><HealthPill state={state} /> {n}</span>
                            ))}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                )}
              </Card>
              <Card title="Agent versions">
                {!ov.agent_versions.length ? <Empty message="No agents enrolled." /> : (
                  <table className="data">
                    <thead><tr><th>Version</th><th className="text-right">Devices</th></tr></thead>
                    <tbody>
                      {ov.agent_versions.map((v) => (
                        <tr key={v.version}><td className="mono">{v.version}</td><td className="text-right">{v.devices}</td></tr>
                      ))}
                    </tbody>
                  </table>
                )}
              </Card>
            </div>
          </>
        )}
      </section>

      <Card title="Command key" action={<Link href="/agent-fleet/key-rotation" className="text-xs text-sky-700 hover:underline">Key rotation</Link>}>
        <QueryState q={rotations} route={`GET ${ADMIN}/command-key/rotations`} capability={CAP.read} />
        {rotations.data && (rotations.data.active ? (
          <p className="text-sm">
            Rotation in progress: switch at {formatTime(rotations.data.active.not_before)}, old key accepted until{' '}
            {formatTime(rotations.data.active.grace_ends_at)}.
            {rotations.data.active.progress && (
              <> {rotations.data.active.progress.reportingNewKey} of {rotations.data.active.progress.devices} devices report the new key.</>
            )}
          </p>
        ) : <p className="text-sm text-slate-600">No rotation in progress.</p>)}
      </Card>
    </FleetShell>
  );
}

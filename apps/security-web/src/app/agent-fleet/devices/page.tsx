'use client';

import Link from 'next/link';
import { Suspense, useState } from 'react';
import { useRouter, useSearchParams } from 'next/navigation';
import { useQuery } from '@tanstack/react-query';
import { Card, Empty, Loading } from '@/components/ui';
import { FleetShell } from '@/components/fleet/FleetShell';
import { HealthPill, QueryState, StatePill, btn, input, labelCls } from '@/components/fleet/parts';
import { fleet } from '@/lib/fleet';
import { ADMIN, CAP, DEVICE_STATE_LABELS, type DeviceState, formatTime, isolationLabel } from '@/lib/fleet-core';

const PAGE = 50;

function DevicesList() {
  const router = useRouter();
  const params = useSearchParams();
  const [q, setQ] = useState(params?.get('q') ?? '');
  const [state, setState] = useState(params?.get('state') ?? '');
  const [group, setGroup] = useState(params?.get('device_group') ?? '');
  const [offset, setOffset] = useState(0);
  const [openId, setOpenId] = useState('');

  const list = useQuery({
    queryKey: ['fleet', 'devices', q, state, group, offset],
    queryFn: () => fleet.listDevices({ q, state, device_group: group, limit: PAGE, offset }),
    retry: false,
  });

  const reset = <T,>(set: (v: T) => void) => (v: T) => { setOffset(0); set(v); };

  return (
    <>
      <Card title="Open a device" className="max-w-2xl">
        <form className="flex gap-2 items-end" onSubmit={(e) => {
          e.preventDefault();
          const id = openId.trim();
          if (id) router.push(`/agent-fleet/devices/${encodeURIComponent(id)}`);
        }}>
          <div className="flex-1">
            <label htmlFor="open-device" className={labelCls}>Device id</label>
            <input id="open-device" className={`${input} mono`} value={openId} onChange={(e) => setOpenId(e.target.value)}
              placeholder="From the enrolment output, a token's uses, or Endpoints" />
          </div>
          <button type="submit" className={btn} disabled={!openId.trim()}>Open</button>
        </form>
      </Card>

      <Card title="Devices" action={<span className="text-xs text-slate-500">{list.data ? `${list.data.total} device(s)` : ''}</span>}>
        <div className="grid grid-cols-4 gap-3 mb-4">
          <div className="col-span-2">
            <label htmlFor="dev-q" className={labelCls}>Search</label>
            <input id="dev-q" className={input} placeholder="Hostname or device id" value={q} onChange={(e) => reset(setQ)(e.target.value)} />
          </div>
          <div>
            <label htmlFor="dev-state" className={labelCls}>State</label>
            <select id="dev-state" className={input} value={state} onChange={(e) => reset(setState)(e.target.value)}>
              <option value="">Any</option>
              {(Object.keys(DEVICE_STATE_LABELS) as DeviceState[]).map((s) => <option key={s} value={s}>{DEVICE_STATE_LABELS[s]}</option>)}
            </select>
          </div>
          <div>
            <label htmlFor="dev-group" className={labelCls}>Device group</label>
            <input id="dev-group" className={input} placeholder="e.g. pilot-linux" value={group} onChange={(e) => reset(setGroup)(e.target.value)} />
          </div>
        </div>

        <QueryState q={list} route={`GET ${ADMIN}/devices`} capability={CAP.read}
          pendingWhat="A searchable list of enrolled devices with OS, agent version, last seen, group, isolation and key-rotation state. Until then, open a device by id above." />
        {list.data && (!list.data.items.length ? (
          <Empty message="No devices match." hint="Devices appear here after they enrol with a token." />
        ) : (
          <>
            <table className="data">
              <thead>
                <tr><th>Device</th><th>OS</th><th>Agent</th><th>Group</th><th>Last seen</th><th>State</th><th>Command key</th><th>Modules</th></tr>
              </thead>
              <tbody>
                {list.data.items.map((d) => (
                  <tr key={d.device_id}>
                    <td>
                      <Link href={`/agent-fleet/devices/${encodeURIComponent(d.device_id)}`} className="text-sky-700 hover:underline font-medium">{d.hostname}</Link>
                      <div className="mono text-slate-400">{d.device_id}</div>
                    </td>
                    <td className="text-slate-600">{d.platform}{d.os_version ? <div className="text-xs text-slate-400">{d.os_version}</div> : null}</td>
                    <td className="mono">{d.agent_version}</td>
                    <td className="text-xs">{d.device_group ?? <span className="text-slate-400">default</span>}</td>
                    <td className="text-xs text-slate-500">{formatTime(d.last_heartbeat_at)}</td>
                    <td className="space-x-1">
                      {d.states.map((s) => <StatePill key={s} state={s} />)}
                      {d.isolation?.isolated && (
                        <div className="text-xs text-slate-400">{isolationLabel(d.isolation)}</div>
                      )}
                    </td>
                    <td className="text-xs">
                      {d.needs_reenrolment ? <span className="text-red-700">re-enrol</span>
                        : d.reports_current_key === false ? <span className="text-amber-700">old key</span>
                        : d.reports_current_key ? <span className="text-emerald-700">current</span> : '—'}
                    </td>
                    <td className="space-x-1">
                      {d.module_health.map((m) => <HealthPill key={m.module} state={m.state} title={`${m.module}: ${m.state}${m.detail ? ` (${m.detail})` : ''}`} />)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
            <div className="flex justify-end gap-2 mt-4">
              <button className={btn} disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - PAGE))}>Previous</button>
              <button className={btn} disabled={offset + PAGE >= list.data.total} onClick={() => setOffset(offset + PAGE)}>Next</button>
            </div>
          </>
        ))}
      </Card>
    </>
  );
}

export default function AgentFleetDevicesPage() {
  return (
    <FleetShell title="Agent Fleet · Devices" subtitle="Enrolled SecurityIQ agents. Open a device for module health, commands, uploads and reversals.">
      <Suspense fallback={<Loading />}>
        <DevicesList />
      </Suspense>
    </FleetShell>
  );
}

'use client';

import Link from 'next/link';
import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Card } from '@/components/ui';
import { FleetShell, useCaps } from '@/components/fleet/FleetShell';
import { EvidenceTable } from '@/components/fleet/EvidenceTable';
import { Notice, btn, input, labelCls } from '@/components/fleet/parts';
import { fleet } from '@/lib/fleet';
import { CAP, isRouteMissing } from '@/lib/fleet-core';

export default function AgentFleetEvidencePage() {
  const { can } = useCaps();
  const [draft, setDraft] = useState('');
  const [deviceId, setDeviceId] = useState('');
  // The device list is a pending API; without it, a device id is typed in.
  const devices = useQuery({ queryKey: ['fleet', 'devices', 'picker'], queryFn: () => fleet.listDevices({ limit: 200 }), retry: false });
  const listPending = devices.isError && isRouteMissing(devices.error);

  return (
    <FleetShell title="Agent Fleet · Evidence" subtitle="Bundles collected from devices by approved COLLECT_ARTEFACT commands.">
      {!can(CAP.respond) && (
        <Notice tone="info">You can list uploads; downloading evidence needs <span className="mono">response:execute</span>.</Notice>
      )}
      <Card title="Device">
        <form className="flex gap-3 items-end max-w-3xl" onSubmit={(e) => { e.preventDefault(); setDeviceId(draft.trim()); }}>
          {devices.data?.items.length ? (
            <div className="flex-1">
              <label htmlFor="ev-device" className={labelCls}>Device</label>
              <select id="ev-device" className={input} value={draft} onChange={(e) => setDraft(e.target.value)}>
                <option value="">Choose…</option>
                {devices.data.items.map((d) => <option key={d.device_id} value={d.device_id}>{d.hostname} ({d.device_id})</option>)}
              </select>
            </div>
          ) : (
            <div className="flex-1">
              <label htmlFor="ev-device-id" className={labelCls}>Device id</label>
              <input id="ev-device-id" className={`${input} mono`} value={draft} onChange={(e) => setDraft(e.target.value)} />
              {listPending && <p className="text-xs text-slate-500 mt-1">API pending: the device picker needs GET admin/devices. Type the id.</p>}
            </div>
          )}
          <button type="submit" className={btn} disabled={!draft.trim()}>Show uploads</button>
        </form>
      </Card>
      {deviceId && (
        <Card title={`Uploads from ${deviceId}`} action={
          <Link href={`/agent-fleet/devices/${encodeURIComponent(deviceId)}`} className="text-xs text-sky-700 hover:underline">Device</Link>
        }>
          <EvidenceTable deviceId={deviceId} />
        </Card>
      )}
    </FleetShell>
  );
}

'use client';

import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Empty } from '@/components/ui';
import { useCaps } from '@/components/fleet/FleetShell';
import { ErrorText, Gate, QueryState, StatusPill, btn } from '@/components/fleet/parts';
import { downloadArtefact, fleet } from '@/lib/fleet';
import { ADMIN, CAP, formatBytes, formatTime, shortSha } from '@/lib/fleet-core';

/**
 * Evidence bundles one device uploaded (COLLECT_ARTEFACT). Listing needs
 * endpoint:read; downloading is forensic access and needs response:execute
 * (audited by the server as agent.artefact_downloaded before a byte is sent).
 */
export function EvidenceTable({ deviceId }: { deviceId: string }) {
  const { can } = useCaps();
  const uploads = useQuery({
    queryKey: ['fleet', 'device', deviceId, 'artefacts'], queryFn: () => fleet.deviceArtefacts(deviceId, 100), retry: false,
  });
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [done, setDone] = useState<string | null>(null);

  const download = async (ref: string, commandId: string, expected: string) => {
    setBusy(ref); setError(null); setDone(null);
    try {
      const r = await downloadArtefact(ref, `${commandId}.bundle`);
      setDone(r.sha256 && r.sha256 !== expected
        ? `Downloaded, but the server reported SHA-256 ${r.sha256}, not ${expected}. Do not use this file.`
        : `Downloaded ${commandId}.bundle. Expected SHA-256 ${expected}.`);
    } catch (err) {
      setError(err);
    } finally {
      setBusy(null);
    }
  };

  return (
    <>
      <QueryState q={uploads} route={`GET ${ADMIN}/devices/:deviceId/artefacts`} capability={CAP.read} />
      {uploads.data && (!uploads.data.length ? (
        <Empty message="No evidence uploaded by this device." hint="Bundles appear after an approved COLLECT_ARTEFACT completes." />
      ) : (
        <table className="data">
          <thead><tr><th>Command</th><th>State</th><th>Size</th><th>SHA-256</th><th>Stored</th><th>Expires</th><th /></tr></thead>
          <tbody>
            {uploads.data.map((u) => (
              <tr key={u.command_id}>
                <td className="mono">{u.command_id}{u.format ? <div className="text-slate-400">{u.format}</div> : null}</td>
                <td><StatusPill status={u.state} />{u.detail ? <div className="text-xs text-slate-500 mt-1">{u.detail}</div> : null}</td>
                <td className="text-xs">{formatBytes(u.size)}</td>
                <td className="mono" title={u.sha256}>{shortSha(u.sha256)}</td>
                <td className="text-xs text-slate-500">{formatTime(u.stored_at)}</td>
                <td className="text-xs text-slate-500">{u.deleted_at ? `deleted ${formatTime(u.deleted_at)}` : formatTime(u.expires_at)}</td>
                <td className="text-right">
                  {u.artefact_ref && !u.deleted_at && (
                    <Gate allowed={can(CAP.respond)} capability={CAP.respond}>
                      <button className={btn} disabled={busy !== null}
                        aria-label={`Download bundle of command ${u.command_id}`}
                        onClick={() => download(u.artefact_ref as string, u.command_id, u.sha256)}>
                        {busy === u.artefact_ref ? 'Downloading…' : 'Download'}
                      </button>
                    </Gate>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      ))}
      <ErrorText error={error} />
      {done && <p className="text-sm text-slate-600 mt-2" role="status">{done}</p>}
    </>
  );
}

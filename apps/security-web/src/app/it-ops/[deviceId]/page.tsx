'use client';

import Link from 'next/link';
import { useParams } from 'next/navigation';
import { PageHeader, Shell } from '@/components/Shell';
import { Card, Empty, Stat } from '@/components/ui';
import { useCaps } from '@/components/fleet/FleetShell';
import { ErrorText, QueryState, btnPrimary } from '@/components/fleet/parts';
import {
  IT, ITOPS_CAP, LIFECYCLE_CLASS, LIFECYCLE_LABEL, SEVERITY_CLASS, VERDICT_CLASS, fmtMb, fmtTime, useAction, useGet,
} from '@/lib/itops';

const th = 'py-1.5 pr-3 font-medium';
const td = 'py-1.5 pr-3 align-top';
const Pill = ({ cls, children }: { cls?: string; children: React.ReactNode }) => <span className={`pill ${cls ?? 'bg-slate-100 text-slate-700'}`}>{children}</span>;

function Field({ label, value }: { label: string; value: React.ReactNode }) {
  const missing = value === null || value === undefined || value === '';
  return (
    <div><div className="text-xs text-slate-500 uppercase tracking-wide">{label}</div>
      <div className="text-sm mt-0.5 break-all">{missing ? <span className="text-slate-400 italic text-xs">Not reported</span> : value}</div></div>
  );
}

/** One device: the 360 view, its software hygiene, patches, posture history and USB history. */
export default function ItOpsDevicePage() {
  const { deviceId } = useParams<{ deviceId: string }>();
  const id = encodeURIComponent(deviceId);
  const { can } = useCaps();
  const v = useGet(['360', deviceId], `${IT.endpoints}/${id}/360`);
  const sw = useGet(['device-software', deviceId], `${IT.endpoints}/${id}/software`);
  const patches = useGet(['device-patches', deviceId], `${IT.posture}/endpoints/${id}/patches`);
  const rec = useGet(['device-rec', deviceId], `${IT.posture}/endpoints/${id}/patch-recommendations`);
  const hist = useGet(['device-history', deviceId], `${IT.posture}/endpoints/${id}/history`);
  const usb = useGet(['device-usb', deviceId], IT.usb(deviceId));
  const scan = useAction();
  const d = v.data;
  return (
    <Shell>
      <PageHeader title={d?.hostname ?? deviceId} subtitle={`IT Operations · ${deviceId}`}>
        <Link className="text-sm text-sky-700 hover:underline" href="/it-ops">Back to IT Operations</Link>
      </PageHeader>
      <div className="p-8 space-y-6">
        <QueryState q={v} route={`${IT.endpoints}/:deviceId/360`} />
        {d && (
          <>
            <div className="grid grid-cols-2 md:grid-cols-5 gap-4">
              <Stat label="Agent" value={d.agent.status} sub={d.agent.version ?? ''} tone={d.agent.status === 'healthy' ? 'good' : 'warn'} />
              <Stat label="Posture score" value={d.posture.score ?? '—'} sub={`${d.posture.fail} failing rule(s)`} />
              <Stat label="Missing patches" value={d.patches?.missing ?? '—'} sub={d.patches ? `assessed ${fmtTime(d.patches.assessedAt)}` : 'no assessment yet'} />
              <Stat label="Vulnerabilities" value={d.vulnerabilities.open} sub={`${d.vulnerabilities.critical} critical`} tone={d.vulnerabilities.critical ? 'bad' : 'default'} />
              <Stat label="Software" value={d.software.count} sub={`${d.software.eol} EOL, ${d.software.unauthorized} unauthorized`} tone={d.software.unauthorized ? 'bad' : 'default'} />
            </div>
            <Card title="Hardware and owner">
              <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
                <Field label="Manufacturer" value={d.hardware.manufacturer} /><Field label="Model" value={d.hardware.model} />
                <Field label="Serial" value={d.hardware.serial} /><Field label="CPU" value={d.hardware.cpuModel ? `${d.hardware.cpuModel} (${d.hardware.cpuCores ?? '?'} cores)` : d.hardware.cpuCores} />
                <Field label="Memory" value={d.hardware.memoryMb ? fmtMb(d.hardware.memoryMb) : null} />
                <Field label="OS" value={[d.hardware.os.name, d.hardware.os.version, d.hardware.os.build].filter(Boolean).join(' ')} />
                <Field label="Disk encryption" value={d.encryption} />
                <Field label="Owner" value={d.owner ? `${d.owner.displayName ?? ''} ${d.owner.email ?? ''}` : null} />
              </div>
            </Card>
            <Card title="Users">
              <div className="grid md:grid-cols-2 gap-4 text-sm">
                <div><h3 className="font-medium mb-1">Logged in</h3>{d.users.loggedIn.length ? <ul>{d.users.loggedIn.map((u: any, i: number) => <li key={i}>{u.user ?? u.username} {u.type ?? ''}</li>)}</ul> : <p className="text-slate-400">None reported</p>}</div>
                <div><h3 className="font-medium mb-1">Local administrators</h3>{d.users.localAdmins.length ? <ul>{d.users.localAdmins.map((u: any, i: number) => <li key={i}>{u.username} <span className="text-slate-400">{u.source}</span></li>)}</ul> : <p className="text-slate-400">None reported</p>}</div>
              </div>
            </Card>
          </>)}

        <Card title="Patches" action={can(ITOPS_CAP.manage) ? (
          <button className={btnPrimary} disabled={scan.isPending} onClick={() => scan.mutate({ path: `${IT.posture}/endpoints/${id}/scan` })}>Scan for pending updates</button>) : undefined}>
          {scan.data && <p className="text-sm text-emerald-700">ASSESS_PATCHES {scan.data.commandId} queued. {scan.data.note}</p>}
          <ErrorText error={scan.error} />
          <QueryState q={patches} route={`${IT.posture}/endpoints/:deviceId/patches`} />
          {patches.data && (!patches.data.assessment ? <Empty message={patches.data.reason} /> : (
            <>
              <p className="text-sm text-slate-600 mb-2">Assessed {fmtTime(patches.data.assessment.assessedAt)} ({patches.data.assessment.reason}, {patches.data.assessment.provider}); {patches.data.assessment.missing} missing,
                {' '}{patches.data.assessment.eligible} eligible{patches.data.assessment.rebootPending ? '; reboot pending' : ''}.</p>
              <table className="w-full text-sm"><thead><tr className="text-left text-slate-500"><th className={th}>Update</th><th className={th}>Severity</th><th className={th}>Why</th></tr></thead>
                <tbody>{(rec.data?.items ?? []).map((u: any) => (
                  <tr key={u.id} className="border-t border-slate-100"><td className={td}>{u.title || u.name || u.id}<div className="mono text-xs text-slate-400">{u.id}</div></td>
                    <td className={td}><Pill cls={SEVERITY_CLASS[u.severity]}>{u.severity}</Pill></td><td className={td}>{u.why.join(', ')}</td></tr>))}</tbody></table>
              <p className="text-xs text-slate-500 mt-2">To install, plan the patch under IT Operations, Patches: each install is approved by a second person.</p>
            </>))}
        </Card>

        <Card title="Posture score history">
          <QueryState q={hist} route={`${IT.posture}/endpoints/:deviceId/history`} />
          {hist.data && (hist.data.items.length === 0 ? <Empty message="No rule results yet." /> : (
            <div className="flex items-end gap-1 h-24" role="img" aria-label="Posture score over time">
              {hist.data.items.slice(-60).map((p: any) => (
                <div key={p.at} title={`${fmtTime(p.at)}: ${p.score ?? '—'}`} className="bg-sky-500 w-2" style={{ height: `${Math.max(4, p.score ?? 0)}%` }} />))}
            </div>))}
        </Card>

        <Card title="Installed software">
          <QueryState q={sw} route={`${IT.endpoints}/:deviceId/software`} />
          {sw.data && (!sw.data.reported ? <Empty message={sw.data.reason} /> : (
            <div className="overflow-x-auto max-h-96"><table className="w-full text-sm">
              <thead><tr className="text-left text-slate-500"><th className={th}>Product</th><th className={th}>Version</th><th className={th}>Lifecycle</th><th className={th}>Policy</th></tr></thead>
              <tbody>{sw.data.items.map((s: any, i: number) => (
                <tr key={i} className="border-t border-slate-100"><td className={td}>{s.name}</td><td className={`${td} mono text-xs`}>{s.version}</td>
                  <td className={td}><Pill cls={LIFECYCLE_CLASS[s.lifecycle.status]}>{LIFECYCLE_LABEL[s.lifecycle.status]}</Pill></td>
                  <td className={td}><Pill cls={VERDICT_CLASS[s.policy.verdict]}>{s.policy.verdict}</Pill></td></tr>))}</tbody></table></div>))}
        </Card>

        <Card title="USB and external devices">
          <QueryState q={usb} route="/api/v1/endpoint-security/endpoints/:deviceId/usb-history" />
          {usb.data && (usb.data.items.length === 0 ? <Empty message="No USB or external device events in the last 90 days." /> : (
            <table className="w-full text-sm"><thead><tr className="text-left text-slate-500"><th className={th}>When</th><th className={th}>Event</th><th className={th}>Device</th><th className={th}>Outcome</th></tr></thead>
              <tbody>{usb.data.items.map((e: any) => (
                <tr key={e.eventKey} className="border-t border-slate-100"><td className={td}>{fmtTime(e.at)}</td><td className={td}>{e.type.replace('device_', '')}</td>
                  <td className={td}>{e.device.name ?? `${e.device.vendorId ?? '?'}:${e.device.productId ?? '?'}`} <span className="text-xs text-slate-400">{e.device.deviceClass ?? ''}</span></td>
                  <td className={td}>{e.outcome ?? ''}</td></tr>))}</tbody></table>))}
        </Card>
      </div>
    </Shell>
  );
}

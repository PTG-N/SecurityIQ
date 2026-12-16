'use client';

import Link from 'next/link';
import { useState } from 'react';
import { PageHeader, Shell } from '@/components/Shell';
import { Card, Empty, Loading, Stat } from '@/components/ui';
import { useCaps } from '@/components/fleet/FleetShell';
import { ErrorText, Notice, QueryState, btn, btnPrimary, input, labelCls } from '@/components/fleet/parts';
import {
  IT, ITOPS_CAP, LIFECYCLE_CLASS, LIFECYCLE_LABEL, SEVERITY_CLASS, VERDICT_CLASS, fmtMb, fmtTime, useAction, useGet,
} from '@/lib/itops';

const TABS = ['Overview', 'Assets', 'Software', 'Users', 'Patches', 'Maintenance windows', 'Software deployment',
  'Deployment and rollout', 'Agent jobs', 'Coverage'] as const;
type Tab = (typeof TABS)[number];

const Pill = ({ cls, children }: { cls?: string; children: React.ReactNode }) => <span className={`pill ${cls ?? 'bg-slate-100 text-slate-700'}`}>{children}</span>;
const th = 'py-1.5 pr-3 font-medium';
const td = 'py-1.5 pr-3 align-top';

/**
 * IT Operations: the Endpoint Central replacement (decision 15). Asset and
 * software hygiene, patching, software deployment, agent rollout and
 * read-only agent jobs, all from the SecurityIQ agent. Anything that changes
 * a device is proposed here and approved by a second person.
 */
export default function ItOpsPage() {
  const { can, loading } = useCaps();
  const [tab, setTab] = useState<Tab>('Overview');
  if (loading) return <Shell><PageHeader title="IT Operations" /><div className="p-8"><Loading /></div></Shell>;
  if (!can(ITOPS_CAP.read)) {
    return <Shell><PageHeader title="IT Operations" /><div className="p-8"><Empty message="IT Operations needs endpoint:read." hint="This is a permission boundary." /></div></Shell>;
  }
  return (
    <Shell>
      <PageHeader title="IT Operations"
        subtitle="Assets, software hygiene, patches, software deployment and agent rollout for internal devices, from the SecurityIQ agent. Changes to a device are proposed here and approved by a second person." />
      <div role="tablist" aria-label="IT Operations" className="px-8 bg-white border-b border-slate-200 flex gap-1 overflow-x-auto">
        {TABS.map((t) => (
          <button key={t} role="tab" aria-selected={tab === t} onClick={() => setTab(t)}
            className={`px-3 py-2.5 text-sm whitespace-nowrap border-b-2 focus:outline-none focus-visible:ring-2 focus-visible:ring-sky-500 ${
              tab === t ? 'border-sky-500 text-slate-900 font-medium' : 'border-transparent text-slate-500 hover:text-slate-900'}`}>{t}</button>
        ))}
      </div>
      <div className="p-8 space-y-6">
        {tab === 'Overview' && <OverviewTab can={can} />}
        {tab === 'Assets' && <AssetsTab />}
        {tab === 'Software' && <SoftwareTab can={can} />}
        {tab === 'Users' && <UsersTab />}
        {tab === 'Patches' && <PatchesTab can={can} />}
        {tab === 'Maintenance windows' && <WindowsTab can={can} />}
        {tab === 'Software deployment' && <SoftwareDeploymentTab can={can} />}
        {tab === 'Deployment and rollout' && <RolloutTab can={can} />}
        {tab === 'Agent jobs' && <JobsTab can={can} />}
        {tab === 'Coverage' && <CoverageTab />}
      </div>
    </Shell>
  );
}

type Can = (c: string) => boolean;

// ── Overview ────────────────────────────────────────────────────────────────

function OverviewTab({ can }: { can: Can }) {
  const q = useGet(['overview'], `${IT.hygiene}/overview`);
  const posture = useGet(['posture-dashboard'], `${IT.posture}/dashboard`);
  const assess = useAction();
  const s = q.data;
  return (
    <>
      <QueryState q={q} route={`${IT.hygiene}/overview`} capability={ITOPS_CAP.read} />
      {s && (
        <>
          <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
            <Stat label="Devices" value={s.devices} sub={`${s.withAgent} with the agent, ${s.withoutAgent} without`} />
            <Stat label="Reporting" value={s.reporting} sub={`${s.stale} stale (no heartbeat for 7 days)`} tone={s.stale ? 'warn' : 'default'} />
            <Stat label="Pending patches" value={s.pendingPatches} sub={`${s.devicesNeedingPatches} device(s), ${s.criticalPatches} critical`} tone={s.criticalPatches ? 'bad' : 'default'} />
            <Stat label="Hardware known" value={`${s.hardwareKnown}/${s.postureReporting}`} sub={`${s.encryptionOff} with disk encryption off`} tone={s.encryptionOff ? 'warn' : 'default'} />
            <Stat label="End-of-life installs" value={s.eolInstalls} sub={`${s.devicesWithEol} device(s); ${s.eolSoonInstalls} within 90 days`} tone={s.eolInstalls ? 'bad' : 'default'} />
            <Stat label="Unauthorized installs" value={s.unauthorizedInstalls} sub={`${s.devicesWithUnauthorized} device(s), ${s.activePolicies} active rule(s)`} tone={s.unauthorizedInstalls ? 'bad' : 'default'} />
            <Stat label="Local admin entries" value={s.localAdminEntries} />
            <Stat label="Posture score" value={posture.data?.averageScore ?? '—'} sub={posture.data ? `${posture.data.postureReporting} device(s) reporting` : undefined} />
          </div>
          <Card title="Assessment" action={can(ITOPS_CAP.write) ? (
            <button className={btnPrimary} disabled={assess.isPending} onClick={() => assess.mutate({ path: `${IT.hygiene}/assess` })}>Run assessment</button>) : undefined}>
            <p className="text-sm text-slate-600">
              {s.lastAssessment ? `Last run ${fmtTime(s.lastAssessment.runAt)}.` : 'No assessment has been run yet.'} The assessment matches every installed
              item against the imported end-of-life data and the software rules, and stores the result.
            </p>
            {s.lifecycleProducts === 0 && <Notice tone="warn">No end-of-life data imported: every product shows as unknown, never as supported. Import it under Software.</Notice>}
            <ErrorText error={assess.error} />
          </Card>
          {posture.data?.topFailingRules?.length > 0 && (
            <Card title="Most failed posture rules">
              <table className="w-full text-sm"><thead><tr className="text-left text-slate-500"><th className={th}>Rule</th><th className={th}>Severity</th><th className={th}>Devices</th></tr></thead>
                <tbody>{posture.data.topFailingRules.map((r: any) => (
                  <tr key={r.ruleId} className="border-t border-slate-100"><td className={td}>{r.name} <span className="mono text-xs text-slate-400">{r.ruleId}</span></td>
                    <td className={td}><Pill cls={SEVERITY_CLASS[r.severity]}>{r.severity}</Pill></td><td className={td}>{r.devices}</td></tr>))}</tbody></table>
            </Card>
          )}
        </>
      )}
    </>
  );
}

// ── Assets ──────────────────────────────────────────────────────────────────

function AssetsTab() {
  const [search, setSearch] = useState('');
  const q = useGet(['assets', search], `${IT.hygiene}/assets?limit=500${search ? `&q=${encodeURIComponent(search)}` : ''}`);
  return (
    <Card title="Device inventory" action={<input aria-label="Search devices" placeholder="Search host or device id" className={`${input} w-64`} value={search} onChange={(e) => setSearch(e.target.value)} />}>
      <QueryState q={q} route={`${IT.hygiene}/assets`} />
      {q.data && (q.data.items.length === 0 ? <Empty message="No devices yet." hint="Devices appear when the SecurityIQ agent enrols." /> : (
        <div className="overflow-x-auto"><table className="w-full text-sm">
          <thead><tr className="text-left text-slate-500"><th className={th}>Device</th><th className={th}>Platform</th><th className={th}>Agent</th>
            <th className={th}>Hardware</th><th className={th}>CPU / memory</th><th className={th}>Encryption</th><th className={th}>Software</th><th className={th}>Vulnerabilities</th></tr></thead>
          <tbody>{q.data.items.map((a: any) => (
            <tr key={a.deviceId} className="border-t border-slate-100">
              <td className={td}><Link className="text-sky-700 hover:underline" href={`/it-ops/${encodeURIComponent(a.deviceId)}`}>{a.hostname ?? a.deviceId}</Link>
                <div className="mono text-xs text-slate-400">{a.deviceId}</div></td>
              <td className={td}>{a.platform} {a.hardware.os.version ?? a.osVersion ?? ''}</td>
              <td className={td}><Pill cls={a.agent.status === 'healthy' ? 'bg-emerald-50 text-emerald-800' : a.agent.status === 'no_agent' ? 'bg-red-50 text-red-800' : 'bg-amber-50 text-amber-800'}>{a.agent.status}</Pill>
                <div className="text-xs text-slate-400">{a.agent.version ?? ''}</div></td>
              <td className={td}>{a.hardware.reported ? `${a.hardware.manufacturer ?? '—'} ${a.hardware.model ?? ''}` : <span className="text-xs text-slate-400">not reported</span>}
                {a.hardware.serial && <div className="mono text-xs text-slate-400">{a.hardware.serial}</div>}</td>
              <td className={td}>{a.hardware.cpuCores ?? '—'} cores · {fmtMb(a.hardware.memoryMb)}</td>
              <td className={td}>{a.encryption}</td>
              <td className={td}>{a.softwareCount ?? '—'}</td>
              <td className={td}>{a.risk.openVulnerabilities}{a.risk.critical ? <span className="text-red-700"> ({a.risk.critical} critical)</span> : null}</td>
            </tr>))}</tbody></table></div>))}
    </Card>
  );
}

// ── Software, lifecycle and software control ────────────────────────────────

function SoftwareTab({ can }: { can: Can }) {
  const [status, setStatus] = useState('');
  const sw = useGet(['software', status], `${IT.hygiene}/software?limit=1000${status ? `&status=${status}` : ''}`);
  const lc = useGet(['lifecycle'], `${IT.hygiene}/lifecycle`);
  const pol = useGet(['policies'], `${IT.hygiene}/policies`);
  const act = useAction();
  const [doc, setDoc] = useState('');
  const [rule, setRule] = useState({ name: '', publisher: '', verdict: 'unauthorized', reason: '' });
  const importDoc = () => {
    let parsed: unknown;
    try { parsed = JSON.parse(doc); } catch { parsed = undefined; }
    if (parsed !== undefined) act.mutate({ path: `${IT.hygiene}/lifecycle/sync`, body: { document: parsed } });
  };
  return (
    <>
      <Card title="Installed software" action={
        <select aria-label="Filter" className={`${input} w-56`} value={status} onChange={(e) => setStatus(e.target.value)}>
          <option value="">All</option><option value="eol">End of life</option><option value="eol_soon">End of life within 90 days</option>
          <option value="unknown">Lifecycle unknown</option><option value="unauthorized">Unauthorized</option><option value="approved">Approved</option>
        </select>}>
        <QueryState q={sw} route={`${IT.hygiene}/software`} />
        {sw.data && (sw.data.items.length === 0 ? <Empty message="No software reported." hint="The agent sends its software inventory after its first sweep." /> : (
          <div className="overflow-x-auto max-h-[32rem]"><table className="w-full text-sm">
            <thead><tr className="text-left text-slate-500"><th className={th}>Product</th><th className={th}>Version</th><th className={th}>Publisher</th>
              <th className={th}>Devices</th><th className={th}>Lifecycle</th><th className={th}>Policy</th></tr></thead>
            <tbody>{sw.data.items.map((r: any) => (
              <tr key={`${r.name}|${r.version}|${r.publisher}`} className="border-t border-slate-100">
                <td className={td}>{r.name}</td><td className={`${td} mono text-xs`}>{r.version}</td><td className={td}>{r.publisher || '—'}</td><td className={td}>{r.devices}</td>
                <td className={td}><Pill cls={LIFECYCLE_CLASS[r.lifecycle.status]}>{LIFECYCLE_LABEL[r.lifecycle.status]}</Pill>{r.lifecycle.eol && <div className="text-xs text-slate-400">EOL {r.lifecycle.eol}</div>}</td>
                <td className={td}><Pill cls={VERDICT_CLASS[r.policy.verdict]}>{r.policy.verdict}</Pill></td>
              </tr>))}</tbody></table></div>))}
      </Card>

      <Card title="End-of-life data">
        <QueryState q={lc} route={`${IT.hygiene}/lifecycle`} />
        {lc.data && (
          <div className="space-y-3 text-sm">
            <p>Status <Pill cls={lc.data.status === 'fresh' ? 'bg-emerald-50 text-emerald-800' : 'bg-amber-50 text-amber-800'}>{lc.data.status}</Pill>
              {lc.data.lastSync && <> · version {lc.data.lastSync.version}, {lc.data.lastSync.products} product(s), imported {fmtTime(lc.data.lastSync.finishedAt)}</>}</p>
            <p className="text-xs text-slate-500">Sources: document upload; bundle {lc.data.sources.bundle}; feed {lc.data.sources.feed}.</p>
            {lc.data.history.filter((h: any) => h.status === 'failed').slice(0, 3).map((h: any) => (
              <Notice key={h.id} tone="warn" title="Refused import:">{h.error}</Notice>))}
            {can(ITOPS_CAP.write) && (
              <div>
                <label className={labelCls} htmlFor="eol-doc">Import a securityiq.eol/v1 document</label>
                <textarea id="eol-doc" className={`${input} mono h-32`} value={doc} onChange={(e) => setDoc(e.target.value)}
                  placeholder='{"format":"securityiq.eol/v1","version":"2026.12","products":[{"key":"python","name":"Python","match":["python3*"],"cycles":[{"cycle":"3.8","eol":"2024-10-07"}]}]}' />
                <button className={`${btnPrimary} mt-2`} disabled={!doc.trim() || act.isPending} onClick={importDoc}>Import</button>
              </div>)}
          </div>)}
      </Card>

      <Card title="Software control">
        <QueryState q={pol} route={`${IT.hygiene}/policies`} />
        {pol.data && (
          <div className="space-y-4">
            <Notice tone="info">{pol.data.enforcement}</Notice>
            {can(ITOPS_CAP.write) && (
              <div className="grid md:grid-cols-5 gap-2 items-end">
                <div><label className={labelCls} htmlFor="r-name">Product (glob)</label><input id="r-name" className={input} value={rule.name} onChange={(e) => setRule({ ...rule, name: e.target.value })} /></div>
                <div><label className={labelCls} htmlFor="r-pub">Publisher (optional)</label><input id="r-pub" className={input} value={rule.publisher} onChange={(e) => setRule({ ...rule, publisher: e.target.value })} /></div>
                <div><label className={labelCls} htmlFor="r-verdict">Verdict</label>
                  <select id="r-verdict" className={input} value={rule.verdict} onChange={(e) => setRule({ ...rule, verdict: e.target.value })}><option value="unauthorized">Unauthorized</option><option value="approved">Approved</option></select></div>
                <div><label className={labelCls} htmlFor="r-reason">Reason</label><input id="r-reason" className={input} value={rule.reason} onChange={(e) => setRule({ ...rule, reason: e.target.value })} /></div>
                <div className="flex gap-2">
                  <button className={btnPrimary} disabled={!rule.name || act.isPending} onClick={() => act.mutate({ path: `${IT.hygiene}/policies`, body: { ...rule, publisher: rule.publisher || undefined } })}>Declare</button>
                  <button className={btn} disabled={act.isPending} onClick={() => act.mutate({ path: `${IT.hygiene}/policies/baseline`, body: {} })} title={pol.data.baseline.map((b: any) => b.label).join(', ')}>Apply baseline</button>
                </div>
              </div>)}
            <ErrorText error={act.error} />
            <table className="w-full text-sm"><thead><tr className="text-left text-slate-500"><th className={th}>Product</th><th className={th}>Publisher</th><th className={th}>Verdict</th><th className={th}>Origin</th><th className={th}>Reason</th><th /></tr></thead>
              <tbody>{pol.data.items.map((p: any) => (
                <tr key={p.id} className="border-t border-slate-100"><td className={`${td} mono text-xs`}>{p.name_glob}</td><td className={td}>{p.publisher_glob ?? '—'}</td>
                  <td className={td}><Pill cls={VERDICT_CLASS[p.verdict]}>{p.verdict}</Pill></td><td className={td}>{p.origin}</td><td className={td}>{p.reason}</td>
                  <td className={td}>{can(ITOPS_CAP.write) && <button className={btn} onClick={() => act.mutate({ path: `${IT.hygiene}/policies/${p.id}/deactivate` })}>Deactivate</button>}</td></tr>))}</tbody></table>
            {pol.data.violations.length > 0 && (
              <div><h3 className="text-sm font-medium mb-1">Violations</h3>
                <ul className="text-sm list-disc pl-5">{pol.data.violations.slice(0, 50).map((v: any, i: number) => (
                  <li key={i}><Link className="text-sky-700 hover:underline" href={`/it-ops/${encodeURIComponent(v.deviceId)}`}>{v.hostname ?? v.deviceId}</Link>: {v.name} {v.version}</li>))}</ul></div>)}
          </div>)}
      </Card>
    </>
  );
}

// ── Users ───────────────────────────────────────────────────────────────────

function UsersTab() {
  const [kind, setKind] = useState('');
  const q = useGet(['users', kind], `${IT.hygiene}/users${kind ? `?kind=${kind}` : ''}`);
  return (
    <Card title="Logged-in users and local administrators" action={
      <select aria-label="Kind" className={`${input} w-48`} value={kind} onChange={(e) => setKind(e.target.value)}>
        <option value="">Both</option><option value="logged_in">Logged-in users</option><option value="local_admin">Local administrators</option></select>}>
      <QueryState q={q} route={`${IT.hygiene}/users`} />
      {q.data && (q.data.items.length === 0 ? <Empty message="No user data reported." /> : (
        <div className="grid md:grid-cols-3 gap-6">
          <div className="md:col-span-2 overflow-x-auto"><table className="w-full text-sm">
            <thead><tr className="text-left text-slate-500"><th className={th}>Device</th><th className={th}>User</th><th className={th}>Kind</th><th className={th}>Detail</th><th className={th}>Reported</th></tr></thead>
            <tbody>{q.data.items.map((u: any, i: number) => (
              <tr key={i} className="border-t border-slate-100"><td className={td}>{u.hostname ?? u.deviceId}</td><td className={td}>{u.user}</td>
                <td className={td}>{u.kind === 'local_admin' ? 'local admin' : 'logged in'}</td><td className={td}>{u.source ?? u.session ?? ''}{u.remoteHost ? ` from ${u.remoteHost}` : ''}</td>
                <td className={td}>{fmtTime(u.collectedAt)}</td></tr>))}</tbody></table></div>
          <div><h3 className="text-sm font-medium mb-2">Local admin accounts across devices</h3>
            <ul className="text-sm">{q.data.localAdminAccounts.map((a: any) => <li key={a.user}>{a.user} <span className="text-slate-400">· {a.devices} device(s)</span></li>)}</ul></div>
        </div>))}
    </Card>
  );
}

// ── Patches ─────────────────────────────────────────────────────────────────

function PatchesTab({ can }: { can: Can }) {
  const cat = useGet(['patches'], `${IT.posture}/patches`);
  const ro = useGet(['rollouts'], `${IT.posture}/rollouts`);
  const act = useAction();
  const put = useAction('PUT');
  const [plan, setPlan] = useState<any>(null);
  const [waves, setWaves] = useState(1);
  const [manual, setManual] = useState({ id: '', title: '', classification: 'security', severity: 'high', platform: 'windows' });
  const [haltReason, setHaltReason] = useState('');
  const runPlan = (id: string) => act.mutate({ path: `${IT.posture}/patches/${encodeURIComponent(id)}/deploy-plan` }, { onSuccess: (d) => setPlan(d) });
  return (
    <>
      <Card title="Patch catalogue">
        <QueryState q={cat} route={`${IT.posture}/patches`} />
        {cat.data && (cat.data.items.length === 0 ? <Empty message="No missing patches reported." hint="Agents assess on their schedule; use Scan on a device page to assess now." /> : (
          <div className="overflow-x-auto max-h-[28rem]"><table className="w-full text-sm">
            <thead><tr className="text-left text-slate-500"><th className={th}>Patch</th><th className={th}>Severity</th><th className={th}>Class</th><th className={th}>Missing on</th>
              <th className={th}>Required</th><th className={th} /></tr></thead>
            <tbody>{cat.data.items.map((p: any) => (
              <tr key={p.id} className="border-t border-slate-100">
                <td className={td}>{p.title}<div className="mono text-xs text-slate-400">{p.id}</div></td>
                <td className={td}><Pill cls={SEVERITY_CLASS[p.severity]}>{p.severity}</Pill></td><td className={td}>{p.classification}</td>
                <td className={td}>{p.missingOn} ({p.eligibleOn} eligible)</td>
                <td className={td}>{can(ITOPS_CAP.write) ? (
                  <input type="checkbox" aria-label={`Required baseline ${p.id}`} checked={!!p.requiredBaseline}
                    onChange={(e) => put.mutate({ path: `${IT.posture}/patches/${encodeURIComponent(p.id)}/required-baseline`, body: { required: e.target.checked } })} />)
                  : (p.requiredBaseline ? 'yes' : '')}</td>
                <td className={td}><button className={btn} onClick={() => runPlan(p.id)}>Plan</button></td>
              </tr>))}</tbody></table></div>))}
        {can(ITOPS_CAP.write) && (
          <div className="grid md:grid-cols-6 gap-2 items-end mt-4">
            <div><label className={labelCls} htmlFor="p-id">Add patch id</label><input id="p-id" className={input} value={manual.id} onChange={(e) => setManual({ ...manual, id: e.target.value })} placeholder="kb5032190" /></div>
            <div className="md:col-span-2"><label className={labelCls} htmlFor="p-title">Title</label><input id="p-title" className={input} value={manual.title} onChange={(e) => setManual({ ...manual, title: e.target.value })} /></div>
            <div><label className={labelCls} htmlFor="p-sev">Severity</label><select id="p-sev" className={input} value={manual.severity} onChange={(e) => setManual({ ...manual, severity: e.target.value })}>
              {['critical', 'high', 'medium', 'low'].map((s) => <option key={s}>{s}</option>)}</select></div>
            <div><label className={labelCls} htmlFor="p-plat">Platform</label><select id="p-plat" className={input} value={manual.platform} onChange={(e) => setManual({ ...manual, platform: e.target.value })}>
              {['windows', 'linux', 'darwin'].map((s) => <option key={s}>{s}</option>)}</select></div>
            <button className={btnPrimary} disabled={!manual.id || act.isPending} onClick={() => act.mutate({ path: `${IT.posture}/patches`, body: manual })}>Add</button>
          </div>)}
        <ErrorText error={act.error ?? put.error} />
      </Card>

      {plan && (
        <Card title={`Deployment plan (dry run): ${plan.patchIds.join(', ')}`} action={<button className={btn} onClick={() => setPlan(null)}>Close</button>}>
          <p className="text-sm text-slate-600 mb-2">{plan.note}</p>
          <table className="w-full text-sm"><thead><tr className="text-left text-slate-500"><th className={th}>Device</th><th className={th}>Group</th><th className={th}>Eligible</th><th className={th}>Why not / notes</th></tr></thead>
            <tbody>{plan.devices.map((d: any) => (
              <tr key={d.deviceId} className="border-t border-slate-100"><td className={td}>{d.hostname ?? d.deviceId}</td><td className={td}>{d.deviceGroup ?? 'default'}</td>
                <td className={td}>{d.eligible ? 'yes' : 'no'}</td><td className={td}>{[...d.blockers, ...d.notes].join('; ')}</td></tr>))}</tbody></table>
          {can(ITOPS_CAP.propose) && plan.eligible > 0 && (
            <div className="flex items-end gap-2 mt-3">
              <div><label className={labelCls} htmlFor="waves">Waves</label><input id="waves" type="number" min={1} max={10} className={`${input} w-24`} value={waves} onChange={(e) => setWaves(Number(e.target.value))} /></div>
              <button className={btnPrimary} disabled={act.isPending} onClick={() => act.mutate({ path: `${IT.posture}/patches/${encodeURIComponent(plan.patchIds[0])}/deploy-bulk`, body: { waves } }, { onSuccess: () => setPlan(null) })}>
                Propose for {plan.eligible} device(s)</button>
              <span className="text-xs text-slate-500">Each device becomes an INSTALL_PATCHES action that another person approves in Response.</span>
            </div>)}
        </Card>)}

      <Card title="Staged rollouts">
        <QueryState q={ro} route={`${IT.posture}/rollouts`} />
        {ro.data && (ro.data.items.length === 0 ? <Empty message="No rollouts." hint="Plan a patch and propose it in more than one wave." /> : (
          <div className="space-y-3">
            <div className="max-w-md"><label className={labelCls} htmlFor="halt-r">Halt reason</label><input id="halt-r" className={input} value={haltReason} onChange={(e) => setHaltReason(e.target.value)} /></div>
            {ro.data.items.map((r: any) => (
              <div key={r.id} className="border border-slate-200 rounded p-3 text-sm">
                <div className="flex justify-between items-center"><div><span className="mono">{r.key}</span> · {r.patchIds.join(', ')} · <Pill>{r.state}</Pill> · wave {r.currentWave}/{r.totalWaves}</div>
                  {can(ITOPS_CAP.propose) && <div className="flex gap-2">
                    <button className={btn} disabled={!r.canRelease.ok} title={r.canRelease.reason} onClick={() => act.mutate({ path: `${IT.posture}/rollouts/${r.key}/release` })}>Release next wave</button>
                    <button className={btn} disabled={r.state === 'halted' || !haltReason} onClick={() => act.mutate({ path: `${IT.posture}/rollouts/${r.key}/halt`, body: { reason: haltReason } })}>Halt</button></div>}</div>
                <p className="text-xs text-slate-500 mt-1">{r.canRelease.reason}{r.haltReason ? ` · halted: ${r.haltReason}` : ''}</p>
                <ul className="mt-1">{r.waves.map((w: any) => (
                  <li key={w.wave}>Wave {w.wave}: {w.devices.length} device(s){w.tally ? ` · ${w.tally.succeeded} ok, ${w.tally.failed} failed, ${w.tally.pending} pending` : ' · not released'}
                    {w.actions.length > 0 && <span className="text-xs text-slate-400"> ({w.actions.map((a: any) => `${a.actionKey} ${a.status}`).join(', ')})</span>}</li>))}</ul>
              </div>))}
          </div>))}
      </Card>
    </>
  );
}

// ── Maintenance windows ─────────────────────────────────────────────────────

function WindowsTab({ can }: { can: Can }) {
  const q = useGet(['windows'], IT.windows);
  const act = useAction();
  const [w, setW] = useState({ name: '', device_group: '', days: 'sat,sun', start: '22:00', end: '04:00', timezone: 'Asia/Kolkata', reason: '' });
  const [revokeReason, setRevokeReason] = useState('');
  return (
    <Card title="Maintenance windows">
      <QueryState q={q} route={IT.windows} />
      {q.data && <Notice tone="info">{q.data.enforcement}</Notice>}
      {can(ITOPS_CAP.write) && (
        <div className="grid md:grid-cols-7 gap-2 items-end my-4">
          {(['name', 'device_group', 'days', 'start', 'end', 'timezone'] as const).map((k) => (
            <div key={k}><label className={labelCls} htmlFor={`mw-${k}`}>{k.replace('_', ' ')}</label>
              <input id={`mw-${k}`} className={input} value={w[k]} onChange={(e) => setW({ ...w, [k]: e.target.value })} placeholder={k === 'device_group' ? 'default' : ''} /></div>))}
          <button className={btnPrimary} disabled={!w.name || act.isPending} onClick={() => act.mutate({ path: IT.windows,
            body: { ...w, device_group: w.device_group || null, days: w.days.split(',').map((d) => d.trim()).filter(Boolean) } })}>Propose</button>
        </div>)}
      <ErrorText error={act.error} />
      {q.data && (q.data.items.length === 0 ? <Empty message="No maintenance windows." hint="Without an approved window the agent refuses every patch install." /> : (
        <>
          <div className="max-w-md mb-2"><label className={labelCls} htmlFor="mw-revoke">Revoke reason</label><input id="mw-revoke" className={input} value={revokeReason} onChange={(e) => setRevokeReason(e.target.value)} /></div>
          <table className="w-full text-sm"><thead><tr className="text-left text-slate-500"><th className={th}>Name</th><th className={th}>Group</th><th className={th}>When</th><th className={th}>State</th><th className={th}>Policy</th><th /></tr></thead>
            <tbody>{q.data.items.map((r: any) => (
              <tr key={r.id} className="border-t border-slate-100"><td className={td}>{r.name}</td><td className={td}>{r.deviceGroup ?? 'default'}</td>
                <td className={td}>{r.days.join(', ')} {r.start}–{r.end} {r.timezone}{r.openNow ? <Pill cls="bg-emerald-50 text-emerald-800">open now</Pill> : null}</td>
                <td className={td}><Pill>{r.state}</Pill><div className="text-xs text-slate-400">proposed by {r.proposedBy}{r.approvedBy ? `, approved by ${r.approvedBy}` : ''}</div></td>
                <td className={td}>{r.policyVersion ? `v${r.policyVersion}` : '—'}</td>
                <td className={`${td} flex gap-2`}>
                  {r.state === 'proposed' && can(ITOPS_CAP.approve) && <button className={btnPrimary} onClick={() => act.mutate({ path: `${IT.windows}/${r.id}/approve` })}>Approve</button>}
                  {r.state !== 'revoked' && can(ITOPS_CAP.write) && <button className={btn} disabled={!revokeReason} onClick={() => act.mutate({ path: `${IT.windows}/${r.id}/revoke`, body: { reason: revokeReason } })}>Revoke</button>}
                </td></tr>))}</tbody></table>
        </>))}
    </Card>
  );
}

// ── Software deployment ─────────────────────────────────────────────────────

function SoftwareDeploymentTab({ can }: { can: Can }) {
  const cat = useGet(['sw-catalog'], `${IT.software}/catalog`);
  const deps = useGet(['sw-deployments'], `${IT.software}/deployments`);
  const funnel = useGet(['sw-funnel'], `${IT.software}/deployments/funnel`);
  const prov = useGet(['sw-providers'], `${IT.software}/providers`);
  const act = useAction();
  const [entry, setEntry] = useState({ software_id: '', name: '', publisher: '', version: '' });
  const [plan, setPlan] = useState<any>(null);
  return (
    <>
      <Card title="Provider readiness">
        <QueryState q={prov} route={`${IT.software}/providers`} />
        {prov.data && <ul className="text-sm space-y-1">{prov.data.items.map((p: any) => (
          <li key={p.platform}><Pill cls={p.ready ? 'bg-emerald-50 text-emerald-800' : 'bg-amber-50 text-amber-800'}>{p.ready ? 'ready' : 'not ready'}</Pill> {p.platform}: {p.packages} package(s), {p.softwareModuleReady}/{p.devices} device(s) ready
            {p.issues.length > 0 && <span className="text-xs text-slate-500"> · {p.issues.join('; ')}</span>}</li>))}</ul>}
      </Card>
      <Card title="Software catalogue">
        <QueryState q={cat} route={`${IT.software}/catalog`} />
        {can(ITOPS_CAP.manage) && (
          <div className="grid md:grid-cols-5 gap-2 items-end mb-4">
            {(['software_id', 'name', 'publisher', 'version'] as const).map((k) => (
              <div key={k}><label className={labelCls} htmlFor={`sw-${k}`}>{k.replace('_', ' ')}</label><input id={`sw-${k}`} className={input} value={entry[k]} onChange={(e) => setEntry({ ...entry, [k]: e.target.value })} /></div>))}
            <button className={btnPrimary} disabled={!entry.software_id || !entry.name || act.isPending} onClick={() => act.mutate({ path: `${IT.software}/catalog`, body: entry })}>Add entry</button>
          </div>)}
        <ErrorText error={act.error} />
        {cat.data && (cat.data.items.length === 0 ? <Empty message="No catalogue entries." hint="Upload a signed package in Agent Fleet, Software, then add it here." /> : (
          <table className="w-full text-sm"><thead><tr className="text-left text-slate-500"><th className={th}>Software</th><th className={th}>Packages</th><th className={th}>Deployable</th><th /></tr></thead>
            <tbody>{cat.data.items.map((e: any) => (
              <tr key={e.id} className="border-t border-slate-100"><td className={td}>{e.name} {e.version}<div className="mono text-xs text-slate-400">{e.softwareId}</div></td>
                <td className={td}>{e.packages.map((p: any) => `${p.platform}/${p.arch}`).join(', ') || '—'}</td>
                <td className={td}>{e.deployable ? 'yes' : <span className="text-xs text-slate-500">{e.reason}</span>}</td>
                <td className={`${td} flex gap-2`}>{e.active && <button className={btn} onClick={() => act.mutate({ path: `${IT.software}/plan`, body: { software_id: e.softwareId } }, { onSuccess: (d) => setPlan(d) })}>Plan</button>}
                  {e.active && can(ITOPS_CAP.manage) && <button className={btn} onClick={() => act.mutate({ path: `${IT.software}/catalog/${e.id}/deactivate` })}>Deactivate</button>}</td></tr>))}</tbody></table>))}
      </Card>
      {plan && (
        <Card title={`Deployment plan (dry run): ${plan.name}`} action={<button className={btn} onClick={() => setPlan(null)}>Close</button>}>
          <table className="w-full text-sm"><tbody>{plan.devices.map((d: any) => (
            <tr key={d.deviceId} className="border-t border-slate-100"><td className={td}>{d.hostname}</td><td className={td}>{d.eligible ? 'eligible' : 'blocked'}</td>
              <td className={td}>{d.blockers.join('; ')}{d.alreadyInstalled ? ` already installed (${d.alreadyInstalled.version})` : ''}</td></tr>))}</tbody></table>
          {can(ITOPS_CAP.propose) && plan.eligible > 0 && <button className={`${btnPrimary} mt-3`} onClick={() => act.mutate({ path: `${IT.software}/deploy`,
            body: { software_id: plan.softwareId, device_ids: plan.devices.filter((d: any) => d.eligible).map((d: any) => d.deviceId) } }, { onSuccess: () => setPlan(null) })}>
            Propose for {plan.eligible} device(s)</button>}
        </Card>)}
      <Card title="Deployments">
        {funnel.data && <div className="grid grid-cols-2 md:grid-cols-4 gap-3 mb-4">{funnel.data.funnel.map((f: any) => <Stat key={f.step} label={f.step} value={f.count} />)}</div>}
        <QueryState q={deps} route={`${IT.software}/deployments`} />
        {deps.data && (deps.data.items.length === 0 ? <Empty message="No deployments yet." /> : (
          <table className="w-full text-sm"><thead><tr className="text-left text-slate-500"><th className={th}>Action</th><th className={th}>Device</th><th className={th}>Software</th><th className={th}>Stage</th><th className={th}>Detail</th></tr></thead>
            <tbody>{deps.data.items.map((d: any) => (
              <tr key={d.actionKey} className="border-t border-slate-100"><td className={`${td} mono text-xs`}>{d.actionKey}</td><td className={td}>{d.deviceId}</td><td className={td}>{d.softwareId}</td>
                <td className={td}><Pill>{d.stage}</Pill></td><td className={td}>{d.detail ?? ''}</td></tr>))}</tbody></table>))}
      </Card>
    </>
  );
}

// ── Deployment and rollout ──────────────────────────────────────────────────

function RolloutTab({ can }: { can: Can }) {
  const caps = useGet(['mgmt-caps'], `${IT.mgmt}/deployment/capabilities`);
  const pkg = useGet(['mgmt-package'], `${IT.mgmt}/deployment/package`);
  const tools = useGet(['mgmt-tools'], `${IT.mgmt}/deployment/tools`);
  const owners = useGet(['owners'], `${IT.mgmt}/endpoints-owners?unassigned=true`);
  const prereq = useGet(['sensor-prereq'], `${IT.sensor}/prerequisites`);
  const cand = useGet(['sensor-cand'], `${IT.sensor}/candidates`);
  const status = useGet(['sensor-status'], `${IT.sensor}/status`);
  const scope = useGet(['sensor-scope'], `${IT.sensor}/scope`);
  const act = useAction();
  const [picked, setPicked] = useState<string[]>([]);
  const [tool, setTool] = useState<string | null>(null);
  const toolPkg = useGet(['tool', tool], tool ? `${IT.mgmt}/deployment/tools/${tool}/package` : null);
  return (
    <>
      <Card title="What SecurityIQ deploys">
        <QueryState q={caps} route={`${IT.mgmt}/deployment/capabilities`} />
        {caps.data && <>
          <ul className="text-sm space-y-1">{caps.data.items.map((c: any) => <li key={c.key}><strong>{c.what}</strong>: {c.how} · {c.count} {c.unit}</li>)}</ul>
          <p className="text-xs text-slate-500 mt-2">Not supported: {caps.data.notSupported.join('; ')}.</p></>}
      </Card>
      <Card title="Agent enrolment package">
        <QueryState q={pkg} route={`${IT.mgmt}/deployment/package`} />
        {pkg.data && <div className="text-sm space-y-2">
          <p>Server: <span className="mono">{pkg.data.server}</span> · {pkg.data.releases.length} signed release(s) · {pkg.data.tokens.length} active token(s) · {pkg.data.ready ? 'ready' : 'not ready'}</p>
          <ul className="mono text-xs space-y-1">{Object.entries(pkg.data.install).map(([os, cmd]) => <li key={os}>{os}: {String(cmd)}</li>)}</ul>
          {pkg.data.notes.map((n: string) => <p key={n} className="text-xs text-slate-500">{n}</p>)}</div>}
      </Card>
      <Card title="SecurityIQ components">
        <QueryState q={tools} route={`${IT.mgmt}/deployment/tools`} />
        {tools.data && <ul className="text-sm space-y-1">{tools.data.items.map((t: any) => (
          <li key={t.key}><button className="text-sky-700 hover:underline" onClick={() => setTool(t.key)}>{t.name}</button> · {t.deployed} deployed · {t.runsOn}</li>))}</ul>}
        {toolPkg.data && <pre className="mono text-xs bg-slate-50 p-3 mt-3 overflow-x-auto">{JSON.stringify({ install: toolPkg.data.install, docs: toolPkg.data.docs, updates: toolPkg.data.updates }, null, 2)}</pre>}
      </Card>
      <Card title="Inventory and lifecycle" action={can(ITOPS_CAP.manage) ? <div className="flex gap-2">
        <button className={btn} onClick={() => act.mutate({ path: IT.inventorySync })}>Sync from agents</button>
        <button className={btn} onClick={() => act.mutate({ path: `${IT.mgmt}/refresh-lifecycle` })}>Refresh lifecycle</button></div> : undefined}>
        {act.data?.lifecycle && <p className="text-sm">Created {act.data.created.length}, updated {act.data.updated.length}; lifecycle {JSON.stringify(act.data.lifecycle.counts)}</p>}
        {act.data?.counts && !act.data.lifecycle && <p className="text-sm">Lifecycle {JSON.stringify(act.data.counts)}, {act.data.changed} changed</p>}
        <ErrorText error={act.error} />
        <QueryState q={owners} route={`${IT.mgmt}/endpoints-owners`} />
        {owners.data && <p className="text-sm text-slate-600">{owners.data.unassigned} device(s) without an owner. Assign owners on the Endpoint Management device page.</p>}
      </Card>
      <Card title="Agent rollout to devices without the agent">
        <Notice tone="info">{scope.data?.method ?? 'SecurityIQ has no remote code execution: installs are tracked requests for the desktop team or software distribution.'}</Notice>
        {prereq.data && <ul className="text-sm my-3">{prereq.data.checks.map((c: any) => <li key={c.key}>{c.ok ? '✓' : '✗'} {c.detail}</li>)}</ul>}
        {status.data && <p className="text-sm">Requested {status.data.requested} · installed {status.data.installed} · failed {status.data.failed} · {status.data.remainingCandidates} candidate(s) left. {status.data.automated}</p>}
        <QueryState q={cand} route={`${IT.sensor}/candidates`} />
        {cand.data && (cand.data.items.length === 0 ? <Empty message="No device without the agent is known." hint="Candidates come from the network scanner and the endpoint inventory." /> : (
          <table className="w-full text-sm mt-3"><thead><tr className="text-left text-slate-500"><th className={th} /><th className={th}>Host</th><th className={th}>Address</th><th className={th}>Source</th><th className={th}>Request</th></tr></thead>
            <tbody>{cand.data.items.map((c: any) => (
              <tr key={c.candidateKey} className="border-t border-slate-100"><td className={td}><input type="checkbox" aria-label={`Select ${c.candidateKey}`} disabled={!!c.requestState}
                checked={picked.includes(c.candidateKey)} onChange={(e) => setPicked(e.target.checked ? [...picked, c.candidateKey] : picked.filter((x) => x !== c.candidateKey))} /></td>
                <td className={td}>{c.hostname ?? '—'}</td><td className={td}>{c.address ?? '—'}</td><td className={td}>{c.source}</td><td className={td}>{c.requestState ?? ''}</td></tr>))}</tbody></table>))}
        {can(ITOPS_CAP.manage) && picked.length > 0 && <button className={`${btnPrimary} mt-3`} onClick={() => act.mutate({ path: `${IT.sensor}/pilot`, body: { candidates: picked, method: 'ticket' } }, { onSuccess: () => setPicked([]) })}>
          Request {picked.length} pilot install(s)</button>}
        {status.data && status.data.items.length > 0 && (
          <table className="w-full text-sm mt-4"><thead><tr className="text-left text-slate-500"><th className={th}>Host</th><th className={th}>State</th><th className={th}>Attempts</th><th className={th}>Deadline</th><th /></tr></thead>
            <tbody>{status.data.items.map((r: any) => (
              <tr key={r.candidateKey} className="border-t border-slate-100"><td className={td}>{r.hostname ?? r.candidateKey}</td><td className={td}><Pill>{r.state}</Pill></td><td className={td}>{r.attempts}</td>
                <td className={td}>{fmtTime(r.deadlineAt)}</td><td className={td}>{r.state === 'failed' && can(ITOPS_CAP.manage) &&
                  <button className={btn} onClick={() => act.mutate({ path: `${IT.sensor}/pilot/${encodeURIComponent(r.candidateKey)}/retry` })}>Retry</button>}</td></tr>))}</tbody></table>)}
      </Card>
    </>
  );
}

// ── Agent jobs ──────────────────────────────────────────────────────────────

function JobsTab({ can }: { can: Can }) {
  const cat = useGet(['jobs-catalogue'], `${IT.jobs}/catalogue`);
  const [device, setDevice] = useState('');
  const [jobId, setJobId] = useState('processes');
  const [jobKey, setJobKey] = useState<string | null>(null);
  const hist = useGet(['jobs', device], device ? `${IT.endpoints}/${encodeURIComponent(device)}/agent-jobs` : null);
  const result = useGet(['job', jobKey], jobKey ? `${IT.jobs}/${jobKey}` : null, can(ITOPS_CAP.liveQuery));
  const act = useAction();
  return (
    <>
      <Card title="Read-only agent jobs">
        <QueryState q={cat} route={`${IT.jobs}/catalogue`} />
        {cat.data && <p className="text-sm text-slate-600 mb-3">{cat.data.note}</p>}
        <div className="grid md:grid-cols-4 gap-2 items-end">
          <div className="md:col-span-2"><label className={labelCls} htmlFor="job-dev">Device id</label><input id="job-dev" className={input} value={device} onChange={(e) => setDevice(e.target.value.trim())} /></div>
          <div><label className={labelCls} htmlFor="job-id">Job</label><select id="job-id" className={input} value={jobId} onChange={(e) => setJobId(e.target.value)}>
            {(cat.data?.items ?? []).map((j: any) => <option key={j.id} value={j.id}>{j.title}</option>)}</select></div>
          <button className={btnPrimary} disabled={!device || !can('agent_command:issue') || act.isPending}
            onClick={() => act.mutate({ path: `${IT.endpoints}/${encodeURIComponent(device)}/agent-jobs`, body: { type: 'RUN_APPROVED_QUERY', params: { queryId: jobId } } }, { onSuccess: (d: any) => setJobKey(d.jobId) })}>Queue job</button>
        </div>
        {!can('agent_command:issue') && <p className="text-xs text-slate-500 mt-2">Queuing a job needs agent_command:issue; reading results needs endpoint:live_query.</p>}
        <ErrorText error={act.error} />
      </Card>
      {hist.data && (
        <Card title={`Jobs on ${device}`}>
          {hist.data.items.length === 0 ? <Empty message="No jobs for this device." /> : (
            <table className="w-full text-sm"><thead><tr className="text-left text-slate-500"><th className={th}>Job</th><th className={th}>State</th><th className={th}>Detail</th><th className={th}>Issued</th><th /></tr></thead>
              <tbody>{hist.data.items.map((j: any) => (
                <tr key={j.jobId} className="border-t border-slate-100"><td className={td}><button className="text-sky-700 hover:underline" onClick={() => setJobKey(j.jobId)}>{j.params?.queryId ?? j.type}</button>
                  <div className="mono text-xs text-slate-400">{j.jobId}</div></td><td className={td}><Pill>{j.status}</Pill></td><td className={td}>{j.detail ?? ''}</td><td className={td}>{fmtTime(j.issuedAt)}</td>
                  <td className={td}>{j.status === 'queued' && can(ITOPS_CAP.liveQuery) && <button className={btn} onClick={() => act.mutate({ path: `${IT.jobs}/${j.jobId}/cancel` })}>Cancel</button>}</td></tr>))}</tbody></table>)}
        </Card>)}
      {result.data && (
        <Card title={`Result ${result.data.jobKey}: ${result.data.state}`}>
          {result.data.rows.length === 0 ? <Empty message={result.data.detail ?? 'No rows yet.'} /> : (
            <div className="overflow-x-auto max-h-96"><table className="w-full text-xs mono">
              <thead><tr className="text-left text-slate-500">{Object.keys(result.data.rows[0]).map((k) => <th key={k} className={th}>{k}</th>)}</tr></thead>
              <tbody>{result.data.rows.slice(0, 500).map((r: any, i: number) => (
                <tr key={i} className="border-t border-slate-100">{Object.keys(result.data.rows[0]).map((k) => <td key={k} className={td}>{String(r[k] ?? '')}</td>)}</tr>))}</tbody></table></div>)}
        </Card>)}
    </>
  );
}

// ── Coverage ────────────────────────────────────────────────────────────────

function CoverageTab() {
  const rc = useGet(['reporting-coverage'], IT.reportingCoverage);
  const ic = useGet(['incumbent-coverage'], IT.incumbentCoverage);
  const cfg = useGet(['config-baselines'], `${IT.endpoints}/config-baselines`);
  const fw = useGet(['firewall-status'], `${IT.endpoints}/firewall-status`);
  return (
    <>
      <Card title="SecurityIQ agent coverage of the estate">
        <QueryState q={rc} route={IT.reportingCoverage} capability="report:read" />
        {rc.data && <>
          <p className="text-sm mb-2">{rc.data.enrolled} of {rc.data.estate} known devices enrolled ({rc.data.enrolledPct ?? '—'}%), {rc.data.online} online; {rc.data.scannerOnlyDevices} seen only by the network scanner.</p>
          <table className="w-full text-sm"><thead><tr className="text-left text-slate-500"><th className={th}>Module</th><th className={th}>Healthy</th><th className={th}>Degraded</th><th className={th}>Other</th></tr></thead>
            <tbody>{rc.data.modules.map((m: any) => <tr key={m.module} className="border-t border-slate-100"><td className={td}>{m.module}</td><td className={td}>{m.healthy}</td><td className={td}>{m.degraded}</td><td className={td}>{m.other}</td></tr>)}</tbody></table></>}
      </Card>
      <Card title="Incumbent tools and their SecurityIQ replacement">
        <QueryState q={ic} route={IT.incumbentCoverage} capability="report:read" />
        {ic.data && <table className="w-full text-sm"><thead><tr className="text-left text-slate-500"><th className={th}>Incumbent</th><th className={th}>Function</th><th className={th}>Status</th><th className={th}>Live modules</th><th className={th}>Shortfall</th></tr></thead>
          <tbody>{ic.data.items.map((i: any) => (
            <tr key={`${i.incumbent}|${i.module}`} className="border-t border-slate-100"><td className={td}>{i.incumbent}</td><td className={td}>{i.module}</td><td className={td}><Pill>{i.status}</Pill></td>
              <td className={td}>{i.live.map((l: any) => `${l.module} ${l.healthy}/${l.of}`).join(', ') || '—'}</td><td className={`${td} text-xs text-slate-500`}>{i.shortfall}</td></tr>))}</tbody></table>}
      </Card>
      <Card title="Configuration baselines">
        <QueryState q={cfg} route={`${IT.endpoints}/config-baselines`} />
        {cfg.data && <p className="text-sm">{cfg.data.baselines.length} baseline(s), {cfg.data.assignments.length} assignment(s), {cfg.data.devices.length} device(s) reporting. Details in Configuration.</p>}
      </Card>
      <Card title="Host firewall state">
        <QueryState q={fw} route={`${IT.endpoints}/firewall-status`} />
        {fw.data && (fw.data.items.length === 0 ? <Empty message="No device reports a managed firewall." /> : (
          <table className="w-full text-sm"><tbody>{fw.data.items.map((d: any) => (
            <tr key={d.device_id} className="border-t border-slate-100"><td className={td}>{d.hostname ?? d.device_id}</td><td className={td}><Pill>{d.state}</Pill></td><td className={td}>{d.mode ?? ''}</td></tr>))}</tbody></table>))}
      </Card>
    </>
  );
}

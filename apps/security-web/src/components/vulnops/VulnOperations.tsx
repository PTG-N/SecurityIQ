'use client';

import { useState } from 'react';
import Link from 'next/link';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { api } from '@/lib/api';
import { Card, Empty, Loading, Stat } from '@/components/ui';
import { JOB_STATUS_STYLE, NETSCAN_PROFILES, errorText, splitTargets } from '@/lib/netscan';
import { COMPLETENESS_STYLE, SLA_STYLE, completenessText, deviceVulnHref, findingHref } from '@/lib/vulnops';

const input = 'w-full mt-1 px-2.5 py-1.5 text-sm border border-slate-300 rounded';
const btn = 'px-3 py-1.5 text-sm rounded border border-slate-300 bg-white hover:bg-slate-50 disabled:opacity-50';
const btnPrimary = 'px-3 py-1.5 text-sm rounded bg-sky-700 text-white hover:bg-sky-800 disabled:opacity-50';
const label = 'text-xs text-slate-500 uppercase tracking-wide';
const when = (v?: string | null) => (v ? new Date(v).toLocaleString() : '—');
const V = '/api/v1/vulnerability';

const TABS = [
  { id: 'scans', label: 'Scan requests' },
  { id: 'web', label: 'Web scans' },
  { id: 'schedules', label: 'Schedules' },
  { id: 'containers', label: 'Container images' },
  { id: 'runs', label: 'Scan runs' },
  { id: 'feeds', label: 'Feeds' },
  { id: 'sla', label: 'Validation SLA' },
] as const;

type Msg = { tone: 'ok' | 'bad'; text: string } | null;

function useAct(setMessage: (m: Msg) => void, keys: string[]) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ path, method = 'POST', body }: { path: string; method?: string; body?: unknown; done?: string }) =>
      api(path, { method, body: body === undefined ? undefined : JSON.stringify(body) }),
    onSuccess: (_d, v) => { setMessage(v.done ? { tone: 'ok', text: v.done } : null); keys.forEach((k) => qc.invalidateQueries({ queryKey: [k] })); },
    onError: (err) => setMessage({ tone: 'bad', text: errorText(err) }),
  });
}

function Pill({ status }: { status: string }) {
  return <span className={`pill ${JOB_STATUS_STYLE[status] ?? 'bg-slate-100 text-slate-600'}`}>{status.replace(/_/g, ' ')}</span>;
}

/**
 * Vulnerability operations (decision 15): scan requests, web scans,
 * schedules, container image scans, scan-run completeness, feeds and the
 * remediation-validation SLA, all on SecurityIQ's own scanner, agent and
 * feeds. Requests need a second person to start them.
 */
export function VulnOperations() {
  const [tab, setTab] = useState<(typeof TABS)[number]['id']>('scans');
  const [message, setMessage] = useState<Msg>(null);
  return (
    <div className="space-y-4" id="vulnerability-operations">
      <div>
        <h2 className="text-lg font-semibold text-slate-900">Vulnerability operations</h2>
        <p className="text-sm text-slate-500">Scans, schedules, container images, feeds and the time allowed to prove a fix.</p>
      </div>
      <div className="flex gap-1 border-b border-slate-200">
        {TABS.map((t) => (
          <button key={t.id} onClick={() => { setTab(t.id); setMessage(null); }}
            className={`px-3 py-2 text-sm -mb-px border-b-2 ${tab === t.id ? 'border-sky-700 text-sky-800 font-medium' : 'border-transparent text-slate-500 hover:text-slate-800'}`}>
            {t.label}
          </button>
        ))}
      </div>
      {message && (
        <div className={`card px-5 py-3 text-sm ${message.tone === 'ok' ? 'border-emerald-300 bg-emerald-50 text-emerald-900' : 'border-red-300 bg-red-50 text-red-900'}`}>{message.text}</div>
      )}
      {tab === 'scans' && <ScanRequests setMessage={setMessage} />}
      {tab === 'web' && <ScanRequests setMessage={setMessage} web />}
      {tab === 'schedules' && <Schedules setMessage={setMessage} />}
      {tab === 'containers' && <Containers setMessage={setMessage} />}
      {tab === 'runs' && <ScanRuns />}
      {tab === 'feeds' && <Feeds setMessage={setMessage} />}
      {tab === 'sla' && <Sla setMessage={setMessage} />}
    </div>
  );
}

function useScanners() {
  return useQuery({ queryKey: ['ns-scanners'], queryFn: () => api('/api/v1/network-scan/scanners'), retry: false });
}

function ScanRequests({ setMessage, web = false }: { setMessage: (m: Msg) => void; web?: boolean }) {
  const key = web ? 'vo-web' : 'vo-scans';
  const list = useQuery({ queryKey: [key], queryFn: () => api(web ? `${V}/web-scans` : `${V}/scans`), retry: false, refetchInterval: 10000 });
  const scanners = useScanners();
  const act = useAct(setMessage, [key]);
  const [form, setForm] = useState({ scanner_id: '', targets: '', profile: web ? 'web' : 'standard', reason: '', window_minutes: 240 });
  const [devices, setDevices] = useState('');
  const [report, setReport] = useState<string | null>(null);
  const rep = useQuery({ queryKey: ['vo-report', report], enabled: !!report, queryFn: () => api(`${V}/scans/${report}`), retry: false });
  const active = (scanners.data?.items ?? []).filter((s: any) => s.status === 'active');
  const items: any[] = list.data?.items ?? [];
  return (
    <div className="space-y-4">
      <Card title={web ? 'Request a web scan' : 'Request a scan'} action={<span className="text-xs text-slate-500">a second person starts it</span>}>
        <div className="grid grid-cols-4 gap-3">
          <div>
            <label className={label}>Scanner</label>
            <select className={input} value={form.scanner_id} onChange={(e) => setForm({ ...form, scanner_id: e.target.value })}>
              <option value="">Choose…</option>
              {active.map((s: any) => <option key={s.device_id} value={s.device_id}>{s.name}</option>)}
            </select>
          </div>
          {!web && (
            <div>
              <label className={label}>Profile</label>
              <select className={input} value={form.profile} onChange={(e) => setForm({ ...form, profile: e.target.value })}>
                {NETSCAN_PROFILES.map((p) => <option key={p.id} value={p.id}>{p.label}</option>)}
              </select>
            </div>
          )}
          <div className={web ? 'col-span-3' : 'col-span-2'}>
            <label className={label}>Targets (inside approved ranges)</label>
            <input className={input} value={form.targets} placeholder="10.20.0.0/28, intranet.corp.example" onChange={(e) => setForm({ ...form, targets: e.target.value })} />
          </div>
          <div className="col-span-3"><label className={label}>Reason</label><input className={input} value={form.reason} onChange={(e) => setForm({ ...form, reason: e.target.value })} /></div>
          <div><label className={label}>Window (minutes)</label><input className={input} type="number" min={15} max={1440} value={form.window_minutes} onChange={(e) => setForm({ ...form, window_minutes: Number(e.target.value) })} /></div>
        </div>
        <div className="mt-3 flex items-center gap-3">
          <button className={btnPrimary} disabled={act.isPending || !form.scanner_id || !form.targets || !form.reason}
            onClick={() => act.mutate({ path: web ? `${V}/web-scans` : `${V}/scans`, body: { ...form, targets: splitTargets(form.targets) }, done: 'Requested. It runs once someone else starts it.' })}>
            Request
          </button>
          <span className="text-xs text-slate-500">{NETSCAN_PROFILES.find((p) => p.id === form.profile)?.detail}</span>
        </div>
        {!web && (
          <div className="mt-4 pt-4 border-t border-slate-100 grid grid-cols-4 gap-3 items-end">
            <div className="col-span-3">
              <label className={label}>Or scan endpoints by device id (their scan target or recorded address)</label>
              <input className={input} value={devices} placeholder="DEV-…, DEV-…" onChange={(e) => setDevices(e.target.value)} />
            </div>
            <button className={btn} disabled={act.isPending || !form.scanner_id || !devices}
              onClick={() => act.mutate({ path: `${V}/scans/per-endpoint`, body: { device_ids: splitTargets(devices), scanner_id: form.scanner_id, profile: form.profile, reason: form.reason || undefined }, done: 'Per-endpoint scan requested; devices without a target are listed in the response.' })}>
              Scan these endpoints
            </button>
          </div>
        )}
      </Card>
      <Card title={web ? 'Web scans' : 'Scan requests'}>
        {list.isLoading ? <Loading /> : items.length ? (
          <table className="data">
            <thead><tr><th>Request</th><th>Status</th><th>Targets</th><th>Completeness</th><th className="text-right">Findings</th><th /></tr></thead>
            <tbody>
              {items.map((j) => (
                <tr key={j.request_key}>
                  <td><button className="mono text-sky-700 hover:underline" onClick={() => setReport(j.request_key)}>{j.request_key}</button>
                    <div className="text-xs text-slate-500">{j.profile} · {j.requested_by} · {when(j.created_at)}</div></td>
                  <td><Pill status={j.status} /><div className="text-xs text-slate-500 mt-1">{j.stage}</div></td>
                  <td className="mono text-xs max-w-xs">{j.targets.join(', ')}</td>
                  <td className={`text-xs ${COMPLETENESS_STYLE[j.completeness?.state] ?? ''}`}>{completenessText(j.completeness)}</td>
                  <td className="text-right">{j.findings_count}</td>
                  <td className="text-right whitespace-nowrap space-x-2">
                    {j.status === 'pending_approval' && <button className={btn} onClick={() => act.mutate({ path: `${V}/scans/${j.request_key}/start`, done: `Started ${j.request_key}.` })}>Start</button>}
                    {['approved', 'dispatched', 'running'].includes(j.status) && <button className={btn} onClick={() => act.mutate({ path: `${V}/scans/${j.request_key}/poll`, done: `Polled ${j.request_key}.` })}>Poll</button>}
                    {['pending_approval', 'approved'].includes(j.status) && <button className={btn} onClick={() => act.mutate({ path: `${V}/scans/${j.request_key}/cancel`, body: { reason: 'cancelled in the console' }, done: `Cancelled ${j.request_key}.` })}>Cancel</button>}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        ) : <Empty message="No scan requests yet." hint="Approve a range and enrol a scanner in Network scans below, then request a scan." />}
      </Card>
      {report && (
        <Card title={`Report ${report}`} action={<button className={btn} onClick={() => setReport(null)}>Close</button>}>
          {rep.isLoading ? <Loading /> : (rep.data?.findings ?? []).length ? (
            <table className="data">
              <thead><tr><th>Finding</th><th>Host</th><th>Severity</th><th>Status</th></tr></thead>
              <tbody>{rep.data.findings.map((f: any) => (
                <tr key={f.finding_key}>
                  <td><Link className="text-sky-700 hover:underline" href={findingHref(f.finding_key)}>{f.name}</Link><div className="mono text-slate-400">{f.detection_method}</div></td>
                  <td className="mono text-xs">{f.host_address}{f.port ? `:${f.port}` : ''}</td>
                  <td className="text-xs">{f.severity}</td><td className="text-xs">{f.status}</td>
                </tr>))}</tbody>
            </table>
          ) : <Empty message="No findings in this scan." hint={rep.data?.request?.stage} />}
        </Card>
      )}
    </div>
  );
}

function Schedules({ setMessage }: { setMessage: (m: Msg) => void }) {
  const list = useQuery({ queryKey: ['vo-schedules'], queryFn: () => api('/api/v1/scan-schedules'), retry: false });
  const cover = useQuery({ queryKey: ['vo-endpoint-schedules'], queryFn: () => api('/api/v1/endpoint-scan-schedules'), retry: false });
  const scanners = useScanners();
  const act = useAct(setMessage, ['vo-schedules', 'vo-endpoint-schedules', 'ns-schedules']);
  const [form, setForm] = useState({ name: '', scanner_id: '', targets: '', profile: 'standard', interval_hours: 168 });
  const [open, setOpen] = useState<string | null>(null);
  const [edit, setEdit] = useState({ name: '', targets: '', interval_hours: 0 });
  const [target, setTarget] = useState<Record<string, string>>({});
  const detail = useQuery({ queryKey: ['vo-schedule', open], enabled: !!open, queryFn: () => api(`/api/v1/scan-schedules/${open}`), retry: false });
  const active = (scanners.data?.items ?? []).filter((s: any) => s.status === 'active');
  const items: any[] = list.data?.items ?? [];
  return (
    <div className="space-y-4">
      <Card title="New schedule" action={<span className="text-xs text-slate-500">runs once another person approves it (Network scans, Schedules)</span>}>
        <div className="grid grid-cols-5 gap-3">
          <div><label className={label}>Name</label><input className={input} value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} /></div>
          <div><label className={label}>Scanner</label>
            <select className={input} value={form.scanner_id} onChange={(e) => setForm({ ...form, scanner_id: e.target.value })}>
              <option value="">Choose…</option>{active.map((s: any) => <option key={s.device_id} value={s.device_id}>{s.name}</option>)}
            </select></div>
          <div><label className={label}>Targets</label><input className={input} value={form.targets} onChange={(e) => setForm({ ...form, targets: e.target.value })} /></div>
          <div><label className={label}>Profile</label>
            <select className={input} value={form.profile} onChange={(e) => setForm({ ...form, profile: e.target.value })}>
              {NETSCAN_PROFILES.map((p) => <option key={p.id} value={p.id}>{p.label}</option>)}
            </select></div>
          <div><label className={label}>Every (hours)</label><input className={input} type="number" min={1} max={2160} value={form.interval_hours} onChange={(e) => setForm({ ...form, interval_hours: Number(e.target.value) })} /></div>
        </div>
        <button className={`${btnPrimary} mt-3`} disabled={act.isPending || !form.name || !form.scanner_id || !form.targets}
          onClick={() => act.mutate({ path: '/api/v1/scan-schedules', body: { ...form, targets: splitTargets(form.targets) }, done: 'Schedule requested; it runs once approved.' })}>Create schedule</button>
      </Card>
      <Card title="Schedules">
        {list.isLoading ? <Loading /> : items.length ? (
          <table className="data">
            <thead><tr><th>Name</th><th>Status</th><th>Targets</th><th>Every</th><th>Next / last run</th><th /></tr></thead>
            <tbody>{items.map((s) => (
              <tr key={s.id}>
                <td><button className="text-sky-700 hover:underline" onClick={() => { setOpen(s.id); setEdit({ name: s.name, targets: s.targets.join(', '), interval_hours: s.interval_hours }); }}>{s.name}</button>
                  <div className="text-xs text-slate-500">{s.profile} · by {s.requested_by}</div></td>
                <td><Pill status={s.status} /></td>
                <td className="mono text-xs">{s.targets.join(', ')}</td>
                <td className="text-xs">{s.interval_hours} h</td>
                <td className="text-xs">{when(s.next_run_at)}<div className="text-slate-400">{when(s.last_run_at)}</div></td>
                <td className="text-right whitespace-nowrap space-x-2">
                  {s.status === 'active' && <button className={btn} onClick={() => act.mutate({ path: `/api/v1/scan-schedules/${s.id}/run`, done: 'Run started under the schedule\'s approval.' })}>Run now</button>}
                  {s.status === 'active' && <button className={btn} onClick={() => act.mutate({ path: `/api/v1/scan-schedules/${s.id}/pause`, done: 'Paused.' })}>Pause</button>}
                  {s.status === 'paused' && <button className={btn} onClick={() => act.mutate({ path: `/api/v1/scan-schedules/${s.id}/resume`, done: 'Resumed.' })}>Resume</button>}
                  <button className={btn} onClick={() => act.mutate({ path: `/api/v1/scan-schedules/${s.id}`, method: 'DELETE', done: 'Deleted.' })}>Delete</button>
                </td>
              </tr>))}</tbody>
          </table>
        ) : <Empty message="No schedules." />}
      </Card>
      {open && (
        <Card title="Schedule" action={<button className={btn} onClick={() => setOpen(null)}>Close</button>}>
          <div className="grid grid-cols-4 gap-3 items-end">
            <div><label className={label}>Name</label><input className={input} value={edit.name} onChange={(e) => setEdit({ ...edit, name: e.target.value })} /></div>
            <div className="col-span-2"><label className={label}>Targets (a change needs a new approval)</label><input className={input} value={edit.targets} onChange={(e) => setEdit({ ...edit, targets: e.target.value })} /></div>
            <div><label className={label}>Every (hours)</label><input className={input} type="number" value={edit.interval_hours} onChange={(e) => setEdit({ ...edit, interval_hours: Number(e.target.value) })} /></div>
          </div>
          <button className={`${btn} mt-3`} onClick={() => {
            const s = items.find((x) => x.id === open);
            const body: Record<string, unknown> = { name: edit.name };
            if (s && edit.targets !== s.targets.join(', ')) body.targets = splitTargets(edit.targets);
            if (s && edit.interval_hours !== s.interval_hours) body.interval_hours = edit.interval_hours;
            act.mutate({ path: `/api/v1/scan-schedules/${open}`, method: 'PATCH', body, done: 'Saved.' });
          }}>Save</button>
          <h3 className="text-sm font-medium mt-4 mb-2">Runs</h3>
          {detail.isLoading ? <Loading /> : (detail.data?.runs ?? []).length ? (
            <table className="data"><thead><tr><th>Job</th><th>Status</th><th>Completeness</th><th className="text-right">Findings</th></tr></thead>
              <tbody>{detail.data.runs.map((r: any) => (
                <tr key={r.request_key}><td className="mono">{r.request_key}<div className="text-xs text-slate-500">{when(r.created_at)}</div></td><td><Pill status={r.status} /></td>
                  <td className={`text-xs ${COMPLETENESS_STYLE[r.completeness?.state] ?? ''}`}>{completenessText(r.completeness)}</td><td className="text-right">{r.findings_count}</td></tr>))}</tbody></table>
          ) : <Empty message="No runs yet." />}
        </Card>
      )}
      <Card title="Endpoints and their schedules" action={<span className="text-xs text-slate-500">{cover.data ? `${cover.data.covered} of ${cover.data.total} covered` : ''}</span>}>
        {cover.isLoading ? <Loading /> : (cover.data?.items ?? []).length ? (
          <table className="data">
            <thead><tr><th>Endpoint</th><th>Scan target</th><th>Schedules</th><th>Last scanned</th></tr></thead>
            <tbody>{cover.data.items.slice(0, 200).map((e: any) => (
              <tr key={e.device_id}>
                <td><Link className="text-sky-700 hover:underline" href={deviceVulnHref(e.device_id)}>{e.hostname ?? e.device_id}</Link></td>
                <td className="text-xs">
                  <div className="flex gap-1">
                    <input className="px-2 py-1 text-xs border border-slate-300 rounded mono w-40" defaultValue={e.scan_target ?? ''} placeholder={e.address ?? 'address or name'}
                      onChange={(ev) => setTarget({ ...target, [e.device_id]: ev.target.value })} />
                    <button className={btn} onClick={() => act.mutate({ path: `/api/v1/endpoint-management/endpoints/${encodeURIComponent(e.device_id)}/scan-target`, method: 'PATCH',
                      body: { scan_target: (target[e.device_id] ?? e.scan_target ?? '') || null }, done: 'Scan target saved.' })}>Set</button>
                  </div>
                  <div className="text-slate-400">{e.target ? `${e.target} (${e.target_source})` : e.note}</div>
                </td>
                <td className="text-xs">{e.schedules.length ? e.schedules.map((s: any) => `${s.name} (${s.status})`).join(', ') : <span className="text-amber-700">none</span>}</td>
                <td className="text-xs">{when(e.last_scanned_at)}</td>
              </tr>))}</tbody>
          </table>
        ) : <Empty message="No endpoints." />}
      </Card>
    </div>
  );
}

function Containers({ setMessage }: { setMessage: (m: Msg) => void }) {
  const scans = useQuery({ queryKey: ['vo-containers'], queryFn: () => api(`${V}/container-images/scans`), retry: false, refetchInterval: 10000 });
  const act = useAct(setMessage, ['vo-containers']);
  const [device, setDevice] = useState('');
  const [open, setOpen] = useState<string | null>(null);
  const detail = useQuery({ queryKey: ['vo-container', open], enabled: !!open, queryFn: () => api(`${V}/container-images/scans/${open}`), retry: false });
  const items: any[] = scans.data?.items ?? [];
  return (
    <div className="space-y-4">
      <Card title="Scan a host's container images" action={<span className="text-xs text-slate-500">Linux hosts with the SecurityIQ agent · read-only</span>}>
        <div className="flex gap-2 items-end">
          <div className="flex-1"><label className={label}>Device id</label><input className={input} value={device} placeholder="DEV-…" onChange={(e) => setDevice(e.target.value)} /></div>
          <button className={btnPrimary} disabled={act.isPending || !device}
            onClick={() => act.mutate({ path: `${V}/container-images/scans`, body: { device_id: device.trim() }, done: 'Container scan sent to the agent.' })}>Scan images</button>
        </div>
        <p className="text-xs text-slate-500 mt-2">
          The agent reads the image stores on disk (no daemon is called, nothing runs), finds each image&apos;s dpkg or apk package database and reports it.
          Images with an rpm database are listed as not available; images that only exist in containerd are not inventoried.
        </p>
      </Card>
      <Card title="Container scans">
        {scans.isLoading ? <Loading /> : items.length ? (
          <table className="data">
            <thead><tr><th>Scan</th><th>Host</th><th>Status</th><th className="text-right">Images</th><th className="text-right">Findings</th><th /></tr></thead>
            <tbody>{items.map((s) => (
              <tr key={s.request_key}>
                <td><button className="mono text-sky-700 hover:underline" onClick={() => setOpen(s.request_key)}>{s.request_key}</button><div className="text-xs text-slate-500">{when(s.created_at)} · {s.requested_by}</div></td>
                <td><Link className="text-sky-700 hover:underline text-sm" href={deviceVulnHref(s.device_id)}>{s.hostname ?? s.device_id}</Link></td>
                <td><Pill status={s.status} />{s.detail && <div className="text-xs text-slate-500 mt-1 max-w-xs">{s.detail}</div>}</td>
                <td className="text-right">{s.images_scanned}/{s.images_found}</td>
                <td className="text-right">{s.findings}</td>
                <td className="text-right">{['queued', 'collecting'].includes(s.status) && (
                  <button className={btn} onClick={() => act.mutate({ path: `${V}/container-images/scans/${s.request_key}/cancel`, body: { reason: 'cancelled in the console' }, done: 'Cancelled.' })}>Cancel</button>)}</td>
              </tr>))}</tbody>
          </table>
        ) : <Empty message="No container scans yet." />}
      </Card>
      {open && (
        <Card title={`Images in ${open}`} action={<button className={btn} onClick={() => setOpen(null)}>Close</button>}>
          {detail.isLoading ? <Loading /> : (
            <>
              <table className="data">
                <thead><tr><th>Image</th><th>OS</th><th>Packages</th><th className="text-right">Open findings</th></tr></thead>
                <tbody>{(detail.data?.images ?? []).map((i: any) => (
                  <tr key={i.image_id}>
                    <td>{(i.repo_tags ?? []).join(', ') || '(untagged)'}<div className="mono text-slate-400">{i.image_id.slice(0, 12)} · {i.store}</div></td>
                    <td className="text-xs">{i.os?.pretty_name ?? i.os?.id ?? '—'}</td>
                    <td className="text-xs">{i.packages_available ? `${i.package_count} (${i.package_db})` : <span className="text-amber-700">{i.unavailable_reason ?? 'not available'}</span>}</td>
                    <td className="text-right">{i.open_findings}</td>
                  </tr>))}</tbody>
              </table>
              {(detail.data?.findings ?? []).length > 0 && (
                <table className="data mt-4"><thead><tr><th>Finding</th><th>Severity</th><th>Status</th><th>Fix</th></tr></thead>
                  <tbody>{detail.data.findings.map((f: any) => (
                    <tr key={f.finding_key}><td><Link className="text-sky-700 hover:underline" href={findingHref(f.finding_key)}>{f.name}</Link></td>
                      <td className="text-xs">{f.severity}</td><td className="text-xs">{f.status}</td><td className="text-xs text-slate-600">{f.solution}</td></tr>))}</tbody></table>
              )}
            </>
          )}
        </Card>
      )}
    </div>
  );
}

function ScanRuns() {
  const [kind, setKind] = useState('');
  const runs = useQuery({ queryKey: ['vo-runs', kind], queryFn: () => api(`/api/v1/findings/scan-runs${kind ? `?kind=${kind}` : ''}`), retry: false });
  const items: any[] = runs.data?.items ?? [];
  return (
    <Card title="Scan runs" action={
      <select className="px-2 py-1 text-sm border border-slate-300 rounded" value={kind} onChange={(e) => setKind(e.target.value)}>
        <option value="">All kinds</option><option value="network">Network</option><option value="web">Web</option>
        <option value="container">Container</option><option value="agent_inventory">Agent inventory</option>
      </select>}>
      {runs.isLoading ? <Loading /> : items.length ? (
        <table className="data">
          <thead><tr><th>Run</th><th>Kind</th><th>Status</th><th>Completeness</th><th>Finished</th></tr></thead>
          <tbody>{items.map((r) => (
            <tr key={r.id}>
              <td className="mono text-xs">{r.id}{r.hostname ? <div className="text-slate-500">{r.hostname}</div> : null}</td>
              <td className="text-xs">{r.kind}</td>
              <td className="text-xs">{r.status}</td>
              <td className={`text-xs max-w-md ${COMPLETENESS_STYLE[r.completeness?.state] ?? ''}`}>{completenessText(r.completeness)}</td>
              <td className="text-xs">{when(r.finished_at)}</td>
            </tr>))}</tbody>
        </table>
      ) : <Empty message="No scan runs yet." />}
    </Card>
  );
}

function Feeds({ setMessage }: { setMessage: (m: Msg) => void }) {
  const feeds = useQuery({ queryKey: ['vo-feeds'], queryFn: () => api(`${V}/software-cve`), retry: false, refetchInterval: 15000 });
  const act = useAct(setMessage, ['vo-feeds']);
  const [bundle, setBundle] = useState('');
  const d = feeds.data;
  return (
    <Card title="Software CVE feeds" action={<span className="text-xs text-slate-500">{d?.schedule}</span>}>
      {feeds.isLoading ? <Loading /> : d ? (
        <>
          <div className="grid grid-cols-4 gap-4 mb-4">
            <Stat label="Devices with inventory" value={d.coverage?.devices_with_inventory ?? 0} sub={`of ${d.coverage?.devices_enrolled ?? 0} enrolled`} />
            <Stat label="Matched against current feeds" value={d.coverage?.devices_matched ?? 0} />
            <Stat label="Open findings" value={d.findings?.open?.total ?? 0} />
            <Stat label="Feeds fresh" value={d.all_fresh ? 'yes' : 'no'} tone={d.all_fresh ? 'good' : 'warn'} />
          </div>
          <table className="data">
            <thead><tr><th>Feed</th><th>State</th><th className="text-right">Rows</th><th>Last success</th><th>Last attempt</th></tr></thead>
            <tbody>{d.feeds.map((f: any) => (
              <tr key={f.feed}><td className="mono">{f.feed}</td><td className="text-xs">{f.state}</td><td className="text-right">{f.rows}</td>
                <td className="text-xs">{f.last_success ? `${when(f.last_success.finished_at)} (${f.last_success.mode})` : '—'}</td>
                <td className="text-xs">{f.last_attempt ? `${f.last_attempt.status}${f.last_attempt.error ? `: ${f.last_attempt.error.slice(0, 120)}` : ''}` : '—'}</td></tr>))}</tbody>
          </table>
          <div className="mt-3 flex gap-2 items-end">
            <button className={btnPrimary} disabled={act.isPending || !d.online_enabled}
              onClick={() => act.mutate({ path: `${V}/software-cve/sync`, body: {}, done: 'Online import started.' })}>Sync online</button>
            <select className="px-2 py-1.5 text-sm border border-slate-300 rounded" value={bundle} onChange={(e) => setBundle(e.target.value)}>
              <option value="">Offline bundle…</option>{(d.bundles ?? []).map((b: any) => <option key={b.name} value={b.name}>{b.name}</option>)}
            </select>
            <button className={btn} disabled={act.isPending || !bundle} onClick={() => act.mutate({ path: `${V}/software-cve/sync`, body: { bundle }, done: `Importing ${bundle}.` })}>Import bundle</button>
          </div>
        </>
      ) : <Empty message="Feed status unavailable." />}
    </Card>
  );
}

function Sla({ setMessage }: { setMessage: (m: Msg) => void }) {
  const sla = useQuery({ queryKey: ['vo-sla'], queryFn: () => api(`${V}/validation-sla`), retry: false });
  const act = useAct(setMessage, ['vo-sla']);
  const [form, setForm] = useState<Record<string, number> | null>(null);
  const d = sla.data;
  const f = form ?? (d ? { critical_hours: d.sla_hours.critical, high_hours: d.sla_hours.high, medium_hours: d.sla_hours.medium, low_hours: d.sla_hours.low } : null);
  return (
    <div className="space-y-4">
      <Card title="Remediation-validation SLA" action={<span className="text-xs text-slate-500">{d?.configured ? 'configured' : 'defaults'} · config:write to change</span>}>
        {sla.isLoading || !f ? <Loading /> : (
          <>
            <p className="text-sm text-slate-600 mb-3">{d.meaning}</p>
            <div className="grid grid-cols-5 gap-3 items-end">
              {(['critical', 'high', 'medium', 'low'] as const).map((s) => (
                <div key={s}><label className={label}>{s} (hours)</label>
                  <input className={input} type="number" min={1} max={8760} value={f[`${s}_hours`]} onChange={(e) => setForm({ ...f, [`${s}_hours`]: Number(e.target.value) })} /></div>
              ))}
              <button className={btnPrimary} disabled={act.isPending} onClick={() => act.mutate({ path: `${V}/validation-sla`, method: 'PUT', body: f, done: 'SLA saved.' })}>Save</button>
            </div>
            <div className="grid grid-cols-5 gap-4 mt-4">
              <Stat label="Claimed fixed" value={d.summary.claimed} />
              <Stat label="Pending" value={d.summary.pending} />
              <Stat label="Overdue" value={d.summary.overdue} tone={d.summary.overdue ? 'bad' : 'default'} />
              <Stat label="Validated" value={d.summary.validated} sub={`${d.summary.validated_late} late`} />
              <Stat label="Reopened" value={d.summary.reopened} tone={d.summary.reopened ? 'warn' : 'default'} />
            </div>
          </>
        )}
      </Card>
      {d?.items?.length > 0 && (
        <Card title="Fixed claims">
          <table className="data"><thead><tr><th>Finding</th><th>Severity</th><th>Claimed</th><th>Due</th><th>State</th></tr></thead>
            <tbody>{d.items.map((i: any) => (
              <tr key={`${i.store}-${i.finding_key}`}><td><Link className="text-sky-700 hover:underline" href={findingHref(i.finding_key)}>{i.title ?? i.finding_key}</Link></td>
                <td className="text-xs">{i.severity}</td><td className="text-xs">{when(i.claimed_at)} · {i.claimed_by}</td><td className="text-xs">{when(i.due_at)}</td>
                <td className={`text-xs ${SLA_STYLE[i.state] ?? ''}`}>{i.state.replace('_', ' ')}{i.hours_to_validate != null ? ` (${i.hours_to_validate} h)` : ''}</td></tr>))}</tbody></table>
        </Card>
      )}
    </div>
  );
}

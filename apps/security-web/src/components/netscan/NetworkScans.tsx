'use client';

import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { api } from '@/lib/api';
import { Band, Card, Empty, Loading, Stat } from '@/components/ui';
import { JOB_STATUS_STYLE, NETSCAN_PROFILES, errorText, splitTargets } from '@/lib/netscan';

const input = 'w-full mt-1 px-2.5 py-1.5 text-sm border border-slate-300 rounded';
const btn = 'px-3 py-1.5 text-sm rounded border border-slate-300 bg-white hover:bg-slate-50 disabled:opacity-50';
const btnPrimary = 'px-3 py-1.5 text-sm rounded bg-sky-700 text-white hover:bg-sky-800 disabled:opacity-50';
const label = 'text-xs text-slate-500 uppercase tracking-wide';

const when = (v?: string | null) => (v ? new Date(v).toLocaleString() : '—');

/**
 * Network scans (decision 14): the in-house network scanner on the
 * Vulnerability page. Approved ranges, scanner nodes, scan jobs and
 * schedules with their approval, and findings by host.
 *
 * "Start scan" only REQUESTS a scan (scan:execute). Someone else approves it
 * (response:approve) before the scanner receives a signed job; the API
 * refuses self-approval.
 */
export function NetworkScans() {
  const qc = useQueryClient();
  const ranges = useQuery({ queryKey: ['ns-ranges'], queryFn: () => api('/api/v1/network-scan/ranges'), retry: false });
  const scanners = useQuery({ queryKey: ['ns-scanners'], queryFn: () => api('/api/v1/network-scan/scanners'), retry: false, refetchInterval: 15000 });
  const jobs = useQuery({ queryKey: ['ns-jobs'], queryFn: () => api('/api/v1/network-scan/jobs?limit=50'), retry: false, refetchInterval: 10000 });
  const schedules = useQuery({ queryKey: ['ns-schedules'], queryFn: () => api('/api/v1/network-scan/schedules'), retry: false });
  const hosts = useQuery({ queryKey: ['ns-hosts'], queryFn: () => api('/api/v1/network-scan/hosts'), retry: false });
  const [host, setHost] = useState<string | null>(null);
  const hostFindings = useQuery({
    queryKey: ['ns-host', host], enabled: !!host,
    queryFn: () => api(`/api/v1/network-scan/hosts/${encodeURIComponent(host!)}/findings`), retry: false,
  });
  const [message, setMessage] = useState<{ tone: 'ok' | 'bad'; text: string } | null>(null);
  const refresh = () => ['ns-ranges', 'ns-scanners', 'ns-jobs', 'ns-schedules', 'ns-hosts', 'vuln-findings']
    .forEach((k) => qc.invalidateQueries({ queryKey: [k] }));
  const act = useMutation({
    mutationFn: ({ path, body }: { path: string; body?: unknown; done?: string }) =>
      api(`/api/v1/network-scan/${path}`, { method: 'POST', body: JSON.stringify(body ?? {}) }),
    onSuccess: (_d, v) => { setMessage(v.done ? { tone: 'ok', text: v.done } : null); refresh(); },
    onError: (err) => setMessage({ tone: 'bad', text: errorText(err) }),
  });

  const [rangeForm, setRangeForm] = useState({ cidr: '', label: '' });
  const [scannerName, setScannerName] = useState('');
  const [token, setToken] = useState<any>(null);
  const [scan, setScan] = useState({ scanner_id: '', targets: '', profile: 'standard', reason: '', window_minutes: 240 });
  const [sched, setSched] = useState({ name: '', scanner_id: '', targets: '', profile: 'standard', interval_hours: 168 });

  if (ranges.isError && (ranges.error as any)?.status === 403) {
    return <Card title="Network scans"><Empty message="Your role does not hold risk:read." /></Card>;
  }

  const rangeItems: any[] = ranges.data?.items ?? [];
  const scannerItems: any[] = scanners.data?.items ?? [];
  const jobItems: any[] = jobs.data?.items ?? [];
  const scheduleItems: any[] = schedules.data?.items ?? [];
  const hostItems: any[] = hosts.data?.items ?? [];
  const active = scannerItems.filter((s) => s.status === 'active');

  return (
    <div className="space-y-6" id="network-scans">
      <div>
        <h2 className="text-lg font-semibold text-slate-900">Network scans</h2>
        <p className="text-sm text-slate-500">
          SecurityIQ scanner nodes probe approved internal ranges only, with signed jobs that someone approved: host discovery,
          open TCP ports, service versions, TLS, HTTP and weak configurations. Nothing is run on the targets.
        </p>
      </div>

      {message && (
        <div className={`card px-5 py-3 text-sm ${message.tone === 'ok' ? 'border-emerald-300 bg-emerald-50 text-emerald-900' : 'border-red-300 bg-red-50 text-red-900'}`}>
          {message.text}
        </div>
      )}

      <div className="grid grid-cols-4 gap-4">
        <Stat label="Approved ranges" value={rangeItems.filter((r) => r.status === 'active').length} />
        <Stat label="Scanners online" value={`${active.filter((s) => s.online).length} / ${active.length}`}
          tone={active.length && !active.some((s) => s.online) ? 'warn' : 'default'} />
        <Stat label="Awaiting approval" value={jobItems.filter((j) => j.status === 'pending_approval').length + scheduleItems.filter((s) => s.status === 'pending_approval').length}
          sub="jobs and schedules" />
        <Stat label="Hosts with critical/high" value={hostItems.filter((h) => h.high_findings > 0).length}
          tone={hostItems.some((h) => h.high_findings > 0) ? 'bad' : 'default'} sub={`${hostItems.length} host(s) seen`} />
      </div>

      <Card title="Start scan" action={<span className="text-xs text-slate-500">needs approval by another person</span>}>
        <div className="grid grid-cols-4 gap-3">
          <div>
            <label className={label}>Scanner</label>
            <select className={input} value={scan.scanner_id} onChange={(e) => setScan({ ...scan, scanner_id: e.target.value })}>
              <option value="">Choose…</option>
              {active.map((s) => <option key={s.device_id} value={s.device_id}>{s.name} ({s.device_id})</option>)}
            </select>
          </div>
          <div>
            <label className={label}>Profile</label>
            <select className={input} value={scan.profile} onChange={(e) => setScan({ ...scan, profile: e.target.value })}>
              {NETSCAN_PROFILES.map((p) => <option key={p.id} value={p.id}>{p.label}</option>)}
            </select>
          </div>
          <div className="col-span-2">
            <label className={label}>Targets (ranges, addresses or host names)</label>
            <input className={input} value={scan.targets} placeholder="10.20.0.0/24, app01.corp.example"
              onChange={(e) => setScan({ ...scan, targets: e.target.value })} />
          </div>
          <div className="col-span-3">
            <label className={label}>Reason</label>
            <input className={input} value={scan.reason} placeholder="Why this scan, outside the schedules?"
              onChange={(e) => setScan({ ...scan, reason: e.target.value })} />
          </div>
          <div>
            <label className={label}>Window (minutes)</label>
            <input className={input} type="number" min={15} max={1440} value={scan.window_minutes}
              onChange={(e) => setScan({ ...scan, window_minutes: Number(e.target.value) })} />
          </div>
        </div>
        <div className="mt-3 flex items-center gap-3">
          <button className={btnPrimary} disabled={act.isPending || !scan.scanner_id || !scan.targets || !scan.reason}
            onClick={() => act.mutate({ path: 'jobs', body: { ...scan, targets: splitTargets(scan.targets) },
              done: 'Scan requested. It runs once someone else approves it.' })}>
            Start scan
          </button>
          <span className="text-xs text-slate-500">{NETSCAN_PROFILES.find((p) => p.id === scan.profile)?.detail}</span>
        </div>
      </Card>

      <Card title="Scan jobs" action={<span className="text-xs text-slate-500">newest first</span>}>
        {jobs.isLoading ? <Loading /> : jobItems.length ? (
          <table className="data">
            <thead><tr><th>Job</th><th>Status</th><th>Targets</th><th>Requested / approved</th><th className="text-right">Hosts</th><th className="text-right">Findings</th><th /></tr></thead>
            <tbody>
              {jobItems.map((j) => (
                <tr key={j.id}>
                  <td>
                    <div className="mono">{j.id}</div>
                    <div className="text-xs text-slate-500">{j.profile}{j.schedule_name ? ` · schedule ${j.schedule_name}` : ''} · {when(j.created_at)}</div>
                  </td>
                  <td>
                    <span className={`pill ${JOB_STATUS_STYLE[j.status] ?? 'bg-slate-100 text-slate-600'}`}>{j.status.replace('_', ' ')}</span>
                    {j.refusal_reason && <div className="text-xs text-red-700 mt-1 max-w-xs">{j.refusal_reason}</div>}
                  </td>
                  <td className="mono text-xs max-w-xs">{j.targets.join(', ')}</td>
                  <td className="text-xs text-slate-600">{j.requested_by}<div className="text-slate-400">{j.approved_by ?? (j.status === 'pending_approval' ? 'waiting' : '—')}</div></td>
                  <td className="text-right">{j.hosts_up}</td>
                  <td className="text-right">{j.findings_count}</td>
                  <td className="text-right whitespace-nowrap space-x-2">
                    {j.status === 'pending_approval' && (
                      <>
                        <button className={btn} disabled={act.isPending} onClick={() => act.mutate({ path: `jobs/${j.id}/approve`, done: `Approved ${j.id}.` })}>Approve</button>
                        <button className={btn} disabled={act.isPending} onClick={() => act.mutate({ path: `jobs/${j.id}/reject`, done: `Rejected ${j.id}.` })}>Reject</button>
                      </>
                    )}
                    {['pending_approval', 'approved'].includes(j.status) && (
                      <button className={btn} disabled={act.isPending} onClick={() => act.mutate({ path: `jobs/${j.id}/cancel`, done: `Cancelled ${j.id}.` })}>Cancel</button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        ) : <Empty message="No scan jobs yet." hint="Approve a range, enrol a scanner, then start a scan or create a schedule." />}
      </Card>

      <Card title="Findings by host" action={<span className="text-xs text-slate-500">latest scan per address</span>}>
        {hosts.isLoading ? <Loading /> : hostItems.length ? (
          <div className="grid grid-cols-2 gap-6">
            <table className="data">
              <thead><tr><th>Host</th><th>Open ports</th><th className="text-right">Open findings</th></tr></thead>
              <tbody>
                {hostItems.map((h) => (
                  <tr key={h.address} className={`cursor-pointer ${host === h.address ? 'bg-sky-50' : ''}`} onClick={() => setHost(h.address)}>
                    <td><div className="mono">{h.address}</div><div className="text-xs text-slate-500">{h.device_id ?? h.name ?? 'not an enrolled endpoint'}</div></td>
                    <td className="text-xs text-slate-600">{(h.ports ?? []).map((p: any) => `${p.port}${p.service ? `/${p.service}` : ''}`).join(', ') || '—'}</td>
                    <td className={`text-right ${h.high_findings ? 'text-red-600 font-medium' : ''}`}>{h.open_findings}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            <div>
              {!host ? <Empty message="Choose a host to see its findings." /> : hostFindings.isLoading ? <Loading /> : (
                <div className="space-y-3">
                  {(hostFindings.data?.items ?? []).map((f: any) => (
                    <div key={f.finding_key} className={`border rounded p-3 ${f.status === 'resolved' ? 'opacity-60' : ''}`}>
                      <div className="flex items-center gap-2">
                        <Band value={f.severity} scale="state" />
                        <span className="text-sm font-medium">{f.name}</span>
                      </div>
                      <div className="text-xs text-slate-500 mt-1">
                        {f.finding_type} · port {f.port ?? '—'}{f.service ? ` (${f.service})` : ''} · {f.status}
                        {f.cve ? ` · ${f.cve}` : ''}
                      </div>
                      {f.description && <div className="text-xs text-slate-600 mt-1">{f.description}</div>}
                      {f.solution && <div className="text-xs text-emerald-800 mt-1">Fix: {f.solution}</div>}
                      {f.cpe && <div className="mono text-slate-400 mt-1">{f.cpe}</div>}
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        ) : <Empty message="No host has been scanned yet." />}
      </Card>

      <Card title="Schedules" action={<span className="text-xs text-slate-500">approved once; each run carries the schedule&apos;s approval</span>}>
        <div className="grid grid-cols-5 gap-3 mb-4">
          <div><label className={label}>Name</label><input className={input} value={sched.name} onChange={(e) => setSched({ ...sched, name: e.target.value })} /></div>
          <div>
            <label className={label}>Scanner</label>
            <select className={input} value={sched.scanner_id} onChange={(e) => setSched({ ...sched, scanner_id: e.target.value })}>
              <option value="">Choose…</option>
              {active.map((s) => <option key={s.device_id} value={s.device_id}>{s.name}</option>)}
            </select>
          </div>
          <div><label className={label}>Targets</label><input className={input} value={sched.targets} onChange={(e) => setSched({ ...sched, targets: e.target.value })} /></div>
          <div>
            <label className={label}>Profile</label>
            <select className={input} value={sched.profile} onChange={(e) => setSched({ ...sched, profile: e.target.value })}>
              {NETSCAN_PROFILES.map((p) => <option key={p.id} value={p.id}>{p.label}</option>)}
            </select>
          </div>
          <div><label className={label}>Every (hours)</label><input className={input} type="number" min={1} value={sched.interval_hours} onChange={(e) => setSched({ ...sched, interval_hours: Number(e.target.value) })} /></div>
        </div>
        <button className={btn} disabled={act.isPending || !sched.name || !sched.scanner_id || !sched.targets}
          onClick={() => act.mutate({ path: 'schedules', body: { ...sched, targets: splitTargets(sched.targets) }, done: 'Schedule requested. It runs once someone else approves it.' })}>
          Request schedule
        </button>
        {scheduleItems.length > 0 && (
          <table className="data mt-4">
            <thead><tr><th>Name</th><th>Status</th><th>Targets</th><th>Every</th><th>Next run</th><th /></tr></thead>
            <tbody>
              {scheduleItems.map((s) => (
                <tr key={s.id}>
                  <td>{s.name}<div className="text-xs text-slate-500">{s.profile} · by {s.created_by}</div></td>
                  <td><span className={`pill ${JOB_STATUS_STYLE[s.status] ?? 'bg-slate-100 text-slate-600'}`}>{s.status.replace('_', ' ')}</span></td>
                  <td className="mono text-xs">{s.targets.join(', ')}</td>
                  <td className="text-xs">{s.interval_hours} h</td>
                  <td className="text-xs">{when(s.next_run_at)}</td>
                  <td className="text-right whitespace-nowrap space-x-2">
                    {s.status === 'pending_approval' && (
                      <>
                        <button className={btn} onClick={() => act.mutate({ path: `schedules/${s.id}/approve`, done: 'Schedule approved.' })}>Approve</button>
                        <button className={btn} onClick={() => act.mutate({ path: `schedules/${s.id}/reject`, done: 'Schedule rejected.' })}>Reject</button>
                      </>
                    )}
                    {['pending_approval', 'active'].includes(s.status) && (
                      <button className={btn} onClick={() => act.mutate({ path: `schedules/${s.id}/disable`, done: 'Schedule disabled.' })}>Disable</button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Card>

      <div className="grid grid-cols-2 gap-6">
        <Card title="Approved ranges" action={<span className="text-xs text-slate-500">config:write · audited</span>}>
          <div className="grid grid-cols-3 gap-2 mb-3">
            <input className={input} placeholder="10.20.0.0/24" value={rangeForm.cidr} onChange={(e) => setRangeForm({ ...rangeForm, cidr: e.target.value })} />
            <input className={input} placeholder="Label (site, VLAN, owner)" value={rangeForm.label} onChange={(e) => setRangeForm({ ...rangeForm, label: e.target.value })} />
            <button className={btn} disabled={act.isPending || !rangeForm.cidr || !rangeForm.label}
              onClick={() => act.mutate({ path: 'ranges', body: rangeForm, done: `Range ${rangeForm.cidr} approved.` })}>Approve range</button>
          </div>
          {rangeItems.length ? (
            <table className="data">
              <thead><tr><th>Range</th><th>Label</th><th>Status</th><th /></tr></thead>
              <tbody>
                {rangeItems.map((r) => (
                  <tr key={r.id}>
                    <td className="mono">{r.cidr}</td>
                    <td className="text-xs">{r.label}<div className="text-slate-400">by {r.created_by}</div></td>
                    <td className="text-xs">{r.status}</td>
                    <td className="text-right">{r.status === 'active' && (
                      <button className={btn} onClick={() => act.mutate({ path: `ranges/${r.id}/retire`, body: { reason: 'retired in the console' }, done: `Range ${r.cidr} retired.` })}>Retire</button>
                    )}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          ) : <Empty message="No approved range." hint="Scans are refused until a range is approved." />}
        </Card>

        <Card title="Scanners" action={<span className="text-xs text-slate-500">nodes inside the network</span>}>
          <div className="flex gap-2 mb-3">
            <input className={input} placeholder="Scanner name (e.g. pune-dc-1)" value={scannerName} onChange={(e) => setScannerName(e.target.value)} />
            <button className={btn} disabled={!scannerName}
              onClick={async () => {
                try {
                  setToken(await api('/api/v1/network-scan/scanners/tokens', { method: 'POST', body: JSON.stringify({ name: scannerName }) }));
                  setMessage(null);
                } catch (err) { setMessage({ tone: 'bad', text: errorText(err) }); }
              }}>New scanner token</button>
          </div>
          {token && (
            <div className="card border-amber-300 bg-amber-50 p-3 mb-3 text-xs">
              <div className="font-medium">Shown once. Single use, expires {when(token.expires_at)}.</div>
              <div className="mono break-all mt-1">{token.token}</div>
              <div className="mt-1 text-slate-600">On the scanner: SECURITYIQ_ENROLMENT_SECRET=&lt;token&gt; securityiq-scanner serve --server … --ca … --state … --allow &lt;CIDRs&gt;</div>
            </div>
          )}
          {scannerItems.length ? (
            <table className="data">
              <thead><tr><th>Scanner</th><th>State</th><th>Allow list</th><th /></tr></thead>
              <tbody>
                {scannerItems.map((s) => (
                  <tr key={s.device_id}>
                    <td>{s.name}<div className="mono text-slate-400">{s.device_id}</div></td>
                    <td className="text-xs">
                      {s.status === 'revoked' ? <span className="text-red-700">revoked</span> : s.online ? <span className="text-emerald-700">online · {s.state}</span> : <span className="text-amber-700">offline</span>}
                      <div className="text-slate-400">seen {when(s.last_seen_at)}</div>
                    </td>
                    <td className="mono text-xs">{(s.allow_ranges ?? []).join(', ')}</td>
                    <td className="text-right">{s.status === 'active' && (
                      <button className={btn} onClick={() => act.mutate({ path: `scanners/${s.device_id}/revoke`, body: { reason: 'revoked in the console' }, done: `Scanner ${s.name} revoked.` })}>Revoke</button>
                    )}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          ) : <Empty message="No scanner enrolled." hint="Create a scanner token and start securityiq-scanner on a node inside the network." />}
        </Card>
      </div>
    </div>
  );
}

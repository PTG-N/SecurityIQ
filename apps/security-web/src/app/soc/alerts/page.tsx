'use client';

import Link from 'next/link';
import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Card, Empty, Stat } from '@/components/ui';
import { useCaps } from '@/components/fleet/FleetShell';
import { ErrorText, Notice, QueryState, btn, btnPrimary, input, labelCls } from '@/components/fleet/parts';
import { DataState, Sev, Sla, SocShell } from '@/components/soc/SocShell';
import { formatTime } from '@/lib/fleet-core';
import { V1, get, minutes, post, put, qs } from '@/lib/soc';

const VIEWS = ['Triage queue', 'By rule', 'By host', 'Insights', 'Generation', 'Vulnerability alerting'] as const;
type View = (typeof VIEWS)[number];

/** Alert workflow: the SLA triage queue, grouping, assignment, insights and the generation switch. */
export default function AlertsPage() {
  const { can, loading } = useCaps();
  const [view, setView] = useState<View>('Triage queue');
  if (!loading && !can('behavior:read')) {
    return <SocShell title="Alerts"><Empty message="Alerts need behavior:read." hint="This is a permission boundary." /></SocShell>;
  }
  return (
    <SocShell title="Alerts" subtitle="Every alert raised from SecurityIQ agent detections, indicator matches and agent CVE findings.">
      <div role="tablist" aria-label="Alert views" className="flex gap-1 flex-wrap">
        {VIEWS.map((v) => (
          <button key={v} role="tab" aria-selected={view === v} onClick={() => setView(v)}
            className={`px-3 py-1.5 text-sm rounded ${view === v ? 'bg-slate-900 text-white' : 'bg-white border border-slate-300 hover:bg-slate-50'}`}>{v}</button>
        ))}
      </div>
      {view === 'Triage queue' && <Triage canWrite={can('case:write')} />}
      {view === 'By rule' && <Groups canWrite={can('case:write')} />}
      {view === 'By host' && <Hosts />}
      {view === 'Insights' && <Insights />}
      {view === 'Generation' && <Generation canTune={can('detection:tune')} />}
      {view === 'Vulnerability alerting' && <VulnPolicy canTune={can('detection:tune')} />}
    </SocShell>
  );
}

function Triage({ canWrite }: { canWrite: boolean }) {
  const qc = useQueryClient();
  const [assignee, setAssignee] = useState('');
  const [filter, setFilter] = useState('');
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [title, setTitle] = useState('');
  const q = useQuery({ queryKey: ['soc', 'triage', filter], queryFn: () => get(`${V1}/alerts/triage${qs({ assignee: filter, limit: 200 })}`), refetchInterval: 30_000 });
  const people = useQuery({ queryKey: ['soc', 'assignees'], queryFn: () => get(`${V1}/alerts/assignees`) });
  const refresh = () => { qc.invalidateQueries({ queryKey: ['soc'] }); setSelected(new Set()); };
  const assign = useMutation({ mutationFn: () => post(`${V1}/alerts/assign`, { ids: Array.from(selected), assignee: assignee || null }), onSuccess: refresh });
  const reconcile = useMutation({ mutationFn: () => post(`${V1}/alerts/reconcile`, {}), onSuccess: refresh });
  const incident = useMutation({ mutationFn: () => post(`${V1}/incidents`, { title, alert_ids: Array.from(selected) }), onSuccess: (d: any) => { refresh(); setTitle(''); window.location.href = `/soc/incidents?key=${d.incident_key}`; } });
  const toggle = (id: string) => setSelected((s) => { const n = new Set(s); if (n.has(id)) n.delete(id); else n.add(id); return n; });
  const h = q.data?.health;
  return (
    <>
      {h && (
        <div className="grid grid-cols-2 md:grid-cols-5 gap-4">
          <Stat label="SLA health" value={h.status === 'healthy' ? 'Healthy' : h.status === 'at_risk' ? 'At risk' : 'Breached'} tone={h.status === 'healthy' ? 'good' : h.status === 'at_risk' ? 'warn' : 'bad'} />
          <Stat label="Unacknowledged" value={h.unacknowledged} />
          <Stat label="At risk" value={h.at_risk} tone={h.at_risk ? 'warn' : 'default'} />
          <Stat label="Breached" value={h.breached} tone={h.breached ? 'bad' : 'default'} sub={`${h.breach_rate}% of unacknowledged`} />
          <Stat label="Open" value={h.open} />
        </div>
      )}
      <Card title="Triage queue" action={
        <div className="flex gap-2 items-center">
          <select aria-label="Assignee filter" className="text-sm border border-slate-300 rounded px-2 py-1" value={filter} onChange={(e) => setFilter(e.target.value)}>
            <option value="">Everyone</option><option value="me">Mine</option><option value="unassigned">Unassigned</option>
          </select>
          {canWrite && <button className={btn} onClick={() => reconcile.mutate()} disabled={reconcile.isPending}>{reconcile.isPending ? 'Running…' : 'Run pipeline now'}</button>}
        </div>}>
        <QueryState q={q} route={`${V1}/alerts/triage`} />
        {reconcile.data && <p className="text-xs text-slate-500 mb-2">Pipeline: {reconcile.data.events} event(s), {reconcile.data.detections} detection(s), {reconcile.data.iocMatches} IOC match(es), {reconcile.data.alerts + reconcile.data.vulnAlerts + reconcile.data.engineAlerts} alert(s) raised, {reconcile.data.suppressed} suppressed.</p>}
        {q.data && (q.data.items.length === 0 ? <Empty message="No open alerts." hint="Alerts appear when the agent reports a detection or an indicator matches." /> : (
          <table className="w-full text-sm">
            <thead><tr className="text-left text-slate-500">{canWrite && <th className="w-6"></th>}<th className="py-1">Alert</th><th>Severity</th><th>SLA</th><th>Status</th><th>Device</th><th>Assignee</th><th>First seen</th></tr></thead>
            <tbody>{q.data.items.map((a: any) => (
              <tr key={a.id} className="border-t border-slate-100">
                {canWrite && <td><input type="checkbox" aria-label={`Select ${a.title}`} checked={selected.has(a.id)} onChange={() => toggle(a.id)} /></td>}
                <td className="py-1.5">{a.title}<div className="text-xs text-slate-500 mono">{a.source_rule_id}</div></td>
                <td><Sev s={a.severity} /></td>
                <td><Sla s={a.sla.state} due={a.sla.due_at} /> <span className="text-xs text-slate-500">{a.sla.used_pct}%</span></td>
                <td>{a.status}</td>
                <td className="mono text-xs">{a.device_id ?? '—'}</td>
                <td className="text-xs">{a.assigned_to ?? <span className="text-slate-400">unassigned</span>}</td>
                <td className="text-xs">{formatTime(a.first_seen_at)}</td>
              </tr>))}</tbody>
          </table>
        ))}
        {canWrite && selected.size > 0 && (
          <div className="mt-4 grid md:grid-cols-2 gap-4 border-t border-slate-200 pt-4">
            <form className="flex items-end gap-2" onSubmit={(e) => { e.preventDefault(); assign.mutate(); }}>
              <label className="flex-1"><span className={labelCls}>Assign {selected.size} alert(s) to</span>
                <select className={input} value={assignee} onChange={(e) => setAssignee(e.target.value)}>
                  <option value="">Nobody (unassign)</option>
                  {(people.data?.items ?? []).map((u: any) => <option key={u.email} value={u.email}>{u.display_name} ({u.open_alerts} open)</option>)}
                </select></label>
              <button className={btnPrimary} disabled={assign.isPending}>Assign</button>
            </form>
            <form className="flex items-end gap-2" onSubmit={(e) => { e.preventDefault(); incident.mutate(); }}>
              <label className="flex-1"><span className={labelCls}>New incident from {selected.size} alert(s)</span>
                <input className={input} value={title} onChange={(e) => setTitle(e.target.value)} placeholder="Title" minLength={3} maxLength={200} required /></label>
              <button className={btnPrimary} disabled={incident.isPending || title.trim().length < 3}>Create incident</button>
            </form>
            <ErrorText error={assign.error ?? incident.error} />
          </div>
        )}
      </Card>
    </>
  );
}

function Groups({ canWrite }: { canWrite: boolean }) {
  const qc = useQueryClient();
  const q = useQuery({ queryKey: ['soc', 'groups'], queryFn: () => get(`${V1}/alerts/groups`) });
  const ack = useMutation({ mutationFn: (rule: string) => post(`${V1}/alerts/groups/acknowledge`, { rule_id: rule }), onSuccess: () => qc.invalidateQueries({ queryKey: ['soc'] }) });
  return (
    <Card title="Open alerts by rule">
      <QueryState q={q} route={`${V1}/alerts/groups`} />
      {q.data && (q.data.items.length === 0 ? <Empty message="No open alerts." /> : (
        <table className="w-full text-sm">
          <thead><tr className="text-left text-slate-500"><th className="py-1">Rule</th><th>Worst</th><th>Alerts</th><th>New</th><th>Devices</th><th>Unassigned</th><th>Last seen</th><th></th></tr></thead>
          <tbody>{q.data.items.map((g: any) => (
            <tr key={g.rule_id} className="border-t border-slate-100">
              <td className="py-1.5"><span className="mono text-xs">{g.rule_id}</span><div className="text-xs text-slate-500">{g.title}</div></td>
              <td><Sev s={g.max_severity} /></td><td>{g.alerts}</td><td>{g.new}</td><td>{g.devices}</td><td>{g.unassigned}</td>
              <td className="text-xs">{formatTime(g.last_seen_at)}</td>
              <td>{canWrite && g.new > 0 && <button className={btn} onClick={() => ack.mutate(g.rule_id)} disabled={ack.isPending}>Acknowledge {g.new}</button>}</td>
            </tr>))}</tbody>
        </table>
      ))}
      <ErrorText error={ack.error} />
    </Card>
  );
}

function Hosts() {
  const q = useQuery({ queryKey: ['soc', 'hosts'], queryFn: () => get(`${V1}/alerts/hosts`) });
  return (
    <Card title="Open alerts by host">
      <QueryState q={q} route={`${V1}/alerts/hosts`} />
      {q.data && (q.data.items.length === 0 ? <Empty message="No open alerts on any device." /> : (
        <table className="w-full text-sm">
          <thead><tr className="text-left text-slate-500"><th className="py-1">Host</th><th>Worst</th><th>Alerts</th><th>Rules</th><th>New</th><th>Last seen</th><th></th></tr></thead>
          <tbody>{q.data.items.map((h: any) => (
            <tr key={h.device_id} className="border-t border-slate-100">
              <td className="py-1.5">{h.hostname}<div className="mono text-xs text-slate-500">{h.device_id}</div></td>
              <td><Sev s={h.max_severity} /></td><td>{h.alerts}</td><td>{h.rules}</td><td>{h.new}</td><td className="text-xs">{formatTime(h.last_seen_at)}</td>
              <td><Link className="underline text-xs" href={`/soc/attack-paths?device=${encodeURIComponent(h.device_id)}`}>blast radius</Link></td>
            </tr>))}</tbody>
        </table>
      ))}
    </Card>
  );
}

function Insights() {
  const [days, setDays] = useState(14);
  const q = useQuery({ queryKey: ['soc', 'insights', days], queryFn: () => get(`${V1}/alerts/insights?days=${days}`) });
  const max = Math.max(1, ...(q.data?.daily ?? []).map((d: any) => Math.max(d.raised, d.open_at_end)));
  return (
    <Card title="Queue trends and time to acknowledge" action={
      <select aria-label="Window" className="text-sm border border-slate-300 rounded px-2 py-1" value={days} onChange={(e) => setDays(Number(e.target.value))}>
        {[7, 14, 30, 90].map((d) => <option key={d} value={d}>{d} days</option>)}
      </select>}>
      <QueryState q={q} route={`${V1}/alerts/insights`} />
      {q.data && (
        <div className="space-y-6">
          <DataState s={q.data.data_state} />
          <table className="w-full text-sm">
            <thead><tr className="text-left text-slate-500"><th className="py-1">Day</th><th>Raised</th><th>Acknowledged</th><th>Resolved</th><th className="w-1/3">Open at end of day</th></tr></thead>
            <tbody>{q.data.daily.map((d: any) => (
              <tr key={d.day} className="border-t border-slate-100">
                <td className="py-1">{new Date(d.day).toLocaleDateString()}</td><td>{d.raised}</td><td>{d.acknowledged}</td><td>{d.resolved}</td>
                <td><div className="flex items-center gap-2"><div className="h-2 bg-sky-500 rounded" style={{ width: `${(d.open_at_end / max) * 100}%` }} /><span>{d.open_at_end}</span></div></td>
              </tr>))}</tbody>
          </table>
          <table className="w-full text-sm">
            <thead><tr className="text-left text-slate-500"><th className="py-1">Severity</th><th>Acknowledged</th><th>Median</th><th>90th percentile</th><th>SLA target</th></tr></thead>
            <tbody>{Object.entries(q.data.time_to_acknowledge_minutes.by_severity).map(([s, v]: [string, any]) => (
              <tr key={s} className="border-t border-slate-100">
                <td className="py-1"><Sev s={s} /></td><td>{v.n}</td><td>{minutes(v.median)}</td><td>{minutes(v.p90)}</td><td>{minutes(q.data.sla_ack_minutes[s])}</td>
              </tr>))}</tbody>
          </table>
        </div>
      )}
    </Card>
  );
}

function Generation({ canTune }: { canTune: boolean }) {
  const qc = useQueryClient();
  const q = useQuery({ queryKey: ['soc', 'generation'], queryFn: () => get(`${V1}/alerts/generation`) });
  const sup = useQuery({ queryKey: ['soc', 'suppressed'], queryFn: () => get(`${V1}/alerts/generation/suppressed?limit=100`) });
  const [scope, setScope] = useState<'all' | 'rule'>('rule');
  const [rule, setRule] = useState('');
  const [reason, setReason] = useState('');
  const change = useMutation({
    mutationFn: (enable: boolean) => post(`${V1}/alerts/generation/${enable ? 'enable' : 'disable'}`, { scope, rule_id: scope === 'rule' ? rule : undefined, reason }),
    onSuccess: () => { setReason(''); qc.invalidateQueries({ queryKey: ['soc'] }); },
  });
  return (
    <>
      <Card title="Alert generation">
        <QueryState q={q} route={`${V1}/alerts/generation`} />
        {q.data && (
          <div className="space-y-3 text-sm">
            {q.data.enabled ? <Notice tone="good">Alerts are being raised.</Notice>
              : <Notice tone="warn" title="Alert generation is off for the whole tenant.">{q.data.all.reason} ({q.data.all.changed_by}, {formatTime(q.data.all.changed_at)})</Notice>}
            {q.data.rules.length > 0 && (
              <table className="w-full"><thead><tr className="text-left text-slate-500"><th className="py-1">Rule</th><th>State</th><th>Reason</th><th>By</th><th>When</th></tr></thead>
                <tbody>{q.data.rules.map((r: any) => (
                  <tr key={r.rule_id} className="border-t border-slate-100"><td className="py-1 mono text-xs">{r.rule_id}</td><td>{r.enabled ? 'on' : 'off'}</td><td>{r.reason}</td><td>{r.changed_by}</td><td className="text-xs">{formatTime(r.changed_at)}</td></tr>))}
                </tbody></table>
            )}
            <p className="text-xs text-slate-500">Suppressed: {q.data.suppressed.alerts} alert(s), {q.data.suppressed.occurrences} occurrence(s); {q.data.suppressed.last_24h} in the last 24 h.
              Pipeline last ran {formatTime(q.data.pipeline.last_run_at)}.</p>
            {canTune && (
              <form className="grid md:grid-cols-4 gap-2 items-end border-t border-slate-200 pt-3" onSubmit={(e) => e.preventDefault()}>
                <label><span className={labelCls}>Scope</span>
                  <select className={input} value={scope} onChange={(e) => setScope(e.target.value as 'all' | 'rule')}><option value="rule">One rule</option><option value="all">All alerts</option></select></label>
                {scope === 'rule' && <label><span className={labelCls}>Rule id</span><input className={input} value={rule} onChange={(e) => setRule(e.target.value)} /></label>}
                <label className="md:col-span-2"><span className={labelCls}>Reason (audited, 10–500 characters)</span><input className={input} value={reason} onChange={(e) => setReason(e.target.value)} /></label>
                <div className="flex gap-2 md:col-span-4">
                  <button type="button" className={btn} disabled={change.isPending || reason.trim().length < 10 || (scope === 'rule' && !rule.trim())} onClick={() => change.mutate(false)}>Disable</button>
                  <button type="button" className={btnPrimary} disabled={change.isPending || reason.trim().length < 10 || (scope === 'rule' && !rule.trim())} onClick={() => change.mutate(true)}>Enable</button>
                </div>
                <ErrorText error={change.error} />
              </form>
            )}
          </div>
        )}
      </Card>
      <Card title="Suppressed alerts">
        <QueryState q={sup} route={`${V1}/alerts/generation/suppressed`} />
        {sup.data && (sup.data.items.length === 0 ? <Empty message="Nothing has been suppressed." /> : (
          <table className="w-full text-sm"><thead><tr className="text-left text-slate-500"><th className="py-1">Alert</th><th>Severity</th><th>Rule</th><th>Device</th><th>Suppressed by</th><th>Occurrences</th><th>Last seen</th></tr></thead>
            <tbody>{sup.data.items.map((s: any) => (
              <tr key={s.id} className="border-t border-slate-100"><td className="py-1">{s.title}</td><td><Sev s={s.severity} /></td><td className="mono text-xs">{s.rule_id}</td>
                <td className="mono text-xs">{s.device_id}</td><td>{s.suppressed_by}</td><td>{s.occurrences}</td><td className="text-xs">{formatTime(s.last_seen_at)}</td></tr>))}</tbody></table>
        ))}
      </Card>
    </>
  );
}

function VulnPolicy({ canTune }: { canTune: boolean }) {
  const qc = useQueryClient();
  const q = useQuery({ queryKey: ['soc', 'vuln-policy'], queryFn: () => get(`${V1}/alerts/vulnerability-policy`) });
  const [form, setForm] = useState<any>(null);
  const p = form ?? q.data?.policy;
  const save = useMutation({ mutationFn: () => put(`${V1}/alerts/vulnerability-policy`, {
    enabled: p.enabled, min_severity: p.min_severity, kev_always: p.kev_always, min_cvss: p.min_cvss === '' || p.min_cvss === null ? null : Number(p.min_cvss) }),
  onSuccess: () => { setForm(null); qc.invalidateQueries({ queryKey: ['soc', 'vuln-policy'] }); } });
  return (
    <Card title="Vulnerability alerting">
      <QueryState q={q} route={`${V1}/alerts/vulnerability-policy`} />
      {q.data && p && (
        <form className="space-y-3 text-sm" onSubmit={(e) => { e.preventDefault(); save.mutate(); }}>
          <p>{q.data.note} Open agent CVE findings: {q.data.findings.open}; matching this policy: {q.data.findings.matching_policy}; alerts raised so far: {q.data.alerts_raised}.</p>
          <fieldset disabled={!canTune} className="grid md:grid-cols-4 gap-3 items-end">
            <label className="flex items-center gap-2"><input type="checkbox" checked={p.enabled} onChange={(e) => setForm({ ...p, enabled: e.target.checked })} /> Raise alerts</label>
            <label><span className={labelCls}>Minimum severity</span>
              <select className={input} value={p.min_severity} onChange={(e) => setForm({ ...p, min_severity: e.target.value })}>
                {['critical', 'high', 'medium', 'low'].map((s) => <option key={s}>{s}</option>)}</select></label>
            <label><span className={labelCls}>Minimum CVSS (optional)</span>
              <input className={input} type="number" min={0} max={10} step={0.1} value={p.min_cvss ?? ''} onChange={(e) => setForm({ ...p, min_cvss: e.target.value })} /></label>
            <label className="flex items-center gap-2"><input type="checkbox" checked={p.kev_always} onChange={(e) => setForm({ ...p, kev_always: e.target.checked })} /> Always alert on known-exploited (KEV)</label>
          </fieldset>
          {canTune && <button className={btnPrimary} disabled={save.isPending || !form}>Save policy</button>}
          <p className="text-xs text-slate-500">Version {q.data.policy.version}{q.data.policy.updated_by ? `, set by ${q.data.policy.updated_by} ${formatTime(q.data.policy.updated_at)}` : ''}.</p>
          <ErrorText error={save.error} />
        </form>
      )}
    </Card>
  );
}

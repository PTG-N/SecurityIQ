'use client';

import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { PageHeader, Shell } from '@/components/Shell';
import { Card, Empty, Loading, Stat } from '@/components/ui';
import { useCaps } from '@/components/fleet/FleetShell';
import { Dialog, ErrorText, Notice, QueryState, StatusPill, btn, btnPrimary, input, labelCls } from '@/components/fleet/parts';
import { formatTime } from '@/lib/fleet-core';
import {
  DETECTION_CONTENT, EXCEPTION_FIELDS, TACTICS, type CoverageCell, type Lifecycle, type RuleItem, detectionContent as dc, pct, tacticLabel,
} from '@/lib/detection-content';

const TABS = ['Library', 'ATT&CK coverage', 'Lifecycle requests', 'Exceptions', 'False positives', 'Alerts', 'Devices', 'Simulations', 'Rule set'] as const;
type Tab = (typeof TABS)[number];

const LC_CLASS: Record<string, string> = {
  draft: 'bg-slate-100 text-slate-600', shadow: 'bg-amber-50 text-amber-800', active: 'bg-emerald-50 text-emerald-800', deprecated: 'bg-slate-200 text-slate-500',
};
const SEV_CLASS: Record<string, string> = {
  critical: 'bg-red-100 text-red-800', high: 'bg-orange-50 text-orange-800', medium: 'bg-amber-50 text-amber-800', low: 'bg-slate-100 text-slate-700',
};
const CELL_CLASS: Record<CoverageCell['state'], string> = {
  active_tested: 'bg-emerald-100 border-emerald-300 text-emerald-900', active_untested: 'bg-orange-50 border-orange-300 text-orange-900',
  shadow: 'bg-amber-50 border-amber-300 text-amber-900', draft_only: 'bg-white border-slate-200 text-slate-600',
};
const Pill = ({ cls, children }: { cls: string; children: React.ReactNode }) => <span className={`pill ${cls}`}>{children}</span>;

/**
 * Detection Rules: the Sigma-style behaviour-rule library evaluated on
 * devices and on the server (decision 17, SME EDR-02 / NFR-11;
 * docs/agent/DETECTION-CONTENT.md). Every rule maps to ATT&CK and has a test
 * case; rules go draft -> shadow -> active, and activation needs a second
 * detection engineer.
 */
export default function DetectionRulesPage() {
  const { can, loading } = useCaps();
  const [tab, setTab] = useState<Tab>('Library');
  if (loading) return <Shell><PageHeader title="Detection Rules" /><div className="p-8"><Loading /></div></Shell>;
  if (!can('behavior:read')) {
    return <Shell><PageHeader title="Detection Rules" /><div className="p-8"><Empty message="Detection Rules needs behavior:read." hint="This is a permission boundary." /></div></Shell>;
  }
  return (
    <Shell>
      <PageHeader title="Detection Rules"
        subtitle="Behaviour rules mapped to MITRE ATT&CK, each with a test case, evaluated on every laptop and on the server. Rules start in draft, run silently in shadow, and raise alerts only once a second detection engineer approves them." />
      <div role="tablist" aria-label="Detection Rules" className="px-8 bg-white border-b border-slate-200 flex gap-1 overflow-x-auto">
        {TABS.map((t) => (
          <button key={t} role="tab" aria-selected={tab === t} onClick={() => setTab(t)}
            className={`px-3 py-2.5 text-sm whitespace-nowrap border-b-2 focus:outline-none focus-visible:ring-2 focus-visible:ring-sky-500 ${
              tab === t ? 'border-sky-500 text-slate-900 font-medium' : 'border-transparent text-slate-500 hover:text-slate-900'}`}>{t}</button>
        ))}
      </div>
      <div className="p-8 space-y-6">
        {tab === 'Library' && <LibraryTab canAuthor={can('rule:author')} canTune={can('detection:tune')} />}
        {tab === 'ATT&CK coverage' && <CoverageTab />}
        {tab === 'Lifecycle requests' && <RequestsTab canApprove={can('rule:approve')} />}
        {tab === 'Exceptions' && <ExceptionsTab canTune={can('detection:tune')} />}
        {tab === 'False positives' && <FpTab />}
        {tab === 'Alerts' && <AlertsTab canDisposition={can('case:write')} />}
        {tab === 'Devices' && <DevicesTab canWrite={can('endpoint:write')} />}
        {tab === 'Simulations' && <SimulationsTab />}
        {tab === 'Rule set' && <RuleSetTab canPublish={can('rule:author')} />}
      </div>
    </Shell>
  );
}

// ── Library ───────────────────────────────────────────────────────────────

function LibraryTab({ canAuthor, canTune }: { canAuthor: boolean; canTune: boolean }) {
  const [f, setF] = useState<Record<string, string>>({});
  const [open, setOpen] = useState<string | null>(null);
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [bulkTo, setBulkTo] = useState<Lifecycle>('shadow');
  const [reason, setReason] = useState('');
  const qc = useQueryClient();
  const q = useQuery({ queryKey: ['dc', 'rules', f], queryFn: () => dc.rules(f), retry: false });
  const bulk = useMutation({
    mutationFn: () => dc.bulk(Array.from(selected), bulkTo, reason),
    onSuccess: () => { setSelected(new Set()); setReason(''); qc.invalidateQueries({ queryKey: ['dc'] }); },
  });
  const set = (k: string, v: string) => setF((x) => ({ ...x, [k]: v || undefined } as Record<string, string>));
  const items = q.data?.items ?? [];
  return (
    <>
      {q.data && (
        <div className="grid grid-cols-2 md:grid-cols-5 gap-4">
          <Stat label="Rules in library" value={q.data.total} sub={`library ${q.data.library_version}`} />
          <Stat label="Active" value={q.data.lifecycle_counts.active} tone="good" />
          <Stat label="Shadow" value={q.data.lifecycle_counts.shadow} />
          <Stat label="Draft" value={q.data.lifecycle_counts.draft} />
          <Stat label="Deprecated" value={q.data.lifecycle_counts.deprecated} />
        </div>
      )}
      <Card title="Filter">
        <div className="grid grid-cols-2 md:grid-cols-6 gap-3">
          <label className="block"><span className={labelCls}>Search</span><input className={input} value={f.q ?? ''} onChange={(e) => set('q', e.target.value)} placeholder="id, title, technique" /></label>
          <label className="block"><span className={labelCls}>Technique</span><input className={input} value={f.technique ?? ''} onChange={(e) => set('technique', e.target.value.toUpperCase())} placeholder="T1059" /></label>
          <label className="block"><span className={labelCls}>Tactic</span>
            <select className={input} value={f.tactic ?? ''} onChange={(e) => set('tactic', e.target.value)}><option value="">All</option>{TACTICS.map((t) => <option key={t} value={t}>{tacticLabel(t)}</option>)}</select></label>
          <label className="block"><span className={labelCls}>Lifecycle</span>
            <select className={input} value={f.lifecycle ?? ''} onChange={(e) => set('lifecycle', e.target.value)}><option value="">All</option>{['draft', 'shadow', 'active', 'deprecated'].map((t) => <option key={t}>{t}</option>)}</select></label>
          <label className="block"><span className={labelCls}>Platform</span>
            <select className={input} value={f.platform ?? ''} onChange={(e) => set('platform', e.target.value)}><option value="">All</option>{['windows', 'linux'].map((t) => <option key={t}>{t}</option>)}</select></label>
          <label className="block"><span className={labelCls}>Test</span>
            <select className={input} value={f.test ?? ''} onChange={(e) => set('test', e.target.value)}><option value="">All</option><option value="passed">passed</option><option value="failed">failed</option></select></label>
        </div>
      </Card>
      {canAuthor && selected.size > 0 && (
        <Card title={`Change lifecycle of ${selected.size} rule(s)`}>
          <div className="flex flex-wrap items-end gap-3">
            <label className="block"><span className={labelCls}>To</span>
              <select className={input} value={bulkTo} onChange={(e) => setBulkTo(e.target.value as Lifecycle)}>
                <option value="shadow">shadow (evaluate, no alerts)</option><option value="active">active (opens requests for a second approver)</option>
                <option value="draft">draft</option><option value="deprecated">deprecated</option></select></label>
            <label className="block flex-1 min-w-64"><span className={labelCls}>Reason (10+ characters, audited)</span><input className={input} value={reason} onChange={(e) => setReason(e.target.value)} /></label>
            <button className={btnPrimary} disabled={reason.trim().length < 10 || bulk.isPending} onClick={() => bulk.mutate()}>Apply</button>
          </div>
          {bulk.data && <p className="text-sm mt-2">{bulk.data.done} changed, {bulk.data.refused} refused.</p>}
          <ErrorText error={bulk.error} />
        </Card>
      )}
      <Card title="Library">
        <QueryState q={q} route={`${DETECTION_CONTENT}/rules`} capability="behavior:read" />
        {q.data && !items.length && <Empty message="No rule matches the filter." />}
        {items.length > 0 && (
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead><tr className="text-left text-xs text-slate-500 uppercase">
                {canAuthor && <th className="py-2 pr-2"><span className="sr-only">Select</span></th>}
                <th className="py-2 pr-3">Rule</th><th className="pr-3">ATT&CK</th><th className="pr-3">Severity</th><th className="pr-3">Confidence</th>
                <th className="pr-3">Lifecycle</th><th className="pr-3">Test</th><th className="pr-3">Hits 7 d</th><th className="pr-3">FP 28 d</th><th className="pr-3">Exceptions</th>
              </tr></thead>
              <tbody>
                {items.map((r) => (
                  <tr key={r.id} className="border-t border-slate-100 align-top">
                    {canAuthor && <td className="py-2 pr-2"><input type="checkbox" aria-label={`Select ${r.id}`} checked={selected.has(r.id)}
                      onChange={(e) => setSelected((s) => { const n = new Set(s); if (e.target.checked) n.add(r.id); else n.delete(r.id); return n; })} /></td>}
                    <td className="py-2 pr-3"><button className="text-left text-sky-700 hover:underline" onClick={() => setOpen(r.id)}>{r.title}</button>
                      <div className="text-xs text-slate-500 font-mono">{r.id} · {r.platforms.join(', ')}{r.type !== 'atomic' ? ` · ${r.type}` : ''}</div></td>
                    <td className="pr-3"><span className="font-mono">{r.technique}</span><div className="text-xs text-slate-500">{tacticLabel(r.tactic)}</div></td>
                    <td className="pr-3"><Pill cls={SEV_CLASS[r.severity]}>{r.severity}</Pill></td>
                    <td className="pr-3 tabular-nums">{r.confidence.toFixed(2)}</td>
                    <td className="pr-3"><Pill cls={LC_CLASS[r.lifecycle]}>{r.lifecycle}</Pill>{r.pending_request && <div className="text-xs text-amber-700 mt-1">activation pending</div>}</td>
                    <td className="pr-3"><Pill cls={r.test.status === 'passed' ? 'bg-emerald-50 text-emerald-700' : 'bg-red-100 text-red-800'}>{r.test.status}</Pill>
                      <div className="text-xs text-slate-500">{r.test.cases} cases</div></td>
                    <td className="pr-3 tabular-nums text-xs">{r.hits_7d.active} active · {r.hits_7d.shadow} shadow{r.hits_7d.suppressed ? ` · ${r.hits_7d.suppressed} suppressed` : ''}</td>
                    <td className="pr-3 tabular-nums"><span className={r.fp_28d.rate !== null && r.fp_28d.rate > 0.05 ? 'text-red-700 font-medium' : ''}>{pct(r.fp_28d.rate)}</span>
                      <div className="text-xs text-slate-500">{r.fp_28d.dispositioned} reviewed</div></td>
                    <td className="pr-3 tabular-nums">{r.exceptions}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
      {open && <RuleDialog id={open} onClose={() => setOpen(null)} canAuthor={canAuthor} canTune={canTune} />}
    </>
  );
}

function RuleDialog({ id, onClose, canAuthor, canTune }: { id: string; onClose: () => void; canAuthor: boolean; canTune: boolean }) {
  const qc = useQueryClient();
  const q = useQuery({ queryKey: ['dc', 'rule', id], queryFn: () => dc.rule(id), retry: false });
  const [reason, setReason] = useState('');
  const [exc, setExc] = useState({ field: 'process.parent_path', op: 'equals', value: '', reason: '', expires_in_days: 30 });
  const move = useMutation({ mutationFn: (to: string) => dc.transition(id, to, reason), onSuccess: () => { setReason(''); qc.invalidateQueries({ queryKey: ['dc'] }); } });
  const addExc = useMutation({ mutationFn: () => dc.addException({ rule_id: id, ...exc }), onSuccess: () => qc.invalidateQueries({ queryKey: ['dc'] }) });
  const r = q.data;
  const actions: Array<[string, string]> = !r ? [] : r.lifecycle === 'draft' ? [['shadow', 'Move to shadow']]
    : r.lifecycle === 'shadow' ? [['active', 'Request activation'], ['draft', 'Back to draft']]
    : r.lifecycle === 'active' ? [['shadow', 'Back to shadow']] : [['draft', 'Restore to draft']];
  return (
    <Dialog open title={r ? `${r.id} · ${r.title}` : id} onClose={onClose}>
      {q.isLoading && <Loading />}
      <QueryState q={q} route={`${DETECTION_CONTENT}/rules/:id`} />
      {r && (
        <div className="space-y-4 text-sm max-h-[70vh] overflow-y-auto">
          <p>{r.description}</p>
          <dl className="grid grid-cols-2 gap-2">
            <div><dt className={labelCls}>ATT&CK</dt><dd className="font-mono">{r.technique} {r.technique_name} · {tacticLabel(r.tactic)}</dd></div>
            <div><dt className={labelCls}>Severity / confidence</dt><dd>{r.severity} / {r.confidence.toFixed(2)}</dd></div>
            <div><dt className={labelCls}>Lifecycle</dt><dd><Pill cls={LC_CLASS[r.lifecycle]}>{r.lifecycle}</Pill>{r.approved_by ? ` approved by ${r.approved_by}` : ''}</dd></div>
            <div><dt className={labelCls}>Events</dt><dd>{r.event_types.join(', ')}</dd></div>
            <div><dt className={labelCls}>Shadow metrics (30 d)</dt><dd>{r.shadow_metrics.hits} hits on {r.shadow_metrics.devices} devices; FP {pct(r.shadow_metrics.fp_rate)} of {r.shadow_metrics.dispositioned} reviewed
              {!r.shadow_metrics.sample_sufficient && <span className="text-amber-700"> (small sample: {r.shadow_metrics.min_sample} wanted)</span>}</dd></div>
            <div><dt className={labelCls}>Test case</dt><dd>{r.test.status}: {r.test_cases.fire.length} firing, {r.test_cases.benign.length} benign sequences</dd></div>
          </dl>
          <div><h3 className={labelCls}>False positives</h3><ul className="list-disc ml-5">{r.falsepositives.map((x) => <li key={x}>{x}</li>)}</ul></div>
          <details><summary className="cursor-pointer text-sky-700">Rule definition (data, evaluated by SecurityIQ)</summary>
            <pre className="text-xs bg-slate-50 p-3 rounded overflow-x-auto">{JSON.stringify(r.definition, null, 2)}</pre></details>
          {canAuthor && (
            <div className="border-t border-slate-100 pt-3">
              <label className="block"><span className={labelCls}>Reason for the change (audited)</span><input className={input} value={reason} onChange={(e) => setReason(e.target.value)} /></label>
              <div className="flex gap-2 mt-2">{actions.map(([to, label]) => (
                <button key={to} className={to === 'active' || to === 'shadow' ? btnPrimary : btn} disabled={reason.trim().length < 10 || move.isPending} onClick={() => move.mutate(to)}>{label}</button>))}
                <button className={btn} disabled={reason.trim().length < 10 || move.isPending || r.lifecycle === 'deprecated'} onClick={() => move.mutate('deprecated')}>Deprecate</button>
              </div>
              {r.lifecycle === 'shadow' && <p className="text-xs text-slate-500 mt-1">Activation needs a different detection engineer to approve it under Lifecycle requests.</p>}
              <ErrorText error={move.error} />
            </div>
          )}
          {canTune && (
            <div className="border-t border-slate-100 pt-3">
              <h3 className={labelCls}>Add an exception</h3>
              <div className="grid grid-cols-2 gap-2 mt-1">
                <select aria-label="Field" className={input} value={exc.field} onChange={(e) => setExc({ ...exc, field: e.target.value })}>{EXCEPTION_FIELDS.map((x) => <option key={x}>{x}</option>)}</select>
                <select aria-label="Match" className={input} value={exc.op} onChange={(e) => setExc({ ...exc, op: e.target.value })}>{['equals', 'contains', 'startswith', 'endswith'].map((x) => <option key={x}>{x}</option>)}</select>
                <input aria-label="Value" className={input} placeholder="value" value={exc.value} onChange={(e) => setExc({ ...exc, value: e.target.value })} />
                <input aria-label="Days until expiry" className={input} type="number" min={1} max={90} value={exc.expires_in_days} onChange={(e) => setExc({ ...exc, expires_in_days: Number(e.target.value) })} />
                <input aria-label="Reason" className={`${input} col-span-2`} placeholder="reason (10+ characters)" value={exc.reason} onChange={(e) => setExc({ ...exc, reason: e.target.value })} />
              </div>
              <button className={`${btn} mt-2`} disabled={!exc.value || exc.reason.trim().length < 10 || addExc.isPending} onClick={() => addExc.mutate()}>Add exception</button>
              {addExc.isSuccess && <p className="text-xs text-emerald-700 mt-1">Exception added; it reaches devices with the next rule set.</p>}
              <ErrorText error={addExc.error} />
            </div>
          )}
          <div className="border-t border-slate-100 pt-3"><h3 className={labelCls}>Recent hits</h3>
            {!r.recent_hits.length ? <p className="text-slate-500">No hits yet.</p> : (
              <table className="w-full text-xs mt-1"><thead><tr className="text-left text-slate-500"><th>When</th><th>Device</th><th>Source</th><th>Outcome</th><th>Risk</th></tr></thead>
                <tbody>{r.recent_hits.slice(0, 15).map((h) => <tr key={h.id} className="border-t border-slate-100"><td>{formatTime(h.occurred_at)}</td><td className="font-mono">{h.device_id}</td>
                  <td>{h.source}</td><td>{h.outcome}</td><td>{h.risk_score ?? '—'}</td></tr>)}</tbody></table>)}
          </div>
        </div>
      )}
    </Dialog>
  );
}

// ── Coverage ──────────────────────────────────────────────────────────────

function CoverageTab() {
  const q = useQuery({ queryKey: ['dc', 'coverage'], queryFn: dc.coverage, retry: false });
  const d = q.data;
  return (
    <>
      <QueryState q={q} route={`${DETECTION_CONTENT}/coverage`} />
      {d && (
        <>
          <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
            <Stat label="Techniques with rules" value={d.totals.techniques} sub={`${d.totals.rules} rules`} />
            <Stat label="Active and tested" value={d.totals.active_tested} tone="good" />
            <Stat label="Shadow only" value={d.totals.shadow} />
            <Stat label="Draft only" value={d.totals.draft_only} />
          </div>
          <div className="flex flex-wrap gap-3 text-xs" aria-label="Legend">
            {(['active_tested', 'shadow', 'active_untested', 'draft_only'] as const).map((s) => (
              <span key={s} className={`px-2 py-1 border rounded ${CELL_CLASS[s]}`}>{s.replace('_', ' ')}</span>))}
          </div>
          <div className="overflow-x-auto">
            <div className="flex gap-3 min-w-max">
              {d.tactics.filter((t) => t.techniques.length).map((t) => (
                <section key={t.tactic} className="w-48" aria-label={tacticLabel(t.tactic)}>
                  <h3 className="text-xs font-semibold uppercase text-slate-600 mb-1">{tacticLabel(t.tactic)}</h3>
                  <p className="text-xs text-slate-500 mb-2">{t.counts.active_tested}/{t.counts.techniques} active · {t.counts.rules} rules</p>
                  <ul className="space-y-1.5">
                    {t.techniques.map((c) => (
                      <li key={c.technique} className={`border rounded p-2 text-xs ${CELL_CLASS[c.state]}`}
                        title={c.rules.map((r) => `${r.id} (${r.lifecycle}${r.tested ? ', tested' : ', test failing'})`).join('\n')}>
                        <div className="font-mono font-medium">{c.technique}</div><div>{c.name}</div><div className="opacity-70">{c.rules.length} rule(s)</div>
                      </li>))}
                  </ul>
                </section>))}
            </div>
          </div>
        </>
      )}
    </>
  );
}

// ── Lifecycle requests ────────────────────────────────────────────────────

function RequestsTab({ canApprove }: { canApprove: boolean }) {
  const qc = useQueryClient();
  const [status, setStatus] = useState('pending');
  const q = useQuery({ queryKey: ['dc', 'requests', status], queryFn: () => dc.requests(status), retry: false });
  const [note, setNote] = useState('');
  const [small, setSmall] = useState(false);
  const decide = useMutation({
    mutationFn: ({ id, ok }: { id: string; ok: boolean }) => (ok ? dc.approve(id, note, small) : dc.reject(id, note)),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['dc'] }),
  });
  return (
    <Card title="Activation requests" action={<select aria-label="Status" className="text-sm border rounded px-2 py-1" value={status} onChange={(e) => setStatus(e.target.value)}>
      {['pending', 'approved', 'rejected', 'withdrawn', 'all'].map((s) => <option key={s}>{s}</option>)}</select>}>
      <QueryState q={q} route={`${DETECTION_CONTENT}/lifecycle/requests`} />
      {canApprove && status === 'pending' && (
        <div className="flex flex-wrap gap-3 items-end mb-4">
          <label className="block flex-1 min-w-64"><span className={labelCls}>Decision note</span><input className={input} value={note} onChange={(e) => setNote(e.target.value)} /></label>
          <label className="text-sm flex items-center gap-2"><input type="checkbox" checked={small} onChange={(e) => setSmall(e.target.checked)} /> Approve with fewer than 30 reviewed shadow hits</label>
        </div>
      )}
      {q.data && !q.data.items.length && <Empty message="No requests." />}
      {q.data && q.data.items.length > 0 && (
        <table className="w-full text-sm"><thead><tr className="text-left text-xs text-slate-500 uppercase"><th className="py-2">Rule</th><th>Requested</th><th>Shadow evidence</th><th>Status</th><th /></tr></thead>
          <tbody>{q.data.items.map((r) => (
            <tr key={r.id} className="border-t border-slate-100 align-top">
              <td className="py-2"><span className="font-mono">{r.rule_id}</span><div className="text-xs text-slate-500">{r.title}</div><div className="text-xs">{r.reason}</div></td>
              <td>{r.requested_by}<div className="text-xs text-slate-500">{formatTime(r.requested_at)}</div></td>
              <td className="text-xs">{r.metrics ? `${r.metrics.hits} hits, FP ${pct(r.metrics.fp_rate)} of ${r.metrics.dispositioned}` : '—'}</td>
              <td><StatusPill status={r.status} />{r.decided_by && <div className="text-xs text-slate-500">{r.decided_by}{r.small_sample ? ' (small sample)' : ''}</div>}</td>
              <td className="text-right whitespace-nowrap">{canApprove && r.status === 'pending' && (<>
                <button className={btnPrimary} disabled={decide.isPending} onClick={() => decide.mutate({ id: r.id, ok: true })}>Approve</button>{' '}
                <button className={btn} disabled={decide.isPending} onClick={() => decide.mutate({ id: r.id, ok: false })}>Reject</button></>)}</td>
            </tr>))}</tbody></table>)}
      {!canApprove && <p className="text-xs text-slate-500 mt-2">Approving needs rule:approve (detection engineering), and never your own request.</p>}
      <ErrorText error={decide.error} />
    </Card>
  );
}

// ── Exceptions ────────────────────────────────────────────────────────────

function ExceptionsTab({ canTune }: { canTune: boolean }) {
  const qc = useQueryClient();
  const [state, setState] = useState('active');
  const q = useQuery({ queryKey: ['dc', 'exceptions', state], queryFn: () => dc.exceptions(state), retry: false });
  const revoke = useMutation({ mutationFn: (id: string) => dc.revokeException(id, 'revoked from the Detection Rules page'), onSuccess: () => qc.invalidateQueries({ queryKey: ['dc'] }) });
  return (
    <Card title="Exceptions (suppressions)" action={<select aria-label="State" className="text-sm border rounded px-2 py-1" value={state} onChange={(e) => setState(e.target.value)}>
      <option value="active">active</option><option value="all">all</option></select>}>
      <p className="text-sm text-slate-600 mb-3">Each exception is one typed match for one rule, with a reason and an expiry of at most 90 days. Devices apply them too. Add one from a rule in the Library.</p>
      <QueryState q={q} route={`${DETECTION_CONTENT}/exceptions`} />
      {q.data && !q.data.items.length && <Empty message="No exceptions." />}
      {q.data && q.data.items.length > 0 && (
        <table className="w-full text-sm"><thead><tr className="text-left text-xs text-slate-500 uppercase"><th className="py-2">Rule</th><th>Match</th><th>Reason</th><th>Expires</th><th>By</th><th /></tr></thead>
          <tbody>{q.data.items.map((x) => (
            <tr key={x.id} className="border-t border-slate-100 align-top">
              <td className="py-2 font-mono">{x.rule_id}</td><td className="font-mono text-xs">{x.field} {x.op} &quot;{x.value}&quot;</td><td className="text-xs">{x.reason}</td>
              <td className="text-xs">{formatTime(x.expires_at)}{!x.active && <div className="text-slate-500">{x.revoked_at ? `revoked by ${x.revoked_by}` : 'expired'}</div>}</td>
              <td className="text-xs">{x.created_by}</td>
              <td className="text-right">{canTune && x.active && <button className={btn} disabled={revoke.isPending} onClick={() => revoke.mutate(x.id)}>Revoke</button>}</td>
            </tr>))}</tbody></table>)}
      <ErrorText error={revoke.error} />
    </Card>
  );
}

// ── False positives ───────────────────────────────────────────────────────

function FpTab() {
  const [weeks, setWeeks] = useState(4);
  const q = useQuery({ queryKey: ['dc', 'fp', weeks], queryFn: () => dc.fpReview(weeks), retry: false });
  const d = q.data;
  return (
    <>
      <Notice title="Weekly false-positive review (SME NFR-11)">Rate per rule from analysts&apos; dispositions of alerts and shadow hits. The pilot target is under 5%; rules above it are listed first.</Notice>
      <div className="flex items-center gap-2"><label htmlFor="weeks" className={labelCls}>Weeks</label>
        <select id="weeks" className="text-sm border rounded px-2 py-1" value={weeks} onChange={(e) => setWeeks(Number(e.target.value))}>{[1, 2, 4, 8, 12].map((w) => <option key={w}>{w}</option>)}</select></div>
      <QueryState q={q} route={`${DETECTION_CONTENT}/fp-review`} />
      {d && (
        <div className="grid grid-cols-2 md:grid-cols-3 gap-4">
          <Stat label="Reviewed" value={d.overall.dispositioned} />
          <Stat label="False positives" value={d.overall.false_positives} />
          <Stat label="Overall rate" value={pct(d.overall.fp_rate)} tone={d.overall.meets_target === false ? 'bad' : 'good'} sub="target < 5%" />
        </div>
      )}
      {d && !d.items.length && <Empty message="No dispositions in this period." hint="Analysts mark alerts true, benign or false positive on the Alerts tab." />}
      {d?.items.map((w) => (
        <Card key={w.week} title={`${w.week} · ${pct(w.fp_rate)} of ${w.dispositioned} reviewed`}>
          <table className="w-full text-sm"><thead><tr className="text-left text-xs text-slate-500 uppercase"><th className="py-2">Rule</th><th>Alerts</th><th>Shadow hits</th><th>Reviewed</th><th>FP</th><th>Rate</th></tr></thead>
            <tbody>{w.rules.map((r) => (
              <tr key={r.rule_id} className="border-t border-slate-100"><td className="py-2"><span className="font-mono">{r.rule_id}</span> <span className="text-xs text-slate-500">{r.title}</span></td>
                <td>{r.alerts}</td><td>{r.shadow_hits}</td><td>{r.dispositioned}</td><td>{r.false_positives}</td>
                <td className={r.over_target ? 'text-red-700 font-medium' : ''}>{pct(r.fp_rate)}{r.over_target ? ' over target' : ''}</td></tr>))}</tbody></table>
        </Card>))}
    </>
  );
}

// ── Alerts ────────────────────────────────────────────────────────────────

function AlertsTab({ canDisposition }: { canDisposition: boolean }) {
  const qc = useQueryClient();
  const q = useQuery({ queryKey: ['dc', 'alerts'], queryFn: dc.alerts, retry: false, refetchInterval: 15_000 });
  const disp = useMutation({ mutationFn: ({ id, v }: { id: string; v: string }) => dc.disposition(id, v), onSuccess: () => qc.invalidateQueries({ queryKey: ['dc'] }) });
  return (
    <Card title="Alerts from library rules">
      <QueryState q={q} route={`${DETECTION_CONTENT}/alerts`} />
      {q.data && !q.data.items.length && <Empty message="No alerts yet." hint="Only active rules raise alerts; shadow rules are measured silently." />}
      {q.data && q.data.items.length > 0 && (
        <div className="overflow-x-auto"><table className="w-full text-sm"><thead><tr className="text-left text-xs text-slate-500 uppercase">
          <th className="py-2">Alert</th><th>Device</th><th>Technique</th><th>Severity</th><th>Confidence</th><th>Criticality</th><th>Risk</th><th>Time to alert</th><th>Disposition</th></tr></thead>
          <tbody>{q.data.items.map((a) => (
            <tr key={a.id} className="border-t border-slate-100 align-top">
              <td className="py-2">{a.title}<div className="text-xs font-mono text-slate-500">{a.rule_id} · {formatTime(a.last_seen_at)}</div></td>
              <td>{a.hostname ?? a.device_id}</td><td className="font-mono">{a.mitre_technique}<div className="text-xs text-slate-500">{a.mitre_tactic ? tacticLabel(a.mitre_tactic) : ''}</div></td>
              <td><Pill cls={SEV_CLASS[a.severity] ?? ''}>{a.severity}</Pill></td><td className="tabular-nums">{a.confidence?.toFixed(2) ?? '—'}</td>
              <td>{a.detection_content?.criticality ?? '—'}</td><td className="tabular-nums font-medium">{a.detection_content?.risk_score ?? '—'}</td>
              <td className="tabular-nums text-xs">{a.detection_content ? `${Math.round(a.detection_content.first_latency_ms / 1000)} s` : '—'}</td>
              <td>{a.disposition ? <StatusPill status={a.disposition} /> : canDisposition ? (
                <select aria-label={`Disposition of ${a.title}`} className="text-xs border rounded px-1 py-0.5" defaultValue="" disabled={disp.isPending}
                  onChange={(e) => e.target.value && disp.mutate({ id: a.id, v: e.target.value })}>
                  <option value="" disabled>mark…</option><option value="true_positive">true positive</option><option value="benign_positive">benign positive</option><option value="false_positive">false positive</option>
                </select>) : '—'}</td>
            </tr>))}</tbody></table></div>)}
      <ErrorText error={disp.error} />
    </Card>
  );
}

// ── Devices (asset criticality) ───────────────────────────────────────────

function DevicesTab({ canWrite }: { canWrite: boolean }) {
  const qc = useQueryClient();
  const [text, setText] = useState('');
  const q = useQuery({ queryKey: ['dc', 'devices', text], queryFn: () => dc.devices(text || undefined), retry: false });
  const setCrit = useMutation({ mutationFn: ({ id, c }: { id: string; c: string }) => dc.setCriticality(id, c, 'set on the Detection Rules page'),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['dc', 'devices'] }) });
  return (
    <Card title="Asset criticality" action={<input aria-label="Search devices" className="text-sm border rounded px-2 py-1" placeholder="hostname" value={text} onChange={(e) => setText(e.target.value)} />}>
      <p className="text-sm text-slate-600 mb-3">Criticality is part of every alert&apos;s risk score (high ×1.25, medium ×1.0, low ×0.75). Changes are audited.</p>
      <QueryState q={q} route={`${DETECTION_CONTENT}/devices`} capability="endpoint:read" />
      {q.data && !q.data.items.length && <Empty message="No devices." />}
      {q.data && q.data.items.length > 0 && (
        <table className="w-full text-sm"><thead><tr className="text-left text-xs text-slate-500 uppercase"><th className="py-2">Device</th><th>Platform</th><th>Rule set held</th><th>detect module</th><th>Criticality</th></tr></thead>
          <tbody>{q.data.items.map((d) => (
            <tr key={d.device_id} className="border-t border-slate-100">
              <td className="py-2">{d.hostname}<div className="text-xs font-mono text-slate-500">{d.device_id}</div></td><td>{d.platform}</td>
              <td className="font-mono text-xs">{d.ruleset_version ?? '—'}</td>
              <td className="text-xs" title={d.detect_health ?? ''}>{d.detect_state ?? '—'}</td>
              <td>{canWrite ? (
                <select aria-label={`Criticality of ${d.hostname}`} className="text-sm border rounded px-1 py-0.5" value={d.criticality} disabled={setCrit.isPending}
                  onChange={(e) => setCrit.mutate({ id: d.device_id, c: e.target.value })}>{['high', 'medium', 'low'].map((c) => <option key={c}>{c}</option>)}</select>
              ) : d.criticality}{!d.criticality_set && <span className="text-xs text-slate-500"> (default)</span>}</td>
            </tr>))}</tbody></table>)}
      <ErrorText error={setCrit.error} />
    </Card>
  );
}

// ── Simulations ───────────────────────────────────────────────────────────

function SimulationsTab() {
  const q = useQuery({ queryKey: ['dc', 'simulations'], queryFn: dc.simulations, retry: false });
  return (
    <>
      <Notice title="Attack simulation">Safe, scripted ATT&CK-mapped emulations run on disposable test machines by the in-house harness (tools/attack-sim). The server decides which expected rules fired from its own records. Windows runs on the CI runner report their rate in the CI summary; runs posted here are scored by the server.</Notice>
      <QueryState q={q} route={`${DETECTION_CONTENT}/simulations`} />
      {q.data && !q.data.items.length && <Empty message="No simulation runs recorded." />}
      {q.data?.items.map((s) => (
        <Card key={s.id} title={`${s.label} · ${s.detected}/${s.total} detected (${pct(s.detection_rate)})`}>
          <p className="text-xs text-slate-500 mb-2">{s.platform} device {s.device_id} · {formatTime(s.started_at)} to {formatTime(s.finished_at)} · by {s.requested_by}</p>
          <table className="w-full text-sm"><thead><tr className="text-left text-xs text-slate-500 uppercase"><th className="py-2">Scenario</th><th>Technique</th><th>Rules</th><th>Result</th></tr></thead>
            <tbody>{s.results.map((r) => (
              <tr key={r.id} className="border-t border-slate-100 align-top"><td className="py-2">{r.name}</td><td className="font-mono">{r.technique}</td>
                <td className="text-xs">{r.rules.map((x) => <div key={x.rule_id}><span className="font-mono">{x.rule_id}</span> {x.detected ? `${x.outcome} via ${x.source}${x.alert_latency_ms !== null ? `, alert in ${Math.round(x.alert_latency_ms / 1000)} s` : ''}` : 'not seen'}</div>)}</td>
                <td><Pill cls={r.detected ? 'bg-emerald-50 text-emerald-700' : 'bg-red-100 text-red-800'}>{r.detected ? 'detected' : 'missed'}</Pill></td></tr>))}</tbody></table>
          <p className="text-xs text-slate-600 mt-2">By technique: {s.by_technique.map((t) => `${t.technique} ${t.detected}/${t.total}`).join(' · ')}</p>
        </Card>))}
    </>
  );
}

// ── Rule set ──────────────────────────────────────────────────────────────

function RuleSetTab({ canPublish }: { canPublish: boolean }) {
  const qc = useQueryClient();
  const st = useQuery({ queryKey: ['dc', 'status'], queryFn: dc.status, retry: false });
  const q = useQuery({ queryKey: ['dc', 'ruleset'], queryFn: dc.ruleset, retry: false });
  const pub = useMutation({ mutationFn: () => dc.publish('published from the Detection Rules page'), onSuccess: () => qc.invalidateQueries({ queryKey: ['dc'] }) });
  const s = st.data;
  return (
    <>
      <QueryState q={st} route={`${DETECTION_CONTENT}/status`} />
      {s && !s.library.loaded && <Notice tone="bad" title="Detection library not loaded">{s.library.error}</Notice>}
      {s && (
        <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
          <Stat label="Library" value={s.library.version ?? '—'} sub={`${s.library.windows} Windows, ${s.library.linux} Linux rules`} />
          <Stat label="Tests failing" value={s.library.tests_failing.length} tone={s.library.tests_failing.length ? 'bad' : 'good'} />
          <Stat label="Server engine" value={s.engine.backend} sub={s.engine.last_run ? `last run ${formatTime(s.engine.last_run.at)}` : 'not run yet'} />
          <Stat label="Devices on latest set" value={`${s.ruleset.devices_current}/${s.ruleset.devices}`} />
        </div>
      )}
      <Card title="Published rule sets" action={canPublish ? <button className={btnPrimary} disabled={pub.isPending} onClick={() => pub.mutate()}>Publish now</button> : undefined}>
        <p className="text-sm text-slate-600 mb-3">Shadow and active rules with live exceptions, signed with the command key and pushed to devices (ARTIFACT_KIND_DETECTION_RULES). Lifecycle and exception changes publish automatically after 30 seconds.</p>
        {pub.data && <p className="text-sm mb-2">{pub.data.published ? `Published ${pub.data.version}.` : `Not published: ${pub.data.reason}.`}</p>}
        <ErrorText error={pub.error} />
        <QueryState q={q} route={`${DETECTION_CONTENT}/ruleset`} />
        {q.data?.pending_publish && <p className="text-xs text-amber-700 mb-2">Changes waiting to be published.</p>}
        {q.data && !q.data.items.length && <Empty message="No rule set published yet." hint="Move rules to shadow or active first." />}
        {q.data && q.data.items.length > 0 && (
          <table className="w-full text-sm"><thead><tr className="text-left text-xs text-slate-500 uppercase"><th className="py-2">Version</th><th>Active</th><th>Shadow</th><th>Exceptions</th><th>Size</th><th>Published</th></tr></thead>
            <tbody>{q.data.items.map((r) => (
              <tr key={r.version} className="border-t border-slate-100"><td className="py-2 font-mono">{r.version}</td><td>{r.rules_active}</td><td>{r.rules_shadow}</td><td>{r.exceptions}</td>
                <td>{(r.size / 1024).toFixed(0)} KB</td><td className="text-xs">{formatTime(r.published_at)} · {r.trigger} · {r.published_by}</td></tr>))}</tbody></table>)}
      </Card>
    </>
  );
}

export type { RuleItem };

'use client';

import { useMemo, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Card, Empty } from '@/components/ui';
import { FleetShell, useCaps } from '@/components/fleet/FleetShell';
import { ApiPending, Dialog, ErrorText, Gate, Notice, Problems, QueryState, btn, btnPrimary, input, labelCls } from '@/components/fleet/parts';
import { fleet } from '@/lib/fleet';
import { PILOT_POLICY_TEMPLATE } from '@/lib/fleet-pilot-policy';
import {
  ADMIN, CAP, POLICY_SECTIONS, type PolicyPublished, type PolicySummary, formatTime, isRouteMissing, validatePolicyJson,
} from '@/lib/fleet-core';

/** Newest policy per target (tenant default and each group). */
function currentByTarget(items: PolicySummary[]): PolicySummary[] {
  const seen = new Map<string, PolicySummary>();
  for (const p of items) {
    const k = p.device_group ?? '';
    const cur = seen.get(k);
    if (!cur || BigInt(p.version) > BigInt(cur.version)) seen.set(k, p);
  }
  return Array.from(seen.values()).sort((a, b) => (a.device_group ?? '').localeCompare(b.device_group ?? ''));
}

export default function AgentFleetPoliciesPage() {
  const { can } = useCaps();
  const qc = useQueryClient();
  const policies = useQuery({ queryKey: ['fleet', 'policies'], queryFn: () => fleet.listPolicies(200), retry: false });
  const [viewing, setViewing] = useState<PolicySummary | null>(null);
  const [text, setText] = useState('');
  const [group, setGroup] = useState('');
  const [errors, setErrors] = useState<string[]>([]);
  const [confirmOpen, setConfirmOpen] = useState(false);
  const [published, setPublished] = useState<PolicyPublished | null>(null);

  const check = useMemo(() => (text.trim() ? validatePolicyJson(text, group) : null), [text, group]);
  const publish = useMutation({
    mutationFn: (v: { sections: Record<string, unknown>; group: string | null }) => fleet.publishPolicy(v.sections, v.group),
    onSuccess: (r) => { setPublished(r); setConfirmOpen(false); qc.invalidateQueries({ queryKey: ['fleet', 'policies'] }); },
  });

  const current = policies.data ? currentByTarget(policies.data) : [];

  return (
    <FleetShell title="Agent Fleet · Policies"
      subtitle="Signed agent policy per tenant (default) and per device group. A device takes its group's newest policy, else the tenant default; agents never go down a version.">
      <Card title="In force">
        <QueryState q={policies} route={`GET ${ADMIN}/policies`} capability={CAP.read} />
        {policies.data && (!current.length ? <Empty message="No policy published yet." hint="Devices run module defaults until one is published." /> : (
          <table className="data">
            <thead><tr><th>Target</th><th>Version</th><th>Sections</th><th>Published</th><th /></tr></thead>
            <tbody>
              {current.map((p) => (
                <tr key={p.device_group ?? ''}>
                  <td>{p.device_group ? <span className="mono">{p.device_group}</span> : <strong>Tenant default</strong>}</td>
                  <td className="mono">{p.version}</td>
                  <td className="text-xs">{p.sections.join(', ')}</td>
                  <td className="text-xs text-slate-500">{formatTime(p.created_at)}<div>{p.created_by}</div></td>
                  <td className="text-right"><button className={btn} onClick={() => setViewing(p)}>View</button></td>
                </tr>
              ))}
            </tbody>
          </table>
        ))}
      </Card>

      <Card title="Publish a policy" action={
        <button className={btn} onClick={() => { setText(JSON.stringify(PILOT_POLICY_TEMPLATE, null, 2)); setPublished(null); }}>
          Load pilot template
        </button>
      }>
        {!can(CAP.publishPolicy) ? (
          <Gate allowed={false} capability={CAP.publishPolicy}>{null}</Gate>
        ) : (
          <form className="space-y-3" onSubmit={(e) => {
            e.preventDefault();
            const v = validatePolicyJson(text, group);
            if (!v.ok) { setErrors(v.errors); return; }
            setErrors([]);
            setConfirmOpen(true);
          }}>
            <div className="grid grid-cols-3 gap-3">
              <div>
                <label htmlFor="p-group" className={labelCls}>Device group</label>
                <input id="p-group" className={`${input} mono`} value={group} onChange={(e) => setGroup(e.target.value)}
                  placeholder="empty = tenant default" aria-describedby="p-group-hint" />
                <p id="p-group-hint" className="text-xs text-slate-400 mt-1">The group named on the enrolment token.</p>
              </div>
              <div className="col-span-2 text-xs text-slate-500 pt-5">
                Sections, keyed by module: <span className="mono">{POLICY_SECTIONS.join(', ')}</span>. Keys starting with
                <span className="mono"> _</span> are comments and are removed. The server also refuses unsafe paths (UNC, device and
                namespace paths) and signs exactly what it stores. Key reference: <span className="mono">docs/agent/CONTRACTS.md</span>, "Policy sections".
              </div>
            </div>
            <div>
              <label htmlFor="p-json" className={labelCls}>Policy JSON</label>
              <textarea id="p-json" className={`${input} mono h-80`} spellCheck={false} value={text}
                onChange={(e) => { setText(e.target.value); setPublished(null); }}
                placeholder='{ "posture": { "interval_minutes": 60 } }' />
            </div>
            {check && <Problems errors={errors.length ? errors : check.ok ? [] : check.errors} warnings={check.warnings} />}
            {check?.ok && (
              <p className="text-xs text-slate-500">Valid: sections {Object.keys(check.value.sections).join(', ')} ({check.value.bytes} bytes).</p>
            )}
            <button type="submit" className={btnPrimary} disabled={!check?.ok || publish.isPending}>Review and publish…</button>
            {published && (
              <Notice tone={published.devices_targeted ? 'good' : 'warn'}>
                Published version <span className="mono">{published.version}</span> for{' '}
                {published.device_group ? <span className="mono">{published.device_group}</span> : 'the tenant default'} with sections{' '}
                {published.sections.join(', ')}. {published.devices_targeted} active device(s) will receive it on their next poll.
                {!published.devices_targeted && ' 0 usually means a mistyped group.'}
              </Notice>
            )}
          </form>
        )}
      </Card>

      <Dialog open={confirmOpen} title="Publish this policy?" onClose={() => { setConfirmOpen(false); publish.reset(); }}>
        {check?.ok && (
          <div className="space-y-3 text-sm">
            <p>
              A new, higher version for {check.value.device_group ? <span className="mono">{check.value.device_group}</span> : 'the tenant default'},
              signed with the tenant's command key. Sections: {Object.keys(check.value.sections).join(', ')}. Versions are immutable;
              a correction is another publish.
            </p>
            <Problems warnings={check.warnings} />
            <ErrorText error={publish.error} />
            <div className="flex justify-end gap-2">
              <button className={btn} onClick={() => { setConfirmOpen(false); publish.reset(); }}>Cancel</button>
              <button className={btnPrimary} disabled={publish.isPending}
                onClick={() => publish.mutate({ sections: check.value.sections, group: check.value.device_group })}>
                {publish.isPending ? 'Publishing…' : 'Publish'}
              </button>
            </div>
          </div>
        )}
      </Dialog>

      <Dialog open={!!viewing} title={`Policy version ${viewing?.version ?? ''}`} onClose={() => setViewing(null)}>
        {viewing && <PolicyView summary={viewing} onClose={() => setViewing(null)} />}
      </Dialog>
    </FleetShell>
  );
}

function PolicyView({ summary, onClose }: { summary: PolicySummary; onClose: () => void }) {
  const doc = useQuery({ queryKey: ['fleet', 'policy', summary.version], queryFn: () => fleet.policy(summary.version), retry: false });
  return (
    <div className="space-y-3 text-sm">
      <p>{summary.device_group ? <>Group <span className="mono">{summary.device_group}</span></> : 'Tenant default'} · sections{' '}
        {summary.sections.join(', ')} · {formatTime(summary.created_at)} by {summary.created_by}</p>
      {doc.isError && isRouteMissing(doc.error)
        ? <ApiPending route={`GET ${ADMIN}/policies/:version`} what="The published section contents. The list API returns only section names." />
        : <QueryState q={doc} route={`GET ${ADMIN}/policies/:version`} capability={CAP.read} />}
      {doc.data && (
        <pre className="mono bg-slate-50 border border-slate-200 rounded p-3 max-h-96 overflow-auto">{JSON.stringify(doc.data.content, null, 2)}</pre>
      )}
      <div className="flex justify-end"><button className={btn} onClick={onClose}>Close</button></div>
    </div>
  );
}

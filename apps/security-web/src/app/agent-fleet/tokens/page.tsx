'use client';

import Link from 'next/link';
import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Card, Empty, Loading } from '@/components/ui';
import { FleetShell, useCaps } from '@/components/fleet/FleetShell';
import {
  Dialog, ErrorText, Notice, Problems, QueryState, SecretOnce, StatusPill, btn, btnDanger, btnPrimary, input, labelCls,
} from '@/components/fleet/parts';
import { fleet } from '@/lib/fleet';
import {
  ADMIN, CAP, type CreatedToken, type EnrolmentToken, TOKEN_DEFAULT_TTL_DAYS, TOKEN_MAX_TTL_DAYS, type TokenForm,
  formatTime, validateTokenForm,
} from '@/lib/fleet-core';

const EMPTY: TokenForm = { kind: 'reusable', label: '', device_group: '', max_devices: '10', expires_in_days: String(TOKEN_DEFAULT_TTL_DAYS) };

export default function AgentFleetTokensPage() {
  const { can, loading } = useCaps();
  const canManage = can(CAP.manage);
  const qc = useQueryClient();
  const [showInactive, setShowInactive] = useState(false);
  const [form, setForm] = useState<TokenForm>(EMPTY);
  const [formErrors, setFormErrors] = useState<string[]>([]);
  const [created, setCreated] = useState<CreatedToken | null>(null);
  const [usesOf, setUsesOf] = useState<EnrolmentToken | null>(null);
  const [revoking, setRevoking] = useState<EnrolmentToken | null>(null);

  const tokens = useQuery({
    queryKey: ['fleet', 'tokens', showInactive], queryFn: () => fleet.listTokens(showInactive), retry: false, enabled: canManage,
  });
  const create = useMutation({
    mutationFn: fleet.createToken,
    onSuccess: (t) => { setCreated(t); setForm(EMPTY); qc.invalidateQueries({ queryKey: ['fleet', 'tokens'] }); },
  });
  const revoke = useMutation({
    mutationFn: (id: string) => fleet.revokeToken(id),
    onSuccess: () => { setRevoking(null); qc.invalidateQueries({ queryKey: ['fleet', 'tokens'] }); },
  });

  const preview = validateTokenForm(form);
  const set = (k: keyof TokenForm) => (e: React.ChangeEvent<HTMLInputElement | HTMLSelectElement>) => setForm((f) => ({ ...f, [k]: e.target.value }));

  if (loading) return <FleetShell title="Agent Fleet · Enrolment tokens"><Loading /></FleetShell>;
  if (!canManage) {
    return (
      <FleetShell title="Agent Fleet · Enrolment tokens">
        <Empty message="Enrolment tokens need endpoint:agent_manage." hint="This is a permission boundary, not an empty list." />
      </FleetShell>
    );
  }

  return (
    <FleetShell title="Agent Fleet · Enrolment tokens"
      subtitle="Tokens let agents enrol. A reusable token serves one MDM rollout wave and device group (decision 9). The token itself is shown once, at creation.">
      <Card title="Create a token">
        <form className="grid grid-cols-6 gap-3 items-start" onSubmit={(e) => {
          e.preventDefault();
          const v = validateTokenForm(form);
          if (!v.ok) { setFormErrors(v.errors); return; }
          setFormErrors([]);
          setCreated(null);
          create.mutate(v.value);
        }}>
          <div>
            <label htmlFor="t-kind" className={labelCls}>Kind</label>
            <select id="t-kind" className={input} value={form.kind} onChange={set('kind')}>
              <option value="reusable">Reusable</option>
              <option value="single_use">Single use</option>
            </select>
          </div>
          <div className="col-span-2">
            <label htmlFor="t-label" className={labelCls}>Label</label>
            <input id="t-label" className={input} value={form.label} onChange={set('label')} placeholder="pilot wave 1 linux" maxLength={200} />
          </div>
          <div>
            <label htmlFor="t-group" className={labelCls}>Device group</label>
            <input id="t-group" className={`${input} mono`} value={form.device_group} onChange={set('device_group')} placeholder="pilot-linux" maxLength={64} />
          </div>
          <div>
            <label htmlFor="t-max" className={labelCls}>Max devices</label>
            <input id="t-max" className={input} type="number" min={1} value={form.kind === 'single_use' ? '1' : form.max_devices}
              onChange={set('max_devices')} disabled={form.kind === 'single_use'} aria-describedby="t-max-hint" />
            <p id="t-max-hint" className="text-xs text-slate-400 mt-1">{form.kind === 'single_use' ? 'Exactly one device.' : 'Distinct devices.'}</p>
          </div>
          <div>
            <label htmlFor="t-exp" className={labelCls}>Expires in (days)</label>
            <input id="t-exp" className={input} type="number" min={1} max={TOKEN_MAX_TTL_DAYS} value={form.expires_in_days}
              onChange={set('expires_in_days')} aria-describedby="t-exp-hint" />
            <p id="t-exp-hint" className="text-xs text-slate-400 mt-1">At most {TOKEN_MAX_TTL_DAYS}.</p>
          </div>
          <div className="col-span-6">
            <Problems errors={formErrors} warnings={preview.warnings} />
            <ErrorText error={create.error} />
            <button type="submit" className={`${btnPrimary} mt-2`} disabled={create.isPending}>
              {create.isPending ? 'Creating…' : 'Create token'}
            </button>
          </div>
        </form>
      </Card>

      {created && (
        <div className="card border-amber-300 bg-amber-50 px-5 py-4 space-y-3">
          <p className="text-sm text-amber-900" role="alert">
            <strong>Copy this token now. It will not be shown again.</strong> The server keeps only its hash. Put it in the deployment
            tool's secret store (Intune, GPO file, Jamf); never in a ticket, chat or source control.
          </p>
          <SecretOnce label={`Token for ${created.device_group ?? 'the tenant default'} (expires ${formatTime(created.expires_at)})`} value={created.token} />
          <button className={btn} onClick={() => setCreated(null)}>I have stored it: hide</button>
        </div>
      )}

      <Card title="Tokens" action={
        <label className="text-xs text-slate-600 flex items-center gap-2">
          <input type="checkbox" checked={showInactive} onChange={(e) => setShowInactive(e.target.checked)} />
          Show revoked, used and expired
        </label>
      }>
        <QueryState q={tokens} route={`GET ${ADMIN}/enrolment-tokens`} capability={CAP.manage} />
        {tokens.data && (!tokens.data.length ? (
          <Empty message={showInactive ? 'No tokens yet.' : 'No active tokens.'} hint="Create one above for the next rollout wave." />
        ) : (
          <table className="data">
            <thead><tr><th>Label</th><th>Kind</th><th>Group</th><th>Uses</th><th>Status</th><th>Expires</th><th>Created</th><th /></tr></thead>
            <tbody>
              {tokens.data.map((t) => (
                <tr key={t.id}>
                  <td>{t.label ?? <span className="text-slate-400">—</span>}<div className="mono text-slate-400">{t.id}</div></td>
                  <td className="text-xs">{t.kind === 'reusable' ? 'reusable' : 'single use'}</td>
                  <td className="mono">{t.device_group ?? <span className="text-slate-400">default</span>}</td>
                  <td>
                    <button className="text-sky-700 hover:underline text-sm" onClick={() => setUsesOf(t)} aria-label={`Devices enrolled with ${t.label ?? t.id}`}>
                      {t.use_count}{t.max_devices ? ` / ${t.max_devices}` : ''}
                    </button>
                  </td>
                  <td><StatusPill status={t.status} /></td>
                  <td className="text-xs text-slate-500">{formatTime(t.expires_at)}</td>
                  <td className="text-xs text-slate-500">{formatTime(t.created_at)}<div>{t.created_by}</div></td>
                  <td className="text-right">
                    {t.status === 'active' && <button className={btn} onClick={() => setRevoking(t)}>Revoke</button>}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        ))}
      </Card>

      <Dialog open={!!revoking} title="Revoke enrolment token" onClose={() => { setRevoking(null); revoke.reset(); }}>
        {revoking && (
          <div className="space-y-3 text-sm">
            <p>Revoke <strong>{revoking.label ?? revoking.id}</strong>? No further device can enrol with it. The {revoking.use_count} device(s)
              already enrolled stay enrolled; review them under Uses and revoke a device individually if the token leaked.</p>
            <ErrorText error={revoke.error} />
            <div className="flex justify-end gap-2">
              <button className={btn} onClick={() => { setRevoking(null); revoke.reset(); }}>Cancel</button>
              <button className={btnDanger} disabled={revoke.isPending} onClick={() => revoke.mutate(revoking.id)}>
                {revoke.isPending ? 'Revoking…' : 'Revoke token'}
              </button>
            </div>
          </div>
        )}
      </Dialog>

      <Dialog open={!!usesOf} title={`Devices enrolled with ${usesOf?.label ?? 'this token'}`} onClose={() => setUsesOf(null)}>
        {usesOf && <TokenUses id={usesOf.id} onClose={() => setUsesOf(null)} />}
      </Dialog>
    </FleetShell>
  );
}

function TokenUses({ id, onClose }: { id: string; onClose: () => void }) {
  const uses = useQuery({ queryKey: ['fleet', 'tokens', id, 'uses'], queryFn: () => fleet.tokenUses(id), retry: false });
  return (
    <div className="space-y-3">
      <QueryState q={uses} route={`GET ${ADMIN}/enrolment-tokens/:id/uses`} capability={CAP.manage} />
      {uses.data && (!uses.data.length ? <Empty message="No device has enrolled with this token." /> : (
        <table className="data">
          <thead><tr><th>Device</th><th>Group</th><th>Enrolled</th></tr></thead>
          <tbody>
            {uses.data.map((u) => (
              <tr key={`${u.device_id}-${u.used_at}`}>
                <td>
                  <Link href={`/agent-fleet/devices/${encodeURIComponent(u.device_id)}`} className="text-sky-700 hover:underline">{u.hostname}</Link>
                  <div className="mono text-slate-400">{u.platform} · {u.device_id}</div>
                </td>
                <td className="mono">{u.device_group ?? '—'}</td>
                <td className="text-xs text-slate-500">{formatTime(u.used_at)}{u.reenrolment ? <div>re-enrolment</div> : null}</td>
              </tr>
            ))}
          </tbody>
        </table>
      ))}
      {uses.data && uses.data.length > 0 && (
        <Notice tone="info">After a leak: revoke the token, then revoke any device here you do not recognise.</Notice>
      )}
      <div className="flex justify-end"><button className={btn} onClick={onClose}>Close</button></div>
    </div>
  );
}

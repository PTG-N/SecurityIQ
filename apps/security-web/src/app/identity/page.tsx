'use client';

import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { api } from '@/lib/api';
import { PageHeader, Shell } from '@/components/Shell';
import { Card, Empty, Loading } from '@/components/ui';

/**
 * Identity (lane idp, docs/agent/IDENTITY.md): sign-in configuration, the
 * SME roles and their capabilities, live sessions, API tokens, private-access
 * tickets and the sign-in entries of the audit log.
 */
const BLOCKED_SCOPE = (c: string) =>
  c.endsWith(':approve') || ['response:breakglass', 'user:write', 'role:write', 'api_token:manage', 'agent_ingest:write'].includes(c);

const fmt = (v?: string | null) => (v ? new Date(v).toLocaleString() : '—');
const post = (body?: unknown) => ({ method: 'POST', body: JSON.stringify(body ?? {}) });

export default function IdentityPage() {
  const qc = useQueryClient();
  const me = useQuery({ queryKey: ['me'], queryFn: () => api('/api/v1/auth/me') });
  const caps: string[] = me.data?.capabilities ?? [];
  const can = (c: string) => caps.includes(c) || caps.includes('*');

  const config = useQuery({ queryKey: ['idp-config'], queryFn: () => api('/api/v1/identity/config'), retry: false });
  const sessions = useQuery({ queryKey: ['idp-sessions'], queryFn: () => api('/api/v1/identity/sessions'), retry: false });
  const tokens = useQuery({ queryKey: ['idp-tokens'], queryFn: () => api('/api/v1/identity/api-tokens'), retry: false, enabled: can('api_token:manage') });
  const tickets = useQuery({ queryKey: ['idp-tickets'], queryFn: () => api('/api/v1/identity/access-tickets'), retry: false });
  const signIns = useQuery({ queryKey: ['idp-signins'], queryFn: () => api('/api/v1/identity/sign-ins?limit=50'), retry: false, enabled: can('audit:read') });

  const [name, setName] = useState('');
  const [days, setDays] = useState(30);
  const [scopes, setScopes] = useState<string[]>([]);
  const [created, setCreated] = useState<any>(null);
  const [err, setErr] = useState<string | null>(null);
  const refresh = () => ['idp-sessions', 'idp-tokens', 'idp-tickets', 'idp-signins'].forEach((k) => qc.invalidateQueries({ queryKey: [k] }));

  const create = useMutation({
    mutationFn: () => api('/api/v1/identity/api-tokens', post({ name, scopes, expires_in_days: days })),
    onSuccess: (d) => { setCreated(d); setName(''); setScopes([]); setErr(null); refresh(); },
    onError: (e: any) => setErr(e.problem?.message ?? e.message),
  });
  const act = useMutation({
    mutationFn: (path: string) => api(path, post()),
    onSuccess: refresh,
    onError: (e: any) => setErr(e.problem?.message ?? e.message),
  });

  const c = config.data;
  const scopeChoices = caps.filter((x) => x !== '*' && !BLOCKED_SCOPE(x)).sort();

  return (
    <Shell>
      <PageHeader
        title="Identity"
        subtitle="Console sign-in through the identity provider with MFA, roles, sessions, API tokens and private-access sign-ins. Every sign-in, refusal and token change is in the hash-chained audit log."
      />
      <div className="p-8 space-y-6">
        {err && <div className="card px-5 py-3 border-red-300 bg-red-50 text-sm text-red-800">{err}</div>}

        <Card title="Sign-in">
          {config.isLoading ? <Loading /> : !c ? <Empty message="Not available" hint="Needs the user:write capability." /> : (
            <div className="px-5 py-4 grid grid-cols-2 gap-x-8 gap-y-2 text-sm">
              <div className="text-slate-500">Identity provider</div>
              <div>{c.oidc.enabled ? <span className="mono">{c.oidc.issuer}</span> : <span className="text-red-700">Not configured: {c.oidc.reason}</span>}</div>
              <div className="text-slate-500">MFA evidence required</div>
              <div className="mono">{c.mfa.mode}: {c.mfa.values.join(', ')}</div>
              <div className="text-slate-500">Role claims</div>
              <div className="mono">{c.role_claims.join(', ')}</div>
              <div className="text-slate-500">Session</div>
              <div>idle {c.session.idleMinutes} min, absolute {c.session.absoluteHours} h; cookie {c.cookie.secure ? 'Secure' : 'not Secure (pilot)'}, SameSite={c.cookie.sameSite}</div>
              <div className="text-slate-500">Development sign-in</div>
              <div>{c.dev_login ? <span className="text-amber-700">On (pilot mode, AUTH_MODE=dev)</span> : 'Off'}</div>
              <div className="text-slate-500">Private-access ticket lifetime</div>
              <div>{c.access_ticket_minutes} min</div>
            </div>
          )}
        </Card>

        {c && (
          <Card title="Roles (SME design v1.3) and role mapping">
            <table className="w-full text-sm">
              <thead><tr className="text-left text-xs text-slate-500"><th className="px-5 py-2">SME role</th><th>SecurityIQ role</th><th>Capabilities</th></tr></thead>
              <tbody>
                {c.sme_roles.map((r: any) => (
                  <tr key={r.role} className="border-t border-slate-100 align-top">
                    <td className="px-5 py-2">{r.sme}</td>
                    <td className="py-2">{r.label} <span className="mono text-xs text-slate-500">{r.role}</span></td>
                    <td className="py-2 pr-5 mono text-xs text-slate-600">{r.capabilities.join(' · ')}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            <div className="px-5 py-3 border-t border-slate-100 text-xs text-slate-600">
              Claim value → role: {Object.entries(c.role_map).map(([k, v]) => <span key={k} className="mono mr-3">{k} → {String(v)}</span>)}
            </div>
          </Card>
        )}

        <Card title="Live sessions">
          {sessions.isLoading ? <Loading /> : !(sessions.data?.items ?? []).length ? <Empty message="No live identity-provider sessions" /> : (
            <table className="w-full text-sm">
              <thead><tr className="text-left text-xs text-slate-500"><th className="px-5 py-2">User</th><th>Roles</th><th>MFA</th><th>Since</th><th>Idle until</th><th /></tr></thead>
              <tbody>
                {sessions.data.items.map((s: any) => (
                  <tr key={s.id} className="border-t border-slate-100">
                    <td className="px-5 py-2">{s.email}</td><td className="mono text-xs">{s.roles.join(', ')}</td>
                    <td className="mono text-xs">{s.mfa_evidence}</td><td>{fmt(s.created_at)}</td><td>{fmt(s.idle_expires_at)}</td>
                    <td className="pr-5 text-right"><button className="text-xs text-red-700 underline" onClick={() => act.mutate(`/api/v1/identity/sessions/${s.id}/end`)}>End</button></td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </Card>

        {can('api_token:manage') && (
          <Card title="API tokens">
            <div className="px-5 py-4 border-b border-slate-100 space-y-3 text-sm">
              <div className="flex gap-3 items-end">
                <label className="flex-1">Name<input className="mt-1 w-full border rounded px-2 py-1" value={name} onChange={(e) => setName(e.target.value)} /></label>
                <label>Days<input type="number" min={1} max={c?.api_token_max_days ?? 30} className="mt-1 w-24 border rounded px-2 py-1" value={days} onChange={(e) => setDays(Number(e.target.value))} /></label>
                <button className="rounded bg-sky-600 text-white px-3 py-1.5 disabled:opacity-50" disabled={!name || !scopes.length || create.isPending} onClick={() => create.mutate()}>Create</button>
              </div>
              <div className="flex flex-wrap gap-x-4 gap-y-1 text-xs">
                {scopeChoices.map((s) => (
                  <label key={s} className="mono"><input type="checkbox" checked={scopes.includes(s)} onChange={(e) => setScopes(e.target.checked ? [...scopes, s] : scopes.filter((x) => x !== s))} /> {s}</label>
                ))}
              </div>
              <div className="text-xs text-slate-500">A token gets only the capabilities ticked here (each one you hold yourself), never approvals or administration, and expires. It is shown once.</div>
              {created && (
                <div className="rounded border border-amber-300 bg-amber-50 px-3 py-2">
                  <div className="text-xs text-amber-900">Copy it now; it is not shown again.</div>
                  <div className="mono text-xs break-all mt-1">{created.token}</div>
                </div>
              )}
            </div>
            {tokens.isLoading ? <Loading /> : !(tokens.data?.items ?? []).length ? <Empty message="No API tokens" /> : (
              <table className="w-full text-sm">
                <thead><tr className="text-left text-xs text-slate-500"><th className="px-5 py-2">Name</th><th>Prefix</th><th>Scopes</th><th>Expires</th><th>Last used</th><th /></tr></thead>
                <tbody>
                  {tokens.data.items.map((t: any) => (
                    <tr key={t.id} className="border-t border-slate-100">
                      <td className="px-5 py-2">{t.name}</td><td className="mono text-xs">{t.token_prefix}…</td>
                      <td className="mono text-xs">{t.scopes.join(', ')}</td><td>{fmt(t.expires_at)}</td><td>{fmt(t.last_used_at)}</td>
                      <td className="pr-5 text-right">{t.active
                        ? <button className="text-xs text-red-700 underline" onClick={() => act.mutate(`/api/v1/identity/api-tokens/${t.id}/revoke`)}>Revoke</button>
                        : <span className="text-xs text-slate-400">{t.revoked_at ? 'revoked' : 'expired'}</span>}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </Card>
        )}

        <Card title="Private-access sign-ins (access tickets)">
          {tickets.isLoading ? <Loading /> : !(tickets.data?.items ?? []).length ? (
            <Empty message="No private-access sign-ins" hint="A user signs in on their laptop at http://127.0.0.1:3128/signin (identity provider, MFA)." />
          ) : (
            <table className="w-full text-sm">
              <thead><tr className="text-left text-xs text-slate-500"><th className="px-5 py-2">User</th><th>Device</th><th>Ticket</th><th>Issued</th><th>Expires</th><th /></tr></thead>
              <tbody>
                {tickets.data.items.map((t: any) => (
                  <tr key={t.id} className="border-t border-slate-100">
                    <td className="px-5 py-2">{t.user_name}</td><td className="mono text-xs">{t.device_id}</td><td className="mono text-xs">{t.ticket_ref}</td>
                    <td>{fmt(t.issued_at)}</td><td>{fmt(t.expires_at)}</td>
                    <td className="pr-5 text-right">{t.live
                      ? <button className="text-xs text-red-700 underline" onClick={() => act.mutate(`/api/v1/identity/access-tickets/${t.id}/revoke`)}>Revoke</button>
                      : <span className="text-xs text-slate-400">{t.revoked_at ? `revoked (${t.revoke_reason})` : 'expired'}</span>}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </Card>

        {can('audit:read') && (
          <Card title="Sign-in audit">
            {signIns.isLoading ? <Loading /> : !(signIns.data?.items ?? []).length ? <Empty message="No sign-in entries yet" /> : (
              <table className="w-full text-sm">
                <thead><tr className="text-left text-xs text-slate-500"><th className="px-5 py-2">#</th><th>When</th><th>Action</th><th>Actor</th><th>Detail</th></tr></thead>
                <tbody>
                  {signIns.data.items.map((a: any) => (
                    <tr key={a.sequence} className="border-t border-slate-100 align-top">
                      <td className="px-5 py-2 mono text-xs">{a.sequence}</td><td>{fmt(a.occurred_at)}</td>
                      <td className="mono text-xs">{a.action}</td><td className="text-xs">{a.actor}</td>
                      <td className="mono text-xs text-slate-600 pr-5">{JSON.stringify(a.payload).slice(0, 160)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </Card>
        )}
      </div>
    </Shell>
  );
}

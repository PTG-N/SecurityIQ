'use client';

import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Card, Empty } from '@/components/ui';
import { ErrorText, Notice, QueryState, SecretOnce, StatusPill, btn, btnPrimary, input, labelCls } from '@/components/fleet/parts';
import { CAP, formatTime } from '@/lib/fleet-core';
import { ACCESS, splitList } from '@/lib/access';
import { type CreatedBroker, type CreatedConnector, type ZtaAttempt, zta, ztaStatus } from '@/lib/zta';

/**
 * Zero-trust access without VPN (decision 17 item 6, docs/agent/ZTA-BROKER.md):
 * access brokers (internet-facing), app connectors (outbound only, beside the
 * apps), which connector serves each app, and their health.
 */
export function ZeroTrustTab({ canManage, canPublish }: { canManage: boolean; canPublish: boolean }) {
  const qc = useQueryClient();
  const ov = useQuery({ queryKey: ['access', 'zta'], queryFn: zta.overview, retry: false, refetchInterval: 10_000 });
  const refresh = () => qc.invalidateQueries({ queryKey: ['access'] });
  return (
    <>
      <Notice tone="info" title="How it works">
        Laptops and app connectors both dial out to the access broker, so internal networks open no inbound ports. The broker joins a
        laptop to a connector only after the user&apos;s sign-in with MFA, the laptop&apos;s posture and the access rules all pass; anything else
        is denied and logged. Route an app through the broker on the Apps tab, map it to a connector here, then publish device routing on
        the Policy tab.
      </Notice>
      <QueryState q={ov} route={`GET ${ACCESS}/zta`} capability={CAP.read} />
      {ov.data && <>
        <Card title="Apps through the broker">
          {ov.data.apps.filter((a) => a.route === 'broker').length === 0 ? <Empty message="No app is routed through the broker yet." /> : (
            <table className="w-full text-sm"><thead><tr className="text-left text-slate-500">
              <th className="py-1">App</th><th>Hosts</th><th>Ports</th><th>Served by</th><th>Available</th></tr></thead>
            <tbody>{ov.data.apps.filter((a) => a.route === 'broker').map((a) => (
              <tr key={a.app_key} className="border-t border-slate-100">
                <td className="py-1.5 mono">{a.app_key}</td><td className="mono">{a.hosts.join(', ')}</td><td className="mono">{a.ports.join(', ')}</td>
                <td>{a.connectors.length === 0 ? <span className="text-red-700">no connector</span>
                  : a.connectors.map((c) => <span key={c.connector_key} className="mr-2"><span className="mono">{c.connector_key}</span> <StatusPill status={ztaStatus(c.state)} /></span>)}</td>
                <td><StatusPill status={a.available ? 'succeeded' : 'failed'} /> {a.available ? 'yes' : 'no'}</td>
              </tr>))}</tbody></table>
          )}
        </Card>
        <BrokersCard brokers={ov.data.brokers} canManage={canManage} canPublish={canPublish} onChange={refresh} />
        <ConnectorsCard connectors={ov.data.connectors} apps={ov.data.apps.filter((a) => a.route === 'broker').map((a) => a.app_key)}
          canManage={canManage} onChange={refresh} />
      </>}
    </>
  );
}

function BrokersCard({ brokers, canManage, canPublish, onChange }: {
  brokers: import('@/lib/zta').ZtaBroker[]; canManage: boolean; canPublish: boolean; onChange: () => void;
}) {
  const empty = { broker_key: '', name: '', address: '', connector_address: '', withdraw: '60' };
  const [f, setF] = useState(empty);
  const [created, setCreated] = useState<CreatedBroker | null>(null);
  const create = useMutation({
    mutationFn: () => zta.createBroker({ broker_key: f.broker_key, name: f.name || undefined, address: f.address,
      connector_address: f.connector_address || undefined, withdraw_within_seconds: Number(f.withdraw) }),
    onSuccess: (b) => { setCreated(b); setF(empty); onChange(); },
  });
  const toggle = useMutation({ mutationFn: ({ key, enabled }: { key: string; enabled: boolean }) => zta.setBrokerEnabled(key, enabled), onSuccess: onChange });
  const withdraw = useMutation({ mutationFn: ({ key, s }: { key: string; s: number }) => zta.setBrokerWithdraw(key, s), onSuccess: onChange });
  const set = (k: keyof typeof f) => (e: React.ChangeEvent<HTMLInputElement>) => setF((x) => ({ ...x, [k]: e.target.value }));
  return (
    <>
      {canManage && (
        <Card title="Add an access broker">
          <form className="grid grid-cols-6 gap-3" onSubmit={(e) => { e.preventDefault(); setCreated(null); create.mutate(); }}>
            <div><label htmlFor="b-key" className={labelCls}>Id</label>
              <input id="b-key" className={`${input} mono`} value={f.broker_key} onChange={set('broker_key')} placeholder="brk-in-1" required /></div>
            <div><label htmlFor="b-name" className={labelCls}>Name</label>
              <input id="b-name" className={input} value={f.name} onChange={set('name')} placeholder="Azure Central India" /></div>
            <div><label htmlFor="b-addr" className={labelCls}>Address laptops dial</label>
              <input id="b-addr" className={`${input} mono`} value={f.address} onChange={set('address')} placeholder="access.example.com:443" required /></div>
            <div><label htmlFor="b-caddr" className={labelCls}>Address connectors dial</label>
              <input id="b-caddr" className={`${input} mono`} value={f.connector_address} onChange={set('connector_address')} placeholder="connectors.example.com:8443" /></div>
            <div><label htmlFor="b-wd" className={labelCls}>Withdraw within (s)</label>
              <input id="b-wd" className={input} type="number" min={10} max={900} value={f.withdraw} onChange={set('withdraw')} /></div>
            <div className="pt-5"><button type="submit" className={btnPrimary} disabled={create.isPending}>Create broker</button></div>
            <div className="col-span-6"><ErrorText error={create.error} /></div>
          </form>
        </Card>
      )}
      {created && (
        <div className="card border-amber-300 bg-amber-50 px-5 py-4 space-y-3">
          <p className="text-sm text-amber-900" role="alert"><strong>Copy both values now; they are shown once.</strong> Run on the broker host:
            <span className="mono"> SECURITYIQ_ENROLMENT_SECRET=… SECURITYIQ_BROKER_CODE=… accessbroker serve -server … -ca … -state … -broker-id {created.broker_key} -names {created.server_name},{created.connector_server_name}</span></p>
          <SecretOnce label="Enrolment token (single use, 1 day)" value={created.enrolment_token} />
          <SecretOnce label={`Registration code (expires ${formatTime(created.registration_expires_at)})`} value={created.registration_code} />
          <button className={btn} onClick={() => setCreated(null)}>I have stored them: hide</button>
        </div>
      )}
      <Card title="Access brokers">
        {brokers.length === 0 ? <Empty message="No access brokers yet." /> : (
          <table className="w-full text-sm"><thead><tr className="text-left text-slate-500">
            <th className="py-1">Id</th><th>Laptops dial</th><th>Connectors dial</th><th>State</th><th>Last poll</th><th>Withdraw</th>
            <th>Allowed / denied / revoked</th><th>Links</th><th>Setup p50 / p95</th><th /></tr></thead>
          <tbody>{brokers.map((b) => (
            <tr key={b.broker_key} className="border-t border-slate-100">
              <td className="py-1.5 mono">{b.broker_key}</td><td className="mono">{b.address}</td><td className="mono">{b.connector_address}</td>
              <td><StatusPill status={ztaStatus(b.state)} /> {b.state}</td><td>{formatTime(b.last_seen_at)}</td>
              <td>{canPublish ? (
                <select aria-label={`Withdraw within for ${b.broker_key}`} className="text-sm border border-slate-300 rounded px-1"
                  value={b.withdraw_within_seconds} onChange={(e) => withdraw.mutate({ key: b.broker_key, s: Number(e.target.value) })}>
                  {Array.from(new Set([15, 30, 60, 120, 300, 600, b.withdraw_within_seconds])).sort((x, y) => x - y).map((s) => <option key={s} value={s}>{s} s</option>)}
                </select>) : `${b.withdraw_within_seconds} s`}</td>
              <td>{b.last_stats ? `${b.last_stats.allowed ?? 0} / ${b.last_stats.denied ?? 0} / ${b.last_stats.revoked ?? 0}` : '—'}</td>
              <td>{b.last_stats?.connector_links ?? '—'}</td>
              <td>{b.last_stats?.setup_ms_p50 !== undefined ? `${b.last_stats.setup_ms_p50} / ${b.last_stats.setup_ms_p95} ms` : '—'}</td>
              <td>{canManage && b.device_id && (
                <button className={btn} onClick={() => toggle.mutate({ key: b.broker_key, enabled: !b.enabled })}>{b.enabled ? 'Disable' : 'Enable'}</button>)}</td>
            </tr>))}</tbody></table>
        )}
        <ErrorText error={withdraw.error} />
      </Card>
    </>
  );
}

function ConnectorsCard({ connectors, apps, canManage, onChange }: {
  connectors: import('@/lib/zta').ZtaConnector[]; apps: string[]; canManage: boolean; onChange: () => void;
}) {
  const [f, setF] = useState({ connector_key: '', name: '', apps: '' });
  const [created, setCreated] = useState<CreatedConnector | null>(null);
  const [editing, setEditing] = useState<{ key: string; apps: string } | null>(null);
  const create = useMutation({
    mutationFn: () => zta.createConnector({ connector_key: f.connector_key, name: f.name || undefined, apps: splitList(f.apps) }),
    onSuccess: (c) => { setCreated(c); setF({ connector_key: '', name: '', apps: '' }); onChange(); },
  });
  const saveApps = useMutation({ mutationFn: (e: { key: string; apps: string }) => zta.setConnectorApps(e.key, splitList(e.apps)),
    onSuccess: () => { setEditing(null); onChange(); } });
  const toggle = useMutation({ mutationFn: ({ key, enabled }: { key: string; enabled: boolean }) => zta.setConnectorEnabled(key, enabled), onSuccess: onChange });
  return (
    <>
      {canManage && (
        <Card title="Add an app connector">
          <form className="grid grid-cols-5 gap-3" onSubmit={(e) => { e.preventDefault(); setCreated(null); create.mutate(); }}>
            <div><label htmlFor="c-key" className={labelCls}>Id</label>
              <input id="c-key" className={`${input} mono`} value={f.connector_key} onChange={(e) => setF({ ...f, connector_key: e.target.value })} placeholder="conn-blr-1" required /></div>
            <div><label htmlFor="c-name" className={labelCls}>Name</label>
              <input id="c-name" className={input} value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} placeholder="Bangalore DC, rack 4" /></div>
            <div className="col-span-2"><label htmlFor="c-apps" className={labelCls}>Apps it serves</label>
              <input id="c-apps" className={`${input} mono`} value={f.apps} onChange={(e) => setF({ ...f, apps: e.target.value })}
                placeholder={apps.length ? apps.join(', ') : 'route an app through the broker first'} /></div>
            <div className="pt-5"><button type="submit" className={btnPrimary} disabled={create.isPending}>Create connector</button></div>
            <div className="col-span-5"><ErrorText error={create.error} /></div>
          </form>
        </Card>
      )}
      {created && (
        <div className="card border-amber-300 bg-amber-50 px-5 py-4 space-y-3">
          <p className="text-sm text-amber-900" role="alert"><strong>Copy both values now; they are shown once.</strong> Run beside the apps (it needs
            no inbound port): <span className="mono">SECURITYIQ_ENROLMENT_SECRET=… SECURITYIQ_CONNECTOR_CODE=… accessconnector serve -server … -ca … -state … -connector-id {created.connector_key}</span></p>
          <SecretOnce label="Enrolment token (single use, 1 day)" value={created.enrolment_token} />
          <SecretOnce label={`Registration code (expires ${formatTime(created.registration_expires_at)})`} value={created.registration_code} />
          <button className={btn} onClick={() => setCreated(null)}>I have stored them: hide</button>
        </div>
      )}
      <Card title="App connectors">
        {connectors.length === 0 ? <Empty message="No app connectors yet." /> : (
          <table className="w-full text-sm"><thead><tr className="text-left text-slate-500">
            <th className="py-1">Id</th><th>State</th><th>Broker links</th><th>Apps</th><th>Last seen</th><th>Streams (allowed / refused / errors)</th><th /></tr></thead>
          <tbody>{connectors.map((c) => (
            <tr key={c.connector_key} className="border-t border-slate-100 align-top">
              <td className="py-1.5 mono">{c.connector_key}</td>
              <td><StatusPill status={ztaStatus(c.state)} /> {c.state}</td>
              <td>{(c.last_health?.brokers ?? []).length === 0 ? '—' : (c.last_health?.brokers ?? []).map((l) => (
                <div key={l.broker_id} title={l.last_error || undefined}><span className="mono">{l.broker_id}</span>: {l.state} ({l.links})</div>))}</td>
              <td>{editing?.key === c.connector_key ? (
                <form className="flex gap-2" onSubmit={(e) => { e.preventDefault(); saveApps.mutate(editing); }}>
                  <input aria-label={`Apps for ${c.connector_key}`} className={`${input} mono mt-0`} value={editing.apps}
                    onChange={(e) => setEditing({ key: c.connector_key, apps: e.target.value })} />
                  <button type="submit" className={btn}>Save</button></form>
              ) : <span className="mono">{c.apps.join(', ') || '—'}</span>}</td>
              <td>{formatTime(c.last_seen_at)}</td>
              <td>{c.last_health?.stats ? `${c.last_health.stats.allowed ?? 0} / ${c.last_health.stats.refused ?? 0} / ${c.last_health.stats.errors ?? 0}` : '—'}</td>
              <td className="whitespace-nowrap">{canManage && <>
                <button className={btn} onClick={() => setEditing({ key: c.connector_key, apps: c.apps.join(', ') })}>Apps</button>{' '}
                {c.device_id && <button className={btn} onClick={() => toggle.mutate({ key: c.connector_key, enabled: !c.enabled })}>{c.enabled ? 'Disable' : 'Enable'}</button>}
              </>}</td>
            </tr>))}</tbody></table>
        )}
        <ErrorText error={saveApps.error} />
      </Card>
    </>
  );
}

function attemptStatus(a: ZtaAttempt): string {
  if (a.decision === 'allow') return 'succeeded';
  if (a.decision === 'error') return 'unsupported';
  return 'failed';
}

/** ZTA-02.3: every attempt with user, laptop, application and decision. */
export function AccessLogTab() {
  const q = useQuery({ queryKey: ['access', 'access-log'], queryFn: () => zta.accessLog(200), retry: false, refetchInterval: 10_000 });
  return (
    <Card title="Access log (broker decisions)">
      <QueryState q={q} route={`GET ${ACCESS}/access-log`} capability={CAP.read} />
      {q.data && (q.data.length === 0 ? <Empty message="No attempts through a broker yet." /> : (
        <table className="w-full text-sm"><thead><tr className="text-left text-slate-500">
          <th className="py-1">Time</th><th>User</th><th>Laptop</th><th>Application</th><th>Decision</th><th>Reason</th><th>Via</th><th>Setup</th></tr></thead>
        <tbody>{q.data.map((a, i) => (
          <tr key={`${a.occurred_at}-${i}`} className="border-t border-slate-100">
            <td className="py-1.5 whitespace-nowrap">{formatTime(a.occurred_at)}</td>
            <td>{a.user ?? <span className="text-slate-400">not signed in</span>}{a.user && a.mfa ? ' (MFA)' : ''}</td>
            <td className="mono">{a.laptop ?? '—'}</td>
            <td className="mono">{a.app ?? '—'}{a.target ? <span className="text-slate-400"> {a.target}</span> : null}</td>
            <td><StatusPill status={attemptStatus(a)} /> {a.decision}</td>
            <td className="mono">{a.revoked_reason ? `${a.reason} (${a.revoked_reason})` : a.reason}</td>
            <td className="mono">{a.decided_by === 'connector' ? `connector ${a.connector ?? ''}` : `${a.broker ?? ''}${a.connector ? ` → ${a.connector}` : ''}`}</td>
            <td>{a.setup_ms !== null ? `${a.setup_ms} ms` : '—'}</td>
          </tr>))}</tbody></table>
      ))}
    </Card>
  );
}

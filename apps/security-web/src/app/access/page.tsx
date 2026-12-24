'use client';

import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { PageHeader, Shell } from '@/components/Shell';
import { Card, Empty, Loading } from '@/components/ui';
import { useCaps } from '@/components/fleet/FleetShell';
import {
  ErrorText, Notice, QueryState, SecretOnce, StatusPill, btn, btnPrimary, input, labelCls,
} from '@/components/fleet/parts';
import { CAP, formatTime } from '@/lib/fleet-core';
import { ACCESS, type AccessEvent, type CreatedGateway, access, splitList } from '@/lib/access';
import { AccessLogTab, ZeroTrustTab } from '@/components/access/ZeroTrust';

const TABS = ['Apps', 'Zero trust', 'Gateways', 'Policy', 'Access log', 'Connections', 'Web blocks'] as const;
type Tab = (typeof TABS)[number];

/**
 * Access: private access (ZPA replacement) and web filtering (ZIA
 * replacement), decision 14. docs/agent/ZTNA-SWG-DESIGN.md.
 */
export default function AccessPage() {
  const { can, loading } = useCaps();
  const [tab, setTab] = useState<Tab>('Apps');
  if (loading) return <Shell><PageHeader title="Access" /><div className="p-8"><Loading /></div></Shell>;
  if (!can(CAP.read)) {
    return (
      <Shell>
        <PageHeader title="Access" />
        <div className="p-8"><Empty message="Access needs endpoint:read." hint="This is a permission boundary." /></div>
      </Shell>
    );
  }
  return (
    <Shell>
      <PageHeader title="Access"
        subtitle="Private access to internal apps without VPN through the SecurityIQ access broker and app connectors (or a gateway on the corporate network), and web filtering on the device. No TLS interception; managed devices only." />
      <div role="tablist" aria-label="Access" className="px-8 bg-white border-b border-slate-200 flex gap-1 overflow-x-auto">
        {TABS.map((t) => (
          <button key={t} role="tab" aria-selected={tab === t} onClick={() => setTab(t)}
            className={`px-3 py-2.5 text-sm whitespace-nowrap border-b-2 focus:outline-none focus-visible:ring-2 focus-visible:ring-sky-500 ${
              tab === t ? 'border-sky-500 text-slate-900 font-medium' : 'border-transparent text-slate-500 hover:text-slate-900'}`}>
            {t}
          </button>
        ))}
      </div>
      <div className="p-8 space-y-6">
        {tab === 'Apps' && <AppsTab canManage={can(CAP.manage)} />}
        {tab === 'Zero trust' && <ZeroTrustTab canManage={can(CAP.manage)} canPublish={can(CAP.publishPolicy)} />}
        {tab === 'Gateways' && <GatewaysTab canManage={can(CAP.manage)} />}
        {tab === 'Policy' && <PolicyTab canPublish={can(CAP.publishPolicy)} />}
        {tab === 'Access log' && <AccessLogTab />}
        {tab === 'Connections' && <EventsTab kind="connections" />}
        {tab === 'Web blocks' && <EventsTab kind="web-blocks" />}
      </div>
    </Shell>
  );
}

function AppsTab({ canManage }: { canManage: boolean }) {
  const qc = useQueryClient();
  const apps = useQuery({ queryKey: ['access', 'apps'], queryFn: access.apps, retry: false });
  const [f, setF] = useState({ app_key: '', name: '', hosts: '', ports: '', gateways: '', route: 'gateway' as 'gateway' | 'broker' });
  const save = useMutation({
    mutationFn: () => access.saveApp({ app_key: f.app_key, name: f.name || undefined, hosts: splitList(f.hosts),
      ports: splitList(f.ports), gateways: f.route === 'broker' ? [] : splitList(f.gateways), route: f.route }),
    onSuccess: () => { setF({ app_key: '', name: '', hosts: '', ports: '', gateways: '', route: 'gateway' }); qc.invalidateQueries({ queryKey: ['access'] }); },
  });
  const del = useMutation({ mutationFn: access.deleteApp, onSuccess: () => qc.invalidateQueries({ queryKey: ['access'] }) });
  const set = (k: keyof typeof f) => (e: React.ChangeEvent<HTMLInputElement>) => setF((x) => ({ ...x, [k]: e.target.value }));
  return (
    <>
      {canManage && (
        <Card title="Add or update an app">
          <form className="grid grid-cols-6 gap-3" onSubmit={(e) => { e.preventDefault(); save.mutate(); }}>
            <div><label htmlFor="a-key" className={labelCls}>Id</label>
              <input id="a-key" className={`${input} mono`} value={f.app_key} onChange={set('app_key')} placeholder="wiki" required /></div>
            <div><label htmlFor="a-name" className={labelCls}>Name</label>
              <input id="a-name" className={input} value={f.name} onChange={set('name')} placeholder="Engineering wiki" /></div>
            <div className="col-span-2"><label htmlFor="a-hosts" className={labelCls}>Hosts</label>
              <input id="a-hosts" className={`${input} mono`} value={f.hosts} onChange={set('hosts')} placeholder="wiki.corp.example, *.dev.corp.example, 10.1.0.0/16" required /></div>
            <div><label htmlFor="a-ports" className={labelCls}>Ports</label>
              <input id="a-ports" className={`${input} mono`} value={f.ports} onChange={set('ports')} placeholder="443, 8000-8100" required /></div>
            <div><label htmlFor="a-gws" className={labelCls}>Gateways (optional)</label>
              <input id="a-gws" className={`${input} mono`} value={f.gateways} onChange={set('gateways')} placeholder="any" disabled={f.route === 'broker'} /></div>
            <div className="col-span-2"><label htmlFor="a-route" className={labelCls}>Route</label>
              <select id="a-route" className={input} value={f.route} onChange={(e) => setF((x) => ({ ...x, route: e.target.value as 'gateway' | 'broker' }))}>
                <option value="gateway">Gateway (corporate network or VPN)</option>
                <option value="broker">Access broker (no VPN; served by app connectors)</option>
              </select></div>
            <div className="col-span-6"><ErrorText error={save.error} />
              <button type="submit" className={btnPrimary} disabled={save.isPending}>Save app</button></div>
          </form>
        </Card>
      )}
      <Card title="Apps">
        <QueryState q={apps} route={`GET ${ACCESS}/apps`} capability={CAP.read} />
        {apps.data && (apps.data.length === 0 ? <Empty message="No private apps yet." /> : (
          <table className="w-full text-sm"><thead><tr className="text-left text-slate-500">
            <th className="py-1">Id</th><th>Name</th><th>Hosts</th><th>Ports</th><th>Route</th><th>Gateways</th><th>State</th><th /></tr></thead>
          <tbody>{apps.data.map((a) => (
            <tr key={a.app_key} className="border-t border-slate-100">
              <td className="py-1.5 mono">{a.app_key}</td><td>{a.name}</td><td className="mono">{a.hosts.join(', ')}</td>
              <td className="mono">{a.ports.join(', ')}</td><td>{a.route === 'broker' ? 'access broker' : 'gateway'}</td>
              <td className="mono">{a.route === 'broker' ? '—' : a.gateways.length ? a.gateways.join(', ') : 'any'}</td>
              <td><StatusPill status={a.enabled ? 'active' : 'revoked'} /></td>
              <td>{canManage && <button className={btn} onClick={() => del.mutate(a.app_key)}>Delete</button>}</td>
            </tr>))}</tbody></table>
        ))}
      </Card>
    </>
  );
}

function GatewaysTab({ canManage }: { canManage: boolean }) {
  const qc = useQueryClient();
  const gws = useQuery({ queryKey: ['access', 'gateways'], queryFn: access.gateways, retry: false, refetchInterval: 15_000 });
  const [f, setF] = useState({ gateway_key: '', name: '', address: '', server_name: '' });
  const [created, setCreated] = useState<CreatedGateway | null>(null);
  const create = useMutation({
    mutationFn: () => access.createGateway({ gateway_key: f.gateway_key, name: f.name || undefined, address: f.address,
      server_name: f.server_name || undefined }),
    onSuccess: (g) => { setCreated(g); setF({ gateway_key: '', name: '', address: '', server_name: '' }); qc.invalidateQueries({ queryKey: ['access'] }); },
  });
  const toggle = useMutation({
    mutationFn: ({ key, enabled }: { key: string; enabled: boolean }) => access.setGatewayEnabled(key, enabled),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['access'] }),
  });
  const set = (k: keyof typeof f) => (e: React.ChangeEvent<HTMLInputElement>) => setF((x) => ({ ...x, [k]: e.target.value }));
  return (
    <>
      <Notice tone="info" title="Direct mode">
        Devices connect to the gateway&apos;s address on the corporate network or VPN. For access without VPN and with no inbound port into
        the internal network, use the access broker and app connectors (Zero trust tab).
      </Notice>
      {canManage && (
        <Card title="Add a gateway">
          <form className="grid grid-cols-5 gap-3" onSubmit={(e) => { e.preventDefault(); setCreated(null); create.mutate(); }}>
            <div><label htmlFor="g-key" className={labelCls}>Id</label>
              <input id="g-key" className={`${input} mono`} value={f.gateway_key} onChange={set('gateway_key')} placeholder="gw-blr-1" required /></div>
            <div><label htmlFor="g-name" className={labelCls}>Name</label>
              <input id="g-name" className={input} value={f.name} onChange={set('name')} placeholder="Bangalore DC" /></div>
            <div><label htmlFor="g-addr" className={labelCls}>Address devices dial</label>
              <input id="g-addr" className={`${input} mono`} value={f.address} onChange={set('address')} placeholder="gw1.corp.example:8444" required /></div>
            <div><label htmlFor="g-sn" className={labelCls}>Certificate name</label>
              <input id="g-sn" className={`${input} mono`} value={f.server_name} onChange={set('server_name')} placeholder="from the address" /></div>
            <div className="pt-5"><button type="submit" className={btnPrimary} disabled={create.isPending}>Create gateway</button></div>
            <div className="col-span-5"><ErrorText error={create.error} /></div>
          </form>
        </Card>
      )}
      {created && (
        <div className="card border-amber-300 bg-amber-50 px-5 py-4 space-y-3">
          <p className="text-sm text-amber-900" role="alert"><strong>Copy both values now; they are shown once.</strong> Run on the gateway host:
            <span className="mono"> SECURITYIQ_ENROLMENT_SECRET=… SECURITYIQ_GATEWAY_CODE=… accessgw register -server … -ca … -state … -gateway-id {created.gateway_key} -names {created.server_name}</span></p>
          <SecretOnce label="Enrolment token (single use, 1 day)" value={created.enrolment_token} />
          <SecretOnce label={`Registration code (expires ${formatTime(created.registration_expires_at)})`} value={created.registration_code} />
          <button className={btn} onClick={() => setCreated(null)}>I have stored them: hide</button>
        </div>
      )}
      <Card title="Gateways">
        <QueryState q={gws} route={`GET ${ACCESS}/gateways`} capability={CAP.read} />
        {gws.data && (gws.data.length === 0 ? <Empty message="No gateways yet." /> : (
          <table className="w-full text-sm"><thead><tr className="text-left text-slate-500">
            <th className="py-1">Id</th><th>Address</th><th>State</th><th>Device</th><th>Last poll</th><th>Policy</th><th>Allowed / denied / revoked</th><th /></tr></thead>
          <tbody>{gws.data.map((g) => (
            <tr key={g.gateway_key} className="border-t border-slate-100">
              <td className="py-1.5 mono">{g.gateway_key}</td><td className="mono">{g.address}</td>
              <td><StatusPill status={g.state} /></td><td className="mono">{g.device_id ?? '—'}</td>
              <td>{formatTime(g.last_seen_at)}</td><td className="mono">{g.policy_version ?? '—'}</td>
              <td>{g.last_stats ? `${g.last_stats.allowed ?? 0} / ${g.last_stats.denied ?? 0} / ${g.last_stats.revoked ?? 0}` : '—'}</td>
              <td>{canManage && g.device_id && (
                <button className={btn} onClick={() => toggle.mutate({ key: g.gateway_key, enabled: !g.enabled })}>{g.enabled ? 'Disable' : 'Enable'}</button>)}</td>
            </tr>))}</tbody></table>
        ))}
      </Card>
    </>
  );
}

function PolicyTab({ canPublish }: { canPublish: boolean }) {
  const qc = useQueryClient();
  const rules = useQuery({ queryKey: ['access', 'rules'], queryFn: access.rules, retry: false });
  const section = useQuery({ queryKey: ['access', 'section'], queryFn: access.agentSection, retry: false });
  const empty = { rule_key: '', app_key: '', priority: '100', action: 'allow' as 'allow' | 'deny', device_groups: '', users: '',
    healthy_agent: true, posture_pass: false, max_state_age_seconds: '' };
  const [f, setF] = useState(empty);
  const [group, setGroup] = useState('');
  const save = useMutation({
    mutationFn: () => access.saveRule({ rule_key: f.rule_key, app_key: f.app_key, priority: Number(f.priority), action: f.action,
      device_groups: splitList(f.device_groups), users: splitList(f.users),
      require: { healthy_agent: f.healthy_agent, posture_pass: f.posture_pass,
        ...(f.max_state_age_seconds ? { max_state_age_seconds: Number(f.max_state_age_seconds) } : {}) } }),
    onSuccess: () => { setF(empty); qc.invalidateQueries({ queryKey: ['access'] }); },
  });
  const del = useMutation({ mutationFn: access.deleteRule, onSuccess: () => qc.invalidateQueries({ queryKey: ['access'] }) });
  const publish = useMutation({ mutationFn: () => access.publish(group) });
  return (
    <>
      <Notice tone="info" title="How decisions are made">
        Gateways decide every connection from signed policy, first matching rule by priority; no match is a deny. Isolated devices are
        always refused. Rules apply at the gateways within one poll (about 10 seconds); open connections that a change denies are closed.
      </Notice>
      {canPublish && (
        <Card title="Add or update a rule">
          <form className="grid grid-cols-6 gap-3" onSubmit={(e) => { e.preventDefault(); save.mutate(); }}>
            <div><label htmlFor="r-key" className={labelCls}>Id</label>
              <input id="r-key" className={`${input} mono`} value={f.rule_key} onChange={(e) => setF({ ...f, rule_key: e.target.value })} required /></div>
            <div><label htmlFor="r-app" className={labelCls}>App</label>
              <input id="r-app" className={`${input} mono`} value={f.app_key} onChange={(e) => setF({ ...f, app_key: e.target.value })} required /></div>
            <div><label htmlFor="r-pri" className={labelCls}>Priority</label>
              <input id="r-pri" className={input} type="number" value={f.priority} onChange={(e) => setF({ ...f, priority: e.target.value })} /></div>
            <div><label htmlFor="r-act" className={labelCls}>Action</label>
              <select id="r-act" className={input} value={f.action} onChange={(e) => setF({ ...f, action: e.target.value as 'allow' | 'deny' })}>
                <option value="allow">allow</option><option value="deny">deny</option></select></div>
            <div><label htmlFor="r-grp" className={labelCls}>Device groups</label>
              <input id="r-grp" className={`${input} mono`} value={f.device_groups} onChange={(e) => setF({ ...f, device_groups: e.target.value })} placeholder="any" /></div>
            <div><label htmlFor="r-usr" className={labelCls}>Users</label>
              <input id="r-usr" className={`${input} mono`} value={f.users} onChange={(e) => setF({ ...f, users: e.target.value })} placeholder="any" /></div>
            <label className="text-sm flex items-center gap-2"><input type="checkbox" checked={f.healthy_agent}
              onChange={(e) => setF({ ...f, healthy_agent: e.target.checked })} /> Healthy agent</label>
            <label className="text-sm flex items-center gap-2"><input type="checkbox" checked={f.posture_pass}
              onChange={(e) => setF({ ...f, posture_pass: e.target.checked })} /> No failing critical controls</label>
            <div><label htmlFor="r-age" className={labelCls}>Max state age (s)</label>
              <input id="r-age" className={input} type="number" value={f.max_state_age_seconds} onChange={(e) => setF({ ...f, max_state_age_seconds: e.target.value })} placeholder="300" /></div>
            <div className="col-span-6"><ErrorText error={save.error} />
              <button type="submit" className={btnPrimary} disabled={save.isPending}>Save rule</button></div>
          </form>
        </Card>
      )}
      <Card title="Rules">
        <QueryState q={rules} route={`GET ${ACCESS}/rules`} capability={CAP.read} />
        {rules.data && (rules.data.length === 0 ? <Empty message="No rules: every connection is denied." /> : (
          <table className="w-full text-sm"><thead><tr className="text-left text-slate-500">
            <th className="py-1">Id</th><th>App</th><th>Priority</th><th>Action</th><th>Groups</th><th>Users</th><th>Requires</th><th /></tr></thead>
          <tbody>{rules.data.map((r) => (
            <tr key={r.rule_key} className="border-t border-slate-100">
              <td className="py-1.5 mono">{r.rule_key}</td><td className="mono">{r.app_key}</td><td>{r.priority}</td>
              <td><StatusPill status={r.action === 'allow' ? 'succeeded' : 'failed'} /> {r.action}</td>
              <td className="mono">{r.device_groups.join(', ') || 'any'}</td><td className="mono">{r.users.join(', ') || 'any'}</td>
              <td>{[r.require?.healthy_agent && 'healthy agent', r.require?.posture_pass && 'posture pass',
                r.require?.max_state_age_seconds && `state ≤ ${r.require.max_state_age_seconds}s`].filter(Boolean).join(', ') || '—'}</td>
              <td>{canPublish && <button className={btn} onClick={() => del.mutate(r.rule_key)}>Delete</button>}</td>
            </tr>))}</tbody></table>
        ))}
      </Card>
      <Card title="Device routing (agent access section)">
        <p className="text-sm text-slate-600 mb-3">Devices learn the apps and the gateways&apos; pinned certificates from their signed policy.
          Publish after adding apps or registering a gateway; other policy sections of the group are kept.</p>
        {canPublish && (
          <form className="flex gap-3 items-end mb-3" onSubmit={(e) => { e.preventDefault(); publish.mutate(); }}>
            <div><label htmlFor="p-grp" className={labelCls}>Device group</label>
              <input id="p-grp" className={`${input} mono`} value={group} onChange={(e) => setGroup(e.target.value)} placeholder="tenant default" /></div>
            <button type="submit" className={btnPrimary} disabled={publish.isPending}>Publish to devices</button>
          </form>
        )}
        <ErrorText error={publish.error} />
        {publish.data && <Notice tone="good" title={`Policy version ${publish.data.version} published`}>
          Group {publish.data.device_group ?? 'tenant default'}; sections {publish.data.sections.join(', ')}.</Notice>}
        <QueryState q={section} route={`GET ${ACCESS}/agent-section`} capability={CAP.read} />
        {section.data && <pre className="mono text-xs bg-slate-50 p-3 rounded overflow-auto max-h-80">{JSON.stringify(section.data, (k, v) =>
          k === 'certificate_pem' ? `${String(v).slice(0, 40)}…` : v, 2)}</pre>}
      </Card>
    </>
  );
}

function decisionStatus(e: AccessEvent): string {
  const d = e.raw_event?.decision;
  if (d === 'allow') return 'succeeded';
  if (d === 'error') return 'unsupported';
  return 'failed';
}

function EventsTab({ kind }: { kind: 'connections' | 'web-blocks' }) {
  const q = useQuery({ queryKey: ['access', kind], queryFn: () => (kind === 'connections' ? access.connections(200) : access.webBlocks(200)),
    retry: false, refetchInterval: 10_000 });
  return (
    <Card title={kind === 'connections' ? 'Recent connections' : 'Recent web blocks'}>
      <QueryState q={q} route={`GET ${ACCESS}/${kind}`} capability={CAP.read} />
      {q.data && (q.data.length === 0 ? <Empty message={kind === 'connections' ? 'No connections yet.' : 'Nothing blocked yet.'} /> : (
        <table className="w-full text-sm"><thead><tr className="text-left text-slate-500">
          <th className="py-1">Time</th><th>Device</th><th>Target</th>
          {kind === 'connections' ? <><th>Decision</th><th>Reason</th><th>App</th><th>Decided by</th></> : <><th>Method</th><th>Reason</th><th>Category</th></>}
        </tr></thead>
        <tbody>{q.data.map((e) => {
          const r = e.raw_event ?? {};
          const device = r.client_device_id ?? e.device_id;
          return (
            <tr key={e.event_key} className="border-t border-slate-100">
              <td className="py-1.5 whitespace-nowrap">{formatTime(e.occurred_at)}</td>
              <td className="mono">{device}{e.hostname && !r.client_device_id ? ` (${e.hostname})` : ''}</td>
              <td className="mono">{r.target ?? e.domain ?? e.destination_ip}</td>
              {kind === 'connections' ? <>
                <td><StatusPill status={decisionStatus(e)} /> {String(r.decision ?? '')}</td>
                <td className="mono">{String(r.reason ?? '')}</td><td className="mono">{String(r.app_id ?? '')}</td>
                <td>{r.decided_by === 'gateway' ? `gateway ${r.gateway_id ?? ''}` : r.decided_by === 'broker' ? `broker ${r.broker_id ?? r.gateway_id ?? ''}`
                  : r.decided_by === 'connector' ? `connector ${r.connector_id ?? ''}` : 'agent'}</td>
              </> : <>
                <td>{String(r.method ?? '')}</td><td className="mono">{String(r.reason ?? '')}</td><td>{String(r.category ?? '—')}</td>
              </>}
            </tr>
          );
        })}</tbody></table>
      ))}
    </Card>
  );
}

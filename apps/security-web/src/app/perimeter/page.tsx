'use client';

import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { PageHeader, Shell } from '@/components/Shell';
import { Card, Empty, Loading, Stat } from '@/components/ui';
import { useCaps } from '@/components/fleet/FleetShell';
import { ErrorText, Notice, QueryState, StatusPill, btn, btnPrimary, input, labelCls } from '@/components/fleet/parts';
import { CAP, formatTime } from '@/lib/fleet-core';
import { type AgentEvent, INT, perimeter, splitList } from '@/lib/perimeter';

const TABS = ['Overview', 'Web gateway', 'DNS security', 'Network security', 'Private access'] as const;
type Tab = (typeof TABS)[number];

/**
 * Perimeter (decision 15): the Zscaler-side functions served by the
 * SecurityIQ agent and gateways: web and DNS filtering rules, the ACL
 * decision, host-firewall rules, endpoint network detections and the
 * unified private-access view. docs/agent/scope/netdata.md.
 */
export default function PerimeterPage() {
  const { can, loading } = useCaps();
  const [tab, setTab] = useState<Tab>('Overview');
  if (loading) return <Shell><PageHeader title="Perimeter" /><div className="p-8"><Loading /></div></Shell>;
  if (!can(CAP.read)) {
    return <Shell><PageHeader title="Perimeter" /><div className="p-8"><Empty message="Perimeter needs endpoint:read." hint="This is a permission boundary." /></div></Shell>;
  }
  const write = can(CAP.configWrite);
  return (
    <Shell>
      <PageHeader title="Perimeter"
        subtitle="Web and DNS filtering, host-firewall rules and network detections, enforced and observed by the SecurityIQ agent and gateways. No TLS interception." />
      <div role="tablist" aria-label="Perimeter" className="px-8 bg-white border-b border-slate-200 flex gap-1 overflow-x-auto">
        {TABS.map((t) => (
          <button key={t} role="tab" aria-selected={tab === t} onClick={() => setTab(t)}
            className={`px-3 py-2.5 text-sm whitespace-nowrap border-b-2 focus:outline-none focus-visible:ring-2 focus-visible:ring-sky-500 ${
              tab === t ? 'border-sky-500 text-slate-900 font-medium' : 'border-transparent text-slate-500 hover:text-slate-900'}`}>
            {t}
          </button>
        ))}
      </div>
      <div className="p-8 space-y-6">
        {tab === 'Overview' && <Overview />}
        {tab === 'Web gateway' && <WebGateway canWrite={write} />}
        {tab === 'DNS security' && <DnsSecurity canWrite={write} canPublish={can(CAP.publishPolicy)} />}
        {tab === 'Network security' && <NetworkSecurity canWrite={write} />}
        {tab === 'Private access' && <PrivateAccess />}
      </div>
    </Shell>
  );
}

const n = (v: unknown) => (v === null || v === undefined ? '—' : String(v));

function Overview() {
  const q = useQuery({ queryKey: ['perimeter', 'summary'], queryFn: perimeter.summary, refetchInterval: 30_000 });
  return (
    <>
      <QueryState q={q} route={`GET ${INT}/perimeter/summary`} capability={CAP.read} />
      {q.data && (
        <>
          <div className="grid grid-cols-5 gap-4">
            <Stat label="Blocked (24 h)" value={q.data.blocked_total} sub={`as of ${formatTime(q.data.as_of)}`} />
            <Stat label="Web filter blocks" value={q.data.sources.web_filter.blocked}
              sub={`DNS ${q.data.sources.web_filter.blocked_dns}, SNI ${q.data.sources.web_filter.blocked_sni}`} />
            <Stat label="Private access" value={`${q.data.sources.private_access.allowed} / ${q.data.sources.private_access.blocked}`} sub="allowed / denied" />
            <Stat label="Host firewall" value={q.data.sources.host_firewall.blocked} sub={`${q.data.sources.host_firewall.would_block_audit} would-block in audit`} />
            <Stat label="Network detections" value={q.data.sources.network_detections.detections} sub="made on the endpoints" />
          </div>
          <Card title="What was inspected">
            <table className="w-full text-sm"><thead><tr className="text-left text-slate-500"><th className="py-1">Source</th><th>Inspected</th><th>Note</th></tr></thead>
              <tbody>
                <tr className="border-t border-slate-100"><td className="py-1.5">Web filter (DNS and SNI)</td><td>{n(q.data.sources.web_filter.inspected)}</td><td className="text-slate-500">{q.data.sources.web_filter.inspected_note}</td></tr>
                <tr className="border-t border-slate-100"><td className="py-1.5">Private access (gateways)</td><td>{n(q.data.sources.private_access.inspected)}</td><td className="text-slate-500">every connection is decided and reported</td></tr>
                <tr className="border-t border-slate-100"><td className="py-1.5">Host firewall</td><td>{n(q.data.sources.host_firewall.inspected)}</td><td className="text-slate-500">{q.data.sources.host_firewall.inspected_note}</td></tr>
              </tbody></table>
          </Card>
        </>
      )}
    </>
  );
}

function EventsTable({ items }: { items: AgentEvent[] }) {
  if (!items.length) return <Empty message="No events in the window." hint="Events appear when devices report them; nothing is invented." />;
  return (
    <table className="w-full text-sm"><thead><tr className="text-left text-slate-500">
      <th className="py-1">When</th><th>Device</th><th>Type</th><th>Target</th><th>Outcome</th><th>Rule / reason</th></tr></thead>
    <tbody>{items.map((e) => (
      <tr key={e.event_key} className="border-t border-slate-100">
        <td className="py-1.5 whitespace-nowrap">{formatTime(e.occurred_at)}</td>
        <td className="mono">{e.hostname ?? e.device_id}</td>
        <td>{e.event_type}{e.module ? <span className="text-slate-400"> · {e.module}</span> : null}</td>
        <td className="mono">{e.domain ?? e.raw_event?.target ?? (e.destination_ip ? `${e.destination_ip}:${e.destination_port ?? ''}` : '—')}</td>
        <td><StatusPill status={e.response_status ?? 'none'} /></td>
        <td className="mono">{e.rule_id ?? e.raw_event?.reason ?? e.raw_event?.detector ?? '—'}</td>
      </tr>))}</tbody></table>
  );
}

function HostRules({ surface, canWrite }: { surface: 'web-gateway' | 'dns-security'; canWrite: boolean }) {
  const qc = useQueryClient();
  const rules = useQuery({ queryKey: ['perimeter', surface, 'rules'], queryFn: () => perimeter.rules(surface) });
  const kinds = surface === 'web-gateway' ? ['domain', 'url', 'category'] : ['domain', 'category'];
  const [f, setF] = useState({ rule_key: '', kind: 'domain', value: '', action: 'block' });
  const done = () => qc.invalidateQueries({ queryKey: ['perimeter'] });
  const save = useMutation({ mutationFn: () => perimeter.saveRule(surface, f), onSuccess: () => { setF({ ...f, rule_key: '', value: '' }); done(); } });
  const toggle = useMutation({ mutationFn: (x: { key: string; enabled: boolean }) => perimeter.toggleRule(surface, x.key, x.enabled), onSuccess: done });
  const remove = useMutation({ mutationFn: (key: string) => perimeter.deleteRule(surface, key), onSuccess: done });
  const id = surface.slice(0, 3);
  return (
    <Card title="Rules">
      {canWrite && (
        <form className="grid grid-cols-5 gap-3 mb-4" onSubmit={(e) => { e.preventDefault(); save.mutate(); }}>
          <div><label htmlFor={`${id}-key`} className={labelCls}>Id</label>
            <input id={`${id}-key`} className={`${input} mono`} value={f.rule_key} onChange={(e) => setF({ ...f, rule_key: e.target.value })} placeholder="block-file-sharing" required /></div>
          <div><label htmlFor={`${id}-kind`} className={labelCls}>Kind</label>
            <select id={`${id}-kind`} className={input} value={f.kind} onChange={(e) => setF({ ...f, kind: e.target.value })}>
              {kinds.map((k) => <option key={k}>{k}</option>)}</select></div>
          <div className="col-span-2"><label htmlFor={`${id}-value`} className={labelCls}>{f.kind === 'url' ? 'URL (host only)' : f.kind === 'category' ? 'Category' : 'Domain (covers subdomains)'}</label>
            <input id={`${id}-value`} className={`${input} mono`} value={f.value} onChange={(e) => setF({ ...f, value: e.target.value })}
              placeholder={f.kind === 'url' ? 'https://files.example.com/' : f.kind === 'category' ? 'gambling' : 'example.com'} required /></div>
          <div><label htmlFor={`${id}-action`} className={labelCls}>Action</label>
            <select id={`${id}-action`} className={input} value={f.action} onChange={(e) => setF({ ...f, action: e.target.value })}>
              <option>block</option>{f.kind !== 'category' && <option>allow</option>}</select></div>
          <div className="col-span-5"><ErrorText error={save.error} /><button type="submit" className={btnPrimary} disabled={save.isPending}>Save rule</button></div>
        </form>
      )}
      <QueryState q={rules} route={`GET ${INT}/${surface}/rules`} capability={CAP.read} />
      {rules.data && (rules.data.length === 0 ? <Empty message="No rules yet." /> : (
        <table className="w-full text-sm"><thead><tr className="text-left text-slate-500"><th className="py-1">Id</th><th>Kind</th><th>Value</th><th>Action</th><th>State</th><th /></tr></thead>
          <tbody>{rules.data.map((r) => (
            <tr key={r.rule_key} className="border-t border-slate-100">
              <td className="py-1.5 mono">{r.rule_key}</td><td>{r.kind}</td><td className="mono">{r.value}</td><td>{r.action}</td>
              <td><StatusPill status={r.enabled ? 'active' : 'revoked'} /></td>
              <td className="text-right space-x-2">{canWrite && <>
                <button className={btn} onClick={() => toggle.mutate({ key: r.rule_key, enabled: !r.enabled })}>{r.enabled ? 'Disable' : 'Enable'}</button>
                <button className={btn} onClick={() => remove.mutate(r.rule_key)}>Delete</button></>}</td>
            </tr>))}</tbody></table>
      ))}
      <ErrorText error={toggle.error ?? remove.error} />
    </Card>
  );
}

function Publish({ canPublish }: { canPublish: boolean }) {
  const [group, setGroup] = useState('');
  const [upstreams, setUpstreams] = useState('');
  const pub = useMutation({ mutationFn: () => perimeter.publish(group, splitList(upstreams)) });
  if (!canPublish) return null;
  return (
    <Card title="Publish to devices">
      <p className="text-sm text-slate-600 mb-3">Web-gateway and DNS rules compile into one block and allow list on each device (the DNS resolver and the SNI check share it).
        Other webfilter settings of the group are kept.</p>
      <form className="grid grid-cols-4 gap-3" onSubmit={(e) => { e.preventDefault(); pub.mutate(); }}>
        <div><label htmlFor="pub-group" className={labelCls}>Device group</label>
          <input id="pub-group" className={`${input} mono`} value={group} onChange={(e) => setGroup(e.target.value)} placeholder="default" /></div>
        <div className="col-span-2"><label htmlFor="pub-up" className={labelCls}>Upstream resolvers (only if the group has none)</label>
          <input id="pub-up" className={`${input} mono`} value={upstreams} onChange={(e) => setUpstreams(e.target.value)} placeholder="10.0.0.53, 10.0.1.53" /></div>
        <div className="pt-5"><button type="submit" className={btnPrimary} disabled={pub.isPending}>Publish</button></div>
      </form>
      <ErrorText error={pub.error} />
      {pub.data && <Notice tone="good" title="Published.">Policy version {pub.data.version}.</Notice>}
    </Card>
  );
}

function WebGateway({ canWrite }: { canWrite: boolean }) {
  const status = useQuery({ queryKey: ['perimeter', 'web', 'status'], queryFn: () => perimeter.status('web-gateway') });
  const events = useQuery({ queryKey: ['perimeter', 'web', 'events'], queryFn: () => perimeter.events('web-gateway/events'), refetchInterval: 30_000 });
  const [acl, setAcl] = useState({ host: '', port: '443', device_id: '' });
  const check = useMutation({ mutationFn: () => perimeter.acl({ host: acl.host, port: Number(acl.port), ...(acl.device_id ? { device_id: acl.device_id } : {}) }) });
  return (
    <>
      <Notice tone="info" title="No TLS interception.">URL rules are enforced on their host; a path cannot be seen and is refused rather than over-blocking.</Notice>
      {status.data && (
        <div className="grid grid-cols-4 gap-4">
          <Stat label="Active rules" value={status.data.rules.enabled} sub={`${status.data.rules.block} block, ${status.data.rules.allow} allow`} />
          <Stat label="Gateways online" value={`${status.data.gateways.online} / ${status.data.gateways.total}`} />
          <Stat label="SNI blocks (24 h)" value={status.data.last_24h.sni_blocks} />
          <Stat label="Gateway denials (24 h)" value={status.data.last_24h.gateway_denied} sub={`${status.data.last_24h.gateway_allowed} allowed`} />
        </div>
      )}
      <HostRules surface="web-gateway" canWrite={canWrite} />
      <Card title="Allow / deny check">
        <form className="grid grid-cols-4 gap-3" onSubmit={(e) => { e.preventDefault(); check.mutate(); }}>
          <div><label htmlFor="acl-host" className={labelCls}>Host</label>
            <input id="acl-host" className={`${input} mono`} value={acl.host} onChange={(e) => setAcl({ ...acl, host: e.target.value })} placeholder="wiki.corp.example" required /></div>
          <div><label htmlFor="acl-port" className={labelCls}>Port</label>
            <input id="acl-port" className={`${input} mono`} value={acl.port} onChange={(e) => setAcl({ ...acl, port: e.target.value })} /></div>
          <div><label htmlFor="acl-dev" className={labelCls}>Device id (optional)</label>
            <input id="acl-dev" className={`${input} mono`} value={acl.device_id} onChange={(e) => setAcl({ ...acl, device_id: e.target.value })} /></div>
          <div className="pt-5"><button type="submit" className={btnPrimary} disabled={check.isPending}>Check</button></div>
        </form>
        <ErrorText error={check.error} />
        {check.data && (
          <Notice tone={check.data.decision === 'allow' ? 'good' : 'warn'} title={check.data.decision === 'allow' ? 'Allow.' : 'Deny.'}>
            {check.data.reason}{check.data.rule_id ? ` (rule ${check.data.rule_id})` : ''}{check.data.app_id ? `, app ${check.data.app_id}` : ''}. {check.data.note ?? ''}
          </Notice>
        )}
      </Card>
      <Card title="Recent gateway decisions and SNI blocks">
        <QueryState q={events} route={`GET ${INT}/web-gateway/events`} capability={CAP.read} />
        {events.data && <EventsTable items={events.data} />}
      </Card>
    </>
  );
}

function DnsSecurity({ canWrite, canPublish }: { canWrite: boolean; canPublish: boolean }) {
  const status = useQuery({ queryKey: ['perimeter', 'dns', 'status'], queryFn: () => perimeter.status('dns-security') });
  const events = useQuery({ queryKey: ['perimeter', 'dns', 'events'], queryFn: () => perimeter.events('dns-security/events'), refetchInterval: 30_000 });
  const zone = useMutation({ mutationFn: perimeter.downloadZone });
  return (
    <>
      {status.data && (
        <div className="grid grid-cols-4 gap-4">
          <Stat label="Active rules" value={status.data.rules.enabled} sub={`${status.data.rules.block} block, ${status.data.rules.allow} allow`} />
          <Stat label="Filter applied" value={status.data.devices_with_filter_applied} sub="devices (APPLY_DNS_FILTER succeeded)" />
          <Stat label="Blocked (24 h)" value={status.data.last_24h.blocked} />
          <Stat label="Queries logged (24 h)" value={status.data.last_24h.queries_logged} sub="only what the policy logs" />
        </div>
      )}
      <HostRules surface="dns-security" canWrite={canWrite} />
      <Publish canPublish={canPublish} />
      <Card title="Export" action={<button className={btn} onClick={() => zone.mutate()}>Download RPZ zone</button>}>
        <p className="text-sm text-slate-600">The effective block list as a DNS response-policy zone, for resolvers outside SecurityIQ. Categories are enforced on the devices and not expanded in the zone.</p>
        <ErrorText error={zone.error} />
      </Card>
      <Card title="Recent DNS blocks and logged queries">
        <QueryState q={events} route={`GET ${INT}/dns-security/events`} capability={CAP.read} />
        {events.data && <EventsTable items={events.data} />}
      </Card>
    </>
  );
}

function NetworkSecurity({ canWrite }: { canWrite: boolean }) {
  const qc = useQueryClient();
  const rules = useQuery({ queryKey: ['perimeter', 'fw'], queryFn: perimeter.fwRules });
  const status = useQuery({ queryKey: ['perimeter', 'fw', 'status'], queryFn: () => perimeter.status('network-security') });
  const events = useQuery({ queryKey: ['perimeter', 'fw', 'events'], queryFn: () => perimeter.events('network-security/events'), refetchInterval: 30_000 });
  const [opts, setOpts] = useState({ mode: 'audit', default_inbound: 'allow', device_group: '', reason: '' });
  const preview = useQuery({ queryKey: ['perimeter', 'fw', 'preview', opts.mode, opts.default_inbound], queryFn: () => perimeter.preview(opts.mode, opts.default_inbound) });
  const [f, setF] = useState({ rule_key: '', position: '100', direction: 'inbound', action: 'block', protocol: 'tcp', local_ports: '', remote_ports: '', remote_addresses: '' });
  const done = () => qc.invalidateQueries({ queryKey: ['perimeter', 'fw'] });
  const save = useMutation({
    mutationFn: () => perimeter.saveFwRule({ rule_key: f.rule_key, position: Number(f.position), direction: f.direction, action: f.action, protocol: f.protocol,
      local_ports: splitList(f.local_ports), remote_ports: splitList(f.remote_ports), remote_addresses: splitList(f.remote_addresses) }),
    onSuccess: () => { setF({ ...f, rule_key: '' }); done(); },
  });
  const toggle = useMutation({ mutationFn: (x: { key: string; enabled: boolean }) => perimeter.toggleFwRule(x.key, x.enabled), onSuccess: done });
  const remove = useMutation({ mutationFn: perimeter.deleteFwRule, onSuccess: done });
  const apply = useMutation({ mutationFn: () => perimeter.apply({ ...opts, device_group: opts.device_group || null }) });
  const set = (k: keyof typeof f) => (e: React.ChangeEvent<HTMLInputElement | HTMLSelectElement>) => setF({ ...f, [k]: e.target.value });
  return (
    <>
      {status.data && (
        <div className="grid grid-cols-4 gap-4">
          <Stat label="Rules" value={status.data.rules.enabled} sub={`${status.data.rules.inbound} inbound, ${status.data.rules.outbound} outbound`} />
          <Stat label="Devices in sync" value={status.data.firewall_devices.by_state?.in_sync ?? 0} sub={`of ${status.data.firewall_devices.total}`} />
          <Stat label="Detections (24 h)" value={status.data.last_24h.detections} sub="endpoint network detections" />
          <Stat label="Firewall blocks (24 h)" value={status.data.last_24h.firewall_blocked} sub={`${status.data.last_24h.firewall_would_block} would-block in audit`} />
        </div>
      )}
      <Card title="Firewall rules">
        {canWrite && (
          <form className="grid grid-cols-8 gap-3 mb-4" onSubmit={(e) => { e.preventDefault(); save.mutate(); }}>
            <div><label htmlFor="fw-key" className={labelCls}>Id</label><input id="fw-key" className={`${input} mono`} value={f.rule_key} onChange={set('rule_key')} placeholder="block-telnet" required /></div>
            <div><label htmlFor="fw-pos" className={labelCls}>Order</label><input id="fw-pos" className={`${input} mono`} value={f.position} onChange={set('position')} /></div>
            <div><label htmlFor="fw-dir" className={labelCls}>Direction</label><select id="fw-dir" className={input} value={f.direction} onChange={set('direction')}><option>inbound</option><option>outbound</option></select></div>
            <div><label htmlFor="fw-act" className={labelCls}>Action</label><select id="fw-act" className={input} value={f.action} onChange={set('action')}><option>block</option><option>allow</option></select></div>
            <div><label htmlFor="fw-proto" className={labelCls}>Protocol</label><select id="fw-proto" className={input} value={f.protocol} onChange={set('protocol')}>{['any', 'tcp', 'udp', 'icmp', 'icmpv6'].map((p) => <option key={p}>{p}</option>)}</select></div>
            <div><label htmlFor="fw-lp" className={labelCls}>Local ports</label><input id="fw-lp" className={`${input} mono`} value={f.local_ports} onChange={set('local_ports')} placeholder="23, 3389" /></div>
            <div><label htmlFor="fw-rp" className={labelCls}>Remote ports</label><input id="fw-rp" className={`${input} mono`} value={f.remote_ports} onChange={set('remote_ports')} /></div>
            <div><label htmlFor="fw-ra" className={labelCls}>Remote addresses</label><input id="fw-ra" className={`${input} mono`} value={f.remote_addresses} onChange={set('remote_addresses')} placeholder="203.0.113.0/24" /></div>
            <div className="col-span-8"><ErrorText error={save.error} /><button type="submit" className={btnPrimary} disabled={save.isPending}>Save rule</button></div>
          </form>
        )}
        <QueryState q={rules} route={`GET ${INT}/network-security/rules`} capability={CAP.read} />
        {rules.data && (rules.data.length === 0 ? <Empty message="No rules yet." /> : (
          <table className="w-full text-sm"><thead><tr className="text-left text-slate-500"><th className="py-1">Order</th><th>Id</th><th>Direction</th><th>Action</th><th>Protocol</th><th>Ports</th><th>Remote</th><th>State</th><th /></tr></thead>
            <tbody>{rules.data.map((r) => (
              <tr key={r.rule_key} className="border-t border-slate-100">
                <td className="py-1.5">{r.position}</td><td className="mono">{r.rule_key}</td><td>{r.direction}</td><td>{r.action}</td><td>{r.protocol}</td>
                <td className="mono">{[...r.local_ports.map((p) => `L${p}`), ...r.remote_ports.map((p) => `R${p}`)].join(', ') || 'any'}</td>
                <td className="mono">{r.remote_addresses.join(', ') || 'any'}</td><td><StatusPill status={r.enabled ? 'active' : 'revoked'} /></td>
                <td className="text-right space-x-2">{canWrite && <>
                  <button className={btn} onClick={() => toggle.mutate({ key: r.rule_key, enabled: !r.enabled })}>{r.enabled ? 'Disable' : 'Enable'}</button>
                  <button className={btn} onClick={() => remove.mutate(r.rule_key)}>Delete</button></>}</td>
              </tr>))}</tbody></table>
        ))}
      </Card>
      <Card title="Preview and apply">
        <div className="grid grid-cols-5 gap-3">
          <div><label htmlFor="ap-mode" className={labelCls}>Mode</label><select id="ap-mode" className={input} value={opts.mode} onChange={(e) => setOpts({ ...opts, mode: e.target.value })}><option>audit</option><option>enforce</option></select></div>
          <div><label htmlFor="ap-def" className={labelCls}>Unmatched inbound</label><select id="ap-def" className={input} value={opts.default_inbound} onChange={(e) => setOpts({ ...opts, default_inbound: e.target.value })}><option>allow</option><option>block</option></select></div>
          <div><label htmlFor="ap-group" className={labelCls}>Device group</label><input id="ap-group" className={`${input} mono`} value={opts.device_group} onChange={(e) => setOpts({ ...opts, device_group: e.target.value })} placeholder="default" /></div>
          <div><label htmlFor="ap-reason" className={labelCls}>Reason</label><input id="ap-reason" className={input} value={opts.reason} onChange={(e) => setOpts({ ...opts, reason: e.target.value })} /></div>
          <div className="pt-5">{canWrite && <button className={btnPrimary} onClick={() => apply.mutate()} disabled={apply.isPending || !rules.data?.length}>Apply</button>}</div>
        </div>
        <ErrorText error={apply.error ?? preview.error} />
        {apply.data && (
          <Notice tone="good" title="Rollout requested.">
            Policy network-security version {apply.data.policy.version}. {apply.data.rollout.needs_approval
              ? 'It reaches more than one device: a second person approves it on the Host Firewall page.' : `Status: ${apply.data.rollout.status}.`}
          </Notice>
        )}
        {preview.data && (
          <div className="mt-3 text-sm">
            <p className="text-slate-600">SHA-256 <span className="mono">{preview.data.sha256.slice(0, 16)}…</span>, {preview.data.summary.rules} rules
              {preview.data.saved ? (preview.data.saved.differs ? ', differs from the saved policy' : ', same as the saved policy') : ', not saved yet'}.</p>
            <p className="text-xs text-slate-500 mt-1">{preview.data.core_permits}</p>
            <pre className="mono text-xs bg-slate-50 border border-slate-200 rounded p-3 mt-2 overflow-x-auto">{JSON.stringify(preview.data.section, null, 2)}</pre>
          </div>
        )}
      </Card>
      <DetectionSettings canPublish={canWrite} />
      <Card title="Network detections on the endpoints">
        <p className="text-xs text-slate-500 mb-2">{status.data?.detection_basis}</p>
        <QueryState q={events} route={`GET ${INT}/network-security/events`} capability={CAP.read} />
        {events.data && <EventsTable items={events.data} />}
      </Card>
    </>
  );
}

function PrivateAccess() {
  const q = useQuery({ queryKey: ['perimeter', 'policies'], queryFn: perimeter.policies, refetchInterval: 30_000 });
  return (
    <>
      <QueryState q={q} route={`GET ${INT}/policies`} capability={CAP.read} />
      {q.data && (
        <>
          <div className="grid grid-cols-5 gap-4">
            <Stat label="Devices" value={q.data.posture.devices} />
            <Stat label="State fresh (5 min)" value={q.data.posture.state_fresh_5m} />
            <Stat label="Agent healthy" value={q.data.posture.agent_healthy} />
            <Stat label="Critical posture failures" value={q.data.posture.posture_critical_failures} tone={q.data.posture.posture_critical_failures ? 'warn' : 'default'} />
            <Stat label="Isolated" value={q.data.posture.isolated} />
          </div>
          <Card title="Apps and their rules">
            <p className="text-xs text-slate-500 mb-2">{q.data.evaluation}</p>
            {q.data.apps.length === 0 ? <Empty message="No private apps yet." hint="Add them on the Access page." /> : (
              <table className="w-full text-sm"><thead><tr className="text-left text-slate-500"><th className="py-1">App</th><th>Hosts</th><th>Rules (priority order)</th><th>Devices admitted now</th></tr></thead>
                <tbody>{q.data.apps.map((a: any) => (
                  <tr key={a.app_key} className="border-t border-slate-100 align-top">
                    <td className="py-1.5"><span className="mono">{a.app_key}</span><div className="text-xs text-slate-500">{a.name}</div></td>
                    <td className="mono">{a.hosts.join(', ')} : {a.ports.join(', ')}</td>
                    <td>{a.rules.length === 0 ? <span className="text-slate-500">none: every connection is denied</span> : a.rules.map((r: any) => (
                      <div key={r.rule_key} className="mono text-xs">{r.priority} {r.action} {r.rule_key}{r.device_groups.length ? ` groups=${r.device_groups.join('|')}` : ''}
                        {r.require.posture_pass ? ' posture' : ''}{r.require.healthy_agent ? ' healthy' : ''}{r.enabled ? '' : ' (disabled)'}</div>))}</td>
                    <td>{a.devices_admitted_now}</td>
                  </tr>))}</tbody></table>
            )}
          </Card>
          <Card title="Gateways">
            {q.data.gateways.length === 0 ? <Empty message="No gateways yet." /> : (
              <table className="w-full text-sm"><tbody>{q.data.gateways.map((g: any) => (
                <tr key={g.gateway_key} className="border-t border-slate-100"><td className="py-1.5 mono">{g.gateway_key}</td><td className="mono">{g.address}</td>
                  <td><StatusPill status={g.state === 'online' ? 'active' : g.state} /></td><td className="mono text-xs">{g.policy_version ?? '—'}</td></tr>))}</tbody></table>
            )}
          </Card>
        </>
      )}
    </>
  );
}

function DetectionSettings({ canPublish }: { canPublish: boolean }) {
  const [group, setGroup] = useState('');
  const cur = useQuery({ queryKey: ['perimeter', 'netdetect', group], queryFn: () => perimeter.detection(group) });
  const [f, setF] = useState({ enabled: true, ips: '', domains: '', ports: '', distinct_ports: '25' });
  const pub = useMutation({
    mutationFn: () => perimeter.publishDetection(group, {
      enabled: f.enabled, port_scan: { enabled: true, distinct_ports: Number(f.distinct_ports) },
      indicators: { ips: splitList(f.ips), domains: splitList(f.domains) },
      unusual_ports: { enabled: splitList(f.ports).length > 0, ports: splitList(f.ports).map(Number) },
    }),
  });
  return (
    <Card title="Endpoint detection settings">
      <p className="text-xs text-slate-500 mb-3">{cur.data?.basis} Currently {cur.data?.section ? (cur.data.section.enabled ? 'on' : 'off') : 'not configured'} for this group.</p>
      <form className="grid grid-cols-6 gap-3" onSubmit={(e) => { e.preventDefault(); pub.mutate(); }}>
        <div><label htmlFor="nd-group" className={labelCls}>Device group</label><input id="nd-group" className={`${input} mono`} value={group} onChange={(e) => setGroup(e.target.value)} placeholder="default" /></div>
        <label className="text-sm flex items-center gap-2 pt-5"><input type="checkbox" checked={f.enabled} onChange={(e) => setF({ ...f, enabled: e.target.checked })} /> Detection on</label>
        <div><label htmlFor="nd-ips" className={labelCls}>Indicator IPs / CIDRs</label><input id="nd-ips" className={`${input} mono`} value={f.ips} onChange={(e) => setF({ ...f, ips: e.target.value })} placeholder="203.0.113.0/24" /></div>
        <div><label htmlFor="nd-dom" className={labelCls}>Indicator domains</label><input id="nd-dom" className={`${input} mono`} value={f.domains} onChange={(e) => setF({ ...f, domains: e.target.value })} placeholder="evil.example" /></div>
        <div><label htmlFor="nd-ports" className={labelCls}>Unusual ports</label><input id="nd-ports" className={`${input} mono`} value={f.ports} onChange={(e) => setF({ ...f, ports: e.target.value })} placeholder="4444, 6667" /></div>
        <div><label htmlFor="nd-dp" className={labelCls}>Port-scan threshold</label><input id="nd-dp" className={`${input} mono`} value={f.distinct_ports} onChange={(e) => setF({ ...f, distinct_ports: e.target.value })} /></div>
        {canPublish && <div className="col-span-6"><button type="submit" className={btnPrimary} disabled={pub.isPending}>Publish detection settings</button></div>}
      </form>
      <ErrorText error={pub.error} />
      {pub.data && <Notice tone="good" title="Published.">Policy version {pub.data.version}.</Notice>}
    </Card>
  );
}

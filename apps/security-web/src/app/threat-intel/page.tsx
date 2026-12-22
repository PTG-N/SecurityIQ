'use client';

import Link from 'next/link';
import { useQuery } from '@tanstack/react-query';
import { Card, Empty, Stat } from '@/components/ui';
import { useCaps } from '@/components/fleet/FleetShell';
import { Notice, QueryState } from '@/components/fleet/parts';
import { HealthBadge, ModeBadge, TiShell } from '@/components/ti/TiShell';
import { formatTime } from '@/lib/fleet-core';
import { get } from '@/lib/soc';
import { LAYER_LABEL, TIP } from '@/lib/ti';

/** Threat Intelligence overview: indicators, feeds, curation, device protection, matches and blocks. */
export default function ThreatIntelOverview() {
  const { can, loading } = useCaps();
  const read = can('behavior:read');
  const ov = useQuery({ queryKey: ['ti', 'overview'], queryFn: () => get(`${TIP}/overview`), enabled: read, refetchInterval: 30_000 });
  if (!loading && !read) return <TiShell title="Threat Intelligence"><Empty message="Threat Intelligence needs behavior:read." hint="This is a permission boundary." /></TiShell>;
  const o = ov.data;
  return (
    <TiShell title="Threat Intelligence" subtitle="Public threat data and your own indicators, matched on the server against every agent event and enforced on the devices through a signed indicator set.">
      <QueryState q={ov} route={`${TIP}/overview`} capability="behavior:read" />
      {o && (
        <>
          <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
            <Stat label="Live indicators" value={o.indicators.active} sub={o.indicators.by_type.map((t: any) => `${t.type} ${t.active}`).join(' · ') || 'none yet'} />
            <Stat label="Server matches (24 h)" value={o.matches.last_24h} sub={`${o.matches.last_7d} in 7 days on ${o.matches.devices_7d} device(s)`} tone={o.matches.last_24h ? 'warn' : 'default'} />
            <Stat label="Device blocks (7 d)" value={o.device_counts_7d.blocked + o.device_counts_7d.quarantined}
              sub={`${o.device_counts_7d.quarantined} quarantined · ${o.device_counts_7d.audited} audit-only`} />
            <Stat label="Devices on the latest set" value={`${o.protection.devices.current} / ${o.protection.devices.devices}`}
              sub={o.protection.latest_set ? `set ${o.protection.latest_set.version}` : 'no set published yet'}
              tone={o.protection.devices.devices && o.protection.devices.current < o.protection.devices.devices ? 'warn' : 'default'} />
          </div>
          {o.data_state !== 'LIVE' && <Notice>The indicator store is empty: switch on feeds, import a signed bundle or add indicators.</Notice>}
          <div className="grid md:grid-cols-2 gap-6">
            <Card title="Feeds" action={<Link className="text-sm text-sky-700" href="/threat-intel/feeds">All feeds</Link>}>
              <table className="w-full text-sm">
                <thead><tr className="text-left text-slate-500"><th className="py-1">Feed</th><th>State</th><th>Indicators</th><th>Last success</th></tr></thead>
                <tbody>{o.feeds.map((f: any) => (
                  <tr key={f.feed_id} className="border-t border-slate-100"><td className="py-1">{f.name}</td><td><HealthBadge h={f.health} /></td>
                    <td>{f.indicators_active}</td><td className="text-xs">{f.last_success_at ? formatTime(f.last_success_at) : '—'}</td></tr>))}</tbody>
              </table>
            </Card>
            <Card title="Device protection" action={<Link className="text-sm text-sky-700" href="/threat-intel/protection">Settings and devices</Link>}>
              <ul className="text-sm space-y-2">
                {(['hash', 'domain', 'ip'] as const).map((l) => (
                  <li key={l} className="flex items-center justify-between"><span>{LAYER_LABEL[l]}</span>
                    <span><ModeBadge m={o.protection.layers[l].mode} /> <span className="text-xs text-slate-500">minimum {o.protection.layers[l].min_confidence}</span></span></li>))}
              </ul>
              <p className="text-xs text-slate-500 mt-3">{o.curation.allow_entries} allow-list entries · {o.curation.false_positives} indicators marked false positive.</p>
            </Card>
          </div>
          <Card title="Recent device blocks and audits" action={<Link className="text-sm text-sky-700" href="/threat-intel/matches">All matches</Link>}>
            {o.recent_device_events.length === 0 ? <Empty message="No device has blocked or reported an indicator in the last 7 days." /> : (
              <table className="w-full text-sm">
                <thead><tr className="text-left text-slate-500"><th className="py-1">When</th><th>Device</th><th>Layer</th><th>What</th><th>Outcome</th></tr></thead>
                <tbody>{o.recent_device_events.map((e: any) => (
                  <tr key={e.id} className="border-t border-slate-100"><td className="py-1 text-xs">{formatTime(e.occurred_at)}</td><td>{e.hostname ?? e.device_id}</td><td>{e.layer}</td>
                    <td className="mono text-xs break-all">{e.domain ?? e.destination_ip ?? e.file_path}</td>
                    <td>{e.auto_quarantine?.status ?? e.response_status}</td></tr>))}</tbody>
              </table>)}
          </Card>
          <Card title="Exploited vulnerabilities (context)">
            {o.kev_context.available === false ? <p className="text-sm text-slate-500">The CISA KEV catalogue has not been imported (vuln-intel).</p> : (
              <p className="text-sm">CISA KEV: {o.kev_context.entries} entries (latest added {o.kev_context.latest_added ? String(o.kev_context.latest_added).slice(0, 10) : '—'}).
                {' '}{o.kev_context.open_kev_findings} open findings on {o.kev_context.devices_with_kev} device(s) are known-exploited. <Link className="text-sky-700" href="/vulnerability">Vulnerability</Link></p>)}
          </Card>
        </>
      )}
    </TiShell>
  );
}

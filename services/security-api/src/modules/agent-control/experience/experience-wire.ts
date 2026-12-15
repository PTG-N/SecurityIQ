/**
 * Digital experience monitoring (decision 14, batch D1;
 * docs/agent/EXPERIENCE.md): the server mirror of the agent's `experience`
 * section rules, the mapping of experience events onto rollup rows, the
 * explainable score and the alert rules. Pure functions only.
 */
import { X509Certificate } from 'node:crypto';
import { isIP } from 'node:net';

const isObj = (v: unknown): v is Record<string, any> => !!v && typeof v === 'object' && !Array.isArray(v);

export class ExperienceInputError extends Error {}

// ── Policy section (mirror of internal/modules/experience/config.go) ───────

const SECTION_KEYS = new Set(['enabled', 'sample_interval', 'report_interval', 'probe_interval', 'probe_timeout', 'collect_network',
  'collect_crashes', 'collect_boot', 'access_proxy', 'ca_certificates_pem', 'targets']);
const TARGET_KEYS = new Set(['id', 'name', 'url', 'method', 'via_access', 'expect_status', 'slow_ms', 'max_body_bytes']);
const ID_RE = /^[a-z0-9][a-z0-9._-]{0,63}$/;
export const MAX_TARGETS = 32;

/** Go duration strings as the agent accepts them (units ns..h), in ms. */
export function parseGoDuration(v: string): number | null {
  if (!/^(\d+(\.\d+)?(ns|us|µs|ms|s|m|h))+$/.test(v)) return null;
  const unit: Record<string, number> = { ns: 1e-6, us: 1e-3, 'µs': 1e-3, ms: 1, s: 1000, m: 60000, h: 3600000 };
  let total = 0;
  for (const m of v.matchAll(/(\d+(?:\.\d+)?)(ns|us|µs|ms|s|m|h)/g)) total += Number(m[1]) * unit[m[2]];
  return total;
}

function durationErr(errs: string[], name: string, v: unknown, min: number, max: number): number | null {
  if (v === undefined || v === '') return null;
  if (typeof v !== 'string') { errs.push(`${name} must be a duration string`); return null; }
  const ms = parseGoDuration(v);
  if (ms === null) { errs.push(`${name}: bad duration ${JSON.stringify(v)}`); return null; }
  if (ms < min || ms > max) errs.push(`${name} ${v} out of range`);
  return ms;
}

const printable = (s: string) => !/[\u0000-\u001f\u007f-\u009f]/.test(s);

/** The agent's URL rules (EXPERIENCE.md section 2). */
export function checkTargetUrl(raw: unknown): string | null {
  if (typeof raw !== 'string' || !raw) return 'url is required';
  if (raw.length > 2048) return 'url longer than 2048 characters';
  if (/[\s\\]/.test(raw) || !printable(raw)) return 'url has spaces, backslashes or control characters';
  if (raw.includes('#')) return 'url must not have a fragment';
  let u: URL;
  try { u = new URL(raw); } catch { return 'url does not parse'; }
  if (u.protocol !== 'https:') return 'url must be https://';
  if (u.username || u.password || /^https:\/\/[^/]*@/.test(raw)) return 'url must not carry user information';
  if (!u.hostname) return 'url has no host';
  if (u.port && (Number(u.port) < 1 || Number(u.port) > 65535)) return 'bad port';
  return null;
}

function isLoopbackHostPort(v: string): boolean {
  const m = /^(?:\[([^\]]+)\]|([^:]+)):(\d{1,5})$/.exec(v);
  if (!m) return false;
  const host = m[1] ?? m[2];
  const port = Number(m[3]);
  if (port < 1 || port > 65535) return false;
  if (isIP(host) === 4) return host.startsWith('127.');
  if (isIP(host) === 6) return host === '::1' || host === '0:0:0:0:0:0:0:1';
  return false;
}

function checkCAs(pemText: string): string | null {
  if (pemText.length > 64 * 1024) return 'larger than 64 KiB';
  const blocks: string[] = pemText.match(/-----BEGIN [^-]+-----[\s\S]*?-----END [^-]+-----/g) ?? [];
  const rest = blocks.reduce((s, b) => s.replace(b, ''), pemText).trim();
  if (rest) return 'data that is not a PEM certificate';
  if (!blocks.length) return 'no certificate';
  if (blocks.length > 16) return `${blocks.length} certificates, at most 16`;
  for (const b of blocks) {
    if (!b.startsWith('-----BEGIN CERTIFICATE-----')) return 'unexpected PEM block';
    try {
      const c = new X509Certificate(b);
      if (!c.ca) return `certificate ${c.subject.replace(/\n/g, ', ')} is not a CA certificate`;
    } catch { return 'a certificate does not parse'; }
  }
  return null;
}

export interface ExperienceSummary {
  enabled: boolean;
  targets: Array<{ id: string; name: string; host: string; via_access: boolean; slow_ms: number }>;
  sample_interval: string; report_interval: string; probe_interval: string;
}

/**
 * Validate a section as the agent does (strict: unknown keys refused), so
 * nothing the agents would refuse is signed. Returns the errors.
 */
export function validateExperiencePolicy(doc: unknown): string[] {
  const errs: string[] = [];
  if (doc === null || doc === undefined) return errs;
  if (!isObj(doc)) return ['the experience section must be an object'];
  for (const k of Object.keys(doc)) if (!SECTION_KEYS.has(k)) errs.push(`unknown key ${k}`);
  for (const k of ['enabled', 'collect_network', 'collect_crashes', 'collect_boot']) {
    if (doc[k] !== undefined && typeof doc[k] !== 'boolean') errs.push(`${k} must be true or false`);
  }
  const sample = durationErr(errs, 'sample_interval', doc.sample_interval, 15000, 300000) ?? 60000;
  const report = durationErr(errs, 'report_interval', doc.report_interval, 60000, 3600000) ?? 300000;
  if (report < sample) errs.push('report_interval is shorter than sample_interval');
  durationErr(errs, 'probe_interval', doc.probe_interval, 60000, 3600000);
  durationErr(errs, 'probe_timeout', doc.probe_timeout, 1000, 30000);
  if (doc.access_proxy !== undefined && doc.access_proxy !== '' && (typeof doc.access_proxy !== 'string' || !isLoopbackHostPort(doc.access_proxy))) {
    errs.push('access_proxy must be a loopback host:port');
  }
  if (doc.ca_certificates_pem !== undefined && doc.ca_certificates_pem !== '') {
    const e = typeof doc.ca_certificates_pem === 'string' ? checkCAs(doc.ca_certificates_pem) : 'must be a string';
    if (e) errs.push(`ca_certificates_pem: ${e}`);
  }
  if (doc.targets !== undefined) {
    if (!Array.isArray(doc.targets)) errs.push('targets must be a list');
    else {
      if (doc.targets.length > MAX_TARGETS) errs.push(`${doc.targets.length} targets, at most ${MAX_TARGETS}`);
      const seen = new Set<string>();
      doc.targets.forEach((t: unknown, i: number) => {
        const at = `targets[${i}]`;
        if (!isObj(t)) { errs.push(`${at} must be an object`); return; }
        for (const k of Object.keys(t)) if (!TARGET_KEYS.has(k)) errs.push(`${at}: unknown key ${k}`);
        if (typeof t.id !== 'string' || !ID_RE.test(t.id)) errs.push(`${at}: id must match ${ID_RE}`);
        else if (seen.has(t.id)) errs.push(`${at}: duplicate id ${t.id}`);
        else seen.add(t.id);
        if (t.name !== undefined && (typeof t.name !== 'string' || t.name.length > 128 || !printable(t.name))) errs.push(`${at}: name must be at most 128 printable characters`);
        const ue = checkTargetUrl(t.url);
        if (ue) errs.push(`${at}: ${ue}`);
        if (t.method !== undefined && t.method !== '' && t.method !== 'GET' && t.method !== 'HEAD') errs.push(`${at}: method must be GET or HEAD`);
        if (t.via_access !== undefined && typeof t.via_access !== 'boolean') errs.push(`${at}: via_access must be true or false`);
        if (t.expect_status !== undefined) {
          if (!Array.isArray(t.expect_status) || t.expect_status.length > 16
              || t.expect_status.some((c: unknown) => !Number.isInteger(c) || (c as number) < 100 || (c as number) > 599)) {
            errs.push(`${at}: expect_status must be at most 16 codes 100-599`);
          }
        }
        if (t.slow_ms !== undefined && t.slow_ms !== 0 && (!Number.isInteger(t.slow_ms) || t.slow_ms < 50 || t.slow_ms > 60000)) errs.push(`${at}: slow_ms out of range 50-60000`);
        if (t.max_body_bytes !== undefined && (!Number.isInteger(t.max_body_bytes) || t.max_body_bytes < 0 || t.max_body_bytes > 1048576)) {
          errs.push(`${at}: max_body_bytes out of range 0-1048576`);
        }
      });
    }
  }
  return errs;
}

export function summariseExperiencePolicy(doc: unknown): ExperienceSummary {
  const d = isObj(doc) ? doc : {};
  const targets = Array.isArray(d.targets) ? d.targets.filter(isObj) : [];
  return {
    enabled: d.enabled === true,
    sample_interval: d.sample_interval || '60s', report_interval: d.report_interval || '5m', probe_interval: d.probe_interval || '5m',
    targets: targets.map((t) => {
      let host = '';
      try { host = new URL(String(t.url)).hostname; } catch { host = ''; }
      return { id: String(t.id), name: String(t.name ?? ''), host, via_access: t.via_access === true, slow_ms: Number(t.slow_ms) || 1000 };
    }),
  };
}

// ── Events → rows ───────────────────────────────────────────────────────────

/** A finite number within [min, max], else null (never invented). */
function num(v: unknown, min: number, max: number): number | null {
  return typeof v === 'number' && Number.isFinite(v) && v >= min && v <= max ? v : null;
}
function int(v: unknown, min: number, max: number): number {
  return typeof v === 'number' && Number.isInteger(v) && v >= min && v <= max ? v : 0;
}
function str(v: unknown, max: number, re?: RegExp): string | null {
  if (typeof v !== 'string' || !v || v.length > max || !printable(v)) return null;
  return re && !re.test(v) ? null : v;
}
function time(v: unknown): string | null {
  if (typeof v !== 'string') return null;
  const t = Date.parse(v);
  return Number.isFinite(t) ? new Date(t).toISOString() : null;
}

export interface SampleRow {
  window_start: string; window_end: string; platform: string | null; os_build: string | null;
  cpu_avg_pct: number | null; cpu_max_pct: number | null; mem_avg_pct: number | null; mem_max_pct: number | null;
  disk_used_pct: number | null; disk_queue_avg: number | null; battery_health_pct: number | null;
  boot_ms: number | null; logon_ms: number | null; crashes: number; hangs: number;
  network_kind: string | null; gateway_subnet: string | null; gateway_rtt_ms: number | null; gateway_loss_pct: number | null;
  dns_ms: number | null; dns_ok: boolean | null; wifi_signal_pct: number | null;
  crash_apps: Array<{ app: string; crashes: number; hangs: number }>;
  metrics: Record<string, unknown>;
}

const SUBNET_RE = /^\d{1,3}\.\d{1,3}\.\d{1,3}\.0\/24$/;
const KINDS = new Set(['wifi', 'wired', 'none', 'unknown']);
const DAY = 86400000;

/** Map an experience_sample raw_event onto a row, or a reason to reject it. */
export function sampleRow(raw: unknown, occurredAt: string): SampleRow | string {
  if (!isObj(raw)) return 'experience_sample needs raw_event';
  const end = time(raw.window_end) ?? time(occurredAt);
  const start = time(raw.window_start) ?? end;
  if (!start || !end || Date.parse(end) < Date.parse(start) || Date.parse(end) - Date.parse(start) > DAY) {
    return 'experience_sample window_start/window_end missing or inconsistent';
  }
  const apps = Array.isArray(raw.crash_apps) ? raw.crash_apps.slice(0, 21).filter(isObj).map((a) => ({
    app: str(a.app, 64) ?? 'unknown', crashes: int(a.crashes, 0, 100000), hangs: int(a.hangs, 0, 100000),
  })) : [];
  const pct = (v: unknown) => num(v, 0, 100);
  // metrics keeps the documented keys only (EXPERIENCE.md section 1).
  const metrics: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(raw)) {
    if (k === 'crash_apps') continue;
    if (typeof v === 'number' || typeof v === 'boolean') metrics[k] = v;
    else if (typeof v === 'string' && v.length <= 128) metrics[k] = v;
    else if (k === 'unavailable' && Array.isArray(v)) metrics[k] = v.filter((x) => typeof x === 'string' && x.length <= 64).slice(0, 32);
  }
  return {
    window_start: start, window_end: end,
    platform: str(raw.platform, 16, /^[a-z]+$/), os_build: str(raw.os_build, 128),
    cpu_avg_pct: pct(raw.cpu_avg_pct), cpu_max_pct: pct(raw.cpu_max_pct), mem_avg_pct: pct(raw.mem_avg_pct), mem_max_pct: pct(raw.mem_max_pct),
    disk_used_pct: pct(raw.disk_used_pct), disk_queue_avg: num(raw.disk_queue_avg, 0, 100000), battery_health_pct: pct(raw.battery_health_pct),
    boot_ms: num(raw.boot_ms, 0, 7 * DAY), logon_ms: num(raw.logon_ms, 0, DAY),
    crashes: int(raw.crashes, 0, 100000), hangs: int(raw.hangs, 0, 100000),
    network_kind: typeof raw.network_kind === 'string' && KINDS.has(raw.network_kind) ? raw.network_kind : null,
    gateway_subnet: str(raw.gateway_subnet, 32, SUBNET_RE), gateway_rtt_ms: num(raw.gateway_rtt_ms, 0, 60000),
    gateway_loss_pct: pct(raw.gateway_loss_pct), dns_ms: num(raw.dns_ms, 0, 60000),
    dns_ok: typeof raw.dns_ok === 'boolean' ? raw.dns_ok : null, wifi_signal_pct: pct(raw.wifi_signal_pct),
    crash_apps: apps, metrics,
  };
}

export interface ProbeRow {
  target_id: string; host: string; via: 'direct' | 'access_gateway'; ok: boolean; status: number;
  dns_ms: number | null; connect_ms: number | null; tls_ms: number | null; ttfb_ms: number | null; total_ms: number | null;
  slow: boolean; error: string | null; observed_at: string;
}

const PROBE_ERRORS = new Set(['dns', 'connect', 'tls', 'timeout', 'proxy', 'redirect_off_host', 'status', 'budget', 'other']);
const HOST_RE = /^[A-Za-z0-9.:_-]{1,253}$/;

/** Map an experience_probe raw_event onto one row per target. */
export function probeRows(raw: unknown, occurredAt: string): ProbeRow[] | string {
  if (!isObj(raw) || !Array.isArray(raw.results)) return 'experience_probe needs raw_event.results';
  if (raw.results.length > MAX_TARGETS) return `experience_probe has more than ${MAX_TARGETS} results`;
  const at = time(raw.started_at) ?? time(occurredAt);
  if (!at) return 'experience_probe started_at missing';
  const out: ProbeRow[] = [];
  const seen = new Set<string>();
  for (const r of raw.results) {
    if (!isObj(r)) return 'experience_probe result is not an object';
    const id = str(r.target_id, 64, ID_RE);
    if (!id || seen.has(id)) return 'experience_probe target_id missing, invalid or repeated';
    seen.add(id);
    const ms = (v: unknown) => num(v, 0, 600000);
    out.push({
      target_id: id, host: str(r.host, 253, HOST_RE) ?? 'unknown', via: r.via === 'access_gateway' ? 'access_gateway' : 'direct',
      ok: r.ok === true, status: int(r.status, 0, 999), dns_ms: ms(r.dns_ms), connect_ms: ms(r.connect_ms), tls_ms: ms(r.tls_ms),
      ttfb_ms: ms(r.ttfb_ms), total_ms: ms(r.total_ms), slow: r.slow === true,
      error: typeof r.error === 'string' && r.error ? (PROBE_ERRORS.has(r.error) ? r.error : 'other') : null, observed_at: at,
    });
  }
  return out;
}

// ── Score (EXPERIENCE.md section 5) ─────────────────────────────────────────

/** 100 at or better than good, 0 at or worse than bad, linear between. */
export function ramp(v: number, good: number, bad: number): number {
  if (good < bad) {
    if (v <= good) return 100;
    if (v >= bad) return 0;
    return (100 * (bad - v)) / (bad - good);
  }
  if (v >= good) return 100;
  if (v <= bad) return 0;
  return (100 * (v - bad)) / (good - bad);
}

export interface ScoreInput {
  cpu_avg?: number | null; mem_avg?: number | null; disk_used?: number | null; disk_queue?: number | null;
  crashes_24h?: number | null; boot_ms?: number | null; battery_health?: number | null;
  gateway_rtt?: number | null; gateway_loss?: number | null; dns_ms?: number | null; dns_checks?: number; dns_failures?: number;
  wifi_signal?: number | null;
  probes?: Array<{ target_id: string; n: number; ok: number; slow: number }>;
}

export interface ScoreComponent { name: string; weight: number; score: number; inputs: Record<string, number | null>; detail: string }
export interface Score { score: number | null; band: 'good' | 'fair' | 'poor' | 'no_data'; components: ScoreComponent[]; missing: string[] }

export const WEIGHTS: Record<string, number> = { cpu: 10, memory: 10, disk: 10, stability: 15, boot: 5, battery: 5, network: 20, apps: 25 };

const has = (v: number | null | undefined): v is number => typeof v === 'number' && Number.isFinite(v);
const r1 = (v: number) => Math.round(v * 10) / 10;

export function band(score: number | null): Score['band'] {
  if (score === null) return 'no_data';
  return score >= 80 ? 'good' : score >= 60 ? 'fair' : 'poor';
}

/** The explainable per-device score: every component's input, sub-score and weight. */
export function computeScore(i: ScoreInput): Score {
  const comps: ScoreComponent[] = [];
  const add = (name: string, score: number, inputs: Record<string, number | null>, detail: string) =>
    comps.push({ name, weight: WEIGHTS[name], score: r1(score), inputs, detail });
  if (has(i.cpu_avg)) add('cpu', ramp(i.cpu_avg, 50, 95), { cpu_avg_pct: r1(i.cpu_avg) }, 'average CPU over the hour: 100 at <= 50 %, 0 at >= 95 %');
  if (has(i.mem_avg)) add('memory', ramp(i.mem_avg, 70, 95), { mem_avg_pct: r1(i.mem_avg) }, 'average memory in use: 100 at <= 70 %, 0 at >= 95 %');
  if (has(i.disk_used) || has(i.disk_queue)) {
    const parts = [has(i.disk_used) ? ramp(i.disk_used, 80, 98) : 100, has(i.disk_queue) ? ramp(i.disk_queue, 1, 8) : 100];
    add('disk', Math.min(...parts), { disk_used_pct: has(i.disk_used) ? r1(i.disk_used) : null, disk_queue_avg: has(i.disk_queue) ? r1(i.disk_queue) : null },
      'lower of volume use (<= 80 % good, >= 98 % bad) and disk queue (<= 1 good, >= 8 bad)');
  }
  if (has(i.crashes_24h)) add('stability', ramp(i.crashes_24h, 0, 10), { crashes_and_hangs_24h: i.crashes_24h }, 'crashes and hangs in 24 h: 100 at 0, 0 at >= 10');
  if (has(i.boot_ms)) add('boot', ramp(i.boot_ms, 60000, 300000), { boot_ms: r1(i.boot_ms) }, 'latest boot in 7 days: 100 at <= 60 s, 0 at >= 300 s');
  if (has(i.battery_health)) add('battery', ramp(i.battery_health, 80, 40), { battery_health_pct: r1(i.battery_health) }, 'battery capacity vs design: 100 at >= 80 %, 0 at <= 40 %');
  const net: number[] = [];
  const netIn: Record<string, number | null> = {};
  if (has(i.gateway_rtt)) { net.push(ramp(i.gateway_rtt, 10, 200)); netIn.gateway_rtt_ms = r1(i.gateway_rtt); }
  if (has(i.gateway_loss)) { net.push(ramp(i.gateway_loss, 0, 20)); netIn.gateway_loss_pct = r1(i.gateway_loss); }
  if ((i.dns_checks ?? 0) > 0) {
    const okShare = 1 - (i.dns_failures ?? 0) / (i.dns_checks as number);
    const dnsScore = has(i.dns_ms) ? ramp(i.dns_ms, 50, 1000) : 0;
    net.push(dnsScore * okShare);
    netIn.dns_ms = has(i.dns_ms) ? r1(i.dns_ms) : null;
    netIn.dns_failed_share = r1(1 - okShare);
  }
  if (has(i.wifi_signal)) { net.push(ramp(i.wifi_signal, 70, 20)); netIn.wifi_signal_pct = r1(i.wifi_signal); }
  if (net.length) add('network', net.reduce((a, b) => a + b, 0) / net.length, netIn, 'average of gateway RTT, gateway loss, DNS time (failures count as bad) and Wi-Fi signal');
  const probes = (i.probes ?? []).filter((p) => p.n > 0);
  if (probes.length) {
    const per = probes.map((p) => ramp((100 * p.ok) / p.n, 100, 50) * (1 - 0.5 * (p.slow / p.n)));
    const inputs: Record<string, number | null> = {};
    for (const p of probes) inputs[`${p.target_id}_success_pct`] = r1((100 * p.ok) / p.n);
    add('apps', per.reduce((a, b) => a + b, 0) / per.length, inputs, 'per target: success rate (100 % good, <= 50 % bad) x (1 - half the share of slow results), averaged');
  }
  const totalW = comps.reduce((a, c) => a + c.weight, 0);
  const score = totalW ? Math.round(comps.reduce((a, c) => a + c.weight * c.score, 0) / totalW) : null;
  return { score, band: band(score), components: comps, missing: Object.keys(WEIGHTS).filter((n) => !comps.some((c) => c.name === n)) };
}

// ── Alerts (EXPERIENCE.md section 7) ───────────────────────────────────────

export type AlertKind = 'probe_degraded' | 'probe_slow' | 'score_degraded';
export interface DesiredAlert { kind: AlertKind; group_key: string; subject: string; detail: Record<string, unknown> }
export interface OpenAlert { kind: AlertKind; group_key: string; subject: string }

export const SCORE_OPEN_BELOW = 60;
export const SCORE_RESOLVE_AT = 65;

/** The latest result of each device for each target (last 15 minutes). */
export interface LatestProbe { group_key: string; target_id: string; device_id: string; ok: boolean; slow: boolean; error: string | null; status: number }
export interface GroupScore { group_key: string; devices: number; avg_score: number }

/**
 * Which alerts should be open now. score_degraded has hysteresis: an open
 * one stays open until the average reaches SCORE_RESOLVE_AT.
 */
export function desiredAlerts(latest: LatestProbe[], groups: GroupScore[], open: OpenAlert[]): DesiredAlert[] {
  const out: DesiredAlert[] = [];
  const byKey = new Map<string, LatestProbe[]>();
  for (const p of latest) {
    const k = `${p.group_key}\u0000${p.target_id}`;
    byKey.set(k, [...(byKey.get(k) ?? []), p]);
  }
  for (const list of byKey.values()) {
    const { group_key, target_id } = list[0];
    const failed = list.filter((p) => !p.ok);
    const slow = list.filter((p) => p.ok && p.slow);
    const errors: Record<string, number> = {};
    for (const p of failed) errors[p.error ?? 'other'] = (errors[p.error ?? 'other'] ?? 0) + 1;
    const detail = { devices: list.length, failed: failed.length, slow: slow.length, errors,
      statuses: [...new Set(failed.map((p) => p.status).filter((s) => s > 0))].slice(0, 5) };
    if (failed.length * 2 >= list.length) out.push({ kind: 'probe_degraded', group_key, subject: target_id, detail });
    else if (slow.length * 2 >= list.length) out.push({ kind: 'probe_slow', group_key, subject: target_id, detail });
  }
  const openScore = new Set(open.filter((a) => a.kind === 'score_degraded').map((a) => a.group_key));
  for (const g of groups) {
    if (g.devices < 1) continue;
    const isOpen = openScore.has(g.group_key);
    if (g.avg_score < SCORE_OPEN_BELOW || (isOpen && g.avg_score < SCORE_RESOLVE_AT)) {
      out.push({ kind: 'score_degraded', group_key: g.group_key, subject: '', detail: { devices: g.devices, avg_score: Math.round(g.avg_score) } });
    }
  }
  return out;
}

/** The device group as an alert / rollup key ('' = no group). */
export const groupKey = (g: string | null | undefined) => (g ? String(g).slice(0, 64) : '');

/**
 * Event store configuration (docs/agent/EVENT-PIPELINE.md section 9).
 *
 *   AGENT_EVENT_STORE=postgres   (default) everything in security_event, as before
 *   AGENT_EVENT_STORE=pipeline   raw telemetry through the ingest service, NATS
 *                                JetStream and ClickHouse; reads from ClickHouse
 *
 * Pipeline mode fails closed: a missing URL, token or password stops the API
 * at start-up instead of quietly falling back to PostgreSQL.
 */
import { readFileSync } from 'node:fs';

export type EventStoreMode = 'postgres' | 'pipeline';

export interface EventStoreConfig {
  mode: EventStoreMode;
  ingestUrl: string;
  ingestToken: string;
  clickhouseUrl: string;
  clickhouseUser: string;
  clickhousePassword: string;
  clickhouseDatabase: string;
  /** Per-query time limit for reads (seconds). */
  queryTimeoutSeconds: number;
}

export const EVENT_STORE_CONFIG = Symbol('EVENT_STORE_CONFIG');

function secret(env: NodeJS.ProcessEnv, key: string, read: (p: string) => string): string {
  const p = env[key];
  if (!p) throw new Error(`${key} is required when AGENT_EVENT_STORE=pipeline`);
  let v: string;
  try {
    v = read(p).trim();
  } catch (err) {
    throw new Error(`${key}: cannot read ${p}: ${(err as Error).message}`);
  }
  if (v.length < 16) throw new Error(`${key}: the secret in ${p} is missing or shorter than 16 characters`);
  return v;
}

function url(env: NodeJS.ProcessEnv, key: string, production: boolean): string {
  const v = (env[key] ?? '').trim().replace(/\/+$/, '');
  if (!v) throw new Error(`${key} is required when AGENT_EVENT_STORE=pipeline`);
  let u: URL;
  try {
    u = new URL(v);
  } catch {
    throw new Error(`${key} is not a URL`);
  }
  if (u.protocol !== 'https:' && u.protocol !== 'http:') throw new Error(`${key} must be http(s)`);
  if (production && u.protocol !== 'https:' && env.EVENT_PIPELINE_PRIVATE_HTTP !== 'true') {
    throw new Error(`${key} must be https in production (or set EVENT_PIPELINE_PRIVATE_HTTP=true for a private network)`);
  }
  if (u.username || u.password) throw new Error(`${key} must not carry credentials`);
  return v;
}

export function loadEventStoreConfig(env: NodeJS.ProcessEnv = process.env, read: (p: string) => string = (p) => readFileSync(p, 'utf8')): EventStoreConfig {
  const raw = (env.AGENT_EVENT_STORE ?? 'postgres').trim().toLowerCase();
  if (raw !== 'postgres' && raw !== 'pipeline') throw new Error(`AGENT_EVENT_STORE must be "postgres" or "pipeline", not "${raw}"`);
  const base: EventStoreConfig = {
    mode: raw, ingestUrl: '', ingestToken: '', clickhouseUrl: '', clickhouseUser: '', clickhousePassword: '',
    clickhouseDatabase: 'siq', queryTimeoutSeconds: 30,
  };
  if (raw === 'postgres') return base;
  const production = env.NODE_ENV === 'production';
  const db = (env.CLICKHOUSE_DATABASE ?? 'siq').trim();
  if (!/^[a-z][a-z0-9_]{0,62}$/.test(db)) throw new Error('CLICKHOUSE_DATABASE is not a valid name');
  const user = (env.CLICKHOUSE_USER ?? 'siq_reader').trim();
  if (!/^[A-Za-z0-9_]{1,64}$/.test(user)) throw new Error('CLICKHOUSE_USER is not a valid user name');
  const timeout = Number(env.CLICKHOUSE_QUERY_TIMEOUT_SECONDS ?? 30);
  if (!Number.isInteger(timeout) || timeout < 1 || timeout > 120) throw new Error('CLICKHOUSE_QUERY_TIMEOUT_SECONDS must be 1 to 120');
  return {
    mode: 'pipeline',
    ingestUrl: url(env, 'INGEST_URL', production),
    ingestToken: secret(env, 'INGEST_TOKEN_FILE', read),
    clickhouseUrl: url(env, 'CLICKHOUSE_URL', production),
    clickhouseUser: user,
    clickhousePassword: secret(env, 'CLICKHOUSE_PASSWORD_FILE', read),
    clickhouseDatabase: db,
    queryTimeoutSeconds: timeout,
  };
}

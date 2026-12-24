import { loadEventStoreConfig } from './event-store.config';

const files: Record<string, string> = { '/s/ingest': 'ingest-token-0123456789abcdef', '/s/ch': 'reader-password-0123456789', '/s/short': 'x' };
const read = (p: string) => { if (!(p in files)) throw new Error('ENOENT'); return files[p]; };
const pipeline = { AGENT_EVENT_STORE: 'pipeline', INGEST_URL: 'http://ingest:8080', INGEST_TOKEN_FILE: '/s/ingest',
  CLICKHOUSE_URL: 'http://clickhouse:8123', CLICKHOUSE_PASSWORD_FILE: '/s/ch' };

describe('event store configuration', () => {
  it('defaults to PostgreSQL', () => {
    expect(loadEventStoreConfig({}, read).mode).toBe('postgres');
  });
  it('loads pipeline mode with its secrets', () => {
    const c = loadEventStoreConfig(pipeline, read);
    expect(c).toMatchObject({ mode: 'pipeline', ingestToken: files['/s/ingest'], clickhouseUser: 'siq_reader', clickhouseDatabase: 'siq' });
  });
  it('fails closed on anything missing or weak', () => {
    for (const k of ['INGEST_URL', 'INGEST_TOKEN_FILE', 'CLICKHOUSE_URL', 'CLICKHOUSE_PASSWORD_FILE']) {
      const env: any = { ...pipeline }; delete env[k];
      expect(() => loadEventStoreConfig(env, read)).toThrow(k);
    }
    expect(() => loadEventStoreConfig({ ...pipeline, INGEST_TOKEN_FILE: '/s/short' }, read)).toThrow(/shorter/);
    expect(() => loadEventStoreConfig({ ...pipeline, INGEST_TOKEN_FILE: '/s/missing' }, read)).toThrow(/cannot read/);
    expect(() => loadEventStoreConfig({ ...pipeline, CLICKHOUSE_URL: 'http://u:p@clickhouse:8123' }, read)).toThrow(/credentials/);
    expect(() => loadEventStoreConfig({ AGENT_EVENT_STORE: 'mongo' }, read)).toThrow(/postgres/);
    expect(() => loadEventStoreConfig({ ...pipeline, CLICKHOUSE_DATABASE: 'siq; DROP' }, read)).toThrow();
  });
  it('requires https in production unless the network is declared private', () => {
    expect(() => loadEventStoreConfig({ ...pipeline, NODE_ENV: 'production' }, read)).toThrow(/https/);
    expect(loadEventStoreConfig({ ...pipeline, NODE_ENV: 'production', EVENT_PIPELINE_PRIVATE_HTTP: 'true' }, read).mode).toBe('pipeline');
  });
});

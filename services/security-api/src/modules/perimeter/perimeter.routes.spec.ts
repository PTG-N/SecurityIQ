import 'reflect-metadata';
import { existsSync, readFileSync } from 'fs';
import { dirname, join } from 'path';
import { RequestMethod } from '@nestjs/common';
import { GUARDS_METADATA, METHOD_METADATA, PATH_METADATA } from '@nestjs/common/constants';
import { CAPABILITY_KEY } from '../../common/auth/capabilities.guard';
import { DataSecurityController } from '../data-security/data-security.controller';
import { DlpController, NetworkSecurityController, PerimeterController, PerimeterGatewayController } from './perimeter.controller';

function scopeTsv(): string | null {
  let dir = __dirname;
  for (let i = 0; i < 10; i++) {
    const p = join(dir, 'docs/agent/scope/endpoints.tsv');
    if (existsSync(p)) return readFileSync(p, 'utf8');
    dir = dirname(dir);
  }
  return null;
}

const CONTROLLERS = [PerimeterController, NetworkSecurityController, DlpController, PerimeterGatewayController, DataSecurityController];

/** Every route of these controllers: "METHOD /path" -> handler metadata. */
function routes() {
  const out = new Map<string, { caps?: string[]; guarded: boolean }>();
  for (const c of CONTROLLERS) {
    const base = String(Reflect.getMetadata(PATH_METADATA, c) ?? '').replace(/^\/|\/$/g, '');
    for (const name of Object.getOwnPropertyNames(c.prototype)) {
      const h = (c.prototype as any)[name];
      if (name === 'constructor' || typeof h !== 'function') continue;
      const path = Reflect.getMetadata(PATH_METADATA, h);
      const method = Reflect.getMetadata(METHOD_METADATA, h);
      if (path === undefined || method === undefined) continue;
      const full = `/${[base, String(path).replace(/^\/|\/$/g, '')].filter(Boolean).join('/')}`;
      out.set(`${RequestMethod[method]} ${full}`, {
        caps: Reflect.getMetadata(CAPABILITY_KEY, h) ? [Reflect.getMetadata(CAPABILITY_KEY, h)] : undefined,
        guarded: !!(Reflect.getMetadata(GUARDS_METADATA, h) ?? []).length,
      });
    }
  }
  return out;
}

describe('netdata lane routes (decision 15, docs/agent/scope/endpoints.tsv)', () => {
  const tsv = scopeTsv();
  (tsv ? it : it.skip)('every exists/build row of the lane has a route with RBAC or the agent guard', () => {
    const rows = (tsv as string).trim().split('\n').slice(1).map((l) => l.split('\t'))
      .filter((c) => c[4] === 'netdata' && !c[5].startsWith('drop'));
    expect(rows.length).toBe(39);
    const have = routes();
    const missing: string[] = [];
    for (const [method, path, , , , , neutral] of rows) {
      const key = `${method} ${(neutral || path).trim()}`;
      const r = have.get(key);
      if (!r) { missing.push(key); continue; }
      expect([key, !!r.caps?.length || r.guarded]).toEqual([key, true]);
    }
    expect(missing).toEqual([]);
  });

  it('the access-log ingest and the gateway ACL question are agent-authenticated, not operator routes', () => {
    const r = routes();
    expect(r.get('POST /api/v1/integrations/web-gateway/ingest/access-log')).toEqual({ caps: undefined, guarded: true });
    expect(r.get('POST /api/v1/integrations/web-gateway/gateway/acl-check')).toEqual({ caps: undefined, guarded: true });
  });

  it('writes need config:write, publishing agent_policy:publish, approvals response:approve', () => {
    const r = routes();
    expect(r.get('POST /api/v1/integrations/dns-security/rules')?.caps).toEqual(['config:write']);
    expect(r.get('POST /api/v1/integrations/network-security/apply')?.caps).toEqual(['config:write']);
    expect(r.get('POST /api/v1/integrations/web-gateway/publish')?.caps).toEqual(['agent_policy:publish']);
    expect(r.get('POST /api/v1/integrations/dlp/enforcement/:id/approve')?.caps).toEqual(['response:approve']);
  });
});

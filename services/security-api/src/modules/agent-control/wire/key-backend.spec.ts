import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { keyBackendForScoring, normaliseKeyBackend } from './key-backend';

function repoFile(rel: string): string | null {
  let d = __dirname;
  for (let i = 0; i < 10; i++) {
    if (existsSync(join(d, 'proto')) && existsSync(join(d, 'agent'))) return join(d, rel);
    d = join(d, '..');
  }
  return null;
}

describe('key backend (SR-22)', () => {
  it('maps every proto name, number and agent name; unknown is software', () => {
    expect(normaliseKeyBackend('KEY_BACKEND_DPAPI_MACHINE')).toBe('dpapi_machine');
    expect(normaliseKeyBackend(5)).toBe('dpapi_machine');
    expect(normaliseKeyBackend('5')).toBe('dpapi_machine');
    expect(normaliseKeyBackend('dpapi_machine')).toBe('dpapi_machine');
    expect(normaliseKeyBackend('KEY_BACKEND_TPM2')).toBe('tpm2');
    expect(normaliseKeyBackend('KEY_BACKEND_UNSPECIFIED')).toBe('software');
    expect(normaliseKeyBackend(0)).toBe('software');
    expect(normaliseKeyBackend('KEY_BACKEND_SOMETHING_NEW')).toBe('software');
    expect(normaliseKeyBackend('__proto__')).toBe('software');
    expect(normaliseKeyBackend(null)).toBe('software');
  });

  it('scores DPAPI machine scope like software, never as a keystore', () => {
    expect(keyBackendForScoring('KEY_BACKEND_DPAPI_MACHINE')).toBe('software');
    expect(keyBackendForScoring('dpapi_machine')).toBe('software');
    expect(keyBackendForScoring('tpm2')).toBe('tpm2');
    expect(keyBackendForScoring('bogus')).toBe('software');
  });

  const proto = repoFile('proto/securityiq/agent/v1/agent.proto');
  const maybe = proto && existsSync(proto) ? it : it.skip;
  maybe('knows every proto KeyBackend value (and keyBackend() names in agent.go)', () => {
    const text = readFileSync(proto as string, 'utf8');
    const block = text.slice(text.indexOf('enum KeyBackend'), text.indexOf('}', text.indexOf('enum KeyBackend')));
    const values = [...block.matchAll(/(KEY_BACKEND_[A-Z0-9_]+)\s*=\s*(\d+)/g)].map((m) => [m[1], Number(m[2])] as const);
    expect(values.length).toBeGreaterThanOrEqual(6);
    for (const [name, n] of values) {
      if (n === 0) continue;
      expect(normaliseKeyBackend(name)).toBe(normaliseKeyBackend(n));
      if (name !== 'KEY_BACKEND_SOFTWARE') expect(normaliseKeyBackend(name) === 'software').toBe(false);
    }
  });
});

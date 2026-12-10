/**
 * SR-22 cross-check: the key_rotation notice the control plane signs
 * (wire/key-rotation.ts keyRotationSigningBytes, signed by each provider's
 * OLD key) against Go.
 *
 * Until the core lane lands the agent side, `interop/keyrotation_test.go.tmpl`
 * re-implements the signing bytes in Go from the contract text and verifies
 * the signatures with the REAL agent `sigkey`. When the agent tree contains
 * the domain string, this check says so loudly: the core encoding must then
 * be wired in here (it is NOT silently treated as checked).
 *
 * Runs inside interop.ts (after the SR-04 check), or alone:
 *
 *   node --experimental-strip-types --no-warnings \
 *     --import ./services/security-api/src/modules/agent-control/__selfcheck__/register.mjs \
 *     services/security-api/src/modules/agent-control/__selfcheck__/interop-key-rotation.ts
 */
import { strict as assert } from 'node:assert';
import { execFileSync } from 'node:child_process';
import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { KeyVaultCommandKeyProvider } from '../keys/azure-key-vault';
import { FileCommandKeyProvider, generateDevCommandKeyPem } from '../keys/providers';
import type { CommandSigner } from '../keys/providers';
import {
  GOLDEN_KEY_ROTATION, GOLDEN_KEY_ROTATION_BYTES, KEY_ROTATION_SIGNING_DOMAIN, keyRotationSigningBytes,
} from '../wire/key-rotation';
import { verifyCommandSignature } from '../wire/sigkey';
import { fakeKeyVault } from './fake-key-vault';

const TENANT = '11111111-1111-4111-8111-111111111111';

/** Go files of the agent that mention the key-rotation domain (the core lane's implementation, once it lands). */
export function agentKeyRotationFiles(mod: string): string[] {
  const hits: string[] = [];
  const walk = (d: string) => {
    for (const f of readdirSync(d)) {
      const p = join(d, f);
      if (statSync(p).isDirectory()) { if (f !== 'keyrotationinterop' && f !== 'interop') walk(p); } else if (p.endsWith('.go')
        && readFileSync(p, 'utf8').includes(KEY_ROTATION_SIGNING_DOMAIN)) hits.push(p.slice(mod.length + 1));
    }
  };
  walk(mod);
  return hits;
}

export async function keyRotationCrossCheck(mod: string, work: string, tmpl: string, ok: (m: string) => void): Promise<void> {
  const keyDir = join(work, 'rotation-keys');
  mkdirSync(keyDir, { recursive: true });
  generateDevCommandKeyPem('Ed25519', join(keyDir, 'ed25519.pem'));
  generateDevCommandKeyPem('ES256', join(keyDir, 'p256.pem'));
  const ed = new FileCommandKeyProvider({ file: join(keyDir, 'ed25519.pem'), production: false, rotationDir: join(keyDir, 'rotated-ed') });
  const p256 = new FileCommandKeyProvider({ file: join(keyDir, 'p256.pem'), production: false, rotationDir: join(keyDir, 'rotated-p256') });
  const vault = fakeKeyVault(TENANT);
  const kv = new KeyVaultCommandKeyProvider({ client: vault.client, keyTemplate: 'siq-command-key-{tenant}', requireHsm: true });

  const vectors: unknown[] = [{
    name: 'golden', device_id: GOLDEN_KEY_ROTATION.deviceId,
    new_public_key: Buffer.from(GOLDEN_KEY_ROTATION.newPublicKeyHex, 'hex').toString('base64'),
    not_before: String(GOLDEN_KEY_ROTATION.notBefore), old_public_key: '', signature: '',
    ts_bytes: keyRotationSigningBytes(GOLDEN_KEY_ROTATION.deviceId, Buffer.from(GOLDEN_KEY_ROTATION.newPublicKeyHex, 'hex'),
      GOLDEN_KEY_ROTATION.notBefore).toString('base64'),
    golden_bytes: GOLDEN_KEY_ROTATION_BYTES,
  }];
  const notBefore = Math.floor(Date.now() / 1000) + 3600;
  const cases: Array<{ name: string; old: CommandSigner; neu: CommandSigner }> = [
    { name: 'file-ed25519 → rotated file key', old: await ed.signerFor(TENANT), neu: await ed.signerForRef(TENANT, await ed.createRotationKey(TENANT)) },
    { name: 'file-p256 → rotated file key', old: await p256.signerFor(TENANT), neu: await p256.signerForRef(TENANT, await p256.createRotationKey(TENANT)) },
    // The production case: the OLD key is the Key Vault HSM key that signs the notice.
    { name: 'keyvault-hsm-p256 → P-256', old: await kv.signerForRef(TENANT, await kv.currentKeyRef(TENANT)), neu: await p256.signerFor(TENANT) },
  ];
  for (const c of cases) {
    const deviceId = 'DEV-0123456789ABCDEF';
    const bytes = keyRotationSigningBytes(deviceId, c.neu.publicKeyBytes(), notBefore);
    const sig = await c.old.sign(bytes);
    assert.ok(verifyCommandSignature(c.old.publicKeyBytes(), bytes, sig), `${c.name}: TS verifies`);
    vectors.push({
      name: c.name, device_id: deviceId, new_public_key: c.neu.publicKeyBytes().toString('base64'), not_before: String(notBefore),
      old_public_key: c.old.publicKeyBytes().toString('base64'), signature: sig.toString('base64'), ts_bytes: bytes.toString('base64'),
    });
  }
  const file = join(work, 'key-rotation-vectors.json');
  writeFileSync(file, JSON.stringify(vectors));
  const pkg = join(mod, 'internal/keyrotationinterop');
  mkdirSync(pkg, { recursive: true });
  writeFileSync(join(pkg, 'keyrotation_test.go'), readFileSync(tmpl));
  let log: string;
  try {
    log = execFileSync('go', ['test', '-count=1', '-v', '-run', '^TestKeyRotationInterop$', './internal/keyrotationinterop/'], {
      cwd: mod, encoding: 'utf8', env: { ...process.env, GOTOOLCHAIN: 'local', GOFLAGS: '-mod=mod', INTEROP_KEY_ROTATION: file },
    });
  } catch (err: any) {
    throw new Error(`go test TestKeyRotationInterop failed:\n${err?.stdout ?? ''}\n${err?.stderr ?? ''}`);
  }
  if (!/--- PASS: TestKeyRotationInterop/.test(log)) throw new Error(log);
  ok(`go+ts: SR-22 key_rotation signing bytes: the golden vector and ${cases.length} notices (Ed25519 file, P-256 file, Key Vault HSM ES256 old keys) `
    + 'are byte-identical to a Go encoding written from the contract text; the REAL agent sigkey verifies each with the old key and refuses the new key, '
    + 'another device, another new key and not_before+1');
  const agentFiles = agentKeyRotationFiles(mod);
  if (agentFiles.length) {
    console.log(`WARN SR-22: the agent now implements key rotation (${agentFiles.join(', ')}); cross-check its own encoding here (not yet wired).`);
  } else {
    ok('note: the agent tree has no key-rotation code yet (core lane); checked against the contract text only');
  }
}

// Standalone run (no import.meta: the API's tsconfig is CommonJS and includes this folder).
if (process.argv[1] && /interop-key-rotation\.ts$/.test(process.argv[1])) {
  const here = dirname(resolve(process.argv[1]));
  let root = process.cwd();
  while (!existsSync(join(root, 'agent/securityiq-agent/go.mod'))) {
    if (dirname(root) === root) throw new Error('run from inside the repository');
    root = dirname(root);
  }
  const work = mkdtempSync(join(tmpdir(), 'siq-keyrot-'));
  const mod = join(work, 'agent');
  let passed = 0;
  cpSync(process.env.INTEROP_AGENT_SRC || join(root, 'agent/securityiq-agent'), mod, { recursive: true });
  keyRotationCrossCheck(mod, work, join(here, 'interop/keyrotation_test.go.tmpl'), (m) => { passed++; console.log(`ok   ${m}`); })
    .then(() => { console.log(`\n${passed} key-rotation interop checks passed`); rmSync(work, { recursive: true, force: true }); })
    .catch((err) => { console.error(`FAIL ${err?.stack ?? err}`); rmSync(work, { recursive: true, force: true }); process.exit(1); });
}

import { generateKeyPairSync } from 'crypto';
import { mkdtempSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { loadAgentControlConfig } from '../agent-control.config';
import { rawPublicKey, verifyEd25519 } from '../wire/ed25519';
import { verifyCommandSignature } from '../wire/sigkey';
import { GOLDEN_ARTIFACT, artifactSigningBytes } from '../wire/canonical';
import { CommandKeyService, CommandKeyUnavailableError } from './command-key.service';
import { generateDevCommandKeyPem } from './providers';

function keyFile(): { path: string; pub: Buffer } {
  const { privateKey } = generateKeyPairSync('ed25519');
  const dir = mkdtempSync(join(tmpdir(), 'siq-key-'));
  const path = join(dir, 'command.pem');
  writeFileSync(path, privateKey.export({ format: 'pem', type: 'pkcs8' }) as string);
  return { path, pub: rawPublicKey(privateKey) };
}

describe('CommandKeyService', () => {
  it('signs with the development key file outside production', async () => {
    const { path, pub } = keyFile();
    const svc = new CommandKeyService(loadAgentControlConfig({ NODE_ENV: 'development', AGENT_COMMAND_KEY_FILE: path }));
    const signer = await svc.signerFor('t');
    expect(signer.algorithm).toBe('Ed25519');
    expect(signer.publicKeyBytes()).toEqual(pub);
    const tbs = artifactSigningBytes(GOLDEN_ARTIFACT);
    expect(verifyEd25519(pub, tbs, await signer.sign(tbs))).toBe(true);
    // SR-07: never a raw signing oracle.
    await expect(signer.sign(Buffer.from('x'))).rejects.toThrow(/signing domain/);
  });

  it('refuses the key file when NODE_ENV=production', async () => {
    const { path } = keyFile();
    const svc = new CommandKeyService(loadAgentControlConfig({ NODE_ENV: 'production', AGENT_COMMAND_KEY_FILE: path }));
    await expect(svc.signerFor('t')).rejects.toBeInstanceOf(CommandKeyUnavailableError);
  });

  it('fails closed with no key and with an unconfigured Key Vault', async () => {
    await expect(new CommandKeyService(loadAgentControlConfig({})).signerFor('t')).rejects.toBeInstanceOf(CommandKeyUnavailableError);
    await expect(new CommandKeyService(loadAgentControlConfig({ AGENT_COMMAND_KEY_PROVIDER: 'kms' })).signerFor('t'))
      .rejects.toThrow(/AGENT_AZURE_KEYVAULT_URL/);
    await expect(new CommandKeyService(loadAgentControlConfig({
      AGENT_COMMAND_KEY_PROVIDER: 'azure-keyvault', AGENT_AZURE_KEYVAULT_URL: 'http://plain.example' })).signerFor('t'))
      .rejects.toBeInstanceOf(CommandKeyUnavailableError);
  });

  it('refuses the key file when the LIVE environment says production, whatever the config says', async () => {
    const { path } = keyFile();
    const svc = new CommandKeyService(loadAgentControlConfig({ NODE_ENV: 'development', AGENT_COMMAND_KEY_FILE: path }));
    const before = process.env.NODE_ENV;
    process.env.NODE_ENV = 'production';
    try {
      await expect(svc.signerFor('t')).rejects.toThrow(/refused when NODE_ENV=production/);
    } finally {
      process.env.NODE_ENV = before;
    }
  });

  it('uses an injected provider instead of configuration', async () => {
    const provider = { name: 'hsm', signerFor: jest.fn(async () => ({ algorithm: 'ES256' as const, publicKeyBytes: () => Buffer.alloc(91), sign: async () => Buffer.alloc(64) })) };
    const svc = new CommandKeyService(loadAgentControlConfig({}), provider);
    await svc.signerFor('tenant-x');
    expect(provider.signerFor).toHaveBeenCalledWith('tenant-x');
  });

  it('signs ES256 (64-byte r||s) with a development P-256 key; command_public_key is DER SPKI', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'siq-key-'));
    const path = join(dir, 'p256.pem');
    generateDevCommandKeyPem('ES256', path);
    const signer = await new CommandKeyService(loadAgentControlConfig({ AGENT_COMMAND_KEY_FILE: path })).signerFor('t');
    expect(signer.algorithm).toBe('ES256');
    expect(signer.publicKeyBytes()).toHaveLength(91);
    const tbs = artifactSigningBytes(GOLDEN_ARTIFACT);
    const sig = await signer.sign(tbs);
    expect(sig).toHaveLength(64);
    expect(verifyCommandSignature(signer.publicKeyBytes(), tbs, sig)).toBe(true);
    // Never overwrites an existing key file.
    expect(() => generateDevCommandKeyPem('Ed25519', path)).toThrow();
  });

  it.each([
    ['P-384', () => generateKeyPairSync('ec', { namedCurve: 'P-384' }).privateKey],
    ['RSA', () => generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey],
  ])('refuses a %s key', async (_name, gen) => {
    const dir = mkdtempSync(join(tmpdir(), 'siq-key-'));
    const path = join(dir, 'k.pem');
    writeFileSync(path, (gen as () => any)().export({ format: 'pem', type: 'pkcs8' }) as string);
    await expect(new CommandKeyService(loadAgentControlConfig({ AGENT_COMMAND_KEY_FILE: path })).signerFor('t'))
      .rejects.toThrow(/Ed25519 or ECDSA P-256/);
  });

  it('refuses azure-keyvault while a deprecated wrapped-key blob is still configured (no silent re-key)', async () => {
    const svc = new CommandKeyService(loadAgentControlConfig({
      AGENT_COMMAND_KEY_PROVIDER: 'azure-keyvault', AGENT_AZURE_KEYVAULT_URL: 'https://v.vault.azure.net',
      AGENT_AZURE_KV_COMMAND_KEY_BLOB: '/kv/command-{tenant}.json' }));
    await expect(svc.signerFor('t')).rejects.toThrow(/azure-keyvault-wrapped/);
  });

  it('selects the deprecated wrapped provider only when named explicitly', () => {
    expect(loadAgentControlConfig({ AGENT_COMMAND_KEY_PROVIDER: 'azure-keyvault-wrapped' }).commandKey.provider).toBe('azure-keyvault-wrapped');
    expect(loadAgentControlConfig({ AGENT_COMMAND_KEY_PROVIDER: 'kms' }).commandKey.provider).toBe('azure-keyvault');
    expect(loadAgentControlConfig({}).azureKeyVault.commandKey).toBe('siq-command-key-{tenant}');
    expect(() => loadAgentControlConfig({ AGENT_DEVICE_CA_PROVIDER: 'azure-keyvault-wrapped' })).toThrow(/unknown key provider/);
  });
});

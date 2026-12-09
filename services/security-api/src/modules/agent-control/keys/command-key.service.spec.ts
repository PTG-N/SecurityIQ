import { generateKeyPairSync } from 'crypto';
import { mkdtempSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { loadAgentControlConfig } from '../agent-control.config';
import { rawPublicKey, verifyEd25519 } from '../wire/ed25519';
import { CommandKeyService, CommandKeyUnavailableError } from './command-key.service';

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
    expect(signer.publicKeyRaw()).toEqual(pub);
    expect(verifyEd25519(pub, Buffer.from('x'), await signer.sign(Buffer.from('x')))).toBe(true);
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
    const provider = { name: 'hsm', signerFor: jest.fn(async () => ({ publicKeyRaw: () => Buffer.alloc(32), sign: async () => Buffer.alloc(64) })) };
    const svc = new CommandKeyService(loadAgentControlConfig({}), provider);
    await svc.signerFor('tenant-x');
    expect(provider.signerFor).toHaveBeenCalledWith('tenant-x');
  });

  it('refuses a non-Ed25519 key', async () => {
    const { privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const dir = mkdtempSync(join(tmpdir(), 'siq-key-'));
    const path = join(dir, 'ec.pem');
    writeFileSync(path, privateKey.export({ format: 'pem', type: 'pkcs8' }) as string);
    await expect(new CommandKeyService(loadAgentControlConfig({ AGENT_COMMAND_KEY_FILE: path })).signerFor('t'))
      .rejects.toThrow(/not Ed25519/);
  });
});

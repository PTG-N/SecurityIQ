import { loadAgentControlConfig } from './agent-control.config';

describe('agent-control config', () => {
  it('fails closed by default: no key provider, no artefact store', () => {
    const c = loadAgentControlConfig({ NODE_ENV: 'development' });
    expect(c.commandKey.provider).toBe('none');
    expect(c.deviceCa.provider).toBe('none');
    expect(c.requireClientCert).toBe(false);
    expect(c.sessionHoldSeconds).toBe(25);
    expect(c.commandLifetimeSeconds).toBeLessThanOrEqual(900);
  });

  it('requires client certificates in production and refuses turning that off', () => {
    expect(loadAgentControlConfig({ NODE_ENV: 'production' }).requireClientCert).toBe(true);
    expect(() => loadAgentControlConfig({ NODE_ENV: 'production', AGENT_REQUIRE_CLIENT_CERT: 'false' })).toThrow();
  });

  it('never holds a poll longer than 25 s or issues commands for longer than 15 min', () => {
    expect(() => loadAgentControlConfig({ AGENT_SESSION_HOLD_SECONDS: '26' })).toThrow();
    expect(() => loadAgentControlConfig({ AGENT_COMMAND_LIFETIME_SECONDS: '901' })).toThrow();
  });

  it('uses the key file only when one is named', () => {
    expect(loadAgentControlConfig({ AGENT_COMMAND_KEY_FILE: '/k.pem' }).commandKey.provider).toBe('file');
    expect(loadAgentControlConfig({ AGENT_COMMAND_KEY_PROVIDER: 'kms' }).commandKey.provider).toBe('azure-keyvault');
    expect(loadAgentControlConfig({ AGENT_DEVICE_CA_PROVIDER: 'azure-keyvault' }).deviceCa.provider).toBe('azure-keyvault');
    expect(() => loadAgentControlConfig({ AGENT_COMMAND_KEY_PROVIDER: 'vault-of-wishes' })).toThrow();
  });

  it('insists on HSM-backed Key Vault keys in production and defaults a 24 h supersede grace', () => {
    expect(loadAgentControlConfig({ NODE_ENV: 'production', AGENT_AZURE_KV_REQUIRE_HSM: 'false' }).azureKeyVault.requireHsm).toBe(true);
    expect(loadAgentControlConfig({ AGENT_AZURE_KV_REQUIRE_HSM: 'false' }).azureKeyVault.requireHsm).toBe(false);
    expect(loadAgentControlConfig({ AGENT_AZURE_KEYVAULT_URL: 'https://v.vault.azure.net/' }).azureKeyVault.url).toBe('https://v.vault.azure.net');
    expect(loadAgentControlConfig({}).certificateSupersedeGraceSeconds).toBe(86400);
  });
});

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

  it('caps software packages at 2 GB by default, configurable, and disables uploads unless tenants are named', () => {
    const d = loadAgentControlConfig({});
    expect(d.softwarePackageMaxBytes).toBe(2 * 1024 ** 3);
    expect(d.softwarePublishTenants).toEqual([]);
    expect(loadAgentControlConfig({ AGENT_SOFTWARE_PACKAGE_MAX_BYTES: '524288000' }).softwarePackageMaxBytes).toBe(500 * 1024 * 1024);
    expect(() => loadAgentControlConfig({ AGENT_SOFTWARE_PACKAGE_MAX_BYTES: '1000' })).toThrow(/out of range/);
    expect(() => loadAgentControlConfig({ AGENT_SOFTWARE_PACKAGE_MAX_BYTES: String(17 * 1024 ** 3) })).toThrow(/out of range/);
    expect(() => loadAgentControlConfig({ AGENT_SOFTWARE_PACKAGE_MAX_BYTES: '2GB' })).toThrow(/out of range/);
    expect(loadAgentControlConfig({ AGENT_SOFTWARE_PUBLISH_TENANTS: ' a , b,' }).softwarePublishTenants).toEqual(['a', 'b']);
  });
});

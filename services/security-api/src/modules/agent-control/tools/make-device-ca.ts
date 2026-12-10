/**
 * Make a tenant's device CA certificate from its non-exportable EC-HSM P-256
 * key in Key Vault or Managed HSM, and optionally store it as the secret the
 * API reads (docs/agent/DEPLOY-SERVER.md, step "Device CA"). Run once per
 * tenant by an operator, never by the API. No node_modules needed:
 *
 *   node --experimental-strip-types --no-warnings \
 *     --import ./services/security-api/src/modules/agent-control/__selfcheck__/register.mjs \
 *     services/security-api/src/modules/agent-control/tools/make-device-ca.ts \
 *     --vault https://<vault>.vault.azure.net --tenant <tenant id> [--az] \
 *     [--secret-vault https://<vault>.vault.azure.net] [--store] [--days 1825] [--out ca.pem]
 *
 * - Reads key `siq-device-ca-<tenant>` (--key-template), which must be an
 *   enabled EC-HSM P-256 key (create it first with `az keyvault key create`).
 * - Builds a self-signed CA certificate (CN "SecurityIQ Device CA <tenant>",
 *   CA:TRUE, keyCertSign + cRLSign), signs it INSIDE the vault (ES256 over its
 *   SHA-256), verifies the signature, and prints the PEM (or writes --out).
 * - --store writes it as secret `siq-device-ca-cert-<tenant>`
 *   (--secret-template) in --secret-vault (default --vault; a Managed HSM has
 *   no secrets, so name a Key Vault there). Needs keys/get + keys/sign on the
 *   key vault and secrets/set on the secret vault for the operator.
 * - Credentials: --az takes an access token from the Azure CLI (`az login`);
 *   otherwise the same chain as the API (AZURE_* variables or a managed identity).
 */
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { AzureCredential, KeyVaultClient, keyVaultName } from '../keys/azure-key-vault';
import type { AccessTokenSource } from '../keys/azure-key-vault';
import { p256SpkiFromXY } from '../wire/sigkey';
import { buildSelfSignedCaWith, ecdsaRawToDer, parseCaCertificate } from '../wire/x509';

function arg(name: string): string | undefined {
  const i = process.argv.indexOf(`--${name}`);
  return i > 0 ? process.argv[i + 1] : undefined;
}
const flag = (name: string) => process.argv.includes(`--${name}`);
const fail = (msg: string): never => { console.error(`make-device-ca: ${msg}`); process.exit(2); };

/** As keys/command-key.service.ts keyVaultResource (that file needs Nest). */
const keyVaultResource = (url: string) => (/\.managedhsm\.azure\.net$/i.test(url) ? 'https://managedhsm.azure.net' : 'https://vault.azure.net');
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

function cliToken(resource: string): AccessTokenSource {
  return {
    getToken: async () => execFileSync('az', ['account', 'get-access-token', '--resource', resource, '--query', 'accessToken', '-o', 'tsv'],
      { encoding: 'utf8', stdio: ['ignore', 'pipe', 'inherit'] }).trim(),
  };
}

function client(url: string): KeyVaultClient {
  const resource = keyVaultResource(url);
  return new KeyVaultClient({ vaultUrl: url, credential: flag('az') ? cliToken(resource) : new AzureCredential({ resource }) });
}

(async () => {
  const vault = (arg('vault') ?? '').replace(/\/+$/, '');
  const tenant = arg('tenant') ?? '';
  if (!vault || !UUID_RE.test(tenant)) fail('--vault https://<vault host> and --tenant <tenant uuid> are required');
  const days = Number(arg('days') ?? 1825);
  if (!Number.isInteger(days) || days < 30 || days > 3650) fail('--days must be 30-3650');
  const keyName = keyVaultName(arg('key-template') ?? 'siq-device-ca-{tenant}', tenant);
  const secretName = keyVaultName(arg('secret-template') ?? 'siq-device-ca-cert-{tenant}', tenant);
  const secretVault = (arg('secret-vault') ?? vault).replace(/\/+$/, '');

  const kv = client(vault);
  const key = await kv.getKey(keyName);
  if (!key.enabled) fail(`key ${keyName} is disabled`);
  if (key.kty !== 'EC-HSM') fail(`key ${keyName} is ${key.kty}, not EC-HSM (create it with --kty EC-HSM --curve P-256)`);
  if (key.crv !== 'P-256' || !key.x || !key.y) fail(`key ${keyName} is not P-256`);
  const spki = p256SpkiFromXY(key.x as Buffer, key.y as Buffer);
  const pem = await buildSelfSignedCaWith(spki, {
    algorithm: 'ecdsa-p256-sha256',
    sign: async (tbs) => ecdsaRawToDer(await kv.sign(key.kid, 'ES256', createHash('sha256').update(tbs).digest())),
  }, `SecurityIQ Device CA ${tenant}`, new Date(), days * 86400);
  // The same parser the API uses must accept it.
  const parsed = parseCaCertificate(Buffer.from(pem, 'utf8'));
  if (parsed.keyAlgorithm !== 'ecdsa-p256') fail('the certificate does not carry a P-256 key');

  const out = arg('out');
  if (out) writeFileSync(out, pem, { mode: 0o644 });
  else process.stdout.write(pem);
  console.error(`make-device-ca: CA certificate for tenant ${tenant} from ${vault}/keys/${keyName}; SHA-256 ${createHash('sha256').update(parsed.der).digest('hex')}`);
  if (flag('store')) {
    await client(secretVault).setSecret(secretName, pem);
    console.error(`make-device-ca: stored as secret ${secretVault}/secrets/${secretName}`);
  } else {
    console.error(`make-device-ca: not stored (add --store, or: az keyvault secret set --vault-name <vault> --name ${secretName} --file <pem>)`);
  }
})().catch((err) => fail((err as Error)?.message ?? String(err)));

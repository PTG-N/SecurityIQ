# Proposal (control-plane lane): Azure Key Vault for the command key and device CA

**Status: RESOLVED by decision 8** (`docs/agent/decisions/2026-12-09-decisions-1-4-8-9.md`).
The agent accepts ES256 (`internal/sigkey`), and the control plane now signs
commands, policy and artefacts with a non-exportable **EC-HSM P-256** key per
tenant (`KeyVaultCommandKeyProvider`, `AGENT_COMMAND_KEY_PROVIDER=azure-keyvault`):
SHA-256 digest → `POST /keys/{name}/{version}/sign` with `alg: ES256` → the
64-byte r||s is the signature; the public key is read once as DER SPKI and is
`command_public_key`. The wrapped-Ed25519 provider below is kept only as a
**deprecated migration path** (`azure-keyvault-wrapped`) for tenants whose
agents pinned an Ed25519 key; such agents must re-enrol to move to the HSM
key. Go interop for all three providers: `__selfcheck__/interop.ts`.
Sections 1–3 are kept as the record of why.

## 1. Finding: Key Vault cannot sign with Ed25519

Azure Key Vault and Azure Managed HSM support RSA, EC (P-256, P-256K, P-384,
P-521) and oct keys. Signing algorithms are RS*/PS* (RSA), ES256/ES256K/
ES384/ES512 (EC) and HS* (oct-HSM). There is **no OKP key type and no EdDSA**,
so `POST /keys/{name}/sign` cannot produce an Ed25519 signature.
(Microsoft Learn, "Key types, algorithms, and operations".) Azure Cloud HSM
(the single-tenant Thales/Marvell service) can hold Ed25519 keys, but only
through PKCS#11 / its OpenSSL engine — a native client in the API process, a
new third-party dependency needing the architect's approval, and no REST API.

WIRE.md says the command key is "Ed25519 … in a KMS/HSM" and "never leaves the
KMS in production". With Key Vault that sentence cannot be true as written.

## 2. What is implemented (honest option)

| Key | Backend | Leaves the HSM? |
| --- | --- | --- |
| Device CA (per tenant) | `KeyVaultDeviceCaProvider`: non-exportable **EC-HSM P-256** key, `sign` with **ES256**; CA certificate PEM in a Key Vault secret. Issued leaf certificates still carry the agent's **Ed25519** key — only the issuer signature is ECDSA, which Go `crypto/x509`, Node and every TLS proxy verify. | **No.** |
| Command key (per tenant) | `KeyVaultWrappedCommandKeyProvider`: the Ed25519 seed is wrapped by an **RSA-HSM** key (RSA-OAEP-256). A ciphertext-only blob per tenant (`AGENT_AZURE_KV_COMMAND_KEY_BLOB`, `{tenant}` template) is unwrapped on use; the key lives in API memory for at most `AGENT_AZURE_KV_CACHE_SECONDS`. | **Yes, into API memory.** The blob is useless without `unwrapKey`; every unwrap is audited by Key Vault; access is revocable centrally. Weaker than "never leaves the KMS". |

Both: plain `fetch` against the REST API (api-version 7.4); Entra ID token from
a service principal, workload identity or managed identity; every key id must
belong to the configured vault; `-HSM` key types required in production;
the CA signature is verified against the CA certificate before a certificate
is recorded; the unwrapped key must match the public key recorded in the blob.
`file` providers remain for development and tests and are refused when
`NODE_ENV=production` (checked against both the config and the live env).

Provisioning (operator, once per tenant): create `siq-device-ca-<tenant>`
(EC-HSM, P-256), make its CA certificate (self-signed with ES256, or under the
Quest Global PKI) and store the PEM as secret `siq-device-ca-cert-<tenant>`;
create one RSA-HSM wrap key; run `createWrappedCommandKey()` and deploy the
blob. The API identity needs keys get/sign/unwrapKey and secrets get only.

## 3. Proposed contract change (core lane + architect): ES256 command signatures

Let the agent accept **ECDSA P-256 / SHA-256** command, policy and artefact
signatures in addition to Ed25519. The Go standard library has
`crypto/ecdsa` (no new dependency), so the agent stays stdlib-only.

- `EnrolResponse.command_public_key`: today 32 raw bytes. Add
  `command_key_algorithm` (`ED25519` default | `ECDSA_P256_SHA256`) and allow a
  PKIX/SPKI DER key for the latter.
- `command.Verifier`, `policy.Verify` and artefact verification: same signing
  bytes (WIRE.md), verify with `ecdsa.VerifyASN1` over SHA-256 when the key is
  P-256. Signature encoding: ASN.1 DER (what Key Vault's raw r||s becomes via
  `ecdsaRawToDer`, already in `wire/x509.ts`).
- Agents enrolled with Ed25519 keep it; a key rotation command would move
  them.

With that, the command key is a non-exportable EC-HSM key like the CA, and
`KeyVaultWrappedCommandKeyProvider` becomes a migration path only. Until the
architect decides, production uses the wrapped Ed25519 key and WIRE.md "Keys"
should say "wrapped by a KMS key" rather than "never leaves the KMS".

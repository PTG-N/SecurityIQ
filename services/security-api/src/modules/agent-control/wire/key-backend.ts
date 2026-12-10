/**
 * Where the device key lives (proto `KeyBackend`, WIRE.md "Signing keys";
 * security review SR-22). The agent reports it honestly; the server stores a
 * short name in `device_agent.key_backend` (text, no CHECK constraint, so a
 * new value needs no migration).
 *
 * `KEY_BACKEND_DPAPI_MACHINE` (5, core round 7): Windows, the key file is
 * sealed with DPAPI machine scope, which any process on the host can unseal;
 * the file ACL is the real protection. It is NOT an OS keystore and scores
 * like `software` (`keyBackendForScoring`).
 *
 * Unknown or missing values are stored as `software`: never a stronger
 * backend than the device proved. Dependency-free.
 */

export type KeyBackendName = 'software' | 'tpm2' | 'secure_enclave' | 'os_keystore' | 'dpapi_machine';

const BY_WIRE: Record<string, KeyBackendName> = {
  KEY_BACKEND_SOFTWARE: 'software',
  KEY_BACKEND_TPM2: 'tpm2',
  KEY_BACKEND_SECURE_ENCLAVE: 'secure_enclave',
  KEY_BACKEND_OS_KEYSTORE: 'os_keystore',
  KEY_BACKEND_DPAPI_MACHINE: 'dpapi_machine',
  // proto JSON may render an enum as its number.
  '1': 'software', '2': 'tpm2', '3': 'secure_enclave', '4': 'os_keystore', '5': 'dpapi_machine',
  // The agent's own names (identity.Backend, also in posture reports).
  software: 'software', tpm2: 'tpm2', secure_enclave: 'secure_enclave', os_keystore: 'os_keystore', dpapi_machine: 'dpapi_machine',
};

/** The stored name for a reported backend; `software` for anything unknown (incl. 0 = UNSPECIFIED). */
export function normaliseKeyBackend(v: unknown): KeyBackendName {
  const s = typeof v === 'number' && Number.isInteger(v) ? String(v) : typeof v === 'string' ? v.slice(0, 64) : '';
  return Object.prototype.hasOwnProperty.call(BY_WIRE, s) ? BY_WIRE[s] : 'software';
}

/**
 * The backend as the identity-confidence scoring should see it: DPAPI
 * machine scope is a file any local process can unseal, so it counts as
 * `software` (WIRE.md: "A server that does not know value 5 must score it
 * like SOFTWARE"). `os_keystore` is passed through (scored as unknown = 55,
 * the software score, by modules/identity today).
 */
export function keyBackendForScoring(v: unknown): string {
  const b = normaliseKeyBackend(v);
  return b === 'dpapi_machine' ? 'software' : b;
}

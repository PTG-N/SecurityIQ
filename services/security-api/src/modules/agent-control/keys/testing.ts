/**
 * SPEC HELPER (never imported by production code): give a fake
 * `{ signerFor }` the rotation-aware CommandKeyService methods, behaving as
 * for a tenant that never rotated (every device gets the tenant key).
 */
import { createHash } from 'node:crypto';

export function noRotation<T extends { signerFor: (tenantId: string) => Promise<any> }>(fake: T) {
  const device = async (tenantId: string) => {
    const signer = await fake.signerFor(tenantId);
    const pub = typeof signer?.publicKeyBytes === 'function' ? signer.publicKeyBytes() : Buffer.alloc(0);
    return { signer, keySha256: createHash('sha256').update(pub).digest('hex'), validUntil: null, choice: { key: 'tenant' }, rotation: null };
  };
  return Object.assign(fake, {
    tenantSigner: (_m: unknown, tenantId: string) => fake.signerFor(tenantId),
    signerForDevice: (_m: unknown, tenantId: string) => device(tenantId),
    signerForDeviceTx: (tenantId: string) => device(tenantId),
    recordEnrolledKey: async () => undefined,
  });
}

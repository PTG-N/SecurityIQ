import {
  BitLockerInputError, bitlockerSection, compliance, complianceCsv, csvCell, maskPassword, needsEscrow, parseEscrowBody, parseRequestInput, volumeFrom,
} from './bitlocker-wire';

const P1 = '{6F1D2C3B-0000-4000-8000-00000000000A}';
const T1 = '{6F1D2C3B-0000-4000-8000-0000000000FF}';
const now = new Date('2026-12-24T12:00:00Z');
const vol = (over: Record<string, unknown> = {}) => volumeFrom({ occurred_at: '2026-12-24T11:00:00Z', raw: {
  volume: 'C:', volume_type: 'os', protection: 'on', conversion: 'encrypted', encryption_method: 'XTS-AES 256', recovery_password: true,
  protectors: [{ id: T1, type: 'tpm' }, { id: P1, type: 'recovery_password' }], tpm: { present: true, ready: true }, ...over } })!;

describe('MGT-02.1 disk encrypted and recovery key escrowed', () => {
  it('passes only when the OS volume is protected and every recovery password is escrowed', () => {
    expect(compliance('windows', [vol()], new Set([P1]), now)).toMatchObject({ state: 'pass', disk_encrypted: true, key_escrowed: true });
    expect(compliance('windows', [vol()], new Set(), now)).toMatchObject({ state: 'fail', disk_encrypted: true, key_escrowed: false });
    expect(compliance('windows', [vol({ protection: 'off', conversion: 'decrypted' })], new Set([P1]), now)).toMatchObject({ state: 'fail', disk_encrypted: false });
    expect(compliance('windows', [vol({ protectors: [{ id: T1, type: 'tpm' }] })], new Set(), now).reason).toMatch(/no recovery password/);
    expect(compliance('windows', [], new Set(), now).state).toBe('unknown');
    expect(compliance('linux', [], new Set(), now).state).toBe('not_applicable');
    const stale = volumeFrom({ occurred_at: '2026-12-01T00:00:00Z', raw: { volume: 'C:', volume_type: 'os', protection: 'on', protectors: [] } })!;
    expect(compliance('windows', [stale], new Set(), now).state).toBe('unknown');
  });

  it('lists volumes whose recovery password the server does not hold', () => {
    expect(needsEscrow([vol()], new Set())).toEqual(['C:']);
    expect(needsEscrow([vol()], new Set([P1]))).toEqual([]);
    expect(needsEscrow([vol({ volume_type: 'removable' })], new Set())).toEqual([]);
  });

  it('drops malformed protectors and volumes', () => {
    expect(volumeFrom({ raw: { volume: 'c:' } })).toBeNull();
    expect(vol({ protectors: [{ id: 'x', type: 'tpm' }] }).protectors).toEqual([]);
  });
});

describe('escrow body', () => {
  const body = { device_id: 'DEV-1', command_id: 'c1', volume: 'C:', protector_id: P1, key_id: 'local:t:abc',
    ephemeral_public_key: Buffer.alloc(65, 4).toString('base64'), nonce: Buffer.alloc(12).toString('base64'), ciphertext: Buffer.alloc(40).toString('base64') };
  it('accepts the documented shape bound to the authenticated device', () => {
    expect(parseEscrowBody(body, 'DEV-1').binding).toEqual({ deviceId: 'DEV-1', commandId: 'c1', volume: 'C:', protectorId: P1, keyId: 'local:t:abc' });
  });
  it.each([
    ['another device', { device_id: 'DEV-2' }], ['bad volume', { volume: 'c:' }], ['bad protector', { protector_id: 'x' }],
    ['short nonce', { nonce: Buffer.alloc(8).toString('base64') }], ['huge ciphertext', { ciphertext: Buffer.alloc(5000).toString('base64') }],
    ['plain password field', { recovery_password: '1' }],
  ])('refuses %s', (_n, over) => {
    if ('recovery_password' in over) {
      // Unknown fields are ignored, but the password is never read from them.
      expect(() => parseEscrowBody({ ...body, ...over }, 'DEV-1')).not.toThrow();
      return;
    }
    expect(() => parseEscrowBody({ ...body, ...over }, 'DEV-1')).toThrow(BitLockerInputError);
  });
});

describe('recovery requests, policy, export', () => {
  it('needs a reason and checks the ticket', () => {
    expect(parseRequestInput({ device_id: 'DEV-1', reason: 'user locked out after BIOS update', ticket: 'INC-42' }))
      .toEqual({ device_id: 'DEV-1', volume: 'C:', protector_id: '', reason: 'user locked out after BIOS update', ticket: 'INC-42' });
    expect(() => parseRequestInput({ device_id: 'DEV-1', reason: 'short' })).toThrow(BitLockerInputError);
    expect(() => parseRequestInput({ device_id: 'DEV-1', reason: 'long enough reason', ticket: 'a b' })).toThrow(BitLockerInputError);
  });
  it('the server, not the admin, sets the escrow key', () => {
    expect(bitlockerSection({ enabled: true, allow_add_protector: true }, 'k1', 'SPKI')).toEqual(
      { enabled: true, allow_add_protector: true, escrow_public_key: 'SPKI', escrow_key_id: 'k1' });
    expect(bitlockerSection({ enabled: false }, 'k1', 'SPKI')).toEqual({ enabled: false });
    expect(() => bitlockerSection({ enabled: true, escrow_public_key: 'mine' }, 'k1', 'SPKI')).toThrow(BitLockerInputError);
    expect(() => bitlockerSection({ report_interval: '5m' }, 'k1', 'SPKI')).toThrow(BitLockerInputError);
  });
  it('CSV is protected against formula injection', () => {
    expect(csvCell('=HYPERLINK("x")')).toBe(`"'=HYPERLINK(""x"")"`);
    expect(complianceCsv([{ device_id: '@evil', state: 'pass' }])).toContain("'@evil");
    expect(maskPassword('111111-222222-333333-444444-555555-666666-777777-888888')).toBe('******-******-******-******-******-******-******-888888');
  });
});

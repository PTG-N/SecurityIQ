import { generateKeyPairSync } from 'crypto';
import {
  GOLDEN_COMMAND, GOLDEN_COMMAND_BYTES, commandSigningBytes, compareUtf8, policySigningBytes,
} from './canonical';
import { rawPublicKey, signEd25519, verifyEd25519 } from './ed25519';

/**
 * The golden vector from docs/agent/WIRE.md, also pinned by Go's
 * TestSigningBytesGolden. If this fails, every agent in the fleet rejects
 * every command the server signs. Do not "fix" the expected string.
 */
describe('command signing bytes', () => {
  it('match the WIRE.md golden vector byte for byte', () => {
    const bytes = commandSigningBytes(GOLDEN_COMMAND);
    expect(bytes.toString('utf8')).toBe(GOLDEN_COMMAND_BYTES);
    expect(bytes.toString('utf8')).toBe(
      '21:securityiq-command-v1\n5:cmd-1\n15:QUARANTINE_FILE\n20:DEV-0123456789ABCDEF\n6:gate-7\n' +
      '10:1765195200\n10:1765195500\n1:2\n4:path\n20:C:\\Users\\x\\évil.exe\n6:sha256\n64:' + 'ab'.repeat(32) + '\n',
    );
  });

  it('count UTF-8 bytes, not characters (é is two bytes)', () => {
    const path = 'C:\\Users\\x\\évil.exe';
    expect(path.length).toBe(19);
    expect(commandSigningBytes(GOLDEN_COMMAND).includes(Buffer.from(`20:${path}\n`, 'utf8'))).toBe(true);
  });

  it('accept Dates on whole seconds and refuse fractional ones', () => {
    const viaDates = commandSigningBytes({
      ...GOLDEN_COMMAND, issued_at: new Date(1765195200_000), expires_at: new Date(1765195500_000),
    });
    expect(viaDates.toString('utf8')).toBe(GOLDEN_COMMAND_BYTES);
    expect(() => commandSigningBytes({ ...GOLDEN_COMMAND, issued_at: new Date(1765195200_500) })).toThrow();
  });

  it('sort params by UTF-8 byte order like Go sort.Strings', () => {
    expect(['\u{1F600}', '\uFF21', 'a'].sort(compareUtf8)).toEqual(['a', '\uFF21', '\u{1F600}']);
  });

  it('encode an empty approval_ref and no params as zero-length fields', () => {
    const b = commandSigningBytes({ id: 'x', type: 'REFRESH_POLICY', device_id: 'D', issued_at: 1, expires_at: 2 });
    expect(b.toString()).toBe('21:securityiq-command-v1\n1:x\n14:REFRESH_POLICY\n1:D\n0:\n1:1\n1:2\n1:0\n');
  });

  it('are signed and verified with Ed25519; any change breaks the signature', () => {
    const { privateKey } = generateKeyPairSync('ed25519');
    const pub = rawPublicKey(privateKey);
    const sig = signEd25519(privateKey, commandSigningBytes(GOLDEN_COMMAND));
    expect(verifyEd25519(pub, commandSigningBytes(GOLDEN_COMMAND), sig)).toBe(true);
    for (const patch of [{ approval_ref: 'gate-8' }, { device_id: 'DEV-0123456789ABCDEE' }, { expires_at: 1765195501 },
      { params: { ...GOLDEN_COMMAND.params, path: 'C:\\x.exe' } }]) {
      expect(verifyEd25519(pub, commandSigningBytes({ ...GOLDEN_COMMAND, ...patch }), sig)).toBe(false);
    }
  });
});

describe('policy signing bytes', () => {
  it('are domain, version, count, then sections sorted by name with raw JSON bytes', () => {
    const b = policySigningBytes('7', { telemetry: Buffer.from('{"a":1}'), respond: Buffer.from('{}') });
    expect(b.toString()).toBe('20:securityiq-policy-v1\n1:7\n1:2\n7:respond\n2:{}\n9:telemetry\n7:{"a":1}\n');
  });
});

import { generateKeyPairSync } from 'crypto';
import { domainSeparated } from '../keys/command-key.service';
import {
  GOLDEN_ARTIFACT, GOLDEN_ARTIFACT_BYTES, GOLDEN_COMMAND, GOLDEN_COMMAND_BYTES, artifactSigningBytes, commandSigningBytes,
  hasSigningDomain, policySigningBytes,
} from './canonical';
import { manifestSigningBytes } from './software-manifest';
import { rawPublicKey, signEd25519 } from './ed25519';

/**
 * SR-07: artefacts are signed over domain-separated, bound bytes, and the
 * command key signs nothing that lacks a signing domain.
 */
describe('artefact signing bytes (SR-07)', () => {
  it('golden vector: domain, kind, version, platform, arch, lowercase hex SHA-256, each len:value\\n', () => {
    expect(artifactSigningBytes(GOLDEN_ARTIFACT).toString('utf8')).toBe(GOLDEN_ARTIFACT_BYTES);
    expect(GOLDEN_ARTIFACT_BYTES.startsWith('22:securityiq-artifact-v1\n25:ARTIFACT_KIND_RULE_BUNDLE\n12:2026.12.09.1\n5:linux\n5:amd64\n')).toBe(true);
    expect(GOLDEN_ARTIFACT_BYTES).toMatch(/\n64:[0-9a-f]{64}\n$/);
    // 'any' platform/arch encode as empty fields (the agent's example for a query catalogue).
    expect(artifactSigningBytes({ kind: 'ARTIFACT_KIND_QUERY_CATALOGUE', version: '7', platform: 'any', arch: 'any', body: Buffer.alloc(0) })
      .toString().startsWith('22:securityiq-artifact-v1\n29:ARTIFACT_KIND_QUERY_CATALOGUE\n1:7\n0:\n0:\n')).toBe(true);
  });

  it('the command key signs only domain-separated bytes: never raw stored bytes', async () => {
    const key = generateKeyPairSync('ed25519').privateKey;
    const signer = domainSeparated({ algorithm: 'Ed25519', publicKeyBytes: () => rawPublicKey(key), sign: async (b: Buffer) => signEd25519(key, b) } as any);
    for (const ok of [
      artifactSigningBytes(GOLDEN_ARTIFACT), commandSigningBytes(GOLDEN_COMMAND), Buffer.from(GOLDEN_COMMAND_BYTES),
      policySigningBytes('3', { patch: Buffer.from('{}') }), manifestSigningBytes(Buffer.from('{"id":"x"}')),
    ]) {
      expect(hasSigningDomain(ok)).toBe(true);
      await expect(signer.sign(ok)).resolves.toHaveLength(64);
    }
    // Raw file contents, a look-alike prefix, a domain field that is not first, an unknown domain: refused.
    for (const bad of ['{"rules":[]}', '21:securityiq-command-v1', 'x21:securityiq-command-v1\n', '20:securityiq-command-v1\n',
      '23:securityiq-artifact-v2\n', '']) {
      await expect(signer.sign(Buffer.from(bad))).rejects.toThrow(/signing domain/);
    }
  });
});

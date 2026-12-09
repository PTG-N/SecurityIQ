/**
 * Software packages (decision 4) as the agent fetches them
 * (agent/securityiq-agent/internal/agent/software.go). A package is two
 * artefacts, both `GET artifacts/{kind}/{softwareId}?platform=&arch=`:
 *
 * - ARTIFACT_KIND_SOFTWARE_MANIFEST (7): the manifest JSON (max 64 KB). Its
 *   X-SecurityIQ-Artifact-Signature is the command key over
 *   manifestSigningBytes(body) — domain-separated, NOT a raw signature over
 *   the body, so a manifest signature can never pass as another artefact's.
 * - ARTIFACT_KIND_SOFTWARE_PACKAGE (6): the package bytes, streamed and NOT
 *   signed (core round 4, WIRE.md "Software packages"): the agent accepts
 *   them only when byte count and SHA-256 equal the signed manifest's `size`
 *   and `sha256`. Capped by AGENT_SOFTWARE_PACKAGE_MAX_BYTES (default 2 GB,
 *   the agent's default `max_software_package_bytes`).
 *
 * Both are fetched on demand when the agent handles INSTALL_SOFTWARE; the
 * server never sends an UpdateNotice for kind 6 (the agent refuses one).
 *
 * The server validates exactly what the agent validates (checkManifest), so
 * it never signs or serves a manifest or package the agent would refuse.
 * Dependency-free for the self-check and Go interop check.
 */
import { createHash } from 'node:crypto';

export const SOFTWARE_MANIFEST_DOMAIN = 'securityiq-software-manifest-v1';
export const MAX_MANIFEST_BYTES = 64 * 1024;
/** Default package cap, equal to the agent's DefaultMaxPackageBytes (2 << 30). */
export const DEFAULT_MAX_PACKAGE_BYTES = 2 * 1024 ** 3;
export const SOFTWARE_FORMATS = ['msi', 'msix', 'pkg', 'deb', 'rpm'] as const;
export type SoftwareFormat = (typeof SOFTWARE_FORMATS)[number];

const SOFTWARE_ID_RE = /^[a-z0-9][a-z0-9._-]{0,127}$/;
const SHA256_RE = /^[0-9a-f]{64}$/;
const MSI_PRODUCT_CODE_RE = /^\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}$/;
const PLATFORMS = ['windows', 'darwin', 'linux'];
const ARCHES = ['amd64', 'arm64'];

/** Golden vector shared with the core lane (body `{"id":"x"}`). */
export const GOLDEN_MANIFEST_BODY = '{"id":"x"}';
export const GOLDEN_MANIFEST_SIGNING_BYTES = '31:securityiq-software-manifest-v1\n10:{"id":"x"}\n';

/** `<len>:<domain>\n<len(body)>:<body>\n`, lengths in bytes (Go ManifestSigningBytes). */
export function manifestSigningBytes(body: Buffer): Buffer {
  const d = Buffer.from(SOFTWARE_MANIFEST_DOMAIN, 'utf8');
  return Buffer.concat([
    Buffer.from(`${d.length}:`), d, Buffer.from(`\n${body.length}:`), body, Buffer.from('\n'),
  ]);
}

export interface SoftwareManifest {
  id: string;
  platform: string;
  arch?: string;
  format: SoftwareFormat;
  sha256: string;
  size: number;
  product: { name: string; version?: string; publisher?: string };
  uninstall: { msi_product_code?: string };
}

/**
 * Parse and check a manifest body for `id` on `platform`/`arch` (arch 'any'
 * or '' skips the arch match). Mirrors the agent's checkManifest and adds the
 * catalogue rules the agent relies on: a product name, and a product code for
 * MSI (UNINSTALL_SOFTWARE needs it). `maxPackageBytes` is the server's
 * package cap (default DEFAULT_MAX_PACKAGE_BYTES). Returns the manifest or
 * the reasons.
 */
export function parseSoftwareManifest(
  body: Buffer, expect: { id: string; platform?: string; arch?: string; maxPackageBytes?: number },
): { manifest: SoftwareManifest; errors: [] } | { manifest: null; errors: string[] } {
  const errors: string[] = [];
  if (body.length === 0 || body.length > MAX_MANIFEST_BYTES) return { manifest: null, errors: [`manifest must be 1–${MAX_MANIFEST_BYTES} bytes`] };
  let m: any;
  try {
    m = JSON.parse(body.toString('utf8'));
  } catch {
    return { manifest: null, errors: ['manifest is not JSON'] };
  }
  if (typeof m !== 'object' || m === null || Array.isArray(m)) return { manifest: null, errors: ['manifest must be a JSON object'] };
  if (typeof m.id !== 'string' || !SOFTWARE_ID_RE.test(m.id)) errors.push('id must be a catalogue id');
  else if (m.id !== expect.id) errors.push(`manifest is for '${m.id}', not '${expect.id}'`);
  if (!PLATFORMS.includes(m.platform)) errors.push(`platform must be one of ${PLATFORMS.join(', ')}`);
  else if (expect.platform && expect.platform !== 'any' && m.platform !== expect.platform) errors.push(`manifest is for platform '${m.platform}'`);
  if (m.arch !== undefined && m.arch !== '') {
    if (!ARCHES.includes(m.arch)) errors.push(`arch must be one of ${ARCHES.join(', ')} or absent`);
    else if (expect.arch && expect.arch !== 'any' && m.arch !== expect.arch) errors.push(`manifest is for architecture '${m.arch}'`);
  }
  if (!(SOFTWARE_FORMATS as readonly string[]).includes(m.format)) errors.push(`format must be one of ${SOFTWARE_FORMATS.join(', ')}`);
  if (typeof m.sha256 !== 'string' || !SHA256_RE.test(m.sha256)) errors.push('sha256 must be 64 lower-case hex digits');
  const maxPackage = expect.maxPackageBytes ?? DEFAULT_MAX_PACKAGE_BYTES;
  if (!Number.isSafeInteger(m.size) || m.size <= 0 || m.size > maxPackage) errors.push(`size must be 1–${maxPackage}`);
  if (typeof m.product !== 'object' || m.product === null || typeof m.product.name !== 'string' || !m.product.name.trim()) {
    errors.push('product.name is required');
  } else {
    for (const k of ['version', 'publisher']) {
      if (m.product[k] !== undefined && typeof m.product[k] !== 'string') errors.push(`product.${k} must be a string`);
    }
  }
  const code = m.uninstall?.msi_product_code;
  if (m.uninstall !== undefined && (typeof m.uninstall !== 'object' || m.uninstall === null)) errors.push('uninstall must be an object');
  if (code !== undefined && code !== '' && (typeof code !== 'string' || !MSI_PRODUCT_CODE_RE.test(code))) {
    errors.push('uninstall.msi_product_code must be a {GUID}');
  }
  if (m.format === 'msi' && (typeof code !== 'string' || !MSI_PRODUCT_CODE_RE.test(code))) {
    errors.push('an MSI manifest must carry uninstall.msi_product_code');
  }
  return errors.length ? { manifest: null, errors } : { manifest: m as SoftwareManifest, errors: [] };
}

/**
 * Do in-memory package bytes match the manifest (size and SHA-256), as the
 * agent checks? Small packages and tests only: the server streams packages
 * (artifacts/artifact-files.ts) and never loads them.
 */
export function packageMatchesManifest(bytes: Buffer, manifest: SoftwareManifest): boolean {
  return bytes.length === manifest.size && createHash('sha256').update(bytes).digest('hex') === manifest.sha256;
}

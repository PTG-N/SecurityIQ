/**
 * Server-side checks of an agent `container_inventory` event (decision 15;
 * docs/agent/CONTRACTS.md "Container image inventory"). Dependency-free so
 * the agent event path can use it. A part that does not validate is
 * rejected like any invalid event and never stored.
 */
export const SCAN_KEY_RE = /^cis-[0-9a-f]{24}$/;
const IMAGE_ID_RE = /^[0-9a-f]{64}$/;
const STORES = new Set(['docker', 'containers-storage']);
const DBS = new Set(['dpkg', 'apk', 'rpm', 'none']);
const STORE_STATES = new Set(['read', 'absent', 'unreadable', 'not_supported']);
export const MAX_PACKAGES_PER_PART = 300;
export const MAX_PARTS = 200;
export const MAX_IMAGES = 200;

export interface ContainerPackage { name: string; version: string; source_name?: string; source_version?: string; arch?: string }

export interface ImagePart {
  kind: 'image';
  scanKey: string;
  imageId: string;
  part: number;
  parts: number;
  body: {
    store: string; repo_tags: string[]; created: string | null; os: { id?: string; version_id?: string; pretty_name?: string };
    package_db: string; packages_available: boolean; reason: string | null; packages: ContainerPackage[];
  };
}

export interface SummaryPart {
  kind: 'summary';
  scanKey: string;
  body: { images: string[]; complete: boolean; truncated: boolean; stores: { store: string; state: string; detail?: string }[]; errors: string[] };
}

export type ContainerPart = ImagePart | SummaryPart;

const isObj = (v: unknown): v is Record<string, any> => typeof v === 'object' && v !== null && !Array.isArray(v);
const str = (v: unknown, max: number): string | null => (typeof v === 'string' ? v.replace(/[\u0000-\u001f\u007f]/g, '').slice(0, max) : null);
const int = (v: unknown) => (typeof v === 'number' && Number.isInteger(v) ? v : NaN);

/** The part, or the reason it is refused. */
export function parseContainerPart(raw: unknown): ContainerPart | string {
  if (!isObj(raw)) return 'container_inventory requires raw_event';
  const scanKey = raw.scan_id;
  if (typeof scanKey !== 'string' || !SCAN_KEY_RE.test(scanKey)) return 'container_inventory scan_id is invalid';
  if (raw.kind === 'summary') {
    if (!Array.isArray(raw.images) || raw.images.length > MAX_IMAGES || raw.images.some((i: unknown) => typeof i !== 'string' || !IMAGE_ID_RE.test(i))) {
      return 'container_inventory summary images are invalid';
    }
    const stores = Array.isArray(raw.stores) ? raw.stores.slice(0, 8) : [];
    if (stores.some((s: any) => !isObj(s) || typeof s.store !== 'string' || !STORE_STATES.has(s.state))) return 'container_inventory summary stores are invalid';
    return {
      kind: 'summary', scanKey,
      body: {
        images: [...new Set<string>(raw.images)], complete: raw.complete === true, truncated: raw.truncated === true,
        stores: stores.map((s: any) => ({ store: str(s.store, 32)!, state: s.state, detail: str(s.detail, 500) ?? undefined })),
        errors: Array.isArray(raw.errors) ? raw.errors.slice(0, 20).map((e: unknown) => str(e, 300) ?? '') : [],
      },
    };
  }
  if (raw.kind !== 'image') return 'container_inventory kind must be image or summary';
  if (typeof raw.image_id !== 'string' || !IMAGE_ID_RE.test(raw.image_id)) return 'container_inventory image_id is invalid';
  const part = int(raw.part);
  const parts = int(raw.parts);
  if (!(part >= 1 && parts >= 1 && part <= parts && parts <= MAX_PARTS)) return 'container_inventory part/parts are invalid';
  if (!STORES.has(raw.store)) return 'container_inventory store is invalid';
  if (!DBS.has(raw.package_db)) return 'container_inventory package_db is invalid';
  if (!Array.isArray(raw.packages) || raw.packages.length > MAX_PACKAGES_PER_PART) return `container_inventory packages must be an array of at most ${MAX_PACKAGES_PER_PART}`;
  const packages: ContainerPackage[] = [];
  for (const p of raw.packages) {
    if (!isObj(p) || typeof p.name !== 'string' || typeof p.version !== 'string' || !p.name || !p.version) return 'container_inventory packages need name and version';
    const pkg: ContainerPackage = { name: str(p.name, 128)!, version: str(p.version, 128)! };
    for (const k of ['source_name', 'source_version', 'arch'] as const) {
      const v = str(p[k], 128);
      if (v) pkg[k] = v;
    }
    packages.push(pkg);
  }
  const os = isObj(raw.os) ? raw.os : {};
  return {
    kind: 'image', scanKey, imageId: raw.image_id, part, parts,
    body: {
      store: raw.store,
      repo_tags: Array.isArray(raw.repo_tags) ? raw.repo_tags.filter((t: unknown) => typeof t === 'string').slice(0, 16).map((t: string) => str(t, 256)!) : [],
      created: str(raw.created, 40) || null,
      os: { id: str(os.id, 64) ?? undefined, version_id: str(os.version_id, 64) ?? undefined, pretty_name: str(os.pretty_name, 128) ?? undefined },
      package_db: raw.package_db, packages_available: raw.packages_available === true, reason: str(raw.reason, 500) || null, packages,
    },
  };
}

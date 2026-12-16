/**
 * Software end-of-life data (decision 15, IT hygiene "software lifecycle").
 *
 * Imported as a `securityiq.eol/v1` document: a list of products, each with
 * product-name globs to recognise it in the agent's software inventory and
 * its release cycles with their end-of-life dates. The document is data: no
 * field can express a script, URL to fetch or query. Dependency-free.
 */
import { checkGlob, globMatch } from './glob';

export const EOL_FORMAT = 'securityiq.eol/v1';
export const MAX_PRODUCTS = 2000;
export const MAX_CYCLES = 200;
const KEY_RE = /^[a-z0-9][a-z0-9._-]{0,63}$/;
const VERSION_RE = /^[0-9A-Za-z][0-9A-Za-z._-]{0,63}$/;
const CYCLE_RE = /^[0-9A-Za-z][0-9A-Za-z._-]{0,31}$/;
const DATE_RE = /^\d{4}-\d{2}-\d{2}$/;
/** A product whose end of life is this close is `eol_soon`. */
export const EOL_SOON_DAYS = 90;

export interface EolCycle { cycle: string; eol: string | null; support: string | null; latest: string | null }
export interface EolProduct { key: string; name: string; match: string[]; cycles: EolCycle[] }
export interface EolDocument { version: string; products: EolProduct[] }

function validDate(s: unknown): s is string {
  return typeof s === 'string' && DATE_RE.test(s) && !Number.isNaN(Date.parse(`${s}T00:00:00Z`));
}

/** Validate a document; an error string, or the normalised document. */
export function parseEolDocument(input: unknown): EolDocument | string {
  if (!input || typeof input !== 'object' || Array.isArray(input)) return 'the document must be a JSON object';
  const d = input as Record<string, any>;
  const allowed = new Set(['format', 'version', 'products']);
  const unknown = Object.keys(d).filter((k) => !allowed.has(k));
  if (unknown.length) return `unknown field(s): ${unknown.slice(0, 5).join(', ')}`;
  if (d.format !== EOL_FORMAT) return `format must be "${EOL_FORMAT}"`;
  if (typeof d.version !== 'string' || !VERSION_RE.test(d.version)) return 'version must match [0-9A-Za-z._-], 1-64 characters';
  if (!Array.isArray(d.products) || d.products.length === 0) return 'products must be a non-empty array';
  if (d.products.length > MAX_PRODUCTS) return `at most ${MAX_PRODUCTS} products`;
  const seen = new Set<string>();
  const products: EolProduct[] = [];
  for (const [i, p] of d.products.entries()) {
    const at = `products[${i}]`;
    if (!p || typeof p !== 'object' || Array.isArray(p)) return `${at} must be an object`;
    const extra = Object.keys(p).filter((k) => !['key', 'name', 'match', 'cycles'].includes(k));
    if (extra.length) return `${at}: unknown field(s) ${extra.slice(0, 5).join(', ')}`;
    if (typeof p.key !== 'string' || !KEY_RE.test(p.key)) return `${at}.key must match [a-z0-9._-], 1-64 characters`;
    if (seen.has(p.key)) return `${at}.key "${p.key}" appears twice`;
    seen.add(p.key);
    if (typeof p.name !== 'string' || !p.name.trim() || p.name.length > 120) return `${at}.name must be 1-120 characters`;
    if (!Array.isArray(p.match) || p.match.length === 0 || p.match.length > 20) return `${at}.match must list 1-20 product-name patterns`;
    for (const g of p.match) {
      const e = checkGlob(g);
      if (e) return `${at}.match "${String(g).slice(0, 40)}": ${e}`;
    }
    if (!Array.isArray(p.cycles) || p.cycles.length === 0 || p.cycles.length > MAX_CYCLES) return `${at}.cycles must list 1-${MAX_CYCLES} cycles`;
    const cycles: EolCycle[] = [];
    for (const [j, c] of p.cycles.entries()) {
      const ca = `${at}.cycles[${j}]`;
      if (!c || typeof c !== 'object' || Array.isArray(c)) return `${ca} must be an object`;
      const cx = Object.keys(c).filter((k) => !['cycle', 'eol', 'support', 'latest'].includes(k));
      if (cx.length) return `${ca}: unknown field(s) ${cx.slice(0, 5).join(', ')}`;
      if (typeof c.cycle !== 'string' || !CYCLE_RE.test(c.cycle)) return `${ca}.cycle must match [0-9A-Za-z._-], 1-32 characters`;
      if (c.eol !== false && c.eol !== null && c.eol !== undefined && !validDate(c.eol)) return `${ca}.eol must be YYYY-MM-DD, false or null`;
      if (c.support !== undefined && c.support !== null && !validDate(c.support)) return `${ca}.support must be YYYY-MM-DD or null`;
      if (c.latest !== undefined && c.latest !== null && (typeof c.latest !== 'string' || !VERSION_RE.test(c.latest))) return `${ca}.latest must be a version`;
      cycles.push({ cycle: c.cycle, eol: typeof c.eol === 'string' ? c.eol : null, support: c.support ?? null, latest: c.latest ?? null });
    }
    products.push({ key: p.key, name: p.name.trim(), match: p.match, cycles });
  }
  return { version: d.version, products };
}

/** Does `version` belong to release cycle `cycle` ("3.0" holds 3.0, 3.0.2, 3.0-1ubuntu1; not 3.01)? */
export function versionInCycle(version: string, cycle: string): boolean {
  const v = String(version ?? '').toLowerCase().replace(/^v/, '').replace(/^\d+:/, '');
  const c = cycle.toLowerCase();
  if (!v) return false;
  return v === c || v.startsWith(`${c}.`) || v.startsWith(`${c}-`) || v.startsWith(`${c}+`) || v.startsWith(`${c}~`);
}

export type LifecycleStatus = 'eol' | 'eol_soon' | 'supported' | 'unknown';
export interface LifecycleVerdict { status: LifecycleStatus; product: string | null; cycle: string | null; eol: string | null; latest: string | null }

/**
 * The lifecycle of one installed product. `unknown` when no product matches
 * by name or no cycle matches the version: never `supported` by default.
 * The longest matching cycle wins (3.0.1 over 3.0).
 */
export function lifecycleOf(name: string, version: string, products: EolProduct[], now = new Date()): LifecycleVerdict {
  const none: LifecycleVerdict = { status: 'unknown', product: null, cycle: null, eol: null, latest: null };
  const product = products.find((p) => p.match.some((g) => globMatch(g, name)));
  if (!product) return none;
  const cycle = product.cycles.filter((c) => versionInCycle(version, c.cycle)).sort((a, b) => b.cycle.length - a.cycle.length)[0];
  if (!cycle) return { ...none, product: product.key };
  const base = { product: product.key, cycle: cycle.cycle, eol: cycle.eol, latest: cycle.latest };
  if (!cycle.eol) return { status: 'supported', ...base };
  const eolAt = Date.parse(`${cycle.eol}T00:00:00Z`);
  if (eolAt <= now.getTime()) return { status: 'eol', ...base };
  if (eolAt - now.getTime() <= EOL_SOON_DAYS * 86_400_000) return { status: 'eol_soon', ...base };
  return { status: 'supported', ...base };
}

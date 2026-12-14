/**
 * RPM version comparison: `rpmvercmp` from rpm (lib/rpmvercmp.c, with the
 * `~` and `^` separators of rpm >= 4.15) and EVR comparison
 * (`[epoch:]version[-release]`). An absent epoch is 0. A release is compared
 * only when both sides have one, as rpm does for dependency ranges.
 */
export interface Evr {
  epoch: number;
  version: string;
  release: string;
}

const isAlnum = (c: string | undefined) => c !== undefined && /[A-Za-z0-9]/.test(c);
const isDigit = (c: string | undefined) => c !== undefined && c >= '0' && c <= '9';
const isAlpha = (c: string | undefined) => c !== undefined && /[A-Za-z]/.test(c);

export function rpmvercmp(a: string, b: string): number {
  if (a === b) return 0;
  let i = 0;
  let j = 0;
  while (i < a.length || j < b.length) {
    while (i < a.length && !isAlnum(a[i]) && a[i] !== '~' && a[i] !== '^') i++;
    while (j < b.length && !isAlnum(b[j]) && b[j] !== '~' && b[j] !== '^') j++;
    // Tilde sorts before everything else.
    if (a[i] === '~' || b[j] === '~') {
      if (a[i] !== '~') return 1;
      if (b[j] !== '~') return -1;
      i++;
      j++;
      continue;
    }
    // Caret: like tilde, but the end of a string sorts before it.
    if (a[i] === '^' || b[j] === '^') {
      if (i >= a.length) return -1;
      if (j >= b.length) return 1;
      if (a[i] !== '^') return 1;
      if (b[j] !== '^') return -1;
      i++;
      j++;
      continue;
    }
    if (!(i < a.length && j < b.length)) break;
    let ei = i;
    let ej = j;
    let isnum: boolean;
    if (isDigit(a[ei])) {
      while (isDigit(a[ei])) ei++;
      while (isDigit(b[ej])) ej++;
      isnum = true;
    } else {
      while (isAlpha(a[ei])) ei++;
      while (isAlpha(b[ej])) ej++;
      isnum = false;
    }
    if (ei === i) return -1;
    // Numeric segments are always newer than alpha segments.
    if (ej === j) return isnum ? 1 : -1;
    let sa = a.slice(i, ei);
    let sb = b.slice(j, ej);
    if (isnum) {
      sa = sa.replace(/^0+/, '');
      sb = sb.replace(/^0+/, '');
      if (sa.length !== sb.length) return sa.length > sb.length ? 1 : -1;
    }
    if (sa !== sb) return sa < sb ? -1 : 1;
    i = ei;
    j = ej;
  }
  if (i >= a.length && j >= b.length) return 0;
  return i >= a.length ? -1 : 1;
}

export function parseEvr(v: string): Evr | null {
  if (typeof v !== 'string') return null;
  const s = v.trim();
  if (!s || /\s/.test(s)) return null;
  let epoch = 0;
  let rest = s;
  const colon = s.indexOf(':');
  if (colon >= 0) {
    const e = s.slice(0, colon);
    if (!/^\d+$/.test(e)) return null;
    epoch = Number(e);
    rest = s.slice(colon + 1);
  }
  const dash = rest.lastIndexOf('-');
  const version = dash >= 0 ? rest.slice(0, dash) : rest;
  const release = dash >= 0 ? rest.slice(dash + 1) : '';
  if (!version) return null;
  return { epoch, version, release };
}

/** <0, 0 or >0 like `rpmdev-vercmp`; throws on an unparsable EVR. */
export function compareRpm(a: string, b: string): number {
  const x = parseEvr(a);
  const y = parseEvr(b);
  if (!x || !y) throw new Error(`not an RPM version: ${!x ? a : b}`);
  if (x.epoch !== y.epoch) return x.epoch > y.epoch ? 1 : -1;
  const v = rpmvercmp(x.version, y.version);
  if (v) return v;
  if (!x.release || !y.release) return 0;
  return rpmvercmp(x.release, y.release);
}

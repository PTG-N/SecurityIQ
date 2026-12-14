import { spawnSync } from 'node:child_process';
import { existsSync } from 'node:fs';
import { compareDpkg, parseDpkgVersion } from './dpkg';
import { compareGeneric } from './generic';
import { compareRpm, rpmvercmp } from './rpm';

describe('dpkg version comparison (dpkg --compare-versions)', () => {
  // [a, b, expected sign] — vectors from dpkg's t-version.c and Debian Policy.
  const cases: [string, string, number][] = [
    ['1.0', '1.0', 0],
    ['1.0', '1.0-0', 0],
    ['0:1.0', '1.0', 0],
    ['1.0-1', '1.0-2', -1],
    ['1.0', '1.1', -1],
    ['1:0.1', '2.0', 1],
    ['1.0~rc1', '1.0', -1],
    ['1.0~rc1', '1.0~rc2', -1],
    ['1.0~~', '1.0~', -1],
    ['1.0~', '1.0', -1],
    ['1.0', '1.0+b1', -1],
    ['1.0+b1', '1.0.1', -1],
    ['1.0+b1', '1.0', 1],
    ['1.0a', '1.0', 1],
    ['1.0a', '1.0+', -1],
    ['2.36-9+deb12u4', '2.36-9+deb12u3', 1],
    ['2.36-9+deb12u10', '2.36-9+deb12u9', 1],
    ['3.0.2-0ubuntu1.15', '3.0.2-0ubuntu1.10', 1],
    ['3.0.2-0ubuntu1.15', '3.0.2-0ubuntu1.15', 0],
    ['1:9.18.18-0ubuntu0.22.04.2', '1:9.18.18-0ubuntu0.22.04.1', 1],
    ['5.1-6ubuntu1', '5.1-6ubuntu1.1', -1],
    ['007', '7', 0],
    ['1.2.3-1', '1.2.3-1~deb12u1', 1],
    ['0.9.8-1', '0.10-1', -1],
    ['1.0-1', '1.0-1ubuntu1', -1],
  ];
  it.each(cases)('%s vs %s', (a, b, want) => {
    expect(compareDpkg(a, b)).toBe(want);
    expect(compareDpkg(b, a)).toBe(-want || 0);
  });

  // Where dpkg itself is installed (CI runners, Debian/Ubuntu hosts), every
  // vector must agree with `dpkg --compare-versions`.
  const dpkg = ['/usr/bin/dpkg', '/bin/dpkg'].find((p) => existsSync(p));
  (dpkg ? it : it.skip)('agrees with dpkg --compare-versions', () => {
    for (const [a, b] of cases) {
      const got = compareDpkg(a, b);
      const op = got < 0 ? 'lt' : got > 0 ? 'gt' : 'eq';
      const r = spawnSync(dpkg as string, ['--compare-versions', a, op, b]);
      expect([a, op, b, r.status]).toEqual([a, op, b, 0]);
    }
  });

  it('parses epoch, upstream and revision', () => {
    expect(parseDpkgVersion('1:2.3-4-5')).toEqual({ epoch: 1, upstream: '2.3-4', revision: '5' });
    expect(parseDpkgVersion('a:1')).toBeNull();
    expect(parseDpkgVersion('')).toBeNull();
    expect(parseDpkgVersion('1.0 2')).toBeNull();
    expect(parseDpkgVersion('1.0-')).toBeNull();
    expect(() => compareDpkg('x y', '1')).toThrow();
  });
});

describe('rpm version comparison (rpmvercmp)', () => {
  // Vectors from rpm's tests/rpmvercmp.at.
  const cases: [string, string, number][] = [
    ['1.0', '1.0', 0], ['1.0', '2.0', -1], ['2.0', '1.0', 1],
    ['2.0.1', '2.0.1', 0], ['2.0', '2.0.1', -1], ['2.0.1', '2.0', 1],
    ['2.0.1a', '2.0.1a', 0], ['2.0.1a', '2.0.1', 1], ['2.0.1', '2.0.1a', -1],
    ['5.5p1', '5.5p1', 0], ['5.5p1', '5.5p2', -1], ['5.5p2', '5.5p1', 1],
    ['5.5p10', '5.5p10', 0], ['5.5p1', '5.5p10', -1], ['5.5p10', '5.5p1', 1],
    ['10xyz', '10.1xyz', -1], ['10.1xyz', '10xyz', 1],
    ['xyz10', 'xyz10', 0], ['xyz10', 'xyz10.1', -1], ['xyz10.1', 'xyz10', 1],
    ['xyz.4', 'xyz.4', 0], ['xyz.4', '8', -1], ['8', 'xyz.4', 1],
    ['xyz.4', '2', -1], ['2', 'xyz.4', 1],
    ['5.5p2', '5.6p1', -1], ['5.6p1', '5.5p2', 1],
    ['5.6p1', '6.5p1', -1], ['6.5p1', '5.6p1', 1],
    ['6.0.rc1', '6.0', 1], ['6.0', '6.0.rc1', -1],
    ['10b2', '10a1', 1], ['10a2', '10b2', -1],
    ['1.0aa', '1.0aa', 0], ['1.0a', '1.0aa', -1], ['1.0aa', '1.0a', 1],
    ['10.0001', '10.0001', 0], ['10.0001', '10.1', 0], ['10.1', '10.0001', 0],
    ['10.0001', '10.0039', -1], ['10.0039', '10.0001', 1],
    ['4.999.9', '5.0', -1], ['5.0', '4.999.9', 1],
    ['20101121', '20101121', 0], ['20101121', '20101122', -1], ['20101122', '20101121', 1],
    ['2_0', '2_0', 0], ['2.0', '2_0', 0], ['2_0', '2.0', 0],
    ['a', 'a', 0], ['a+', 'a+', 0], ['a+', 'a_', 0], ['a_', 'a+', 0],
    ['+a', '+a', 0], ['+a', '_a', 0], ['_a', '+a', 0],
    ['+_', '+_', 0], ['_+', '+_', 0], ['_+', '_', 0], ['+', '_', 0], ['_', '+', 0],
    ['1.0~rc1', '1.0~rc1', 0], ['1.0~rc1', '1.0', -1], ['1.0', '1.0~rc1', 1],
    ['1.0~rc1', '1.0~rc2', -1], ['1.0~rc2', '1.0~rc1', 1],
    ['1.0~rc1~git123', '1.0~rc1~git123', 0], ['1.0~rc1~git123', '1.0~rc1', -1], ['1.0~rc1', '1.0~rc1~git123', 1],
    ['1.0^', '1.0^', 0], ['1.0^', '1.0', 1], ['1.0', '1.0^', -1],
    ['1.0^git1', '1.0^git1', 0], ['1.0^git1', '1.0', 1], ['1.0', '1.0^git1', -1],
    ['1.0^git1', '1.0^git2', -1], ['1.0^git2', '1.0^git1', 1],
    ['1.0^git1', '1.01', -1], ['1.01', '1.0^git1', 1],
    ['1.0^20160101', '1.0^20160101', 0], ['1.0^20160101', '1.0.1', -1], ['1.0.1', '1.0^20160101', 1],
    ['1.0^20160101^git1', '1.0^20160101^git1', 0], ['1.0^20160102', '1.0^20160101^git1', 1],
    ['1.0^20160101^git1', '1.0^20160102', -1],
    ['1.0~rc1^git1', '1.0~rc1^git1', 0], ['1.0~rc1^git1', '1.0~rc1', 1], ['1.0~rc1', '1.0~rc1^git1', -1],
    ['1.0^git1~pre', '1.0^git1~pre', 0], ['1.0^git1', '1.0^git1~pre', 1], ['1.0^git1~pre', '1.0^git1', -1],
  ];
  it.each(cases)('%s vs %s', (a, b, want) => {
    expect(rpmvercmp(a, b)).toBe(want);
  });

  it('compares epoch, version and release', () => {
    expect(compareRpm('1:3.0.7-25.el9_3', '3.0.7-27.el9')).toBe(1);
    expect(compareRpm('3.0.7-25.el9_3', '1:3.0.7-24.el9')).toBe(-1);
    expect(compareRpm('3.0.7-25.el9_3', '3.0.7-25.el9_3')).toBe(0);
    expect(compareRpm('3.0.7-24.el9', '3.0.7-25.el9_3')).toBe(-1);
    expect(compareRpm('0:5.1.8-6.el9_1', '5.1.8-6.el9_1')).toBe(0);
    expect(compareRpm('5.1.8', '5.1.8-6.el9_1')).toBe(0); // no release on one side: not compared
    expect(() => compareRpm('x:1', '1')).toThrow();
  });
});

describe('generic application versions', () => {
  it.each([
    ['121.0', '121.0.1', -1], ['23.01.00.0', '23.01', 0], ['120.0.6099.129', '120.0.6099.109', 1],
    ['8.5.1 (x64)', '8.5.2', -1], ['v2.3', '2.3.0', 0], ['10', '9.99', 1],
  ] as [string, string, number][])('%s vs %s', (a, b, want) => {
    expect(compareGeneric(a, b)).toBe(want);
  });
  it('refuses what it cannot compare', () => {
    expect(compareGeneric('beta', '1.0')).toBeNull();
    expect(compareGeneric('1.0', '')).toBeNull();
  });
});

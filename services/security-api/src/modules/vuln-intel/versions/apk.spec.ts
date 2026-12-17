import { compareApk, parseApkVersion } from './apk';

describe('apk versions', () => {
  const lt = (a: string, b: string) => {
    expect(compareApk(a, b)).toBe(-1);
    expect(compareApk(b, a)).toBe(1);
  };
  it('orders numbers, letters, suffixes and releases like apk', () => {
    lt('1.2', '1.2.1');
    lt('1.2.9', '1.2.10');
    lt('1.2.3', '1.2.3a');
    lt('1.2.3_rc1', '1.2.3');
    lt('1.2.3_alpha', '1.2.3_beta');
    lt('1.2.3', '1.2.3_p1');
    lt('1.2.3_p1', '1.2.3_p2');
    lt('3.0.8-r0', '3.0.8-r1');
    lt('3.0.8-r9', '3.0.10-r0');
    expect(compareApk('1.36.1-r5', '1.36.1-r5')).toBe(0);
    expect(compareApk('01.2', '1.2')).toBe(0);
  });
  it('refuses what it cannot parse', () => {
    expect(parseApkVersion('not-a-version')).toBeNull();
    expect(() => compareApk('1.0', 'abc')).toThrow();
  });
});

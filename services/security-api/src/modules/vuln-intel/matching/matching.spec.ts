import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { parseMsrcDocument } from '../feeds/msrc';
import { nvdItems, parseNvdItem } from '../feeds/nvd';
import { parseOsvRecord } from '../feeds/osv';
import { remediationFor } from '../remediation';
import { appCandidates, cleanName, cpeAffects, matchApps, vendorFits } from './apps';
import { decideFixed } from './lifecycle';
import { ecosystemsFor, matchLinux } from './linux';
import { resolveSeverity } from './matcher';
import { DeviceInventory } from './types';
import { matchWindows, PatchAssessment, productFits, windowsBuild } from './windows';

const FIX = join(__dirname, '..', 'fixtures', 'bundle');
const osvRows = (JSON.parse(readFileSync(join(FIX, 'osv/distros.json'), 'utf8')) as any[]).flatMap((r) => parseOsvRecord(r)?.rows ?? []);
const cpes = nvdItems(JSON.parse(readFileSync(join(FIX, 'nvd/nvdcve-2.0-sample.json'), 'utf8'))).flatMap((i) => parseNvdItem(i)?.cpes ?? []);
const msrc = parseMsrcDocument(JSON.parse(readFileSync(join(FIX, 'msrc/2024-Jan.json'), 'utf8'))).rows;

function inv(os: Record<string, string>, rows: Record<string, string>[], snapshotId = 's1', complete = true): DeviceInventory {
  return { deviceId: 'DEV-1', hostname: 'h', snapshotId, collectedAt: '2026-12-14T00:00:00.000Z', complete, os, rows };
}

const ubuntu = { platform: 'linux', distro_id: 'ubuntu', version_id: '22.04' };
const ubuntuRows = [
  { source: 'dpkg', name: 'openssl', version: '3.0.2-0ubuntu1.10', arch: 'amd64', source_name: 'openssl', source_version: '3.0.2-0ubuntu1.10' },
  { source: 'dpkg', name: 'libssl3', version: '3.0.2-0ubuntu1.10', arch: 'amd64', source_name: 'openssl', source_version: '3.0.2-0ubuntu1.10' },
  { source: 'dpkg', name: 'bash', version: '5.1-6ubuntu1.1', arch: 'amd64', source_name: 'bash', source_version: '5.1-6ubuntu1.1' },
];

describe('Linux (OSV)', () => {
  it('selects the release ecosystems', () => {
    expect(ecosystemsFor(ubuntu)).toEqual({ exact: ['Ubuntu:22.04:LTS', 'Ubuntu:22.04'], prefixes: [], format: 'dpkg' });
    expect(ecosystemsFor({ distro_id: 'debian', version_id: '12' })!.exact).toEqual(['Debian:12']);
    expect(ecosystemsFor({ distro_id: 'rhel', version_id: '9.3' })!.prefixes).toEqual(['Red Hat:enterprise_linux:9::']);
    expect(ecosystemsFor({ distro_id: 'linuxmint', version_id: '21' })).toBeNull();
    expect(ecosystemsFor({ distro_id: 'debian' })).toBeNull(); // testing/sid: no release
  });

  it('matches source packages by dpkg rules, one finding per CVE and source package', () => {
    const m = matchLinux(inv(ubuntu, ubuntuRows), osvRows);
    expect(m.map((x) => `${x.vulnId} ${x.componentKey} ${x.installedVersion} -> ${x.fixedVersion} ${x.confidence}`).sort()).toEqual([
      'CVE-2023-6237 dpkg:openssl 3.0.2-0ubuntu1.10 -> 3.0.2-0ubuntu1.14 high',
      'CVE-2024-0727 dpkg:openssl 3.0.2-0ubuntu1.10 -> 3.0.2-0ubuntu1.14 high',
    ]); // bash 5.1-6ubuntu1.1 is the fixed version: not affected
    const cve = m.find((x) => x.vulnId === 'CVE-2024-0727')!;
    expect(cve.advisoryIds).toEqual(['UBUNTU-CVE-2024-0727', 'USN-6622-1']);
    expect((cve.evidence.installed as any[]).map((r) => r.name)).toEqual(['openssl', 'libssl3']);
    expect(cve.hint).toMatchObject({ label: 'low', cvss3Score: 7.5 });
  });

  it('ignores other releases and binNMU versions compare by source version', () => {
    expect(matchLinux(inv({ ...ubuntu, version_id: '20.04' }, ubuntuRows), osvRows)).toEqual([]);
    const deb = inv({ platform: 'linux', distro_id: 'debian', version_id: '12' }, [
      { source: 'dpkg', name: 'libc6', version: '2.36-9+deb12u3+b1', arch: 'amd64', source_name: 'glibc', source_version: '2.36-9+deb12u3' },
    ]);
    const m = matchLinux(deb, osvRows);
    expect(m.map((x) => x.vulnId).sort()).toEqual(['CVE-2023-6246', 'CVE-2023-6779']);
    expect(m.every((x) => x.installedVersion === '2.36-9+deb12u3' && x.fixedVersion === '2.36-9+deb12u4')).toBe(true);
    const fixed = inv(deb.os, [{ ...deb.rows[0], version: '2.36-9+deb12u4', source_version: '2.36-9+deb12u4' }]);
    expect(matchLinux(fixed, osvRows)).toEqual([]);
  });

  it('matches RPM binaries with epoch:version-release on any RHEL 9 repository', () => {
    const rhel = { platform: 'linux', distro_id: 'rhel', version_id: '9.3' };
    const old = inv(rhel, [{ source: 'rpm', name: 'openssl-libs', version: '3.0.7-24.el9', epoch: '1', arch: 'x86_64', source_name: 'openssl' }]);
    const m = matchLinux(old, osvRows);
    expect(m.map((x) => [x.vulnId, x.componentKey, x.installedVersion, x.fixedVersion])).toEqual([
      ['CVE-2023-5678', 'rpm:openssl-libs.x86_64', '1:3.0.7-24.el9', '1:3.0.7-25.el9_3']]);
    // Epoch 0 vs the fix's epoch 1: older, so affected even with a "newer" version.
    expect(matchLinux(inv(rhel, [{ ...old.rows[0], epoch: '', version: '3.0.9-1.el9' }]), osvRows)).toHaveLength(1);
    expect(matchLinux(inv(rhel, [{ ...old.rows[0], version: '3.0.7-25.el9_3' }]), osvRows)).toEqual([]);
  });
});

const win11 = { platform: 'windows', build: '22631', ubr: '2861', installation_type: 'Client', arch: 'amd64', version_id: '10.0.22631' };

describe('Windows (MSRC)', () => {
  it('reads the build and fits products', () => {
    const w = windowsBuild(win11)!;
    expect(w).toEqual({ build: 22631, ubr: 2861, server: false, core: false, arch: 'x64' });
    expect(productFits('Windows 11 Version 23H2 for x64-based Systems', w)).toBe(true);
    expect(productFits('Windows 11 Version 23H2 for ARM64-based Systems', w)).toBe(false);
    expect(productFits('Windows Server 2022', w)).toBe(false);
    const core = windowsBuild({ platform: 'windows', build: '20348', ubr: '1', installation_type: 'Server Core', arch: 'AMD64' })!;
    expect(productFits('Windows Server 2022 (Server Core installation)', core)).toBe(true);
    expect(productFits('Windows Server 2022', core)).toBe(false);
    expect(windowsBuild({ platform: 'windows', build: 'x', ubr: '1' })).toBeNull();
  });

  it('matches by build and UBR, and by KBs Windows Update reports missing', () => {
    const assessment: PatchAssessment = { assessedAt: '2026-12-13T00:00:00Z', provider: 'wua', truncated: false,
      updates: [{ id: 'kb5002522', name: 'KB5002522', title: 'Security Update for Microsoft Office LTSC 2021 (KB5002522)' }] };
    const m = matchWindows(inv(win11, [{ source: 'windows_kb', name: 'KB5033375' }]), msrc, assessment);
    expect(m.map((x) => `${x.vulnId} ${x.componentKey} ${x.matchSource} ${x.fixedKb} ${x.fixedVersion}`).sort()).toEqual([
      'CVE-2024-20674 windows_os msrc_build KB5034123 10.0.22631.3007',
      'CVE-2024-20677 ms_kb:KB5002522 msrc_kb KB5002522 null',
      'CVE-2024-20700 windows_os msrc_build KB5034123 10.0.22631.3007',
    ]);
    // The cumulative KB reported missing is the OS fix already found by build: no
    // second finding from its rows for other editions (ARM64) of the same KB.
    const withOsKb = matchWindows(inv(win11, []), msrc, { ...assessment, updates: [{ id: 'kb5034123', name: 'KB5034123' }] });
    expect(withOsKb.map((x) => `${x.vulnId} ${x.componentKey}`).sort()).toEqual(['CVE-2024-20674 windows_os', 'CVE-2024-20700 windows_os']);
    // Patched build: nothing from the OS; an installed KB is never "missing".
    const patched = matchWindows(inv({ ...win11, ubr: '3007' }, [{ source: 'windows_kb', name: 'KB5002522' }]), msrc, assessment);
    expect(patched).toEqual([]);
  });
});

describe('applications (NVD CPE)', () => {
  it('maps names conservatively', () => {
    expect(cleanName('Mozilla Firefox (x64 en-US)')).toBe('mozilla firefox');
    expect(appCandidates({ source: 'windows_registry', name: 'Mozilla Firefox (x64 en-US)', publisher: 'Mozilla' })).toEqual([
      { vendor: 'mozilla', product: 'firefox', via: 'alias' }]);
    expect(appCandidates({ source: 'windows_registry', name: 'Mozilla Firefox ESR (x64 en-US)', publisher: 'Mozilla' })[0].product).toBe('firefox_esr');
    expect(appCandidates({ source: 'macos_app', name: 'Google Chrome', bundle_id: 'com.google.Chrome' })[0]).toMatchObject({ vendor: 'google', product: 'chrome' });
    expect(appCandidates({ source: 'windows_registry', name: 'Acme Widget 2.0', publisher: 'Acme Corp' }).map((c) => c.product)).toEqual(['acme_widget', 'widget']);
    expect(appCandidates({ source: 'macos_app', name: 'Firefox' })).toEqual([]); // no bundle id, no publisher: nothing
    expect(vendorFits('acme', 'Acme Corp')).toBe(true);
    expect(vendorFits('google', 'Mozilla')).toBe(false);
  });

  it('decides ranges and refuses what does not compare', () => {
    const c = { cve_id: 'CVE-1', vendor: 'v', product: 'p', version: '*', update_field: '*', target_sw: '*',
      start_including: null, start_excluding: null, end_including: null, end_excluding: '121.0' };
    expect(cpeAffects(c, '120.0.1')).toBe(true);
    expect(cpeAffects(c, '121.0')).toBe(false);
    expect(cpeAffects(c, 'beta')).toBeNull();
    expect(cpeAffects({ ...c, end_excluding: null }, '1.0')).toBeNull(); // "every version"
    expect(cpeAffects({ ...c, end_excluding: null, version: '8.5.1' }, '8.5.1.0')).toBe(true);
    expect(cpeAffects({ ...c, end_excluding: null, version: '8.5.1', update_field: 'beta' }, '8.5.1')).toBeNull();
    expect(cpeAffects({ ...c, start_including: '100.0' }, '99')).toBe(false);
  });

  it('matches installed Windows and macOS applications with medium confidence', () => {
    const rows = [
      { source: 'windows_registry', name: 'Mozilla Firefox (x64 en-US)', version: '120.0.1', publisher: 'Mozilla', arch: 'x64', scope: 'machine' },
      { source: 'windows_registry', name: '7-Zip 22.01 (x64)', version: '22.01', publisher: 'Igor Pavlov', arch: 'x64', product_code: '{X}' },
      { source: 'windows_registry', name: '7-Zip 23.01 (x64)', version: '23.01', publisher: 'Igor Pavlov', arch: 'x86' },
    ];
    const m = matchApps(inv({ platform: 'windows' }, rows), cpes);
    expect(m.map((x) => `${x.vulnId} ${x.component} ${x.installedVersion} -> ${x.fixedVersion} ${x.confidence}`).sort()).toEqual([
      'CVE-2023-31102 7-Zip 22.01 (x64) 22.01 -> 23.00 medium',
      'CVE-2023-6856 Mozilla Firefox (x64 en-US) 120.0.1 -> 121.0 medium',
    ]); // the android-only criterion is not used for Windows
    const mac = matchApps(inv({ platform: 'darwin' }, [{ source: 'macos_app', name: 'Google Chrome', version: '119.0.6045.105', bundle_id: 'com.google.Chrome', path: '/Applications/Google Chrome.app' }]), cpes);
    expect(mac.map((x) => [x.vulnId, x.componentSource, x.fixedVersion])).toEqual([['CVE-2023-6345', 'macos_app', '119.0.6045.199']]);
  });
});

describe('severity', () => {
  const base: any = { hint: { cvss3Vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', label: 'low' } };
  it('prefers NVD v3.x, then v4.0, then the advisory, then its label', () => {
    expect(resolveSeverity(base, { cvss_v3_score: '5.5', cvss_v3_vector: 'CVSS:3.1/AV:L' })).toMatchObject({ severity: 'medium', cvss_score: 5.5, cvss_version: '3.1' });
    expect(resolveSeverity(base, { cvss_v4_score: '9.3', cvss_v4_vector: 'CVSS:4.0/x' })).toMatchObject({ severity: 'critical', cvss_version: '4.0' });
    expect(resolveSeverity(base, undefined)).toMatchObject({ severity: 'critical', cvss_score: 9.8 });
    expect(resolveSeverity({ hint: { label: 'Important' } } as any, undefined)).toMatchObject({ severity: 'high', cvss_score: null });
    expect(resolveSeverity({ hint: {} } as any, undefined).severity).toBe('unknown');
  });
});

describe('fixed needs evidence from a later inventory', () => {
  const f = { match_key: 'k', component_key: 'dpkg:openssl', match_source: 'osv', installed_version: '3.0.2-0ubuntu1.10', fixed_kb: null,
    last_snapshot_id: 's1', evidence: {} };
  it('upgrade, removal, unchanged, incomplete', () => {
    const up = inv(ubuntu, ubuntuRows.map((r) => (r.source_name === 'openssl' ? { ...r, version: '3.0.2-0ubuntu1.14', source_version: '3.0.2-0ubuntu1.14' } : r)), 's2');
    expect(decideFixed(f, up, null)).toMatchObject({ fixed: true, evidence: { reason: 'version_changed', after: '3.0.2-0ubuntu1.14', snapshot_id: 's2' } });
    const gone = inv(ubuntu, ubuntuRows.filter((r) => r.source_name !== 'openssl'), 's2');
    expect(decideFixed(f, gone, null)).toMatchObject({ fixed: true, evidence: { reason: 'removed' } });
    expect(decideFixed(f, inv(ubuntu, ubuntuRows, 's1'), null)).toMatchObject({ fixed: false, reason: 'inventory unchanged since the last match' });
    expect(decideFixed(f, inv(ubuntu, ubuntuRows, 's2'), null)).toMatchObject({ fixed: false, reason: 'installed version unchanged' });
    expect(decideFixed(f, inv(ubuntu, [], 's2', false), null)).toMatchObject({ fixed: false, reason: 'component absent from an incomplete inventory' });
  });
  it('Windows build and KBs', () => {
    const os = { match_key: 'k', component_key: 'windows_os', match_source: 'msrc_build', installed_version: '10.0.22631.2861', fixed_kb: 'KB5034123', last_snapshot_id: 's1', evidence: {} };
    expect(decideFixed(os, inv({ ...win11, ubr: '3007' }, [], 's2'), null)).toMatchObject({ fixed: true, evidence: { reason: 'build_changed', after: '10.0.22631.3007' } });
    expect(decideFixed(os, inv(win11, [], 's2'), null)).toMatchObject({ fixed: false });
    const kb = { match_key: 'k', component_key: 'ms_kb:KB5002522', match_source: 'msrc_kb', installed_version: null, fixed_kb: 'KB5002522', last_snapshot_id: 's1',
      evidence: { assessed_at: '2026-12-13T00:00:00Z' } };
    const later: PatchAssessment = { assessedAt: '2026-12-14T00:00:00Z', provider: 'wua', updates: [], truncated: false };
    expect(decideFixed(kb, inv(win11, [], 's1'), later)).toMatchObject({ fixed: true, evidence: { reason: 'kb_no_longer_missing' } });
    expect(decideFixed(kb, inv(win11, [], 's1'), { ...later, truncated: true })).toMatchObject({ fixed: false });
    expect(decideFixed(kb, inv(win11, [{ source: 'windows_kb', name: 'KB5002522' }], 's2'), null)).toMatchObject({ fixed: true, evidence: { reason: 'kb_installed' } });
  });
});

describe('remediation links', () => {
  const assessment: PatchAssessment = { assessedAt: '2026-12-13T00:00:00Z', provider: 'apt', truncated: false, updates: [
    { id: 'apt-openssl-3.0.2-0ubuntu1.15', name: 'openssl' }, { id: 'apt-libssl3-3.0.2-0ubuntu1.15', name: 'libssl3' },
    { id: 'kb5034123', name: 'KB5034123' }] };
  it('offers INSTALL_PATCHES only for ids the device reported missing', () => {
    const f = { state: 'open', component_source: 'dpkg', component: 'openssl', evidence: { installed: [{ name: 'openssl' }, { name: 'libssl3' }] } };
    expect(remediationFor(f, assessment, [], 'linux')).toEqual({ available: true, actionType: 'INSTALL_PATCHES',
      parameters: { patchIds: 'apt-openssl-3.0.2-0ubuntu1.15,apt-libssl3-3.0.2-0ubuntu1.15' }, detail: expect.any(String) });
    expect(remediationFor(f, null, [], 'linux')).toMatchObject({ available: false });
    expect(remediationFor({ state: 'open', component_source: 'windows_os', fixed_kb: 'KB5034123' }, assessment, [], 'windows'))
      .toMatchObject({ actionType: 'INSTALL_PATCHES', parameters: { patchIds: 'kb5034123' } });
    expect(remediationFor({ state: 'open', component_source: 'windows_os', fixed_kb: 'KB1111111' }, assessment, [], 'windows')).toMatchObject({ available: false });
    expect(remediationFor({ ...f, state: 'fixed' }, assessment, [], 'linux')).toMatchObject({ available: false });
  });
  it('offers INSTALL_SOFTWARE from the signed catalogue at or above the fix', () => {
    const f = { state: 'open', component_source: 'windows_registry', component: '7-Zip 22.01 (x64)', fixed_version: '23.00' };
    const pk = [{ software_id: '7zip-2201', platform: 'windows', product: { name: '7-Zip 22.01 (x64)', version: '22.01' } },
      { software_id: '7zip-2408', platform: 'windows', product: { name: '7-Zip 24.08 (x64)', version: '24.08' } }];
    expect(remediationFor(f, null, pk, 'windows')).toMatchObject({ available: true, actionType: 'INSTALL_SOFTWARE', parameters: { softwareId: '7zip-2408' } });
    expect(remediationFor(f, null, pk.slice(0, 1), 'windows')).toMatchObject({ available: false });
  });
});

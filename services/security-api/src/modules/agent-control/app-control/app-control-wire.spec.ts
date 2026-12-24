import { existsSync, readFileSync, writeFileSync } from 'fs';
import { dirname, join } from 'path';
import {
  AppControlInputError, BASE_POLICY_ID, SUPPLEMENTAL_POLICY_ID, checkRulePath, compile, deviceAppControlState, needsApproval,
  parseDocument, parsePolicyInput, sectionText, suggest, versionFromSeq,
} from './app-control-wire';

function agentTestdata(): string | null {
  let dir = __dirname;
  for (let i = 0; i < 10; i++) {
    const p = join(dir, 'agent/securityiq-agent/internal/modules/appcontrol/testdata');
    if (existsSync(p)) return p;
    dir = dirname(dir);
  }
  return null;
}

/** The document behind the golden files shared with the agent (sipolicy_test.go). */
export const GOLDEN_DOC = {
  mode: 'enforce',
  allow: {
    publishers: [{ id: 'zoom', issuer_cn: 'DigiCert Trusted G4 Code Signing RSA4096 SHA384 2021 CA1', issuer_tbs_sha256: 'ab'.repeat(32),
      publisher_cn: 'Zoom Video Communications, Inc.', product_name: "Zoom's Meetings", file_name: 'Zoom.exe', min_version: '5.0.0.0' },
    { id: 'acme-any', issuer_cn: 'Acme CA', issuer_tbs_sha256: 'cd'.repeat(32), publisher_cn: 'Acme Ltd' }],
    hashes: [{ id: 'finance.tool', sha256: '12'.repeat(32), sha1: '56'.repeat(20), file_name: 'tool.exe', note: 'Finance macro tool' }],
    paths: [{ id: 'pf-acme', path: '%OSDRIVE%\\Program Files\\Acme\\*' }],
  },
  deny: {
    publishers: [{ id: 'remote-tool', issuer_cn: 'Some CA', issuer_tbs_sha256: 'ef'.repeat(32), publisher_cn: 'Remote Tools GmbH', file_name: 'rt.exe' }],
    hashes: [{ id: 'old-putty', sha256: '34'.repeat(32), file_name: 'putty.exe' }],
  },
};

describe('App Control compiler (decision 17)', () => {
  const doc = parseDocument(GOLDEN_DOC);
  const enforce = compile(doc, 'pilot-laptops', 70000);
  const audit = compile({ ...doc, mode: 'audit' }, 'pilot-laptops', 70000);

  it('matches the golden files the agent parses and re-writes byte for byte', () => {
    const dir = agentTestdata();
    if (!dir) return;
    const files: Record<string, string> = {
      'golden-enforce-base.xml': enforce.base_xml, 'golden-audit-base.xml': audit.base_xml, 'golden-supplemental.xml': enforce.supplemental_xml,
      'golden-section-enforce.json': sectionText(doc, 'pilot-laptops', enforce).text + '\n',
    };
    for (const [name, content] of Object.entries(files)) {
      const p = join(dir, name);
      if (process.env.UPDATE_GOLDEN === '1') writeFileSync(p, content);
      expect(readFileSync(p, 'utf8')).toEqual(content);
    }
  });

  it('base: fixed IDs, template, mode option, kernel allow-all, denies; supplemental: allow rules only', () => {
    expect(enforce.policy_version).toBe('10.1.4464.0');
    expect(enforce.base_xml).toContain(`<PolicyID>${BASE_POLICY_ID}</PolicyID>`);
    expect(enforce.base_xml).not.toContain('Enabled:Audit Mode');
    expect(audit.base_xml).toContain('<Option>Enabled:Audit Mode</Option>');
    expect(enforce.base_xml).toContain('<Allow ID="ID_ALLOW_SIQ_KERNEL_ALL" FriendlyName="SecurityIQ: drivers are never restricted" FileName="*" />');
    expect(enforce.base_xml).toContain('Disabled:Script Enforcement');
    for (const v of ['04', '05', '06', '07', '08']) expect(enforce.base_xml).toContain(`<CertRoot Type="Wellknown" Value="${v}" />`);
    expect(enforce.base_xml).toContain(`Hash="${'34'.repeat(32).toUpperCase()}"`);
    expect(enforce.base_xml).toContain('<DeniedSigner SignerId="ID_SIGNER_D_REMOTE_TOOL" />');
    expect(enforce.base_xml).not.toContain('Zoom');
    expect(enforce.supplemental_xml).toContain(`<PolicyID>${SUPPLEMENTAL_POLICY_ID}</PolicyID>`);
    expect(enforce.supplemental_xml).toContain(`<BasePolicyID>${BASE_POLICY_ID}</BasePolicyID>`);
    expect(enforce.supplemental_xml).toContain('ProductName="Zoom&#39;s Meetings"');
    expect(enforce.supplemental_xml).not.toContain('Deny');
    expect(compile(parseDocument({ mode: 'audit' }), 'k', 1).supplemental_xml).toBe('');
  });

  it('refuses what the agent would refuse', () => {
    const bad: Array<[unknown, RegExp]> = [
      [{ mode: 'block' }, /mode/],
      [{ xml: '<SiPolicy/>' }, /unknown key "xml"/],
      [{ allow: { paths: [{ id: 'u', path: '%OSDRIVE%\\Users\\x\\*' }] } }, /must start with|user-writable/],
      [{ allow: { paths: [{ id: 'u', path: '%OSDRIVE%\\Program Files\\x\\..\\y' }] } }, /relative|characters/],
      [{ allow: { paths: [{ id: 'u', path: '%OSDRIVE%\\Program Files\\*\\x.exe' }] } }, /characters/],
      [{ allow: { paths: [{ id: 'u', path: 'C:\\Program Files\\x\\*' }] } }, /must start with|characters/],
      [{ allow: { hashes: [{ id: 'h', sha256: 'xyz' }] } }, /Authenticode/],
      [{ deny: { publishers: [{ id: 'ms', issuer_tbs_sha256: 'ab'.repeat(32), publisher_cn: 'Microsoft Corporation' }] } }, /Microsoft/],
      [{ deny: { hashes: [{ id: 'a', sha256: 'ab'.repeat(32), file_name: 'securityiq-agent.exe' }] } }, /agent/],
      [{ allow: { publishers: [{ id: 'p', issuer_tbs_sha256: 'ab'.repeat(32), publisher_cn: 'A <b>' }] } }, /character/],
      [{ allow: { hashes: [{ id: 'a-b', sha256: 'ab'.repeat(32) }, { id: 'a.b', sha256: 'cd'.repeat(32) }] } }, /not unique/],
      [{ allow: { hashes: [{ id: 'a', sha256: 'ab'.repeat(32) }] }, deny: { hashes: [{ id: 'b', sha256: 'ab'.repeat(32) }] } }, /both allowed and denied/],
    ];
    for (const [d, re] of bad) expect(() => parseDocument(d)).toThrow(re);
    expect(() => parsePolicyInput('Bad Key', {})).toThrow(AppControlInputError);
    expect(checkRulePath('%WINDIR%\\System32\\custom\\*')).toBeTruthy();
    expect(() => checkRulePath('%WINDIR%\\Temp\\*')).toThrow(/user-writable/);
    expect(() => versionFromSeq(0)).toThrow();
  });

  it('enforce always needs a second person; audit and removal above five devices', () => {
    expect(needsApproval('apply', 'enforce', 1)).toBe(true);
    expect(needsApproval('apply', 'audit', 5)).toBe(false);
    expect(needsApproval('apply', 'audit', 6)).toBe(true);
    expect(needsApproval('remove', null, 6)).toBe(true);
    expect(needsApproval('remove', null, 1)).toBe(false);
  });

  it('device state', () => {
    expect(deviceAppControlState({ last_state: 'applied', applied_sha256: 'a', expected_sha256: 'a' })).toBe('in_sync');
    expect(deviceAppControlState({ last_state: 'applied', applied_sha256: 'a', expected_sha256: 'b' })).toBe('pending');
    expect(deviceAppControlState({ last_state: 'suspended', applied_sha256: 'a', expected_sha256: 'a' })).toBe('suspended');
    expect(deviceAppControlState({ last_state: 'removed', expected_action: 'remove' })).toBe('in_sync');
    expect(deviceAppControlState({})).toBe('not_applied');
  });

  it('suggests publisher rules for signed files and hash rules for unsigned ones, skipping what is allowed', () => {
    const rows = [
      { device_id: 'D1', file_path: 'C:\\Users\\a\\AppData\\Local\\Zoom\\bin\\Zoom.exe',
        raw_event: { original_file_name: 'Zoom.exe', signers: [{ publisher_cn: 'Zoom Video Communications, Inc.', issuer_cn: 'DigiCert CA', issuer_tbs_sha256: '99'.repeat(32) }] } },
      { device_id: 'D2', file_path: 'C:\\Users\\b\\AppData\\Local\\Zoom\\bin\\Zoom.exe',
        raw_event: { original_file_name: 'Zoom.exe', signers: [{ publisher_cn: 'Zoom Video Communications, Inc.', issuer_cn: 'DigiCert CA', issuer_tbs_sha256: '99'.repeat(32) }] } },
      { device_id: 'D1', file_path: 'C:\\Users\\a\\Downloads\\tool.exe', raw_event: { original_file_name: 'tool.exe', sha256_authenticode: '77'.repeat(32), sha1_authenticode: '88'.repeat(20), signers: [] } },
      { device_id: 'D1', file_path: 'C:\\x\\allowed.exe', raw_event: { sha256_authenticode: '12'.repeat(32) } },
      { device_id: 'D1', file_path: 'C:\\x\\nothing.exe', raw_event: {} },
    ];
    const s = suggest(rows, doc);
    expect(s.map((x) => x.kind)).toEqual(['publisher', 'hash']);
    expect(s[0].devices).toBe(2);
    expect(s[0].rule).toMatchObject({ id: 'pub-zoom.exe', publisher_cn: 'Zoom Video Communications, Inc.', file_name: 'Zoom.exe', issuer_tbs_sha256: '99'.repeat(32) });
    expect(s[1].rule).toMatchObject({ id: 'hash-tool.exe', sha256: '77'.repeat(32), sha1: '88'.repeat(20) });
    expect(enforce.supplemental_xml).toContain(`Hash="${'56'.repeat(20).toUpperCase()}"`);
    // An accepted suggestion is a valid rule.
    expect(() => parseDocument({ allow: { publishers: [s[0].rule], hashes: [s[1].rule] } })).not.toThrow();
  });
});

import { CAPABILITY_MAP, COVERAGE_NOTE, SECURITYIQ_CONTRIBUTION, coverageSummary } from './capability-map';

const OPEN_SOURCE = /wazuh|greenbone|openvas|\bgvm\b|awx|ansible|velociraptor|osquery|clamav|netbird|openziti|headscale|nuclei|squid|suricata|cuckoo/i;
const find = (module: string) => CAPABILITY_MAP.find((m) => m.module === module)!;

describe('incumbent → SecurityIQ agent coverage map', () => {
  it('names no open-source tool anywhere', () => {
    expect(JSON.stringify([CAPABILITY_MAP, SECURITYIQ_CONTRIBUTION, COVERAGE_NOTE])).not.toMatch(OPEN_SOURCE);
  });

  it('maps every incumbent module to SecurityIQ, with a status and a shortfall', () => {
    for (const m of CAPABILITY_MAP) {
      expect(['covered', 'partial', 'gap', 'out_of_scope']).toContain(m.status);
      expect(m.securityIq.length).toBeGreaterThan(3);
      expect(m.shortfall.length).toBeGreaterThan(10);
    }
    expect(new Set(CAPABILITY_MAP.map((m) => m.incumbent)))
      .toEqual(new Set(['CrowdStrike Falcon', 'Zscaler', 'ManageEngine Endpoint Central']));
  });

  it('marks vulnerability management covered by CVE matching plus the network scanner, with the honest gaps', () => {
    expect(find('Falcon Spotlight')).toMatchObject({ status: 'covered', decisionPending: false });
    expect(find('Falcon Spotlight').securityIq).toMatch(/CVE matching/);
    expect(find('Falcon Spotlight').securityIq).toMatch(/Network scanner/);
    expect(find('Falcon Spotlight').shortfall).toMatch(/TCP only/);
    expect(find('Falcon Spotlight').shortfall).toMatch(/not .*run on real fleet machines/);
  });

  it('claims ZTNA/SWG only as partial, naming what the incumbent does that we do not (decision 14)', () => {
    const z = find('Platform Bundle (ZIA + ZPA)');
    expect(z.status).toBe('partial');
    expect(z.decisionPending).toBe(false);
    expect(z.agentModules).toEqual(['access', 'webfilter']);
    for (const gap of [/PoP/, /no TLS/, /DLP/, /CASB/, /Managed devices only/, /relay is phase 2/]) expect(z.shortfall).toMatch(gap);
    expect(find('Cyber Threat Protection').status).toBe('partial');
    expect(find('Cyber Threat Protection').shortfall).toMatch(/No file sandbox and no IPS/);
    expect(find('Browser Isolation').status).toBe('gap');
  });

  it('claims device control only as partial, with the macOS gap named (decision 14 F1)', () => {
    for (const name of ['Falcon Device Control', 'Device Control Plus']) {
      const d = find(name);
      expect(d.status).toBe('partial');
      expect(d.agentModules).toEqual(['devicecontrol']);
      expect(d.decisionPending).toBe(false);
    }
    const f = find('Falcon Device Control');
    for (const gap of [/macOS has no pre-mount block/, /Endpoint Security system extension/, /not run on real machines/, /User mode only/]) {
      expect(f.shortfall).toMatch(gap);
    }
  });

  it('claims configuration management only as partial, with the catalogue and run limits named (batch F3)', () => {
    const c = find('Configuration Management');
    expect(c).toMatchObject({ status: 'partial', decisionPending: false, incumbent: 'ManageEngine Endpoint Central' });
    expect(c.agentModules).toEqual(['config', 'posture']);
    for (const gap of [/fixed catalogue of 30/, /Group Policy and MDM/, /report-only/, /CI Windows Server VM only/, /not as root/]) expect(c.shortfall).toMatch(gap);
    expect(find('Endpoint Central (Endpoints)').shortfall).not.toMatch(/No configuration management/);
  });

  it('claims host firewall management only as partial, naming the gaps (decision 14, batch F2)', () => {
    const f = find('Falcon Firewall Management');
    expect(f).toMatchObject({ status: 'partial', decisionPending: false });
    expect(f.agentModules).toContain('firewall');
    for (const gap of [/no FQDN rules/, /publisher rules not enforced/, /Linux only/, /macOS pf not run/]) expect(f.shortfall).toMatch(gap);
  });

  it('claims remote control only as partial: view only, Windows only, control awaits a decision (batch D2)', () => {
    const r = find('Remote Control');
    expect(r).toMatchObject({ status: 'partial', decisionPending: true, incumbent: 'ManageEngine Endpoint Central' });
    expect(r.agentModules).toEqual(['assist']);
    expect(r.securityIq).toMatch(/VIEW-ONLY/);
    for (const gap of [/no remote control/, /architect decision/, /No unattended access/, /Windows only/, /No recording/, /CI Windows runner only/]) {
      expect(r.shortfall).toMatch(gap);
    }
  });

  it('does not claim NGAV or EDR coverage beyond partial', () => {
    expect(find('Falcon Prevent (NGAV)').status).toBe('partial');
    expect(find('Falcon Prevent (NGAV)').shortfall).toMatch(/machine-learning/);
    expect(find('Falcon Insight (EDR)').status).toBe('partial');
  });

  it('claims digital experience monitoring only as partial, naming the gaps (decision 14, batch D1)', () => {
    const d = find('ZDX Advanced (DEM)');
    expect(d).toMatchObject({ status: 'partial', decisionPending: false, agentModules: ['experience'] });
    expect(d.securityIq).toMatch(/no window titles/);
    for (const gap of [/path trace/, /call-quality/, /macOS/, /not run on real machines/]) expect(d.shortfall).toMatch(gap);
  });

  it('claims App Control (SME EPP-01) only as partial, naming the gaps (decision 17)', () => {
    const a = find('Application Control Plus (App Control, SME EPP-01)');
    expect(a).toMatchObject({ status: 'partial', decisionPending: false, agentModules: ['appcontrol'] });
    for (const gap of [/not Home/, /scripts are not restricted/, /EPP-03/, /restart/, /not run on a pilot laptop/]) expect(a.shortfall).toMatch(gap);
  });

  it('claims BitLocker escrow (MGT-02.1) and the ransomware guard (EPP-04) only as partial, naming the gaps (decision 17)', () => {
    const b = find('BitLocker Management (SME MGT-02.1)');
    expect(b).toMatchObject({ status: 'partial', agentModules: ['bitlocker'] });
    for (const gap of [/Windows only/, /no continuous enforcement/, /TPM/]) expect(b.shortfall).toMatch(gap);
    const r = find('Ransomware protection (SME EPP-04)');
    expect(r).toMatchObject({ status: 'partial', agentModules: ['ransomguard', 'respond', 'prevent'] });
    for (const gap of [/no driver/, /to agree/, /not on\s+a pilot laptop|not on a pilot laptop/, /root/]) expect(r.shortfall).toMatch(gap);
  });

  it('only names agent modules that exist', () => {
    const modules = new Set(['telemetry', 'prevent', 'respond', 'inventory', 'patch', 'software', 'collect', 'posture', 'agent',
      'access', 'webfilter', 'devicecontrol', 'config', 'firewall', 'experience', 'netdetect', 'dlp', 'assist', 'containers', 'appcontrol',
      'bitlocker', 'ransomguard']);
    for (const m of CAPABILITY_MAP) for (const a of m.agentModules) expect(modules.has(a)).toBe(true);
  });

  it('summarises honestly', () => {
    const s = coverageSummary();
    expect(s.covered + s.partial + s.gap + s.outOfScope).toBe(s.totalModules);
    expect(s.decisionPending).toBeGreaterThanOrEqual(1);
    expect(s.fullyCoveredPct).toBeLessThan(50);
  });
});

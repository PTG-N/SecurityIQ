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

  it('keeps vulnerability scanning as a gap with a decision pending', () => {
    expect(find('Falcon Spotlight').status).toBe('gap');
    expect(find('Falcon Spotlight').decisionPending).toBe(true);
    expect(find('Falcon Spotlight').shortfall).toMatch(/CVE matching is not built yet/);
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

  it('does not claim NGAV or EDR coverage beyond partial', () => {
    expect(find('Falcon Prevent (NGAV)').status).toBe('partial');
    expect(find('Falcon Prevent (NGAV)').shortfall).toMatch(/machine-learning/);
    expect(find('Falcon Insight (EDR)').status).toBe('partial');
  });

  it('only names agent modules that exist', () => {
    const modules = new Set(['telemetry', 'prevent', 'respond', 'inventory', 'patch', 'software', 'collect', 'posture', 'agent',
      'access', 'webfilter']);
    for (const m of CAPABILITY_MAP) for (const a of m.agentModules) expect(modules.has(a)).toBe(true);
  });

  it('summarises honestly', () => {
    const s = coverageSummary();
    expect(s.covered + s.partial + s.gap + s.outOfScope).toBe(s.totalModules);
    expect(s.decisionPending).toBeGreaterThanOrEqual(2);
    expect(s.fullyCoveredPct).toBeLessThan(50);
  });
});

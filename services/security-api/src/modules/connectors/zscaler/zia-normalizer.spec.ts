import {
  normalizeDlpEvent, normalizeDnsEvent, normalizeFirewallEvent, normalizeIpsEvent,
  normalizeSandboxEvent, normalizeSeverity, normalizeWebEvent, parseZiaTime,
  severityForAction, shouldRaiseAlert, stripDlpContent, toAlert, ZIA_NORMALIZERS,
} from './zia-normalizer';
import {
  CapabilityContext, resolveAllCapabilities, resolveCapability, ZIA_CAPABILITIES,
} from './zia-capabilities';

/**
 * ZIA normalisation tests (Zscaler Part 2 §37).
 *
 * Fixtures, not a tenant. These prove the MAPPING is correct — that a ZIA
 * payload becomes the right canonical row — which is a narrower claim than the
 * integration working end to end, and is stated as such in the report.
 */

const WEB = {
  recordid: '1001', time: 1735820000000, user: 'alice@ptg.example',
  url: 'http://malware.test/dropper.exe', urlcategory: 'MALWARE_SITES',
  action: 'Blocked', threatname: 'Win32.Dropper', severity: 'high',
  cintip: '10.1.2.3', serverip: '203.0.113.9', policyname: 'Block Malware',
  department: 'Finance', location: 'HQ', reqsize: 512, respsize: 0,
};

const DNS = {
  recordid: '2001', time: 1735820100000, user: 'alice@ptg.example',
  domain: 'c2.badactor.test', reqtype: 'A', action: 'Blocked',
  category: 'BOTNET', threatname: 'C2.Beacon', cintip: '10.1.2.3',
};

const FIREWALL = {
  recordid: '3001', time: 1735820200000, user: 'bob@ptg.example',
  csip: '10.1.2.4', cdip: '198.51.100.7', csport: 51000, cdport: 4444,
  proto: 'TCP', action: 'Drop', nwsvc: 'UNKNOWN', destcountry: 'RU',
};

const IPS = {
  recordid: '4001', time: 1735820300000, signatureId: 'SIG-9912',
  signatureName: 'EXPLOIT SMB RCE attempt', attackType: 'Exploit',
  csip: '198.51.100.7', cdip: '10.1.2.4', action: 'Blocked', severity: 'critical',
};

const SANDBOX = {
  recordid: '5001', time: 1735820400000, md5: 'd41d8cd98f00b204e9800998ecf8427e',
  filename: 'invoice.docm', filetype: 'DOCM', verdict: 'MALICIOUS',
  threatname: 'Macro.Downloader', status: 'COMPLETED',
};

describe('timestamp parsing', () => {
  it('accepts epoch milliseconds, seconds and ISO', () => {
    expect(parseZiaTime(1735820000000)?.toISOString()).toBe('2025-01-02T12:13:20.000Z');
    expect(parseZiaTime(1735820000)?.toISOString()).toBe('2025-01-02T12:13:20.000Z');
    expect(parseZiaTime('2025-01-02T12:13:20.000Z')?.toISOString()).toBe('2025-01-02T12:13:20.000Z');
  });

  it('returns null rather than stamping "now" on an unparseable value', () => {
    // Defaulting to now() would put a fabricated time on real evidence.
    expect(parseZiaTime('not-a-date')).toBeNull();
    expect(parseZiaTime(undefined)).toBeNull();
    expect(parseZiaTime({})).toBeNull();
  });

  it('rejects a record with no usable timestamp', () => {
    expect(normalizeWebEvent({ ...WEB, time: 'garbage', datetime: undefined, timestamp: undefined }))
      .toBeNull();
  });
});

describe('severity', () => {
  it('maps only values the vendor actually sends', () => {
    expect(normalizeSeverity('Critical')).toBe('critical');
    expect(normalizeSeverity('MODERATE')).toBe('medium');
    expect(normalizeSeverity('informational')).toBe('info');
  });

  it('falls to info, not medium, for an unrecognised string', () => {
    // A middle default would manufacture severity nobody asserted.
    expect(normalizeSeverity('spicy')).toBe('info');
    expect(normalizeSeverity(undefined)).toBe('info');
    expect(normalizeSeverity(42)).toBe('info');
  });

  it('escalates when ZIA blocked, and never past critical', () => {
    expect(severityForAction('Blocked', 'low')).toBe('medium');
    expect(severityForAction('Allowed', 'low')).toBe('low');
    expect(severityForAction('Blocked', 'critical')).toBe('critical');
  });
});

describe('event normalisation → canonical shape', () => {
  it('normalises a web event without inventing fields', () => {
    const e = normalizeWebEvent(WEB)!;
    expect(e.source).toBe('ZSCALER');
    expect(e.sourceProduct).toBe('ZIA');
    expect(e.eventType).toBe('WEB');
    expect(e.severity).toBe('high');
    expect(e.userName).toBe('alice@ptg.example');
    expect(e.url).toBe('http://malware.test/dropper.exe');
    expect(e.metadata.urlCategory).toBe('MALWARE_SITES');
    // Nothing in the fixture describes a process, so it must stay null.
    expect(e.processName).toBeNull();
    expect(e.fileHash).toBeNull();
  });

  it('normalises DNS, firewall, IPS and sandbox events', () => {
    expect(normalizeDnsEvent(DNS)!.metadata.domain).toBe('c2.badactor.test');
    const fw = normalizeFirewallEvent(FIREWALL)!;
    expect(fw.destinationPort).toBe(4444);
    expect(fw.metadata.protocol).toBe('TCP');
    const ips = normalizeIpsEvent(IPS)!;
    expect(ips.severity).toBe('critical');
    expect(ips.metadata.signatureId).toBe('SIG-9912');
    const sb = normalizeSandboxEvent(SANDBOX)!;
    expect(sb.fileHash).toBe('d41d8cd98f00b204e9800998ecf8427e');
    expect(sb.metadata.verdict).toBe('MALICIOUS');
  });

  it('produces a stable key for the same record and distinct keys across records', () => {
    expect(normalizeWebEvent(WEB)!.eventKey).toBe(normalizeWebEvent(WEB)!.eventKey);
    const keys = new Set([
      normalizeWebEvent(WEB)!.eventKey,
      normalizeDnsEvent(DNS)!.eventKey,
      normalizeFirewallEvent(FIREWALL)!.eventKey,
      normalizeIpsEvent(IPS)!.eventKey,
    ]);
    expect(keys.size).toBe(4);
  });

  it('retains the source payload for every family except DLP', () => {
    expect(normalizeWebEvent(WEB)!.raw).toEqual(WEB);
    expect(normalizeFirewallEvent(FIREWALL)!.raw).toEqual(FIREWALL);
  });

  it('exposes one normaliser per family through the dispatch table', () => {
    expect(Object.keys(ZIA_NORMALIZERS).sort())
      .toEqual(['DLP', 'DNS', 'FIREWALL', 'IPS', 'SANDBOX', 'WEB']);
  });
});

describe('DLP content protection (§15)', () => {
  const DLP = {
    recordid: '6001', time: 1735820500000, user: 'carol@ptg.example',
    dlpRuleName: 'PCI - Card Numbers', dlpEngine: 'PCI', numberOfMatches: 14,
    filename: 'q4-customers.xlsx', filetype: 'XLSX', action: 'Blocked',
    url: 'https://personal-drive.test/upload', severity: 'high',
    // The payload. Must never be stored.
    matchedContent: '4111 1111 1111 1111, 4222 2222 2222 2222',
    content: 'CONFIDENTIAL customer export',
  };

  it('keeps the investigative metadata', () => {
    const e = normalizeDlpEvent(DLP)!;
    expect(e.eventType).toBe('DLP');
    expect(e.userName).toBe('carol@ptg.example');
    expect(e.metadata.dlpEngine).toBe('PCI');
    expect(e.metadata.matchCount).toBe(14);
    expect(e.filePath).toBe('q4-customers.xlsx');
    expect(e.severity).toBe('high');
  });

  it('never stores the matched content anywhere on the event', () => {
    const e = normalizeDlpEvent(DLP)!;
    const serialized = JSON.stringify(e);
    // Storing the payload would move the breach INTO SecurityIQ.
    expect(serialized).not.toContain('4111');
    expect(serialized).not.toContain('CONFIDENTIAL customer export');
    expect(e.raw).toBeNull();
    expect(e.metadata.contentRedacted).toBe(true);
  });

  it('strips content fields regardless of casing', () => {
    const clean = stripDlpContent({
      user: 'x', MatchedContent: 'secret', CONTENT: 'secret', snippet: 'secret', keep: 1,
    });
    expect(clean).toEqual({ user: 'x', keep: 1 });
  });
});

describe('alert normalisation (§17)', () => {
  it('raises on blocked, threat-named, DLP and IPS events', () => {
    expect(shouldRaiseAlert(normalizeWebEvent(WEB)!)).toBe(true);
    expect(shouldRaiseAlert(normalizeIpsEvent(IPS)!)).toBe(true);
    expect(shouldRaiseAlert(normalizeSandboxEvent(SANDBOX)!)).toBe(true);
  });

  it('does NOT raise on ordinary allowed traffic', () => {
    // A tenant produces millions of these daily; alerting on each buries the queue.
    const allowed = normalizeWebEvent({
      ...WEB, action: 'Allowed', threatname: undefined, severity: 'info',
    })!;
    expect(shouldRaiseAlert(allowed)).toBe(false);
  });

  it('does not raise on a benign sandbox verdict', () => {
    const benign = normalizeSandboxEvent({ ...SANDBOX, verdict: 'BENIGN', threatname: undefined })!;
    expect(shouldRaiseAlert(benign)).toBe(false);
  });

  it('maps onto the existing Alert shape with traceability preserved', () => {
    const alert = toAlert(normalizeWebEvent(WEB)!);
    expect(alert.source).toBe('ZSCALER');
    expect(alert.sourceProduct).toBe('ZIA');
    expect(alert.category).toBe('WEB');
    expect(alert.title).toContain('Win32.Dropper');
    expect(alert.sourceEventId).toBe('1001');
    expect(alert.severity).toBe('high');
  });

  it('carries no DLP content into the alert either', () => {
    const alert = toAlert(normalizeDlpEvent({
      recordid: '7', time: 1735820500000, user: 'd@x.test',
      dlpRuleName: 'PII', matchedContent: 'SSN 123-45-6789', action: 'Blocked',
    })!);
    expect(JSON.stringify(alert)).not.toContain('123-45-6789');
  });
});

describe('capability states (§1, §36)', () => {
  const ctx = (over: Partial<CapabilityContext> = {}): CapabilityContext => ({
    configured: true, usingMock: false, subscriptions: [], recordCounts: {},
    lastSyncAt: null, errors: {}, ...over,
  });

  it('reports NOT_CONFIGURED before licensing is even considered', () => {
    const reports = resolveAllCapabilities(ctx({ configured: false, subscriptions: null }));
    expect(reports.every((r) => r.state === 'NOT_CONFIGURED')).toBe(true);
    expect(reports[0].remediation).toContain('ZSCALER_ZIA_API_URL');
  });

  it('distinguishes NOT_LICENSED from NO_DATA', () => {
    const dlp = ZIA_CAPABILITIES.find((c) => c.key === 'dlp')!;
    const unlicensed = resolveCapability(dlp, ctx({ subscriptions: ['Cloud Firewall'] }));
    // "No violations" when the truth is "we cannot see DLP" is false assurance.
    expect(unlicensed.state).toBe('NOT_LICENSED');
    expect(unlicensed.records).toBeNull();

    const licensed = resolveCapability(dlp, ctx({ subscriptions: ['DLP'] }));
    expect(licensed.state).toBe('NO_DATA');
  });

  it('treats an unknown subscription list as unknown, not unlicensed', () => {
    const dlp = ZIA_CAPABILITIES.find((c) => c.key === 'dlp')!;
    // Never having asked is not evidence of absence.
    expect(resolveCapability(dlp, ctx({ subscriptions: null })).state).not.toBe('NOT_LICENSED');
  });

  it('never reports LIVE against fixture data', () => {
    const reports = resolveAllCapabilities(ctx({
      usingMock: true, subscriptions: ['DLP', 'Cloud Firewall', 'Advanced Threat Protection',
        'Cloud Sandbox', 'Cloud App Control', 'SaaS Security'],
      recordCounts: { web_security: 500, dlp: 12 },
    }));
    expect(reports.some((r) => r.state === 'LIVE')).toBe(false);
    expect(reports.find((r) => r.key === 'web_security')!.state).toBe('MOCK');
  });

  it('surfaces ERROR ahead of data volume', () => {
    const report = resolveAllCapabilities(ctx({
      recordCounts: { firewall: 99 },
      subscriptions: ['Cloud Firewall'],
      errors: { firewall: 'rate limited' },
    })).find((r) => r.key === 'firewall')!;
    expect(report.state).toBe('ERROR');
    expect(report.detail).toContain('rate limited');
  });

  it('reports LIVE only with real config, a licence and records', () => {
    const report = resolveAllCapabilities(ctx({
      subscriptions: ['Cloud Firewall'], recordCounts: { firewall: 42 },
    })).find((r) => r.key === 'firewall')!;
    expect(report.state).toBe('LIVE');
    expect(report.remediation).toBeNull();
  });
});

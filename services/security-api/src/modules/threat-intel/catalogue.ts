import type { IndicatorType } from '../soc/threat-intel/indicators';

/**
 * Built-in threat-data feeds (docs/agent/THREAT-INTEL.md 1.1). Data files
 * only: each entry is a fixed https URL and a parser of ours. URLs and
 * parsers are not editable by tenants (no generic fetching); a tenant can
 * switch a feed on or off and change its confidence.
 *
 * Licences were checked on 18 Dec 2026:
 * - abuse.ch terms of use (effective 4 Nov 2025, updated 21 Oct 2026):
 *   Feodo Tracker, SSL Blacklist and YARAify are free without limits under
 *   CC0, also commercially; MalwareBazaar, URLhaus and ThreatFox may need a
 *   paid subscription for commercial or for-profit use, and access needs an
 *   abuse.ch Auth-Key.
 * - Spamhaus DROP: free "regardless of size or business type"; credit The
 *   Spamhaus Project and keep the date and copyright with the data; at most
 *   one automated download per hour.
 * - DigitalSide Threat-Intel (github.com/davidonzo/Threat-Intel): MIT licence.
 */

export type FeedParser = 'feodo-json' | 'sslbl-ip-csv' | 'spamhaus-drop' | 'lines' | 'urlhaus-csv' | 'threatfox-csv';

export interface Licence {
  name: string;
  url: string;
  /** free: commercial use allowed without payment; subscription: may need a paid licence for commercial use. */
  commercial: 'free' | 'subscription';
  summary: string;
  attribution?: string;
}

export interface BuiltinFeed {
  id: string;
  name: string;
  publisher: string;
  url: string;
  parser: FeedParser;
  /** Indicator type for parsers whose rows carry no type. */
  type?: IndicatorType;
  /** Types the feed can produce (for the console). */
  types: IndicatorType[];
  defaultEnabled: boolean;
  intervalHours: number;
  confidence: number;
  validDays: number;
  maxRows: number;
  maxBytes: number;
  /** Source weight in the score (THREAT-INTEL.md 2.3). */
  weight: number;
  /** Header the publisher's access needs ('abusech' = Auth-Key from TI_ABUSECH_AUTH_KEY). */
  auth?: 'abusech';
  licence: Licence;
}

const ABUSECH_TERMS = 'https://abuse.ch/terms-of-use/';
const MB = 1024 * 1024;

const cc0: Licence = {
  name: 'CC0 (abuse.ch terms of use)', url: ABUSECH_TERMS, commercial: 'free',
  summary: 'Free without limits under CC0 for commercial and non-commercial use; provided as is, best effort.',
};
const abusechPaid: Licence = {
  name: 'abuse.ch terms of use (subscription for commercial use)', url: ABUSECH_TERMS, commercial: 'subscription',
  summary: 'Commercial or for-profit use may need a paid subscription (managed by Spamhaus); access needs an abuse.ch Auth-Key. Off until the licence is acknowledged.',
};
const spamhaus: Licence = {
  name: 'Spamhaus DROP terms', url: 'https://www.spamhaus.org/blocklists/do-not-route-or-peer/', commercial: 'free',
  summary: 'Free regardless of size or business type; fetch at most once per hour (SecurityIQ fetches daily).',
  attribution: 'Credit The Spamhaus Project; keep the date and copyright with the data.',
};
const mit: Licence = {
  name: 'MIT (DigitalSide Threat-Intel)', url: 'https://github.com/davidonzo/Threat-Intel', commercial: 'free',
  summary: 'MIT licence; automated OSINT, 7-day retention upstream. Lower confidence by default.',
};

export const BUILTIN_FEEDS: BuiltinFeed[] = [
  { id: 'abusech-feodo', name: 'Feodo Tracker botnet C2 IPs (recommended)', publisher: 'abuse.ch',
    url: 'https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.json', parser: 'feodo-json', type: 'ipv4', types: ['ipv4', 'ipv6'],
    defaultEnabled: true, intervalHours: 1, confidence: 90, validDays: 7, maxRows: 50_000, maxBytes: 8 * MB, weight: 1.0, licence: cc0 },
  { id: 'abusech-sslbl-ip', name: 'SSL Blacklist botnet C2 IPs', publisher: 'abuse.ch',
    url: 'https://sslbl.abuse.ch/blacklist/sslipblacklist.csv', parser: 'sslbl-ip-csv', type: 'ipv4', types: ['ipv4'],
    defaultEnabled: true, intervalHours: 1, confidence: 85, validDays: 7, maxRows: 50_000, maxBytes: 8 * MB, weight: 0.95, licence: cc0 },
  { id: 'spamhaus-drop-v4', name: 'Spamhaus DROP (IPv4 netblocks)', publisher: 'The Spamhaus Project',
    url: 'https://www.spamhaus.org/drop/drop_v4.json', parser: 'spamhaus-drop', type: 'cidr', types: ['cidr'],
    defaultEnabled: true, intervalHours: 24, confidence: 95, validDays: 3, maxRows: 10_000, maxBytes: 4 * MB, weight: 1.0, licence: spamhaus },
  { id: 'spamhaus-drop-v6', name: 'Spamhaus DROPv6 (IPv6 netblocks)', publisher: 'The Spamhaus Project',
    url: 'https://www.spamhaus.org/drop/drop_v6.json', parser: 'spamhaus-drop', type: 'cidr', types: ['cidr'],
    defaultEnabled: true, intervalHours: 24, confidence: 95, validDays: 3, maxRows: 10_000, maxBytes: 4 * MB, weight: 1.0, licence: spamhaus },
  { id: 'digitalside-ips', name: 'DigitalSide OSINT IPs', publisher: 'DigitalSide Threat-Intel',
    url: 'https://osint.digitalside.it/Threat-Intel/lists/latestips.txt', parser: 'lines', type: 'ipv4', types: ['ipv4'],
    defaultEnabled: true, intervalHours: 12, confidence: 60, validDays: 7, maxRows: 50_000, maxBytes: 8 * MB, weight: 0.8, licence: mit },
  { id: 'digitalside-domains', name: 'DigitalSide OSINT domains', publisher: 'DigitalSide Threat-Intel',
    url: 'https://osint.digitalside.it/Threat-Intel/lists/latestdomains.txt', parser: 'lines', type: 'domain', types: ['domain'],
    defaultEnabled: true, intervalHours: 12, confidence: 60, validDays: 7, maxRows: 50_000, maxBytes: 8 * MB, weight: 0.8, licence: mit },
  { id: 'digitalside-urls', name: 'DigitalSide OSINT URLs', publisher: 'DigitalSide Threat-Intel',
    url: 'https://osint.digitalside.it/Threat-Intel/lists/latesturls.txt', parser: 'lines', type: 'url', types: ['url'],
    defaultEnabled: true, intervalHours: 12, confidence: 60, validDays: 7, maxRows: 50_000, maxBytes: 16 * MB, weight: 0.8, licence: mit },
  { id: 'abusech-malwarebazaar', name: 'MalwareBazaar recent SHA-256', publisher: 'abuse.ch',
    url: 'https://bazaar.abuse.ch/export/txt/sha256/recent/', parser: 'lines', type: 'sha256', types: ['sha256'],
    defaultEnabled: false, intervalHours: 1, confidence: 90, validDays: 90, maxRows: 200_000, maxBytes: 16 * MB, weight: 1.0,
    auth: 'abusech', licence: abusechPaid },
  { id: 'abusech-urlhaus', name: 'URLhaus recent malware URLs', publisher: 'abuse.ch',
    url: 'https://urlhaus.abuse.ch/downloads/csv_recent/', parser: 'urlhaus-csv', types: ['url', 'domain', 'ipv4'],
    defaultEnabled: false, intervalHours: 1, confidence: 80, validDays: 30, maxRows: 100_000, maxBytes: 32 * MB, weight: 0.95,
    auth: 'abusech', licence: abusechPaid },
  { id: 'abusech-threatfox', name: 'ThreatFox recent IOCs', publisher: 'abuse.ch',
    url: 'https://threatfox.abuse.ch/export/csv/recent/', parser: 'threatfox-csv', types: ['sha256', 'sha1', 'md5', 'domain', 'ipv4', 'url'],
    defaultEnabled: false, intervalHours: 1, confidence: 75, validDays: 30, maxRows: 100_000, maxBytes: 32 * MB, weight: 0.95,
    auth: 'abusech', licence: abusechPaid },
];

export const builtinFeed = (id: string): BuiltinFeed | undefined => BUILTIN_FEEDS.find((f) => f.id === id);

/** Source weight for the score: built-in feeds from the catalogue, manual 1.0, any other feed 0.9. */
export function sourceWeight(source: string): number {
  if (source === 'manual') return 1;
  return builtinFeed(source)?.weight ?? 0.9;
}

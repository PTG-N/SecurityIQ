/**
 * Software control (decision 15): products declared approved or
 * unauthorized, and the built-in unauthorized-software baseline.
 *
 * A verdict is computed from the agent's software inventory. It flags; it
 * does not block. Blocking on the device is the `software` policy section's
 * `deny` list, which the agent also uses to refuse INSTALL_SOFTWARE.
 * Dependency-free.
 */
import { globMatch } from './glob';

export type Verdict = 'approved' | 'unauthorized' | 'unlisted';
export interface SoftwarePolicyRow { id: string; name_glob: string; publisher_glob: string | null; verdict: 'approved' | 'unauthorized' }

/**
 * Unauthorized wins over approved (as `deny` wins over `allow` on the
 * agent). A row matches when its name glob matches and, if it has one, its
 * publisher glob matches the publisher.
 */
export function verdictFor(name: string, publisher: string, policies: SoftwarePolicyRow[]): { verdict: Verdict; policyId: string | null } {
  const hits = policies.filter((p) => globMatch(p.name_glob, name) && (!p.publisher_glob || globMatch(p.publisher_glob, publisher ?? '')));
  const bad = hits.find((p) => p.verdict === 'unauthorized');
  if (bad) return { verdict: 'unauthorized', policyId: bad.id };
  const ok = hits.find((p) => p.verdict === 'approved');
  if (ok) return { verdict: 'approved', policyId: ok.id };
  return { verdict: 'unlisted', policyId: null };
}

export interface BaselineCategory { id: string; label: string; controls: string[]; globs: string[] }

/**
 * The built-in baseline: categories of software that CIS Control 2.3
 * ("address unauthorized software") and NIST SP 800-53 CM-7(5)
 * ("authorized software, deny by exception") programmes commonly list as
 * unauthorized on corporate endpoints. Fixed data, reviewed with the code.
 */
export const UNAUTHORIZED_BASELINE: BaselineCategory[] = [
  { id: 'p2p', label: 'Peer-to-peer file sharing', controls: ['CIS 2.3', 'NIST CM-7(5)'],
    globs: ['*uTorrent*', '*BitTorrent*', 'qBittorrent*', 'Vuze*', 'eMule*', 'LimeWire*', 'Deluge*', 'Transmission*', 'FrostWire*'] },
  { id: 'crypto-mining', label: 'Cryptocurrency miners', controls: ['CIS 2.3', 'NIST CM-7(5)'],
    globs: ['*XMRig*', '*NiceHash*', '*MinerGate*', '*cgminer*', '*bfgminer*', '*PhoenixMiner*'] },
  { id: 'anonymisers', label: 'Anonymising networks and unmanaged VPN clients', controls: ['CIS 2.3', 'CIS 13.10', 'NIST CM-7(5)'],
    globs: ['Tor Browser*', '*Psiphon*', '*Ultrasurf*', '*Hotspot Shield*', '*Windscribe*'] },
  { id: 'unmanaged-remote-access', label: 'Unmanaged remote-access tools', controls: ['CIS 2.3', 'NIST AC-17', 'NIST CM-7(5)'],
    globs: ['TeamViewer*', 'AnyDesk*', '*Ammyy*', '*Radmin*', '*UltraVNC*', '*TightVNC*', '*RealVNC*', 'Splashtop*', 'RustDesk*'] },
  { id: 'hacking-tools', label: 'Credential and network attack tools', controls: ['CIS 2.3', 'NIST CM-7(5)'],
    globs: ['*Mimikatz*', 'Cain & Abel*', '*Hashcat*', '*John the Ripper*', '*Wireshark*', '*Nmap*'] },
];

export function baselineCategory(id: string): BaselineCategory | undefined {
  return UNAUTHORIZED_BASELINE.find((c) => c.id === id);
}

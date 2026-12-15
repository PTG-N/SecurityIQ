/**
 * Curated mapping from installed applications to NVD CPE vendor:product,
 * for products whose display name or bundle id does not spell the CPE.
 * A name pattern must match the whole display name's start; a publisher
 * pattern, when given, must match too. Keep entries conservative: a wrong
 * alias produces false findings on every device that has the product.
 */
export interface AppAlias {
  name?: RegExp;
  publisher?: RegExp;
  bundleIds?: string[];
  vendor: string;
  product: string;
}

export const APP_ALIASES: AppAlias[] = [
  { name: /^Mozilla Firefox(?! ESR)\b/i, publisher: /mozilla/i, bundleIds: ['org.mozilla.firefox'], vendor: 'mozilla', product: 'firefox' },
  { name: /^Mozilla Firefox ESR\b/i, publisher: /mozilla/i, vendor: 'mozilla', product: 'firefox_esr' },
  { name: /^Mozilla Thunderbird\b/i, publisher: /mozilla/i, bundleIds: ['org.mozilla.thunderbird'], vendor: 'mozilla', product: 'thunderbird' },
  { name: /^Google Chrome$/i, publisher: /google/i, bundleIds: ['com.google.Chrome'], vendor: 'google', product: 'chrome' },
  { name: /^Microsoft Edge$/i, publisher: /microsoft/i, bundleIds: ['com.microsoft.edgemac'], vendor: 'microsoft', product: 'edge_chromium' },
  { name: /^7-Zip\b/i, publisher: /igor pavlov/i, vendor: '7-zip', product: '7-zip' },
  { name: /^Notepad\+\+/i, vendor: 'notepad-plus-plus', product: 'notepad++' },
  { name: /^VLC media player\b/i, publisher: /videolan/i, bundleIds: ['org.videolan.vlc'], vendor: 'videolan', product: 'vlc_media_player' },
  { name: /^WinRAR\b/i, publisher: /win\.rar|rarlab|alexander roshal/i, vendor: 'rarlab', product: 'winrar' },
  { name: /^PuTTY\b/i, publisher: /simon tatham/i, vendor: 'putty', product: 'putty' },
  { name: /^WinSCP\b/i, vendor: 'winscp', product: 'winscp' },
  { name: /^Wireshark\b/i, publisher: /wireshark/i, bundleIds: ['org.wireshark.Wireshark'], vendor: 'wireshark', product: 'wireshark' },
  { name: /^Git( version [\d.]+)?$/i, publisher: /git development community|the git/i, vendor: 'git-scm', product: 'git' },
  { name: /^Microsoft Visual Studio Code\b/i, publisher: /microsoft/i, bundleIds: ['com.microsoft.VSCode'], vendor: 'microsoft', product: 'visual_studio_code' },
  { name: /^Zoom( Workplace)?(\s*\(\d+-bit\))?$/i, publisher: /zoom/i, bundleIds: ['us.zoom.xos'], vendor: 'zoom', product: 'zoom' },
  { name: /^Node\.js\b/i, publisher: /node\.js foundation|openjs/i, vendor: 'nodejs', product: 'node.js' },
  { name: /^Python \d+\.\d+\.\d+/i, publisher: /python software foundation/i, vendor: 'python', product: 'python' },
  { name: /^Adobe Acrobat Reader\b/i, publisher: /adobe/i, vendor: 'adobe', product: 'acrobat_reader_dc' },
  { name: /^KeePass Password Safe\b/i, vendor: 'keepass', product: 'keepass' },
  { name: /^FileZilla\b/i, publisher: /tim kosse/i, vendor: 'filezilla-project', product: 'filezilla_client' },
  { name: /^OpenVPN\b/i, publisher: /openvpn/i, vendor: 'openvpn', product: 'openvpn' },
  { name: /^Oracle VM VirtualBox\b/i, publisher: /oracle/i, bundleIds: ['org.virtualbox.app.VirtualBox'], vendor: 'oracle', product: 'vm_virtualbox' },
  { name: /^Docker Desktop\b/i, publisher: /docker/i, bundleIds: ['com.docker.docker'], vendor: 'docker', product: 'desktop' },
  { name: /^Slack\b/i, publisher: /slack/i, bundleIds: ['com.tinyspeck.slackmacgap'], vendor: 'slack', product: 'slack' },
];

/**
 * MITRE ATT&CK reference data (Part 2 §35).
 *
 * Transcribed from the published Enterprise ATT&CK catalogue. Scope is
 * deliberately narrow: every technique here is one the SecurityIQ detection
 * engine already emits, plus the parents of the sub-techniques among them.
 *
 * §35 says mappings must only exist where reliable evidence does, and must
 * never be invented. Seeding the whole 600-technique catalogue would add rows
 * nothing references and invite exactly the guesswork that rule forbids, so
 * this grows when a detection rule starts emitting a new technique — not
 * before.
 */

export interface MitreSeedRow {
  techniqueId: string;
  name: string;
  tacticId: string;
  tacticName: string;
  parentTechniqueId: string | null;
  isSubtechnique: boolean;
  description: string;
}

const url = (id: string) =>
  `https://attack.mitre.org/techniques/${id.replace('.', '/')}/`;

export const MITRE_CATALOGUE: MitreSeedRow[] = [
  {
    techniqueId: 'T1003',
    name: 'OS Credential Dumping',
    tacticId: 'TA0006',
    tacticName: 'Credential Access',
    parentTechniqueId: null,
    isSubtechnique: false,
    description: 'Adversaries attempt to dump credentials to obtain account login and credential material.',
  },
  {
    techniqueId: 'T1021',
    name: 'Remote Services',
    tacticId: 'TA0008',
    tacticName: 'Lateral Movement',
    parentTechniqueId: null,
    isSubtechnique: false,
    description: 'Adversaries use valid accounts to log into a service that accepts remote connections.',
  },
  {
    techniqueId: 'T1055',
    name: 'Process Injection',
    tacticId: 'TA0005',
    tacticName: 'Defense Evasion',
    parentTechniqueId: null,
    isSubtechnique: false,
    description: 'Adversaries inject code into processes to evade defences and elevate privileges.',
  },
  {
    techniqueId: 'T1059',
    name: 'Command and Scripting Interpreter',
    tacticId: 'TA0002',
    tacticName: 'Execution',
    parentTechniqueId: null,
    isSubtechnique: false,
    description: 'Adversaries abuse command and script interpreters to execute commands or binaries.',
  },
  {
    techniqueId: 'T1059.001',
    name: 'PowerShell',
    tacticId: 'TA0002',
    tacticName: 'Execution',
    parentTechniqueId: 'T1059',
    isSubtechnique: true,
    description: 'Adversaries abuse PowerShell for execution, discovery and defence evasion.',
  },
  {
    techniqueId: 'T1071',
    name: 'Application Layer Protocol',
    tacticId: 'TA0011',
    tacticName: 'Command and Control',
    parentTechniqueId: null,
    isSubtechnique: false,
    description: 'Adversaries communicate using application layer protocols to blend with existing traffic.',
  },
  {
    techniqueId: 'T1218',
    name: 'System Binary Proxy Execution',
    tacticId: 'TA0005',
    tacticName: 'Defense Evasion',
    parentTechniqueId: null,
    isSubtechnique: false,
    description: 'Adversaries bypass process and signature-based defences by proxying execution through signed binaries.',
  },
  {
    techniqueId: 'T1490',
    name: 'Inhibit System Recovery',
    tacticId: 'TA0040',
    tacticName: 'Impact',
    parentTechniqueId: null,
    isSubtechnique: false,
    description: 'Adversaries delete or remove built-in recovery features to prevent system restoration.',
  },
  {
    techniqueId: 'T1543',
    name: 'Create or Modify System Process',
    tacticId: 'TA0003',
    tacticName: 'Persistence',
    parentTechniqueId: null,
    isSubtechnique: false,
    description: 'Adversaries create or modify system-level processes to repeatedly execute payloads.',
  },
  {
    techniqueId: 'T1548',
    name: 'Abuse Elevation Control Mechanism',
    tacticId: 'TA0004',
    tacticName: 'Privilege Escalation',
    parentTechniqueId: null,
    isSubtechnique: false,
    description: 'Adversaries circumvent mechanisms designed to control elevated privileges.',
  },
  {
    techniqueId: 'T1562',
    name: 'Impair Defenses',
    tacticId: 'TA0005',
    tacticName: 'Defense Evasion',
    parentTechniqueId: null,
    isSubtechnique: false,
    description: 'Adversaries maliciously modify a victim environment to hinder defensive mechanisms.',
  },
  {
    techniqueId: 'T1562.001',
    name: 'Disable or Modify Tools',
    tacticId: 'TA0005',
    tacticName: 'Defense Evasion',
    parentTechniqueId: 'T1562',
    isSubtechnique: true,
    description: 'Adversaries disable or modify security tools to avoid detection.',
  },
];

export const mitreUrl = url;

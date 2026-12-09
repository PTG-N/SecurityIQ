// SecurityIQ starter rules: packed executables. Packing is common in
// malware but also in legitimate tools, so these rules are low severity:
// they produce scan_result events for triage, never detections.
// Original rules written for SecurityIQ.

import "pe"
import "math"

rule SIQ_PE_UPX_Packed : packer
{
    meta:
        description = "PE packed with UPX (UPX0/UPX1 sections)"
        severity = "low"
        mitre_technique = "T1027.002"
        mitre_tactic = "defense-evasion"

    condition:
        pe.is_pe and pe.section_index("UPX0") >= 0 and pe.section_index("UPX1") >= 0
}

rule SIQ_PE_High_Entropy_Entry_Section : packer
{
    meta:
        description = "PE whose first section is executable and nearly random (packed or encrypted code)"
        severity = "low"
        mitre_technique = "T1027.002"
        mitre_tactic = "defense-evasion"

    condition:
        pe.is_pe and pe.number_of_sections > 0 and
        pe.sections[0].raw_data_size >= 4096 and
        math.entropy(pe.sections[0].raw_data_offset, pe.sections[0].raw_data_size) >= 7.4
}

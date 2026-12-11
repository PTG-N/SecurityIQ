// HARMLESS test rule for the local pilot's quarantine demo
// (docs/agent/TESTING.md W9a / L8a). It matches only a tiny text file that
// holds the marker string below. Nothing here is real malware.
rule SIQ_Test_Marker : test
{
    meta:
        description = "SecurityIQ test marker (harmless)"
        severity = "high"
    strings:
        $m = "SIQ-TEST-MALWARE-MARKER-7F3A2C"
    condition:
        $m and filesize < 256
}

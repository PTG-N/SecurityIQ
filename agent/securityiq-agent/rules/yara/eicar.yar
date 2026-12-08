// SecurityIQ starter rules: the EICAR anti-malware test file.
// The test string is split across two strings so this rule file is not
// itself detected by other scanners. Original rule written for SecurityIQ.

rule SIQ_EICAR_Test_File : test
{
    meta:
        description = "EICAR anti-malware test file"
        severity = "high"
        mitre_tactic = "test"
        reference = "https://www.eicar.org/download-anti-malware-testfile/"

    strings:
        $head = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR"
        $tail = "-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"

    condition:
        all of them and filesize < 256
}

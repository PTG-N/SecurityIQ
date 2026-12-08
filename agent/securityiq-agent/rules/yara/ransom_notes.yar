// SecurityIQ starter rules: phrases common to ransom notes. Original rules
// written for SecurityIQ; they match note text, not any malware family.

rule SIQ_Ransom_Note_Phrases : ransomware
{
    meta:
        description = "Text typical of a ransomware ransom note"
        severity = "high"
        mitre_technique = "T1486"
        mitre_tactic = "impact"

    strings:
        $p1 = "your files have been encrypted" ascii wide nocase
        $p2 = "all your files are encrypted" ascii wide nocase
        $p3 = "to decrypt your files" ascii wide nocase
        $p4 = "decryption key" ascii wide nocase
        $p5 = "private key" ascii wide nocase
        $p6 = "bitcoin" ascii wide nocase
        $p7 = "tor browser" ascii wide nocase
        $p8 = ".onion" ascii wide nocase
        $p9 = "do not rename encrypted files" ascii wide nocase
        $p10 = "do not try to recover" ascii wide nocase

    condition:
        filesize < 1MB and (($p1 or $p2) and 2 of ($p3, $p4, $p5, $p6, $p7, $p8, $p9, $p10))
}

rule SIQ_Ransom_Note_Weak : ransomware
{
    meta:
        description = "Several ransom-note phrases without an explicit encryption claim"
        severity = "low"
        mitre_technique = "T1486"
        mitre_tactic = "impact"

    strings:
        $q1 = "decryption key" ascii wide nocase
        $q2 = "bitcoin" ascii wide nocase
        $q3 = "tor browser" ascii wide nocase
        $q4 = "do not try to recover" ascii wide nocase

    condition:
        filesize < 1MB and 3 of them
}

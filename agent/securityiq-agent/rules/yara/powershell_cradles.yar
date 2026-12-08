// SecurityIQ starter rules: PowerShell download cradles in scripts and
// documents. Original rules written for SecurityIQ.

rule SIQ_PowerShell_Download_Cradle : powershell
{
    meta:
        description = "PowerShell download-and-execute cradle"
        severity = "high"
        mitre_technique = "T1059.001"
        mitre_tactic = "execution"

    strings:
        $dl1 = "DownloadString(" ascii wide nocase
        $dl2 = "DownloadData(" ascii wide nocase
        $dl3 = "Invoke-WebRequest" ascii wide nocase
        $dl4 = "Net.WebClient" ascii wide nocase
        $dl5 = "Start-BitsTransfer" ascii wide nocase
        $ex1 = "IEX" ascii wide nocase
        $ex2 = "Invoke-Expression" ascii wide nocase
        $ex3 = "| iex" ascii wide nocase

    condition:
        any of ($dl*) and any of ($ex*)
}

rule SIQ_PowerShell_Encoded_Hidden : powershell
{
    meta:
        description = "PowerShell launched hidden with an encoded command"
        severity = "medium"
        mitre_technique = "T1027"
        mitre_tactic = "defense-evasion"

    strings:
        $ps = "powershell" ascii wide nocase
        $enc1 = " -enc " ascii wide nocase
        $enc2 = " -EncodedCommand " ascii wide nocase
        $hid1 = " -w hidden" ascii wide nocase
        $hid2 = " -WindowStyle Hidden" ascii wide nocase
        $nop = " -nop" ascii wide nocase

    condition:
        $ps and any of ($enc*) and (any of ($hid*) or $nop)
}

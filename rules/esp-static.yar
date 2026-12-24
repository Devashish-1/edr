// Suspicious static combinations, not malware verdicts.
rule ESP_PowerShell_Encoded_Hidden_Invocation : heuristic {
    meta:
        description = "PowerShell command combines encoded input and a hidden window"
    strings:
        $shell = "powershell" ascii wide nocase
        $encoded = "-EncodedCommand" ascii wide nocase fullword
        $hidden = "-WindowStyle Hidden" ascii wide nocase
    condition:
        filesize < 256KB and all of them
}

rule ESP_Script_Download_And_Execute : heuristic {
    meta:
        description = "Script text combines downloading a file and invoking a process"
    strings:
        $fetch_1 = "Invoke-WebRequest" ascii wide nocase fullword
        $fetch_2 = "DownloadFile(" ascii wide nocase
        $write_1 = "-OutFile" ascii wide nocase fullword
        $write_2 = "System.Net.WebClient" ascii wide nocase
        $run = "Start-Process" ascii wide nocase fullword
    condition:
        filesize < 256KB and uint16(0) != 0x5a4d
        and any of ($fetch_*) and any of ($write_*) and $run
}

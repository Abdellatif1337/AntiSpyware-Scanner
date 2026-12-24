rule Suspicious_Spyware_Strings
{
    meta:
        description = "Detects suspicious spyware/keylogger indicators"
        severity = "HIGH"
    strings:
        $s1 = "SetWindowsHookEx" nocase
        $s2 = "GetAsyncKeyState" nocase
        $s3 = "CreateRemoteThread" nocase
        $s4 = "VirtualAllocEx" nocase
    condition:
        2 of them
}

rule Encoded_PowerShell_Payload
{
    meta:
        description = "Detects obfuscated PowerShell download cradle"
        severity = "CRITICAL"
    strings:
        $p1 = "powershell" nocase
        $p2 = "-encodedcommand" nocase
        $p3 = "DownloadString" nocase
    condition:
        2 of them
}

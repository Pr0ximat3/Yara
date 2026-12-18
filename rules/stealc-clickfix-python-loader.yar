/*
    GitHub ClickFix -> StealC campaign (December 2026)
    Fake-tool GitHub repos -> ClickFix `irm | iex` -> PowerShell stager ->
    fileless Python loader (payload.py) -> StealC (mod.py fetched from C2).

    Scope note: payload.py is obfuscated on disk (base64 + SHA-256 keystream XOR),
    so the config strings below exist in the DECODED loader / process memory, not
    in the raw .py. Run STEALC_ClickFix_PyLoader_Config against decoded buffers or
    a memory image; run STEALC_ClickFix_PS_Stager against the stage-1 PowerShell text.

    All strings are facts recovered during analysis (offline static decode in an
    isolated VM + ANY.RUN task 8da593c1-1c5a-4d94-8329-416c2561865a).

    Author:  Pr0ximat3
    Date:    2026-12-17
    License: MIT (reuse freely with attribution)
*/

rule STEALC_ClickFix_PyLoader_Config
{
    meta:
        description = "StealC ClickFix campaign - decoded Python loader config (C2, build token, beacon)"
        author      = "Pr0ximat3"
        date        = "2026-12-17"
        family      = "StealC"
        stage       = "stage-2 loader (decoded / in-memory)"
        reference   = "https://app.any.run/tasks/8da593c1-1c5a-4d94-8329-416c2561865a/"
        tlp         = "CLEAR"
        hunting     = "run against deobfuscated payload.py or a pythonw.exe memory dump, not the raw obfuscated file"

    strings:
        // Build / operator token - doubles as PBKDF2 seed and Basic-auth password.
        // Strongest clustering anchor; present as plaintext and as base64(op:token).
        $token      = "hFihRjYbJK7tirvct264" ascii
        $basicauth  = "b3A6aEZpaFJqWWJKSzd0aXJ2Y3QyNjQ=" ascii   // base64 "op:hFihRjYbJK7tirvct264"

        // C2 URI path on 80.87.206.55:8443
        $c2path     = "/crmvzafxp/" ascii

        // Beacon layout: mod.py|v=<volserial>|n=<rand64>|ip=<ipify IP>
        $beacon1    = "mod.py|v=" ascii
        $beacon2    = "|n=" ascii
        $beacon3    = "|ip=" ascii

        // Host fingerprint + geo + TLS-verify-off behaviours (context, not unique alone)
        $volinfo    = "GetVolumeInformationW" ascii
        $ipify      = "api.ipify.org" ascii
        $certnone   = "CERT_NONE" ascii
        $nexthop    = "mod.py" ascii

    condition:
        // Any single hard anchor, OR the beacon shape plus two supporting behaviours.
        any of ($token, $basicauth)
        or ( $c2path and $nexthop )
        or ( all of ($beacon*) and 2 of ($volinfo, $ipify, $certnone) )
}

rule STEALC_ClickFix_PS_Stager
{
    meta:
        description = "StealC ClickFix campaign - stage-1 PowerShell stager (variant A, hivedeck-runtime)"
        author      = "Pr0ximat3"
        date        = "2026-12-17"
        family      = "StealC"
        stage       = "stage-1 PowerShell"
        reference   = "https://app.any.run/tasks/8da593c1-1c5a-4d94-8329-416c2561865a/"
        tlp         = "CLEAR"

    strings:
        // Working directory the stager builds in %TEMP%
        $dir        = "hivedeck-runtime" ascii wide nocase

        // Living-off-the-land: downloads the real python.org embeddable zip, runs payload.py over STDIN
        $pyembed    = "-embed-amd64.zip" ascii wide nocase
        $payload    = "payload.py" ascii wide nocase
        $pythonw    = "pythonw" ascii wide nocase

        // Operator's own Russian design comment, verbatim (bonus anchor; may be UTF-8/UTF-16)
        $ru_comment = "чистая передача кода" ascii wide

    condition:
        // The stager's own folder name plus the LOLbin staging behaviour,
        // or the distinctive operator comment on its own.
        ( $dir and $payload and ($pyembed or $pythonw) )
        or $ru_comment
}

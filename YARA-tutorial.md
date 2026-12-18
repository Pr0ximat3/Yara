# Writing YARA Rules — a practical tutorial (built on a real StealC loader)

YARA is a pattern-matching engine for classifying files and memory. You write **rules**; the engine scans bytes and tells you which rules matched. Analysts use it to hunt a malware family across a corpus, tag samples, triage uploads, and scan memory/EDR telemetry.

This guide teaches the rule format, then builds one **real** rule step by step from strings recovered off a live campaign (GitHub ClickFix → StealC, December 2026). Read it top to bottom once; after that the **cheat sheet** at the end is enough to recall the whole model.

---

## 1. The shape of every rule

A rule has three parts. Only `condition` is mandatory, but a real rule uses all three.

```yara
rule My_Rule_Name
{
    meta:        // documentation — ignored by matching
        author = "you"
        description = "what this catches"

    strings:     // the patterns you might match
        $a = "some text"
        $b = { DE AD BE EF }

    condition:   // the boolean logic that decides a match
        $a or $b
}
```

- **Rule name**: letters, digits, underscores; can't start with a digit; must be unique in a file. Convention: `Family_Component_Detail`, e.g. `STEALC_ClickFix_PyLoader_Config`.
- **`meta`**: key/value pairs (string, int, or bool). Pure documentation — it never affects whether the rule fires, but it's how the next analyst understands and trusts the hit. Always fill in `description`, `author`, `date`, `reference`.
- **`strings`**: each is a variable starting with `$`. Three kinds: **text**, **hex**, **regex** (below). A string you declare but don't use in the condition is a warning, not an error.
- **`condition`**: a boolean expression over the strings plus built-in operators. This is where rule quality lives.

---

## 2. Strings — the three kinds

### Text strings
```yara
$t = "Invoke-Expression"
```
Match the literal bytes. **Modifiers** (space-separated after the string) change how:

| Modifier | Effect |
|---|---|
| `nocase` | case-insensitive |
| `ascii` | match ASCII bytes (the default if nothing specified) |
| `wide` | match UTF-16LE (2 bytes/char) — **essential** for Windows/PowerShell strings in memory |
| `ascii wide` | match **both** encodings |
| `fullword` | only when bounded by non-alphanumeric chars (kills substring false hits) |
| `xor` / `xor(0x01-0xff)` | match the string XOR'd with every (or a ranged) single byte key |
| `base64` / `base64wide` | also match the base64-encoded form of the string |

Rule of thumb: on Windows, reach for `ascii wide` so you catch a string whether it's in a file (ASCII) or a wide/UTF-16 buffer in memory.

### Hex strings
For bytes, not text. Supports **wildcards** and **jumps**:
```yara
$h = { 6A 40 68 00 30 00 00 6A 14 8D 91 ?? ?? ?? ?? }  // ?? = any byte (nibble wildcards ok: 4? )
$j = { E8 [2-4] 8B }                                    // [2-4] = skip 2 to 4 bytes
$a = { FF ( C0 | C8 ) }                                 // alternatives
```
Use hex for opcode stubs, structure headers, or encrypted constants — things with no readable text.

### Regex strings
```yara
$r = /https?:\/\/[0-9]{1,3}(\.[0-9]{1,3}){3}:[0-9]{2,5}\//  nocase
```
Powerful but slower and FP-prone. Prefer text/hex; use regex only when the thing you're matching genuinely varies (a URL shape, a mutex template).

---

## 3. Conditions — where rules are won or lost

The condition is a boolean expression. Building blocks:

- **Presence**: `$a` is true if `$a` matched anywhere.
- **Boolean**: `and`, `or`, `not`, parentheses.
- **Counts**: `#a > 3` (string `$a` appeared more than 3 times).
- **Sets**: `any of them`, `all of them`, `2 of them`, `any of ($beacon*)`, `3 of ($s1,$s2,$s3,$s4)`. Wildcards in sets (`$beacon*`) group related strings.
- **Offsets**: `$a at 0` (matches at offset 0), `$mz at 0`, `$a in (0..1024)` (within a byte range).
- **File size**: `filesize < 100KB` — cheap pre-filter that cuts FPs and speeds scans.
- **Modules**: `import "pe"` then `pe.entry_point`, `pe.imports(...)`, `pe.number_of_sections`; `import "math"` then `math.entropy(0, filesize) > 7.0` for packed/encrypted blobs; `import "hash"` for `hash.sha256(...)`.

**The core skill:** combine a few medium-strength signals so the rule fires on the family but not on benign files. One shared anchor can stand alone; weak behavioural strings should be required **together**.

```yara
condition:
    any of ($hard_anchor1, $hard_anchor2)       // a unique token is enough on its own
    or ( all of ($beacon*) and 2 of ($b1,$b2,$b3) )  // weak signals only count in combination
```

---

## 4. Worked example — building the StealC loader rule

Now the real thing. From static decode of the campaign's `payload.py` (done offline in an isolated VM) and the ANY.RUN run, these facts were recovered:

- A build/operator **token** `hFihRjYbJK7tirvct264` — doubles as a PBKDF2 seed **and** the HTTP Basic-auth password (`op:hFihRjYbJK7tirvct264`, i.e. header value `b3A6aEZpaFJqWWJKSzd0aXJ2Y3QyNjQ=`).
- C2 URI path `/crmvzafxp/` (on `80.87.206[.]55:8443`).
- Beacon layout `mod.py|v=<volume serial>|n=<rand64>|ip=<ipify IP>`.
- Host fingerprint via `GetVolumeInformationW`, geo via `api.ipify.org`, TLS verification disabled (`ssl.CERT_NONE`), next stage `mod.py` fetched and `exec`'d.

### Step 1 — pick durable anchors, rank them
- **Best:** the token and its base64 Basic-auth form. A 20-char random token will not appear in benign files — it's a near-unique fingerprint and the clustering lever across this operator's builds.
- **Good:** the C2 path `/crmvzafxp/` combined with `mod.py` (path alone is short; pair it).
- **Supporting (weak alone):** `GetVolumeInformationW`, `api.ipify.org`, `CERT_NONE` — each appears in plenty of legit software, so they only count **together** with the beacon shape.

### Step 2 — decide the scan target (critical judgement)
`payload.py` is **obfuscated on disk** (base64 + SHA-256 keystream XOR), so these plaintext strings are **not** in the raw file — they appear only after decoding or in `pythonw.exe` process memory. So this rule is documented (in `meta.hunting`) to run against **decoded buffers / memory**, not the raw `.py`. Matching the right artifact is half of writing a useful rule.

### Step 3 — write it
```yara
rule STEALC_ClickFix_PyLoader_Config
{
    meta:
        description = "StealC ClickFix campaign - decoded Python loader config (C2, build token, beacon)"
        author      = "Pr0ximat3"
        date        = "2026-12-17"
        family      = "StealC"
        reference   = "https://app.any.run/tasks/8da593c1-1c5a-4d94-8329-416c2561865a/"
        hunting     = "run against deobfuscated payload.py or a pythonw.exe memory dump, not the raw obfuscated file"

    strings:
        $token      = "hFihRjYbJK7tirvct264" ascii
        $basicauth  = "b3A6aEZpaFJqWWJKSzd0aXJ2Y3QyNjQ=" ascii    // base64 "op:<token>"
        $c2path     = "/crmvzafxp/" ascii
        $beacon1    = "mod.py|v=" ascii
        $beacon2    = "|n=" ascii
        $beacon3    = "|ip=" ascii
        $volinfo    = "GetVolumeInformationW" ascii
        $ipify      = "api.ipify.org" ascii
        $certnone   = "CERT_NONE" ascii
        $nexthop    = "mod.py" ascii

    condition:
        any of ($token, $basicauth)
        or ( $c2path and $nexthop )
        or ( all of ($beacon*) and 2 of ($volinfo, $ipify, $certnone) )
}
```

### Step 4 — read the condition back in English
"Fire if the unique token (plain or base64) is present; **or** the C2 path and the next-stage name are both present; **or** the full beacon template plus at least two supporting behaviours appear together." Three independent ways in, each strong enough to trust, none resting on a single generic string.

The companion rule `STEALC_ClickFix_PS_Stager` (same `.yar` file) does the same for stage 1, anchored on the stager's own folder name `hivedeck-runtime`, the python-embed LOLbin staging, and the operator's verbatim Russian design comment — with `ascii wide` because PowerShell strings show up UTF-16 in memory.

---

## 5. Testing and running

```bash
# syntax-check / compile without scanning
yara -w stealc-clickfix-python-loader.yar /dev/null

# scan one file, recurse a tree, show which strings matched (-s), print rule tags (-m meta)
yara stealc-clickfix-python-loader.yar suspect.bin
yara -r stealc-clickfix-python-loader.yar /samples/
yara -s -m stealc-clickfix-python-loader.yar suspect.bin

# scan a memory dump (where the decoded config lives)
yara stealc-clickfix-python-loader.yar pythonw_memdump.raw
```
Always test against (a) known-positive samples and (b) a **clean-file corpus** to measure false positives before you deploy. A rule you haven't run against benign data is a guess.

---

## 6. Common pitfalls

- **One generic string in the condition** → false positives. Combine, or require a count.
- **Forgetting `wide`** → you miss the string in Windows memory/UTF-16.
- **Matching the wrong artifact** → writing config strings against an obfuscated/packed file that doesn't contain them. Decode first, document the target.
- **Over-fitting to a per-build value** → great for *clustering one operator's builds*, useless as a *family* rule. Know which you're writing (ours is a cluster rule, by design).
- **No `filesize` guard** → slow scans and needless hits on huge files.
- **Empty `meta`** → nobody can triage your hit six months later.

---

## 7. Cheat sheet (memorize this)

```
rule Name {
  meta:      author/date/description/reference   (docs only)
  strings:   $x = "text"  [nocase ascii wide fullword xor base64]
             $h = { DE AD ?? [2-4] (C0|C8) }      (hex: wildcard, jump, alt)
             $r = /regex/ nocase                  (use sparingly)
  condition: $x and/or/not $y
             N of them | any of them | all of them | any of ($p*)
             #x > 3            (count)
             $x at 0 | $x in (0..1024)   (offset)
             filesize < 100KB
             import "pe"   -> pe.entry_point, pe.imports(...)
             import "math" -> math.entropy(0, filesize) > 7.0
}
```

**The mental model:** `strings` = *what you might see*; `condition` = *the proof you require*. Pick the most durable, least-generic artifacts; make weak signals count only in combination; document the target you scan and why.

---

*Worked example from the GitHub ClickFix → StealC campaign. All strings are real artifacts recovered via offline static analysis and ANY.RUN task `8da593c1-1c5a-4d94-8329-416c2561865a`. Rules: `stealc-clickfix-python-loader.yar`. MIT — reuse with attribution.*

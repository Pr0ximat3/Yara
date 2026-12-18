# yara-rules

YARA detection rules and a practical, from-scratch tutorial on writing them — built from real malware analysis.

## Contents

- **[YARA-tutorial.md](YARA-tutorial.md)** — a hands-on guide to writing YARA rules: rule anatomy (`meta` / `strings` / `condition`), the three string types and their modifiers, condition logic (sets, counts, offsets, `filesize`, PE/math modules), testing, common pitfalls, and a one-block cheat sheet. It builds a real rule step by step as the worked example.
- **[rules/](rules/)** — the rule files.

## Rules

| File | Rules | Target |
|---|---|---|
| [`rules/stealc-clickfix-python-loader.yar`](rules/stealc-clickfix-python-loader.yar) | `STEALC_ClickFix_PyLoader_Config`, `STEALC_ClickFix_PS_Stager` | A December 2026 **GitHub ClickFix → StealC** campaign: fake-tool GitHub repos lure victims into pasting `irm <url> \| iex` into PowerShell, which stages a fileless Python loader that pulls StealC from its C2. |

> **Scanning note:** the campaign's stage-2 Python loader is obfuscated on disk (base64 + SHA-256 keystream XOR), so its config strings live in the **decoded** loader or in process memory — run `STEALC_ClickFix_PyLoader_Config` against decoded buffers / a memory dump, not the raw file. See each rule's `meta` for details.

All rule strings are real artifacts recovered through offline static analysis (in an isolated VM) and a public [ANY.RUN](https://app.any.run/) detonation. Network indicators in prose are defanged (`hxxp`, `[.]`); the rule files keep live strings because that is what makes them function.

## Usage

```bash
# compile-check
yara -w rules/stealc-clickfix-python-loader.yar /dev/null

# scan a file or tree (-s shows which strings matched)
yara -r -s rules/stealc-clickfix-python-loader.yar /path/to/samples/
```

Test any rule against both known-positive samples and a clean-file corpus before deploying it.

## License

[MIT](LICENSE) — reuse freely with attribution.

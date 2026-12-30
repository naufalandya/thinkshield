# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `0.1.x` | Yes |

## Reporting a Vulnerability

If you discover a tag-spoofing bypass, streaming split-tag leak, PII/secret redaction gap, or alignment divergence evasion in `thinkshield`, please report it responsibly via GitHub Security Advisories or email `andyadfaiz@gmail.com` with a minimal reproducing payload and expected rule ID.

## Scope & Non-Goals

`thinkshield` is a deterministic firewall for the **reasoning-trace layer** (`<think>` / `reasoning_content`). Pair it with document CDR (`docdisarm`), tokenizer differential auditing (`tokdiff`), constrained-decoding schema protection (`grammarguard`), and OS/network isolation for defense-in-depth.

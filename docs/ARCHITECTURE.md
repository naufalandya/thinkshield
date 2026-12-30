# Architecture

`thinkshield` enforces strict **Clean Architecture** verified by AST import-boundary tests (`tests/test_architecture.py`) and ships with **zero third-party runtime dependencies** so it runs inline on latency-sensitive inference proxies.

## Layer Layout

```text
src/thinkshield/
├── domain/                  # Pure models, 12-rule catalog, tag parser, loop detector, PII/secrets engine
│   ├── models.py            # Severity, ThreatCategory, Finding, ShieldPolicy, TraceMetrics, AuditReport, SanitizeResult
│   ├── rules.py             # Authoritative 12-rule RULE_CATALOG & RULE_INDEX
│   ├── ports.py             # Reporter protocol
│   ├── tag_parser.py        # <think>/<thought>/<|begin_of_thought|> parser + NFKC/homoglyph/invisible normalizer
│   ├── loop_detector.py     # O(n) non-overlapping n-gram & sentence-hash oscillation detector
│   └── pii_secrets.py       # Fast pre-checked secret & Global/Indonesian PII (Kemendagri NIK, Luhn, NPWP, MSISDN) engine
├── application/             # Orchestration use cases (depends only on domain/)
│   ├── auditor.py           # ThinkAuditor (request, multi-provider response, raw trace)
│   ├── sanitizer.py         # ThinkSanitizer (closed-loop sanitizer + SHA-256 original thinking receipt)
│   └── stream_guard.py      # StreamingThinkGuard (stateful split-tag SSE/token firewall with live abort)
├── infrastructure/          # Reporters (depends on domain/)
│   └── reporters.py         # TextReporter, JsonReporter, SarifReporter (SARIF 2.1.0)
└── interfaces/              # Entrypoints
    ├── cli.py               # `thinkshield` CLI
    └── middleware.py        # Bidirectional ASGI 3.0 middleware (Request + JSON/SSE Response)
```

## Key Engineering Invariants

### 1. Streaming Split-Tag State Machine (`StreamingThinkGuard`)
Inference engines stream UTF-8 token deltas whose boundaries frequently split control delimiters across consecutive SSE frames (for example, chunk 1 ends with `</thi` and chunk 2 starts with `nk>`). `StreamingThinkGuard` maintains a bounded trailing carry buffer (`<= 24` chars whenever a trailing `<...` or `[...` fragment is open) so partial delimiters never leak into client output under `strip_thinking=True` or `redact_thinking=True`.

### 2. O(n) Live Loop & Budget Circuit-Breaking
During streaming, `StreamingThinkGuard` updates its estimated thinking token counter on every delta and runs `detect_reasoning_loop()` every 64 characters of new reasoning text. As soon as `max_thinking_tokens` (`THK-DOS-001`) or `loop_repeat_threshold` / `sentence_repeat_threshold` (`THK-DOS-002`) is crossed, the guard transitions to `aborted=True` and emits an OpenAI-compatible `finish_reason: "content_filter"` SSE frame followed by `data: [DONE]`.

### 3. Multi-Provider Envelope Normalization
`ThinkAuditor.audit_response()` and `ThinkSanitizer.sanitize_response()` natively handle:
- OpenAI / vLLM / DeepSeek `choices[].message.reasoning_content` and `choices[].message.reasoning`
- Inline `<think>...</think>` inside `choices[].message.content`
- Ollama `/api/chat` `message.thinking`
- Anthropic Extended Thinking `content: [{"type": "thinking", ...}, {"type": "text", ...}]`

### 4. Closed-Loop Sanitization with Cryptographic Audit Receipt
Every call to `sanitize_response()` hashes the original unredacted reasoning trace with SHA-256 (`original_thinking_sha256` / `x-thinkshield-thinking-sha256`), applies redactions or alignment refusal replacement, and re-audits the sanitized payload under the exact same `ShieldPolicy` to guarantee `residual_findings == ()`.

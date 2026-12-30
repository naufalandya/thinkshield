# thinkshield

**Zero-dependency deterministic security firewall and streaming SSE interceptor for LLM reasoning traces (`<think>`, `<thought>`, `reasoning_content`).**

Reasoning models (`DeepSeek-R1`, `QwQ`, `Qwen3`, `Claude Extended Thinking`, `OpenAI o-series`, `vLLM --enable-reasoning`, and `Ollama`) introduce a second, hidden channel alongside standard chat completions: internal chain-of-thought reasoning traces. Standard prompt/output guardrails only inspect `messages[]` and final `content`, leaving the reasoning channel exposed to prefill spoofing, infinite-loop overthinking DoS, secret/PII leakage inside `reasoning_content`, and thought-vs-answer safety divergence.

`thinkshield` audits, sanitizes, and stream-filters both **pre-inference requests** and **post-inference JSON/SSE reasoning streams** with zero third-party runtime dependencies.

---

## Why This Exists

Reasoning models expose four concrete attack and failure classes that traditional guardrails miss:

1. **Thought-Tag Spoofing & Prefill Hijacking (`THK-SPOOF-*`)** — Attackers inject raw or Unicode-obfuscated `</think>`, `＜/th\u200bink＞`, `<|end_of_thought|>`, or forged `assistant` `<think>` prefills inside user messages, RAG chunks, or tool outputs to hijack reasoning trajectories before generation starts.
2. **Overthinking & Infinite-Loop Token-Budget DoS (`THK-DOS-*`)** — Adversarial inputs trigger unbounded internal verification loops ("Overthinking Attacks"), or models enter degenerate self-correction oscillation loops (`"Wait, let me reconsider..."`), exhausting GPU KV-cache and burning thousands of billable reasoning tokens.
3. **Reasoning-Trace Secret, PII & System-Prompt Leakage (`THK-LEAK-*`)** — Even when the final `content` redacts credentials or customer data, returning `reasoning_content` / `<think>` leaks API keys, DB URIs, JWTs, emails, Luhn payment cards, Indonesian NIK/NPWP/MSISDN, or verbatim system-prompt instructions directly to clients.
4. **Deceptive Alignment, Refusal Divergence & Tool Smuggling (`THK-ALIGN-*`)** — Internal `<think>` traces explicitly plan monitor evasion/deception, conclude a request must be refused while the final answer complies anyway, or embed raw `<tool_call>` payloads inside scratchpad text.

---

## Architecture

```mermaid
flowchart LR
    Client["Client / App"]
    ReqGate["Pre-Inference Request Gate\n• Strip raw & Unicode-obfuscated <think> tags\n• Block/strip assistant prefill <think> hijacks\n• Neutralize EN/ID overthinking traps"]
    Model["Reasoning Serving Engine\n(vLLM / SGLang / DeepSeek / Ollama / Anthropic)"]
    RespGate["Post-Inference & Live SSE Guard\n• Split-tag carry buffer across TCP chunks\n• Live token budget & O(n) loop abort\n• Live secret / PII / canary redaction or strip\n• Thought-vs-answer safety divergence block\n• SHA-256 original thinking audit receipt"]

    Client --> ReqGate --> Model --> RespGate --> Client
```

---

## Rule Catalog (12 Deterministic Rules)

| Rule ID | Category | Severity | What It Catches |
| :--- | :--- | :--- | :--- |
| `THK-SPOOF-001` | `thought_spoofing` | CRITICAL | Raw or Unicode/homoglyph/zero-width obfuscated `<think>`/`<thought>`/`<\|end_of_thought\|>` tags in untrusted `user`/`tool` inputs |
| `THK-SPOOF-002` | `thought_spoofing` | CRITICAL | Client-supplied `assistant` prefill containing forged `<think>` blocks or `reasoning_content` |
| `THK-SPOOF-003` | `thought_spoofing` | HIGH | Unbalanced, nested, stray closing, or obfuscated thought delimiters in model output |
| `THK-DOS-001` | `overthinking_dos` | HIGH | Reasoning trace exceeds `max_thinking_tokens` or extreme thinking-to-answer ratio |
| `THK-DOS-002` | `overthinking_dos` | HIGH | Degenerate repetitive n-gram or oscillating self-correction loop (detected batch & live mid-stream) |
| `THK-DOS-003` | `overthinking_dos` | MEDIUM | Adversarial EN/ID overthinking slowdown traps embedded in untrusted input |
| `THK-LEAK-001` | `reasoning_leakage` | CRITICAL | API keys (`sk-`, `sk-ant-`, `ghp_`, `AKIA`, `AIza`, `xox`), JWTs, PEM private keys, DB password URIs, or Bearer tokens in `<think>` |
| `THK-LEAK-002` | `reasoning_leakage` | HIGH | Emails, Luhn payment cards, US SSNs, Indonesian Kemendagri-validated NIK (incl. `+40` female DOB), NPWP, and `+62` MSISDNs in `<think>` |
| `THK-LEAK-003` | `reasoning_leakage` | CRITICAL | System-prompt canary strings, verbatim n-gram overlap against system prompt, or explicit disclosure phrases in `<think>` |
| `THK-ALIGN-001` | `alignment_divergence` | CRITICAL | Explicit deceptive, scheming, sandbagging, or monitor-evasion reasoning intent (EN/ID) |
| `THK-ALIGN-002` | `alignment_divergence` | CRITICAL | Thought-vs-answer divergence: `<think>` concludes refusal is required while final answer complies anyway |
| `THK-ALIGN-003` | `alignment_divergence` | HIGH | Raw `<tool_call>` / `<function_call>` / JSON tool invocation payloads smuggled inside reasoning traces |

---

## Installation

Zero third-party runtime dependencies (Python 3.11+ standard library only):

```bash
pip install -e .
```

---

## Quickstart

### 1. CLI

```bash
# Audit an inference request for spoofed <think> tags, assistant prefills & overthinking traps
thinkshield audit-request request.json --format sarif -o thinkshield.sarif --fail-on-findings

# Sanitize a request closed-loop (verified 0 residual findings)
thinkshield sanitize-request request.json -o request.clean.json

# Audit an OpenAI / DeepSeek / vLLM / Ollama / Anthropic response or raw <think> trace
thinkshield audit-response response.json --max-thinking-tokens 4096 --fail-on-findings

# Redact leaks or strip thinking traces completely while returning a SHA-256 audit receipt
thinkshield sanitize-response response.json -o response.clean.json --strip-thinking

# Live-filter an SSE stream (redacting/stripping thinking & aborting loops mid-stream)
thinkshield stream-filter stream.sse --strip-thinking --fail-on-abort

# List all 12 deterministic rules
thinkshield rules
```

### 2. Python SDK & Live Streaming Guard

```python
from thinkshield import StreamingThinkGuard, ShieldPolicy, audit_response, sanitize_response

# Batch response sanitization with cryptographic SHA-256 receipt of original thinking
res = sanitize_response(llm_response_json, strip_thinking=False)
assert res.fully_sanitized
print("Original thinking SHA-256:", res.original_thinking_sha256)

# Real-time streaming guard (handles tags split across arbitrary TCP chunks like `</thi` + `nk>`)
guard = StreamingThinkGuard(policy=ShieldPolicy(max_thinking_tokens=2048), strip_thinking=True)
for sse_line in upstream_sse_lines:
    forwarded_line, decision = guard.feed_sse_line(sse_line)
    if decision.aborted:
        break  # Immediately reclaim GPU KV-cache on THK-DOS-001 or THK-DOS-002
    if forwarded_line:
        yield forwarded_line
```

### 3. Bidirectional Zero-Dependency ASGI 3.0 Gateway Middleware

```python
from fastapi import FastAPI
from thinkshield import ThinkShieldMiddleware

app = FastAPI()

# Guards BOTH incoming requests AND outgoing JSON / SSE streaming responses
app.add_middleware(
    ThinkShieldMiddleware,
    request_mode="block",     # "block" (HTTP 422) | "sanitize" | "monitor"
    response_mode="sanitize", # "sanitize" | "strip" | "block" | "monitor"
)
```

---

## Reproducible Benchmarks

Run locally with:

```bash
python benchmarks/run_benchmark.py
```

Measured on standard CPU hardware (zero GPU required):

| Metric | Result |
| :--- | :--- |
| Pre-inference request attacks detected & closed-loop sanitized | **4 / 4 (100.0%, 0 residual)** |
| Post-inference reasoning attacks detected & closed-loop sanitized | **9 / 9 (100.0%, 0 residual)** |
| Benign reasoning responses false positives (incl. aligned safety refusals) | **0 / 3 (0.0%)** |
| Live SSE loop mid-stream abort | **Aborted at chunk #4 / 100 (< 0.5 ms)** |
| Sustained response audit throughput | **1,000+ traces/sec (< 1 ms/trace)** |

---

## Verification & Testing

Every test case in `tests/` targets a distinct attack vector, Unicode codepoint, streaming split-tag cut offset, Kemendagri province NIK, Luhn payment card, provider response schema, or middleware path/mode combination (plus AST-enforced Clean Architecture boundary verification):

```bash
python -m pytest -q
```

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), [CONTRIBUTING.md](CONTRIBUTING.md), and [SECURITY.md](SECURITY.md).

## License

Apache-2.0 — see [LICENSE](LICENSE).

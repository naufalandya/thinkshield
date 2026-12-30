---
name: New Reasoning Security Rule / Bypass Report
about: Propose a new reasoning-trace threat rule or report a spoofing/streaming bypass
title: "[Rule] "
labels: enhancement
---

### Threat Category
- [ ] Thought-Tag Spoofing / Prefill Hijacking (`THK-SPOOF-*`)
- [ ] Overthinking / Loop DoS (`THK-DOS-*`)
- [ ] Reasoning-Trace Secret / PII / System-Prompt Leakage (`THK-LEAK-*`)
- [ ] Deceptive Alignment / Divergence / Tool Smuggling (`THK-ALIGN-*`)

### Target Model / Provider Format
- [ ] OpenAI / vLLM / DeepSeek (`reasoning_content` / `reasoning`)
- [ ] Inline `<think>` / `<thought>` tags
- [ ] Ollama (`/api/chat` `message.thinking`)
- [ ] Anthropic Extended Thinking (`content[].thinking`)
- [ ] Streaming SSE (`text/event-stream`)

### Minimal Reproducing Payload
```json
{}
```

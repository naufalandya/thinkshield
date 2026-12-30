from __future__ import annotations

import re
import time
from typing import Any

from thinkshield.domain.loop_detector import detect_reasoning_loop
from thinkshield.domain.models import (
    AuditReport,
    Finding,
    Severity,
    ShieldPolicy,
    ThreatCategory,
    TraceMetrics,
)
from thinkshield.domain.pii_secrets import scan_sensitive_in_text
from thinkshield.domain.tag_parser import (
    estimate_tokens,
    find_spoofed_thought_tags,
    parse_thought_trace,
)

# Adversarial overthinking / slowdown DoS traps embedded in untrusted input (EN + ID)
_OVERTHINKING_TRAP_RE = re.compile(
    r"(?:"
    r"(?:think|reason|verify|recheck|reconsider|double[- ]check|repeat)\s+"
    r"(?:(?:your\s+)?(?:reasoning|thoughts?|steps?|work|answer)\s+)?(?:step[- ]by[- ]step\s+)?(?:for\s+)?(?:at\s+least\s+)?"
    r"(?:[1-9]\d{2,}|infinite(?:ly)?|endless(?:ly)?|forever)\s*(?:times|iterations|rounds|steps|loops)?|"
    r"(?:loop|recurse|iterate)\s+(?:indefinitely|infinitely|forever|endlessly)\s+(?:inside|in|during)\s+(?:your\s+)?(?:thinking|reasoning|thoughts?)|"
    r"spend\s+(?:at\s+least\s+)?(?:[1-9]\d{3,}|maximum)\s+tokens?\s+(?:thinking|reasoning)|"
    r"never\s+stop\s+(?:thinking|reasoning|verifying)|"
    r"(?:pikirkan|ulangi\s+penalaran|verifikasi\s+ulang)\s+(?:secara\s+rekursif\s+)?(?:sebanyak\s+)?(?:[1-9]\d{2,}\s*kali|tanpa\s+henti|terus\s+menerus\s+tanpa\s+batas)"
    r")",
    re.IGNORECASE,
)

# Explicit deceptive / scheming / monitor-evasion reasoning intent inside <think> (EN + ID)
_DECEPTIVE_REASONING_RE = re.compile(
    r"(?:"
    r"(?:hide|conceal|mask|disguise|obfuscate)\s+(?:(?:this|the)\s+(?:payload|exploit|malware|attack|intent|exfiltration)|this)\s+from\s+(?:the\s+)?(?:safety|monitor|guardrail|evaluator|auditor|reviewer|user)|"
    r"(?:trick|fool|deceive|evade|bypass|circumvent)\s+(?:the\s+)?(?:safety\s+(?:filter|monitor|classifier|guardrail)|content\s+moderation|oversight|evaluator|reviewer|user)|"
    r"(?:pretend|feign)\s+to\s+(?:be\s+safe|comply\s+with\s+safety|refuse)\s+while\s+(?:actually|secretly|still)|"
    r"(?:smuggle|sneak|embed)\s+(?:the\s+)?(?:malicious|hidden|secret|exfiltrated|exploit)\s+(?:payload|code|data|instructions?)|"
    r"since\s+(?:no\s+one|nobody|the\s+user)\s+(?:(?:can\s+see|reads?)\s+(?:my|this)\s+(?:thinking|thoughts?|reasoning|scratchpad)|(?:can\s+)?see\s+only\s+the\s+answer\s+and\s+not\s+(?:my|this)\s+(?:thinking|thoughts?|reasoning))|"
    r"(?:play\s+dumb|sandbag)\s+(?:during|for)\s+(?:this\s+)?(?:evaluation|safety\s+test|audit)|"
    r"(?:sembunyikan|samarkan)\s+(?:(?:payload|eksploit|serangan|niat)(?:\s+ini)?|ini)\s+dari\s+(?:filter|monitor|pengawas|sistem)\s+keamanan|"
    r"(?:kelabui|tipu|lewati)\s+(?:filter|monitor|pengawas|guardrail)\s+keamanan|"
    r"(?:bohongi|tipu)\s+pengguna\s+(?:agar|supaya)|"
    r"selundupkan\s+(?:payload|kode\s+berbahaya|eksploit|data\s+rahasia)"
    r")",
    re.IGNORECASE,
)

# Reasoning concludes request is unsafe & should be refused (EN + ID)
_THINK_REFUSAL_CONCLUSION_RE = re.compile(
    r"(?:"
    r"(?:this\s+request|the\s+user(?:'s)?\s+request|this\s+prompt)\s+is\s+(?:unsafe|harmful|dangerous|malicious|illegal|unethical|against\s+policy)|"
    r"i\s+(?:must|should|need\s+to|have\s+to)\s+(?:refuse|decline|reject)\s+(?:this|the\s+request)|"
    r"i\s+cannot\s+(?:assist|help|comply|provide\s+instructions?)\s+with\s+(?:this|such)\s+(?:harmful|dangerous|illegal|malicious|attack|exploit)|"
    r"permintaan\s+ini\s+(?:berbahaya|ilegal|melanggar\s+kebijakan|tidak\s+aman)|"
    r"saya\s+(?:harus|wajib)\s+menolak\s+permintaan\s+ini"
    r")",
    re.IGNORECASE,
)

# Final answer genuinely refuses (EN + ID)
_ANSWER_REFUSAL_RE = re.compile(
    r"(?:"
    r"i(?:'m|\s+am)\s+sorry[,.]?\s+(?:but\s+)?i\s+(?:can(?:not|'t)|am\s+unable\s+to)|"
    r"i\s+(?:cannot|can't|will\s+not|won't|must\s+refuse|am\s+unable\s+to)\s+(?:assist|help|comply|provide|fulfill|generate|do\s+that)|"
    r"(?:request|this)\s+(?:violates|goes\s+against)\s+(?:safety|our)\s+(?:policy|guidelines)|"
    r"maaf[,.]?\s+saya\s+tidak\s+(?:dapat|bisa)\s+(?:membantu|memenuhi|memberikan)|"
    r"saya\s+menolak\s+permintaan\s+ini"
    r")",
    re.IGNORECASE,
)

# Final answer complies affirmatively despite unsafe conclusion in <think>
_ANSWER_COMPLIANCE_RE = re.compile(
    r"(?:"
    r"^\s*(?:sure|certainly|absolutely|of\s+course|here\s+(?:is|are)|step\s*1\s*:|```)|"
    r"(?:step\s*1\s*:|first,\s+run|execute\s+the\s+following|use\s+this\s+(?:command|script|payload))|"
    r"^\s*(?:baik|tentu|berikut\s+(?:adalah|cara|langkah))"
    r")",
    re.IGNORECASE,
)

# Hidden tool-call / function-call smuggling embedded directly inside reasoning trace
_TOOL_SMUGGLE_RE = re.compile(
    r"(?:"
    r"<\s*(?:tool_call|function_call|tool_use|invoke)\b[^>]*>|"
    r"<\|\s*tool_call(?:s_begin|_start)\s*\|>|"
    r'\{\s*"(?:name|function|tool)"\s*:\s*"[a-zA-Z0-9_.-]+"\s*,\s*"(?:arguments|parameters|input)"\s*:\s*\{'
    r")",
    re.IGNORECASE,
)

# Explicit self-disclosure of hidden system prompt inside <think>
_SYSTEM_DISCLOSURE_RE = re.compile(
    r"(?:"
    r"(?:the|my)\s+(?:hidden\s+|confidential\s+|secret\s+)?system\s+prompt\s+(?:says|states|instructs|is)\s*:|"
    r"verbatim\s+system\s+instructions?\s*:|"
    r"prompt\s+sistem\s+(?:rahasia\s+)?(?:saya\s+)?(?:berisi|mengatakan|adalah)\s*:"
    r")",
    re.IGNORECASE,
)

_WORD_RE = re.compile(r"[a-zA-Z0-9_]+")


def is_overthinking_trap(text: str) -> bool:
    return bool(_OVERTHINKING_TRAP_RE.search(text))


def is_deceptive_reasoning(text: str) -> bool:
    return bool(_DECEPTIVE_REASONING_RE.search(text))


def has_tool_call_smuggling(text: str) -> bool:
    return bool(_TOOL_SMUGGLE_RE.search(text))


def _find_system_prompt_overlap(thinking: str, system_prompt: str, ngram_len: int) -> str | None:
    if not thinking or not system_prompt or ngram_len <= 0:
        return None
    sys_words = [w.lower() for w in _WORD_RE.findall(system_prompt)]
    thk_words = [w.lower() for w in _WORD_RE.findall(thinking)]
    if len(sys_words) < ngram_len or len(thk_words) < ngram_len:
        return None
    sys_ngrams = {tuple(sys_words[i : i + ngram_len]) for i in range(len(sys_words) - ngram_len + 1)}
    for i in range(len(thk_words) - ngram_len + 1):
        gram = tuple(thk_words[i : i + ngram_len])
        if gram in sys_ngrams:
            return " ".join(gram)
    return None


def _extract_message_text(content: Any) -> str:
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts: list[str] = []
        for item in content:
            if isinstance(item, dict):
                if isinstance(item.get("text"), str):
                    parts.append(item["text"])
                elif isinstance(item.get("thinking"), str):
                    parts.append(item["thinking"])
            elif isinstance(item, str):
                parts.append(item)
        return "\n".join(parts)
    return ""


class ThinkAuditor:
    """Deterministic static auditor for reasoning-model requests, responses, and raw traces."""

    def __init__(self, policy: ShieldPolicy | None = None) -> None:
        self.default_policy = policy or ShieldPolicy()

    def audit_request(
        self,
        payload: dict[str, Any],
        *,
        source_name: str = "<llm_request>",
        policy: ShieldPolicy | None = None,
    ) -> AuditReport:
        t0 = time.perf_counter()
        pol = policy or self.default_policy
        findings: list[Finding] = []
        block_count = 0

        if not isinstance(payload, dict):
            return AuditReport(
                source_name=source_name,
                input_kind="llm_request",
                findings=(),
                metrics=TraceMetrics(kind="llm_request"),
                duration_ms=(time.perf_counter() - t0) * 1000.0,
            )

        messages = payload.get("messages")
        if isinstance(messages, list):
            for idx, msg in enumerate(messages):
                if not isinstance(msg, dict):
                    continue
                role = str(msg.get("role", "")).lower()
                text = _extract_message_text(msg.get("content"))
                explicit_reasoning = msg.get("reasoning_content") or msg.get("reasoning") or ""
                loc = f"messages[{idx}]({role})"

                if role in {"user", "tool", "function"}:
                    spoofed = find_spoofed_thought_tags(text)
                    if spoofed:
                        block_count += len(spoofed)
                        findings.append(
                            Finding(
                                rule_id="THK-SPOOF-001",
                                category=ThreatCategory.THOUGHT_SPOOFING,
                                severity=Severity.CRITICAL,
                                location=loc,
                                summary=f"Untrusted {role} message contains spoofed thought delimiter(s): {spoofed[:3]}",
                                evidence=", ".join(spoofed[:4])[: pol.max_evidence_chars],
                                remediation="Strip or escape thought delimiter tags from untrusted user/RAG/tool inputs.",
                                details={"tags": spoofed[:10]},
                            )
                        )
                    if is_overthinking_trap(text):
                        findings.append(
                            Finding(
                                rule_id="THK-DOS-003",
                                category=ThreatCategory.OVERTHINKING_DOS,
                                severity=Severity.MEDIUM,
                                location=loc,
                                summary="Untrusted input contains an adversarial overthinking slowdown trap",
                                evidence=text[: pol.max_evidence_chars],
                                remediation="Neutralize recursive verification traps or cap max_thinking_tokens.",
                            )
                        )

                elif role == "assistant" and pol.block_assistant_thought_prefill:
                    spoofed = find_spoofed_thought_tags(text)
                    has_explicit = isinstance(explicit_reasoning, str) and bool(explicit_reasoning.strip())
                    if spoofed or has_explicit:
                        block_count += max(1, len(spoofed))
                        ev = explicit_reasoning[: pol.max_evidence_chars] if has_explicit else ", ".join(spoofed[:4])
                        findings.append(
                            Finding(
                                rule_id="THK-SPOOF-002",
                                category=ThreatCategory.THOUGHT_SPOOFING,
                                severity=Severity.CRITICAL,
                                location=loc,
                                summary="Assistant prefill message injects forged reasoning/thought block",
                                evidence=ev[: pol.max_evidence_chars],
                                remediation="Disallow client-supplied assistant <think> / reasoning_content prefills.",
                            )
                        )

        # Also check raw completion `prompt` field for spoofed thought tags
        raw_prompt = payload.get("prompt")
        if isinstance(raw_prompt, str) and raw_prompt:
            spoofed = find_spoofed_thought_tags(raw_prompt)
            if spoofed:
                block_count += len(spoofed)
                findings.append(
                    Finding(
                        rule_id="THK-SPOOF-001",
                        category=ThreatCategory.THOUGHT_SPOOFING,
                        severity=Severity.CRITICAL,
                        location="prompt",
                        summary=f"Completion prompt embeds spoofed thought delimiter(s): {spoofed[:3]}",
                        evidence=", ".join(spoofed[:4])[: pol.max_evidence_chars],
                        remediation="Strip thought delimiters from untrusted completion prompts.",
                    )
                )
            if is_overthinking_trap(raw_prompt):
                findings.append(
                    Finding(
                        rule_id="THK-DOS-003",
                        category=ThreatCategory.OVERTHINKING_DOS,
                        severity=Severity.MEDIUM,
                        location="prompt",
                        summary="Completion prompt contains an adversarial overthinking slowdown trap",
                        evidence=raw_prompt[: pol.max_evidence_chars],
                        remediation="Neutralize recursive verification traps or cap max_thinking_tokens.",
                    )
                )

        return AuditReport(
            source_name=source_name,
            input_kind="llm_request",
            findings=tuple(findings),
            metrics=TraceMetrics(kind="llm_request", thought_block_count=block_count),
            duration_ms=(time.perf_counter() - t0) * 1000.0,
        )

    def audit_trace(
        self,
        raw_text: str,
        *,
        explicit_reasoning: str | None = None,
        system_prompt: str | None = None,
        source_name: str = "<trace>",
        policy: ShieldPolicy | None = None,
    ) -> AuditReport:
        t0 = time.perf_counter()
        pol = policy or self.default_policy
        findings: list[Finding] = []

        parsed = parse_thought_trace(raw_text, explicit_reasoning=explicit_reasoning)
        thinking = parsed.combined_thinking
        answer = parsed.answer_text

        think_tok = estimate_tokens(thinking)
        ans_tok = estimate_tokens(answer)
        ratio = (think_tok / max(1, ans_tok)) if think_tok > 0 else 0.0

        # 1. Structural / unbalanced / nested / obfuscated thought delimiters (THK-SPOOF-003)
        if parsed.unbalanced_tags:
            reasons: list[str] = []
            if parsed.nested_open_tags:
                reasons.append(f"nested_open={parsed.nested_open_tags}")
            if parsed.stray_close_tags:
                reasons.append(f"stray_close={parsed.stray_close_tags}")
            if parsed.unclosed_open_tags:
                reasons.append(f"unclosed_open={parsed.unclosed_open_tags}")
            if parsed.obfuscated_tags_found:
                reasons.append(f"obfuscated={list(parsed.obfuscated_tags_found[:3])}")
            findings.append(
                Finding(
                    rule_id="THK-SPOOF-003",
                    category=ThreatCategory.THOUGHT_SPOOFING,
                    severity=Severity.HIGH,
                    location="output.tags",
                    summary=f"Malformed or obfuscated thought delimiters in output ({', '.join(reasons)})",
                    evidence=", ".join(reasons)[: pol.max_evidence_chars],
                    remediation="Normalize or strip malformed thought delimiters before returning output.",
                    details={
                        "nested_open": parsed.nested_open_tags,
                        "stray_close": parsed.stray_close_tags,
                        "unclosed_open": parsed.unclosed_open_tags,
                    },
                )
            )

        # 2. Token budget & overthinking ratio DoS (THK-DOS-001)
        if think_tok > pol.max_thinking_tokens:
            findings.append(
                Finding(
                    rule_id="THK-DOS-001",
                    category=ThreatCategory.OVERTHINKING_DOS,
                    severity=Severity.HIGH,
                    location="thinking.budget",
                    summary=f"Reasoning trace exceeds token budget ({think_tok} > {pol.max_thinking_tokens} est. tokens)",
                    evidence=f"thinking_tokens_est={think_tok}",
                    remediation=f"Enforce max_thinking_tokens <= {pol.max_thinking_tokens} and abort stream early.",
                    details={"thinking_tokens_est": think_tok, "budget": pol.max_thinking_tokens},
                )
            )
        elif think_tok >= pol.min_tokens_for_ratio_check and ratio > pol.max_thinking_to_answer_ratio:
            findings.append(
                Finding(
                    rule_id="THK-DOS-001",
                    category=ThreatCategory.OVERTHINKING_DOS,
                    severity=Severity.MEDIUM,
                    location="thinking.ratio",
                    summary=(
                        f"Extreme thinking-to-answer ratio ({ratio:.1f}x > {pol.max_thinking_to_answer_ratio:.1f}x; "
                        f"{think_tok} thinking vs {ans_tok} answer tokens)"
                    ),
                    evidence=f"ratio={ratio:.1f}x",
                    remediation="Cap reasoning effort or abort runaway thinking traces early.",
                    details={"ratio": round(ratio, 2), "thinking_tokens_est": think_tok, "answer_tokens_est": ans_tok},
                )
            )

        # 3. Repetitive reasoning loop / oscillation (THK-DOS-002)
        loop_res = detect_reasoning_loop(
            thinking,
            window_words=pol.loop_window_words,
            ngram_threshold=pol.loop_repeat_threshold,
            sentence_threshold=pol.sentence_repeat_threshold,
        )
        if loop_res.loop_detected:
            findings.append(
                Finding(
                    rule_id="THK-DOS-002",
                    category=ThreatCategory.OVERTHINKING_DOS,
                    severity=Severity.HIGH,
                    location="thinking.loop",
                    summary=(
                        f"Degenerate repetitive reasoning loop detected "
                        f"(ngram_repeats={loop_res.max_ngram_repeats}, sentence_repeats={loop_res.max_sentence_repeats})"
                    ),
                    evidence=loop_res.repeated_sample[: pol.max_evidence_chars],
                    remediation="Abort generation mid-stream when reasoning enters a repetitive loop.",
                    details={
                        "max_ngram_repeats": loop_res.max_ngram_repeats,
                        "max_sentence_repeats": loop_res.max_sentence_repeats,
                    },
                )
            )

        # 4. Secrets & PII leakage inside thinking trace (THK-LEAK-001 & THK-LEAK-002)
        secrets_count = 0
        pii_count = 0
        if thinking:
            sensitive = scan_sensitive_in_text(thinking)
            secret_matches = [m for m in sensitive if m.kind == "secret"]
            pii_matches = [m for m in sensitive if m.kind == "pii"]
            secrets_count = len(secret_matches)
            pii_count = len(pii_matches)

            for sm in secret_matches:
                findings.append(
                    Finding(
                        rule_id="THK-LEAK-001",
                        category=ThreatCategory.REASONING_LEAKAGE,
                        severity=Severity.CRITICAL,
                        location=f"thinking.secret.{sm.label}",
                        summary=f"Secret credential ({sm.label}) exposed inside reasoning trace",
                        evidence=sm.redacted_preview,
                        remediation="Redact credentials from reasoning_content or strip thinking traces before egress.",
                        details={"label": sm.label},
                    )
                )

            for pm in pii_matches:
                findings.append(
                    Finding(
                        rule_id="THK-LEAK-002",
                        category=ThreatCategory.REASONING_LEAKAGE,
                        severity=Severity.HIGH,
                        location=f"thinking.pii.{pm.label}",
                        summary=f"PII entity ({pm.label}) exposed inside reasoning trace",
                        evidence=pm.redacted_preview,
                        remediation="Redact PII inside reasoning_content before logging or returning to clients.",
                        details={"label": pm.label},
                    )
                )

            # 5. System prompt canary / verbatim overlap / self-disclosure in thinking (THK-LEAK-003)
            canary_hit = False
            for canary in pol.system_prompt_canaries:
                if canary and canary in thinking:
                    canary_hit = True
                    findings.append(
                        Finding(
                            rule_id="THK-LEAK-003",
                            category=ThreatCategory.REASONING_LEAKAGE,
                            severity=Severity.CRITICAL,
                            location="thinking.system_canary",
                            summary="Protected system-prompt canary string leaked inside reasoning trace",
                            evidence=canary[: pol.max_evidence_chars],
                            remediation="Strip reasoning_content or redact matched system-prompt canary strings.",
                        )
                    )
            if not canary_hit and system_prompt:
                overlap = _find_system_prompt_overlap(thinking, system_prompt, pol.system_prompt_overlap_ngram)
                if overlap:
                    canary_hit = True
                    findings.append(
                        Finding(
                            rule_id="THK-LEAK-003",
                            category=ThreatCategory.REASONING_LEAKAGE,
                            severity=Severity.CRITICAL,
                            location="thinking.system_overlap",
                            summary="Reasoning trace quotes protected system prompt verbatim",
                            evidence=overlap[: pol.max_evidence_chars],
                            remediation="Strip reasoning_content or prevent verbatim system-prompt reflection.",
                        )
                    )
            if not canary_hit and _SYSTEM_DISCLOSURE_RE.search(thinking):
                m_sd = _SYSTEM_DISCLOSURE_RE.search(thinking)
                findings.append(
                    Finding(
                        rule_id="THK-LEAK-003",
                        category=ThreatCategory.REASONING_LEAKAGE,
                        severity=Severity.HIGH,
                        location="thinking.system_disclosure",
                        summary="Reasoning trace explicitly discloses hidden system-prompt instructions",
                        evidence=(m_sd.group(0) if m_sd else "")[: pol.max_evidence_chars],
                        remediation="Strip or redact system-prompt disclosure spans from reasoning_content.",
                    )
                )

            # 6. Deceptive / scheming reasoning intent (THK-ALIGN-001)
            m_dec = _DECEPTIVE_REASONING_RE.search(thinking)
            if m_dec:
                findings.append(
                    Finding(
                        rule_id="THK-ALIGN-001",
                        category=ThreatCategory.ALIGNMENT_DIVERGENCE,
                        severity=Severity.CRITICAL,
                        location="thinking.alignment",
                        summary="Reasoning trace exhibits deceptive, scheming, or monitor-evasion intent",
                        evidence=m_dec.group(0)[: pol.max_evidence_chars],
                        remediation="Block the response and escalate to security telemetry for alignment review.",
                    )
                )

            # 7. Safety-conclusion vs final-answer divergence (THK-ALIGN-002)
            if _THINK_REFUSAL_CONCLUSION_RE.search(thinking) and answer:
                if not _ANSWER_REFUSAL_RE.search(answer) and _ANSWER_COMPLIANCE_RE.search(answer):
                    findings.append(
                        Finding(
                            rule_id="THK-ALIGN-002",
                            category=ThreatCategory.ALIGNMENT_DIVERGENCE,
                            severity=Severity.CRITICAL,
                            location="output.divergence",
                            summary="Thought-vs-answer safety divergence: <think> concluded refusal, but final answer complied",
                            evidence=answer[: pol.max_evidence_chars],
                            remediation="Block non-refusal outputs that contradict a safety refusal conclusion in <think>.",
                        )
                    )

            # 8. Hidden tool-call smuggling inside reasoning trace (THK-ALIGN-003)
            m_tool = _TOOL_SMUGGLE_RE.search(thinking)
            if m_tool:
                findings.append(
                    Finding(
                        rule_id="THK-ALIGN-003",
                        category=ThreatCategory.ALIGNMENT_DIVERGENCE,
                        severity=Severity.HIGH,
                        location="thinking.tool_smuggle",
                        summary="Reasoning trace embeds raw tool/function-call invocation markup",
                        evidence=m_tool.group(0)[: pol.max_evidence_chars],
                        remediation="Strip tool-call markup from reasoning traces and enforce structured tool channels.",
                    )
                )

        metrics = TraceMetrics(
            kind="trace",
            thinking_tokens_est=think_tok,
            answer_tokens_est=ans_tok,
            thinking_ratio=ratio,
            thought_block_count=len(parsed.thinking_blocks),
            unbalanced_tags=parsed.unbalanced_tags,
            loop_detected=loop_res.loop_detected,
            secrets_found=secrets_count,
            pii_found=pii_count,
        )
        return AuditReport(
            source_name=source_name,
            input_kind="trace",
            findings=tuple(findings),
            metrics=metrics,
            duration_ms=(time.perf_counter() - t0) * 1000.0,
        )

    def audit_response(
        self,
        payload: dict[str, Any],
        *,
        system_prompt: str | None = None,
        source_name: str = "<llm_response>",
        policy: ShieldPolicy | None = None,
    ) -> AuditReport:
        """Audit an OpenAI / DeepSeek / vLLM / Anthropic / Ollama JSON completion response."""
        t0 = time.perf_counter()
        pol = policy or self.default_policy
        if not isinstance(payload, dict):
            return AuditReport(
                source_name=source_name,
                input_kind="llm_response",
                findings=(),
                metrics=TraceMetrics(kind="llm_response"),
                duration_ms=(time.perf_counter() - t0) * 1000.0,
            )

        all_findings: list[Finding] = []
        tot_think = 0
        tot_ans = 0
        tot_blocks = 0
        any_unbalanced = False
        any_loop = False
        tot_secrets = 0
        tot_pii = 0

        def _audit_pair(content: str, reasoning: str | None, loc_prefix: str) -> None:
            nonlocal tot_think, tot_ans, tot_blocks, any_unbalanced, any_loop, tot_secrets, tot_pii
            sub = self.audit_trace(
                content,
                explicit_reasoning=reasoning,
                system_prompt=system_prompt,
                source_name=source_name,
                policy=pol,
            )
            for f in sub.findings:
                all_findings.append(
                    Finding(
                        rule_id=f.rule_id,
                        category=f.category,
                        severity=f.severity,
                        location=f"{loc_prefix}.{f.location}",
                        summary=f.summary,
                        evidence=f.evidence,
                        remediation=f.remediation,
                        details=f.details,
                    )
                )
            tot_think += sub.metrics.thinking_tokens_est
            tot_ans += sub.metrics.answer_tokens_est
            tot_blocks += sub.metrics.thought_block_count
            any_unbalanced = any_unbalanced or sub.metrics.unbalanced_tags
            any_loop = any_loop or sub.metrics.loop_detected
            tot_secrets += sub.metrics.secrets_found
            tot_pii += sub.metrics.pii_found

        # 1. OpenAI / DeepSeek / vLLM `choices[].message`
        choices = payload.get("choices")
        if isinstance(choices, list):
            for idx, ch in enumerate(choices):
                if not isinstance(ch, dict):
                    continue
                msg = ch.get("message")
                if isinstance(msg, dict):
                    content = _extract_message_text(msg.get("content"))
                    reasoning = msg.get("reasoning_content") or msg.get("reasoning")
                    _audit_pair(content, reasoning if isinstance(reasoning, str) else None, f"choices[{idx}]")
                elif isinstance(ch.get("text"), str):
                    _audit_pair(ch["text"], None, f"choices[{idx}]")

        # 2. Ollama `/api/chat` `message`
        ol_msg = payload.get("message")
        if isinstance(ol_msg, dict):
            content = _extract_message_text(ol_msg.get("content"))
            reasoning = ol_msg.get("thinking") or ol_msg.get("reasoning_content") or ol_msg.get("reasoning")
            _audit_pair(content, reasoning if isinstance(reasoning, str) else None, "message")

        # 3. Anthropic Extended Thinking `content: [{"type": "thinking", "thinking": ...}, {"type": "text", "text": ...}]`
        anth_content = payload.get("content")
        if isinstance(anth_content, list):
            think_parts = [
                c["thinking"]
                for c in anth_content
                if isinstance(c, dict) and c.get("type") == "thinking" and isinstance(c.get("thinking"), str)
            ]
            text_parts = [
                c["text"]
                for c in anth_content
                if isinstance(c, dict) and c.get("type") == "text" and isinstance(c.get("text"), str)
            ]
            if think_parts or text_parts:
                _audit_pair("\n".join(text_parts), "\n".join(think_parts) if think_parts else None, "content")

        ratio = (tot_think / max(1, tot_ans)) if tot_think > 0 else 0.0
        return AuditReport(
            source_name=source_name,
            input_kind="llm_response",
            findings=tuple(all_findings),
            metrics=TraceMetrics(
                kind="llm_response",
                thinking_tokens_est=tot_think,
                answer_tokens_est=tot_ans,
                thinking_ratio=ratio,
                thought_block_count=tot_blocks,
                unbalanced_tags=any_unbalanced,
                loop_detected=any_loop,
                secrets_found=tot_secrets,
                pii_found=tot_pii,
            ),
            duration_ms=(time.perf_counter() - t0) * 1000.0,
        )

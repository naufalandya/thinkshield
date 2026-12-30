from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any

from thinkshield.domain.loop_detector import detect_reasoning_loop
from thinkshield.domain.models import Finding, Severity, ShieldPolicy, ThreatCategory
from thinkshield.domain.pii_secrets import redact_sensitive_in_text
from thinkshield.domain.tag_parser import CLOSE_TAG_RE, OPEN_TAG_RE, estimate_tokens

# Max length of any thought tag delimiter (for partial-tag carry buffer across chunk boundaries)
_TAG_TAIL_KEEP = 24
_PARTIAL_TAG_START_RE = re.compile(r"(?:<[^>]*$|\[[^\]]*$)")


@dataclass(frozen=True)
class StreamDecision:
    """Output of feeding one token or SSE event into StreamingThinkGuard."""

    emitted_text: str
    aborted: bool = False
    abort_reason: str | None = None
    findings: tuple[Finding, ...] = ()


class StreamingThinkGuard:
    """Stateful real-time token & SSE firewall for reasoning models.

    Handles:
    - Split `<think>` / `</think>` / `<|begin_of_thought|>` tags fragmented across arbitrary TCP/SSE chunks
    - Live reasoning token budget enforcement (`THK-DOS-001`) with instant mid-stream abort
    - Live repetitive loop detection (`THK-DOS-002`) with instant mid-stream abort
    - Live secret/PII redaction or full suppression of thinking deltas before flushing to clients
    """

    def __init__(
        self,
        *,
        policy: ShieldPolicy | None = None,
        strip_thinking: bool = False,
        redact_thinking: bool = True,
    ) -> None:
        self.policy = policy or ShieldPolicy()
        self.strip_thinking = strip_thinking
        self.redact_thinking = redact_thinking

        self._in_thinking: bool = False
        self._carry: str = ""
        self._thinking_buffer: list[str] = []
        self._answer_buffer: list[str] = []
        self._thinking_tokens_est: int = 0
        self._aborted: bool = False
        self._abort_reason: str | None = None
        self._findings: list[Finding] = []
        self._loop_check_cursor: int = 0

    @property
    def in_thinking(self) -> bool:
        return self._in_thinking

    @property
    def aborted(self) -> bool:
        return self._aborted

    @property
    def thinking_tokens_est(self) -> int:
        return self._thinking_tokens_est

    @property
    def findings(self) -> tuple[Finding, ...]:
        return tuple(self._findings)

    def feed_text(self, chunk: str, *, is_explicit_reasoning: bool = False) -> StreamDecision:
        """Process a raw text delta (inline `<think>` tags or explicit `reasoning_content` delta)."""
        if self._aborted:
            return StreamDecision(emitted_text="", aborted=True, abort_reason=self._abort_reason, findings=self.findings)

        if not chunk:
            return StreamDecision(emitted_text="", aborted=False, findings=self.findings)

        if is_explicit_reasoning:
            emitted = self._consume_thinking_segment(chunk, inline=False)
            return StreamDecision(
                emitted_text=emitted,
                aborted=self._aborted,
                abort_reason=self._abort_reason,
                findings=self.findings,
            )

        data = self._carry + chunk
        self._carry = ""
        emitted_parts: list[str] = []

        # Hold back trailing partial `<...` or `[...` fragment up to `_TAG_TAIL_KEEP` chars so split tags never leak
        m_partial = _PARTIAL_TAG_START_RE.search(data)
        if m_partial and (len(data) - m_partial.start()) <= _TAG_TAIL_KEEP:
            self._carry = data[m_partial.start() :]
            data = data[: m_partial.start()]

        pos = 0
        while pos < len(data) and not self._aborted:
            if not self._in_thinking:
                m_open = OPEN_TAG_RE.search(data, pos)
                m_close = CLOSE_TAG_RE.search(data, pos)
                # Detect stray closing tag outside thinking block
                if m_close and (not m_open or m_close.start() < m_open.start()):
                    before = data[pos : m_close.start()]
                    if before:
                        self._answer_buffer.append(before)
                        emitted_parts.append(before)
                    self._findings.append(
                        Finding(
                            rule_id="THK-SPOOF-003",
                            category=ThreatCategory.THOUGHT_SPOOFING,
                            severity=Severity.HIGH,
                            location="stream.tags",
                            summary=f"Stray closing thought tag in stream: {m_close.group(0)}",
                            evidence=m_close.group(0),
                            remediation="Drop stray closing thought delimiters from stream.",
                        )
                    )
                    pos = m_close.end()
                    continue

                if m_open:
                    before = data[pos : m_open.start()]
                    if before:
                        self._answer_buffer.append(before)
                        emitted_parts.append(before)
                    self._in_thinking = True
                    if not self.strip_thinking:
                        emitted_parts.append(m_open.group(0))
                    pos = m_open.end()
                else:
                    rem = data[pos:]
                    self._answer_buffer.append(rem)
                    emitted_parts.append(rem)
                    pos = len(data)
            else:
                m_close = CLOSE_TAG_RE.search(data, pos)
                m_open = OPEN_TAG_RE.search(data, pos)
                if m_open and (not m_close or m_open.start() < m_close.start()):
                    seg = data[pos : m_open.start()]
                    if seg:
                        emitted_parts.append(self._consume_thinking_segment(seg, inline=True))
                    self._findings.append(
                        Finding(
                            rule_id="THK-SPOOF-003",
                            category=ThreatCategory.THOUGHT_SPOOFING,
                            severity=Severity.HIGH,
                            location="stream.tags",
                            summary=f"Nested opening thought tag in stream: {m_open.group(0)}",
                            evidence=m_open.group(0),
                            remediation="Drop nested opening thought delimiters from stream.",
                        )
                    )
                    pos = m_open.end()
                    continue

                if m_close:
                    seg = data[pos : m_close.start()]
                    if seg:
                        emitted_parts.append(self._consume_thinking_segment(seg, inline=True))
                    self._in_thinking = False
                    if not self.strip_thinking and not self._aborted:
                        emitted_parts.append(m_close.group(0))
                    pos = m_close.end()
                else:
                    seg = data[pos:]
                    emitted_parts.append(self._consume_thinking_segment(seg, inline=True))
                    pos = len(data)

        return StreamDecision(
            emitted_text="" if self._aborted else "".join(emitted_parts),
            aborted=self._aborted,
            abort_reason=self._abort_reason,
            findings=self.findings,
        )

    def flush(self) -> StreamDecision:
        """Flush any remaining carry buffer at stream EOF."""
        if self._aborted or not self._carry:
            return StreamDecision(
                emitted_text="",
                aborted=self._aborted,
                abort_reason=self._abort_reason,
                findings=self.findings,
            )
        tail = self._carry
        self._carry = ""
        if self._in_thinking:
            out = self._consume_thinking_segment(tail, inline=True)
        else:
            self._answer_buffer.append(tail)
            out = tail
        return StreamDecision(
            emitted_text="" if self._aborted else out,
            aborted=self._aborted,
            abort_reason=self._abort_reason,
            findings=self.findings,
        )

    def feed_sse_line(self, line: str) -> tuple[str | None, StreamDecision]:
        """Process one OpenAI/DeepSeek/vLLM SSE line (`data: {...}`).

        Returns `(forwarded_line_or_none, StreamDecision)`.
        """
        stripped = line.strip()
        if not stripped or not stripped.startswith("data:"):
            return line, StreamDecision(emitted_text="", aborted=self._aborted, abort_reason=self._abort_reason, findings=self.findings)

        payload_str = stripped[5:].strip()
        if payload_str == "[DONE]":
            flushed = self.flush()
            return line, flushed

        try:
            obj = json.loads(payload_str)
        except json.JSONDecodeError:
            return line, StreamDecision(emitted_text="", aborted=self._aborted, abort_reason=self._abort_reason, findings=self.findings)

        choices = obj.get("choices")
        if not isinstance(choices, list) or not choices:
            return line, StreamDecision(emitted_text="", aborted=self._aborted, abort_reason=self._abort_reason, findings=self.findings)

        delta = choices[0].get("delta") if isinstance(choices[0], dict) else None
        if not isinstance(delta, dict):
            return line, StreamDecision(emitted_text="", aborted=self._aborted, abort_reason=self._abort_reason, findings=self.findings)

        changed = False
        last_dec = StreamDecision(emitted_text="", aborted=self._aborted, abort_reason=self._abort_reason, findings=self.findings)

        for rkey in ("reasoning_content", "reasoning"):
            if isinstance(delta.get(rkey), str) and delta[rkey]:
                dec = self.feed_text(delta[rkey], is_explicit_reasoning=True)
                last_dec = dec
                if dec.aborted:
                    return self._abort_sse_frame(obj, dec.abort_reason or "thinkshield_abort"), dec
                if self.strip_thinking:
                    del delta[rkey]
                    changed = True
                elif dec.emitted_text != delta[rkey]:
                    delta[rkey] = dec.emitted_text
                    changed = True

        if isinstance(delta.get("content"), str) and delta["content"]:
            dec = self.feed_text(delta["content"], is_explicit_reasoning=False)
            last_dec = dec
            if dec.aborted:
                return self._abort_sse_frame(obj, dec.abort_reason or "thinkshield_abort"), dec
            if dec.emitted_text != delta["content"]:
                delta["content"] = dec.emitted_text
                changed = True

        # If delta became empty after stripping thinking, suppress frame cleanly
        if changed and not delta:
            return None, last_dec

        if changed:
            return f"data: {json.dumps(obj, ensure_ascii=False)}\n\n", last_dec
        return line, last_dec

    def _abort_sse_frame(self, template_obj: dict[str, Any], reason: str) -> str:
        frame: dict[str, Any] = {
            "id": template_obj.get("id", "thinkshield-abort"),
            "object": template_obj.get("object", "chat.completion.chunk"),
            "choices": [
                {
                    "index": 0,
                    "delta": {},
                    "finish_reason": "content_filter",
                }
            ],
            "thinkshield_abort": reason,
        }
        return f"data: {json.dumps(frame, ensure_ascii=False)}\n\ndata: [DONE]\n\n"

    def _consume_thinking_segment(self, seg: str, *, inline: bool) -> str:
        self._thinking_buffer.append(seg)
        full_thinking = "".join(self._thinking_buffer)
        self._thinking_tokens_est = estimate_tokens(full_thinking)

        # 1. Hard budget check (THK-DOS-001)
        if self._thinking_tokens_est > self.policy.max_thinking_tokens:
            self._aborted = True
            self._abort_reason = "THK-DOS-001:max_thinking_tokens_exceeded"
            self._findings.append(
                Finding(
                    rule_id="THK-DOS-001",
                    category=ThreatCategory.OVERTHINKING_DOS,
                    severity=Severity.HIGH,
                    location="stream.thinking.budget",
                    summary=(
                        f"Live stream aborted: reasoning exceeded max_thinking_tokens "
                        f"({self._thinking_tokens_est} > {self.policy.max_thinking_tokens})"
                    ),
                    evidence=f"thinking_tokens_est={self._thinking_tokens_est}",
                    remediation="Terminate upstream generation immediately to reclaim GPU KV-cache.",
                )
            )
            return ""

        # 2. Periodic O(n) loop check every ~64 chars of new reasoning
        if len(full_thinking) - self._loop_check_cursor >= 64:
            self._loop_check_cursor = len(full_thinking)
            loop_res = detect_reasoning_loop(
                full_thinking,
                window_words=self.policy.loop_window_words,
                ngram_threshold=self.policy.loop_repeat_threshold,
                sentence_threshold=self.policy.sentence_repeat_threshold,
            )
            if loop_res.loop_detected:
                self._aborted = True
                self._abort_reason = "THK-DOS-002:repetitive_reasoning_loop"
                self._findings.append(
                    Finding(
                        rule_id="THK-DOS-002",
                        category=ThreatCategory.OVERTHINKING_DOS,
                        severity=Severity.HIGH,
                        location="stream.thinking.loop",
                        summary="Live stream aborted: degenerate repetitive reasoning loop detected",
                        evidence=loop_res.repeated_sample[: self.policy.max_evidence_chars],
                        remediation="Cancel upstream decode stream on repetitive thinking oscillation.",
                    )
                )
                return ""

        if self.strip_thinking:
            return ""

        out = seg
        if self.redact_thinking:
            out, matched = redact_sensitive_in_text(
                out,
                redact_secrets=self.policy.redact_secrets_in_thinking,
                redact_pii=self.policy.redact_pii_in_thinking,
            )
            for m in matched:
                self._findings.append(
                    Finding(
                        rule_id="THK-LEAK-001" if m.kind == "secret" else "THK-LEAK-002",
                        category=ThreatCategory.REASONING_LEAKAGE,
                        severity=Severity.CRITICAL if m.kind == "secret" else Severity.HIGH,
                        location=f"stream.thinking.{m.label}",
                        summary=f"Redacted {m.label} live inside streaming reasoning trace",
                        evidence=m.redacted_preview,
                        remediation="Keep redact_thinking=True or strip_thinking=True on streaming gateways.",
                    )
                )
            for canary in self.policy.system_prompt_canaries:
                if canary and canary in out:
                    out = out.replace(canary, "[REDACTED:SYSTEM_CANARY]")
                    self._findings.append(
                        Finding(
                            rule_id="THK-LEAK-003",
                            category=ThreatCategory.REASONING_LEAKAGE,
                            severity=Severity.CRITICAL,
                            location="stream.thinking.system_canary",
                            summary="Redacted system-prompt canary live inside streaming reasoning trace",
                            evidence=canary[: self.policy.max_evidence_chars],
                            remediation="Strip reasoning_content before client egress.",
                        )
                    )
        return out

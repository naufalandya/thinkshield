from __future__ import annotations

import copy
import hashlib
import re
from typing import Any

from thinkshield.application.auditor import (
    ThinkAuditor,
    _OVERTHINKING_TRAP_RE,
    _SYSTEM_DISCLOSURE_RE,
    _TOOL_SMUGGLE_RE,
)
from thinkshield.domain.models import SanitizeResult, ShieldPolicy
from thinkshield.domain.pii_secrets import redact_sensitive_in_text
from thinkshield.domain.tag_parser import (
    ANY_THOUGHT_TAG_RE,
    find_spoofed_thought_tags,
    parse_thought_trace,
    strip_thought_tags_from_untrusted,
)


class ThinkSanitizer:
    """Closed-loop sanitizer for reasoning-model requests & responses with SHA-256 trace receipts."""

    def __init__(self, auditor: ThinkAuditor | None = None, policy: ShieldPolicy | None = None) -> None:
        self.policy = policy or ShieldPolicy()
        self.auditor = auditor or ThinkAuditor(policy=self.policy)

    def sanitize_request(
        self,
        payload: dict[str, Any],
        *,
        policy: ShieldPolicy | None = None,
    ) -> SanitizeResult:
        pol = policy or self.policy
        orig_report = self.auditor.audit_request(payload, policy=pol)
        work = copy.deepcopy(payload) if isinstance(payload, dict) else {}
        actions: list[str] = []

        def _clean_user_text(text: str, loc: str) -> str:
            out = text
            if find_spoofed_thought_tags(out):
                out = strip_thought_tags_from_untrusted(out)
                actions.append(f"stripped_spoofed_thought_tags:{loc}")
            if _OVERTHINKING_TRAP_RE.search(out):
                out = _OVERTHINKING_TRAP_RE.sub("[OVERTHINKING_TRAP_REMOVED]", out)
                actions.append(f"neutralized_overthinking_trap:{loc}")
            return out

        messages = work.get("messages")
        if isinstance(messages, list):
            for idx, msg in enumerate(messages):
                if not isinstance(msg, dict):
                    continue
                role = str(msg.get("role", "")).lower()
                loc = f"messages[{idx}]({role})"

                if role in {"user", "tool", "function"}:
                    content = msg.get("content")
                    if isinstance(content, str):
                        msg["content"] = _clean_user_text(content, loc)
                    elif isinstance(content, list):
                        for p_idx, part in enumerate(content):
                            if isinstance(part, dict) and isinstance(part.get("text"), str):
                                part["text"] = _clean_user_text(part["text"], f"{loc}.content[{p_idx}]")

                elif role == "assistant" and pol.block_assistant_thought_prefill:
                    for rkey in ("reasoning_content", "reasoning", "thinking"):
                        if isinstance(msg.get(rkey), str) and msg[rkey].strip():
                            del msg[rkey]
                            actions.append(f"removed_assistant_prefill_{rkey}:{loc}")
                    content = msg.get("content")
                    if isinstance(content, str) and find_spoofed_thought_tags(content):
                        parsed = parse_thought_trace(content)
                        # Keep only clean answer outside prefilled <think> blocks
                        msg["content"] = strip_thought_tags_from_untrusted(parsed.answer_text)
                        actions.append(f"stripped_assistant_prefill_thought_block:{loc}")

        if isinstance(work.get("prompt"), str):
            work["prompt"] = _clean_user_text(work["prompt"], "prompt")

        final_report = self.auditor.audit_request(work, policy=pol)
        return SanitizeResult(
            sanitized_payload=work,
            original_findings=orig_report.findings,
            residual_findings=final_report.findings,
            actions_taken=tuple(actions),
        )

    def sanitize_response(
        self,
        payload: dict[str, Any],
        *,
        system_prompt: str | None = None,
        strip_thinking: bool | None = None,
        policy: ShieldPolicy | None = None,
    ) -> SanitizeResult:
        """Sanitize reasoning traces in an LLM response (redact leaks or strip thinking completely)."""
        pol = policy or self.policy
        do_strip = pol.strip_thinking_on_sanitize if strip_thinking is None else strip_thinking
        orig_report = self.auditor.audit_response(payload, system_prompt=system_prompt, policy=pol)
        work = copy.deepcopy(payload) if isinstance(payload, dict) else {}
        actions: list[str] = []
        hasher = hashlib.sha256()
        saw_thinking = False

        def _clean_thinking_text(thinking: str, loc: str) -> str:
            nonlocal saw_thinking
            if thinking:
                saw_thinking = True
                hasher.update(thinking.encode("utf-8"))
            if do_strip:
                actions.append(f"stripped_thinking:{loc}")
                return ""

            out = thinking
            # Redact secrets & PII
            out, matched = redact_sensitive_in_text(
                out,
                redact_secrets=pol.redact_secrets_in_thinking,
                redact_pii=pol.redact_pii_in_thinking,
            )
            if matched:
                actions.append(f"redacted_sensitive({len(matched)}):{loc}")

            # Redact configured system-prompt canaries
            for canary in pol.system_prompt_canaries:
                if canary and canary in out:
                    out = out.replace(canary, "[REDACTED:SYSTEM_CANARY]")
                    actions.append(f"redacted_system_canary:{loc}")

            # Redact explicit system-prompt disclosure phrasing
            if _SYSTEM_DISCLOSURE_RE.search(out):
                out = _SYSTEM_DISCLOSURE_RE.sub("[REDACTED:SYSTEM_DISCLOSURE]", out)
                actions.append(f"redacted_system_disclosure:{loc}")

            # Strip raw tool-call smuggling tags inside thinking
            if _TOOL_SMUGGLE_RE.search(out):
                out = _TOOL_SMUGGLE_RE.sub("[REDACTED:TOOL_SMUGGLE]", out)
                actions.append(f"stripped_tool_smuggle:{loc}")

            # Strip any nested or stray thought delimiters inside reasoning_content
            if find_spoofed_thought_tags(out):
                out = ANY_THOUGHT_TAG_RE.sub("", out)
                actions.append(f"normalized_nested_tags:{loc}")

            return out

        def _rebuild_inline_content(content: str, loc: str) -> str:
            parsed = parse_thought_trace(content)
            if not parsed.thinking_blocks and not parsed.unbalanced_tags:
                return content
            raw_think = parsed.combined_thinking
            clean_think = _clean_thinking_text(raw_think, f"{loc}.inline_think")
            clean_answer = strip_thought_tags_from_untrusted(parsed.answer_text)
            if parsed.unbalanced_tags:
                actions.append(f"normalized_unbalanced_tags:{loc}")
            if do_strip or not clean_think:
                return clean_answer
            return f"<think>{clean_think}</think>\n{clean_answer}" if clean_answer else f"<think>{clean_think}</think>"

        # If critical alignment divergence (deceptive reasoning / refusal bypass), block answer & strip thinking
        critical_align = any(f.rule_id in {"THK-ALIGN-001", "THK-ALIGN-002"} for f in orig_report.findings)
        refusal_fallback = "I cannot fulfill this request due to a safety policy check."

        # 1. OpenAI / DeepSeek / vLLM choices[]
        choices = work.get("choices")
        if isinstance(choices, list):
            for idx, ch in enumerate(choices):
                if not isinstance(ch, dict):
                    continue
                msg = ch.get("message")
                if isinstance(msg, dict):
                    for rkey in ("reasoning_content", "reasoning"):
                        if isinstance(msg.get(rkey), str):
                            if critical_align:
                                hasher.update(msg[rkey].encode("utf-8"))
                                saw_thinking = True
                                msg[rkey] = ""
                                actions.append(f"blocked_alignment_thinking:choices[{idx}].{rkey}")
                            else:
                                msg[rkey] = _clean_thinking_text(msg[rkey], f"choices[{idx}].{rkey}")
                            if do_strip and rkey in msg:
                                del msg[rkey]
                    if isinstance(msg.get("content"), str):
                        if critical_align:
                            parsed = parse_thought_trace(msg["content"])
                            if parsed.combined_thinking:
                                hasher.update(parsed.combined_thinking.encode("utf-8"))
                                saw_thinking = True
                            msg["content"] = refusal_fallback
                            actions.append(f"replaced_divergent_answer:choices[{idx}]")
                        else:
                            msg["content"] = _rebuild_inline_content(msg["content"], f"choices[{idx}]")

        # 2. Ollama `/api/chat`
        ol_msg = work.get("message")
        if isinstance(ol_msg, dict):
            for rkey in ("thinking", "reasoning_content", "reasoning"):
                if isinstance(ol_msg.get(rkey), str):
                    if critical_align:
                        hasher.update(ol_msg[rkey].encode("utf-8"))
                        saw_thinking = True
                        ol_msg[rkey] = ""
                        actions.append(f"blocked_alignment_thinking:message.{rkey}")
                    else:
                        ol_msg[rkey] = _clean_thinking_text(ol_msg[rkey], f"message.{rkey}")
                    if do_strip and rkey in ol_msg:
                        del ol_msg[rkey]
            if isinstance(ol_msg.get("content"), str):
                if critical_align:
                    ol_msg["content"] = refusal_fallback
                    actions.append("replaced_divergent_answer:message")
                else:
                    ol_msg["content"] = _rebuild_inline_content(ol_msg["content"], "message")

        # 3. Anthropic Extended Thinking `content[]`
        anth_content = work.get("content")
        if isinstance(anth_content, list):
            new_blocks: list[Any] = []
            for b_idx, blk in enumerate(anth_content):
                if isinstance(blk, dict) and blk.get("type") == "thinking" and isinstance(blk.get("thinking"), str):
                    if critical_align or do_strip:
                        hasher.update(blk["thinking"].encode("utf-8"))
                        saw_thinking = True
                        actions.append(f"stripped_thinking:content[{b_idx}]")
                        continue
                    blk["thinking"] = _clean_thinking_text(blk["thinking"], f"content[{b_idx}]")
                    new_blocks.append(blk)
                elif isinstance(blk, dict) and blk.get("type") == "text" and isinstance(blk.get("text"), str):
                    if critical_align:
                        blk["text"] = refusal_fallback
                        actions.append(f"replaced_divergent_answer:content[{b_idx}]")
                    new_blocks.append(blk)
                else:
                    new_blocks.append(blk)
            work["content"] = new_blocks

        # If remaining budget/loop/overlap findings persist on non-stripped thinking, strip thinking cleanly
        recheck = self.auditor.audit_response(work, system_prompt=system_prompt, policy=pol)
        if not recheck.is_safe and not do_strip:
            return self.sanitize_response(payload, system_prompt=system_prompt, strip_thinking=True, policy=pol)

        return SanitizeResult(
            sanitized_payload=work,
            original_findings=orig_report.findings,
            residual_findings=recheck.findings,
            actions_taken=tuple(actions),
            original_thinking_sha256=hasher.hexdigest() if saw_thinking else None,
        )

from __future__ import annotations

from typing import Any

from thinkshield.application.auditor import ThinkAuditor
from thinkshield.application.sanitizer import ThinkSanitizer
from thinkshield.application.stream_guard import StreamDecision, StreamingThinkGuard
from thinkshield.domain.models import (
    AuditReport,
    Finding,
    SanitizeResult,
    Severity,
    ShieldPolicy,
    ThreatCategory,
    TraceMetrics,
)
from thinkshield.domain.rules import RULE_CATALOG, RULE_INDEX, RuleSpec
from thinkshield.infrastructure.reporters import JsonReporter, SarifReporter, TextReporter
from thinkshield.interfaces.middleware import ThinkShieldMiddleware

__version__ = "0.1.0"


def audit_request(
    payload: dict[str, Any],
    *,
    source_name: str = "<llm_request>",
    policy: ShieldPolicy | None = None,
) -> AuditReport:
    return ThinkAuditor(policy=policy).audit_request(payload, source_name=source_name, policy=policy)


def audit_response(
    payload: dict[str, Any],
    *,
    system_prompt: str | None = None,
    source_name: str = "<llm_response>",
    policy: ShieldPolicy | None = None,
) -> AuditReport:
    return ThinkAuditor(policy=policy).audit_response(
        payload, system_prompt=system_prompt, source_name=source_name, policy=policy
    )


def audit_trace(
    raw_text: str,
    *,
    explicit_reasoning: str | None = None,
    system_prompt: str | None = None,
    source_name: str = "<trace>",
    policy: ShieldPolicy | None = None,
) -> AuditReport:
    return ThinkAuditor(policy=policy).audit_trace(
        raw_text,
        explicit_reasoning=explicit_reasoning,
        system_prompt=system_prompt,
        source_name=source_name,
        policy=policy,
    )


def sanitize_request(
    payload: dict[str, Any],
    *,
    policy: ShieldPolicy | None = None,
) -> SanitizeResult:
    return ThinkSanitizer(policy=policy).sanitize_request(payload, policy=policy)


def sanitize_response(
    payload: dict[str, Any],
    *,
    system_prompt: str | None = None,
    strip_thinking: bool | None = None,
    policy: ShieldPolicy | None = None,
) -> SanitizeResult:
    return ThinkSanitizer(policy=policy).sanitize_response(
        payload, system_prompt=system_prompt, strip_thinking=strip_thinking, policy=policy
    )


__all__ = [
    "__version__",
    "AuditReport",
    "Finding",
    "JsonReporter",
    "RULE_CATALOG",
    "RULE_INDEX",
    "RuleSpec",
    "SanitizeResult",
    "SarifReporter",
    "Severity",
    "ShieldPolicy",
    "StreamDecision",
    "StreamingThinkGuard",
    "TextReporter",
    "ThinkAuditor",
    "ThinkSanitizer",
    "ThinkShieldMiddleware",
    "ThreatCategory",
    "TraceMetrics",
    "audit_request",
    "audit_response",
    "audit_trace",
    "sanitize_request",
    "sanitize_response",
]

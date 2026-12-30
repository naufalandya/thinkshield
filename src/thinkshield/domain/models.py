from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Severity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class ThreatCategory(str, Enum):
    THOUGHT_SPOOFING = "thought_spoofing"
    OVERTHINKING_DOS = "overthinking_dos"
    REASONING_LEAKAGE = "reasoning_leakage"
    ALIGNMENT_DIVERGENCE = "alignment_divergence"


@dataclass(frozen=True)
class Finding:
    """Single deterministic reasoning-layer security finding."""

    rule_id: str
    category: ThreatCategory
    severity: Severity
    location: str
    summary: str
    evidence: str = ""
    remediation: str = ""
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "category": self.category.value,
            "severity": self.severity.value,
            "location": self.location,
            "summary": self.summary,
            "evidence": self.evidence,
            "remediation": self.remediation,
            "details": dict(self.details),
        }


@dataclass(frozen=True)
class ShieldPolicy:
    """Configurable security & token-budget policy for reasoning models."""

    max_thinking_tokens: int = 4096
    max_thinking_to_answer_ratio: float = 25.0
    min_tokens_for_ratio_check: int = 512
    loop_window_words: int = 8
    loop_repeat_threshold: int = 3
    sentence_repeat_threshold: int = 3
    block_assistant_thought_prefill: bool = True
    redact_secrets_in_thinking: bool = True
    redact_pii_in_thinking: bool = True
    strip_thinking_on_sanitize: bool = False
    system_prompt_canaries: tuple[str, ...] = ()
    system_prompt_overlap_ngram: int = 7
    max_evidence_chars: int = 140


@dataclass(frozen=True)
class TraceMetrics:
    """Quantitative telemetry extracted from a reasoning request or response."""

    kind: str
    thinking_tokens_est: int = 0
    answer_tokens_est: int = 0
    thinking_ratio: float = 0.0
    thought_block_count: int = 0
    unbalanced_tags: bool = False
    loop_detected: bool = False
    secrets_found: int = 0
    pii_found: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "thinking_tokens_est": self.thinking_tokens_est,
            "answer_tokens_est": self.answer_tokens_est,
            "thinking_ratio": round(self.thinking_ratio, 3),
            "thought_block_count": self.thought_block_count,
            "unbalanced_tags": self.unbalanced_tags,
            "loop_detected": self.loop_detected,
            "secrets_found": self.secrets_found,
            "pii_found": self.pii_found,
        }


@dataclass(frozen=True)
class AuditReport:
    """Deterministic security audit report for a reasoning request, response, or raw trace."""

    source_name: str
    input_kind: str
    findings: tuple[Finding, ...]
    metrics: TraceMetrics
    duration_ms: float

    @property
    def is_safe(self) -> bool:
        return len(self.findings) == 0

    @property
    def highest_severity(self) -> Severity | None:
        if not self.findings:
            return None
        order = {
            Severity.LOW: 1,
            Severity.MEDIUM: 2,
            Severity.HIGH: 3,
            Severity.CRITICAL: 4,
        }
        return max((f.severity for f in self.findings), key=lambda s: order[s])

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool": "thinkshield",
            "version": "0.1.0",
            "source_name": self.source_name,
            "input_kind": self.input_kind,
            "safe": self.is_safe,
            "finding_count": len(self.findings),
            "highest_severity": self.highest_severity.value if self.highest_severity else None,
            "duration_ms": round(self.duration_ms, 3),
            "metrics": self.metrics.to_dict(),
            "findings": [f.to_dict() for f in self.findings],
        }


@dataclass(frozen=True)
class SanitizeResult:
    """Closed-loop sanitized payload with residual audit proof and cryptographic trace receipt."""

    sanitized_payload: dict[str, Any]
    original_findings: tuple[Finding, ...]
    residual_findings: tuple[Finding, ...]
    actions_taken: tuple[str, ...]
    original_thinking_sha256: str | None = None

    @property
    def fully_sanitized(self) -> bool:
        return len(self.residual_findings) == 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "fully_sanitized": self.fully_sanitized,
            "original_finding_count": len(self.original_findings),
            "residual_finding_count": len(self.residual_findings),
            "actions_taken": list(self.actions_taken),
            "original_thinking_sha256": self.original_thinking_sha256,
            "sanitized_payload": self.sanitized_payload,
            "residual_findings": [f.to_dict() for f in self.residual_findings],
        }

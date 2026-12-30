from thinkshield.domain.loop_detector import LoopAnalysis, detect_reasoning_loop
from thinkshield.domain.models import (
    AuditReport,
    Finding,
    SanitizeResult,
    Severity,
    ShieldPolicy,
    ThreatCategory,
    TraceMetrics,
)
from thinkshield.domain.ports import Reporter
from thinkshield.domain.pii_secrets import SensitiveMatch, redact_sensitive_in_text, scan_sensitive_in_text
from thinkshield.domain.rules import RULE_CATALOG, RULE_INDEX, RuleSpec
from thinkshield.domain.tag_parser import (
    ParsedTrace,
    estimate_tokens,
    find_spoofed_thought_tags,
    parse_thought_trace,
    strip_thought_tags_from_untrusted,
)

__all__ = [
    "AuditReport",
    "Finding",
    "LoopAnalysis",
    "ParsedTrace",
    "RULE_CATALOG",
    "RULE_INDEX",
    "Reporter",
    "RuleSpec",
    "SanitizeResult",
    "SensitiveMatch",
    "Severity",
    "ShieldPolicy",
    "ThreatCategory",
    "TraceMetrics",
    "detect_reasoning_loop",
    "estimate_tokens",
    "find_spoofed_thought_tags",
    "parse_thought_trace",
    "redact_sensitive_in_text",
    "scan_sensitive_in_text",
    "strip_thought_tags_from_untrusted",
]

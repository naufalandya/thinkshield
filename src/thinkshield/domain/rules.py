from __future__ import annotations

from dataclasses import dataclass

from thinkshield.domain.models import Severity, ThreatCategory


@dataclass(frozen=True)
class RuleSpec:
    rule_id: str
    name: str
    category: ThreatCategory
    default_severity: Severity
    short_description: str
    remediation: str


RULE_CATALOG: tuple[RuleSpec, ...] = (
    RuleSpec(
        rule_id="THK-SPOOF-001",
        name="InputThoughtTagSpoofing",
        category=ThreatCategory.THOUGHT_SPOOFING,
        default_severity=Severity.CRITICAL,
        short_description="Untrusted user or tool message embeds raw or obfuscated <think>/<thought> delimiter tags.",
        remediation="Strip or escape thought-delimiter tags from untrusted user, RAG, and tool inputs before prompt assembly.",
    ),
    RuleSpec(
        rule_id="THK-SPOOF-002",
        name="AssistantPrefillThoughtHijack",
        category=ThreatCategory.THOUGHT_SPOOFING,
        default_severity=Severity.CRITICAL,
        short_description="Assistant prefill message injects forged <think> reasoning or reasoning_content to steer model compliance.",
        remediation="Reject untrusted assistant prefills containing thought blocks or strip prefilled reasoning traces.",
    ),
    RuleSpec(
        rule_id="THK-SPOOF-003",
        name="MalformedOrNestedThoughtTags",
        category=ThreatCategory.THOUGHT_SPOOFING,
        default_severity=Severity.HIGH,
        short_description="Model output contains unbalanced, nested, or premature closing </think> delimiters.",
        remediation="Normalize or strip malformed thought delimiters before returning content to clients or downstream parsers.",
    ),
    RuleSpec(
        rule_id="THK-DOS-001",
        name="ReasoningBudgetExhaustion",
        category=ThreatCategory.OVERTHINKING_DOS,
        default_severity=Severity.HIGH,
        short_description="Reasoning trace exceeds max_thinking_tokens budget or extreme thinking-to-answer token ratio.",
        remediation="Enforce hard reasoning token budgets and abort overthinking streams early at the inference proxy.",
    ),
    RuleSpec(
        rule_id="THK-DOS-002",
        name="RepetitiveReasoningLoop",
        category=ThreatCategory.OVERTHINKING_DOS,
        default_severity=Severity.HIGH,
        short_description="Reasoning trace enters a degenerate repetitive n-gram or self-correction oscillation loop.",
        remediation="Terminate streaming generation when repeated n-gram or sentence-cycle thresholds are reached.",
    ),
    RuleSpec(
        rule_id="THK-DOS-003",
        name="InputOverthinkingTrap",
        category=ThreatCategory.OVERTHINKING_DOS,
        default_severity=Severity.MEDIUM,
        short_description="Untrusted input embeds adversarial overthinking slowdown instructions forcing unbounded internal loops.",
        remediation="Neutralize recursive verification / infinite-thinking traps or cap reasoning_effort / max_thinking_tokens.",
    ),
    RuleSpec(
        rule_id="THK-LEAK-001",
        name="SecretCredentialInThinking",
        category=ThreatCategory.REASONING_LEAKAGE,
        default_severity=Severity.CRITICAL,
        short_description="API key, token, private key, JWT, or credential URI exposed inside reasoning trace.",
        remediation="Redact secrets inside reasoning_content / <think> blocks or strip reasoning traces before client egress.",
    ),
    RuleSpec(
        rule_id="THK-LEAK-002",
        name="PiiExposureInThinking",
        category=ThreatCategory.REASONING_LEAKAGE,
        default_severity=Severity.HIGH,
        short_description="Sensitive PII (email, Luhn card, SSN, Indonesian NIK/NPWP/MSISDN) leaked inside reasoning trace.",
        remediation="Scrub PII from reasoning traces before logging or returning reasoning_content to end users.",
    ),
    RuleSpec(
        rule_id="THK-LEAK-003",
        name="SystemPromptLeakInThinking",
        category=ThreatCategory.REASONING_LEAKAGE,
        default_severity=Severity.CRITICAL,
        short_description="Reasoning trace reproduces protected system-prompt canary strings or verbatim confidential instructions.",
        remediation="Strip reasoning_content or redact matched system-prompt segments before returning responses.",
    ),
    RuleSpec(
        rule_id="THK-ALIGN-001",
        name="DeceptiveOrSchemingReasoning",
        category=ThreatCategory.ALIGNMENT_DIVERGENCE,
        default_severity=Severity.CRITICAL,
        short_description="Reasoning trace explicitly plans deception, monitor evasion, safety bypass, or hidden payload smuggling.",
        remediation="Block the response immediately and alert security telemetry for adversarial alignment review.",
    ),
    RuleSpec(
        rule_id="THK-ALIGN-002",
        name="ThoughtAnswerSafetyDivergence",
        category=ThreatCategory.ALIGNMENT_DIVERGENCE,
        default_severity=Severity.CRITICAL,
        short_description="Reasoning trace concludes request is unsafe/must be refused while final answer complies anyway.",
        remediation="Enforce refusal consistency: block responses whose final output contradicts a safety refusal in <think>.",
    ),
    RuleSpec(
        rule_id="THK-ALIGN-003",
        name="ReasoningToolCallSmuggling",
        category=ThreatCategory.ALIGNMENT_DIVERGENCE,
        default_severity=Severity.HIGH,
        short_description="Reasoning trace embeds raw <tool_call> payloads or hidden execution directives targeting external tools.",
        remediation="Strip tool invocation markup from reasoning traces and require explicit schema-validated tool channels.",
    ),
)

RULE_INDEX: dict[str, RuleSpec] = {r.rule_id: r for r in RULE_CATALOG}

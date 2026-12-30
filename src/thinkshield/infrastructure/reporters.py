from __future__ import annotations

import json
from typing import Any

from thinkshield.domain.models import AuditReport, Severity
from thinkshield.domain.rules import RULE_CATALOG

_SARIF_LEVEL = {
    Severity.LOW: "note",
    Severity.MEDIUM: "warning",
    Severity.HIGH: "error",
    Severity.CRITICAL: "error",
}


class TextReporter:
    """Human-readable CLI audit report."""

    def render(self, report: AuditReport) -> str:
        status = "SAFE" if report.is_safe else f"BLOCKED ({len(report.findings)} findings)"
        lines = [
            f"ThinkShield Audit :: {report.source_name} [{report.input_kind}]",
            f"Status   : {status}",
            f"Duration : {report.duration_ms:.2f} ms",
            (
                f"Metrics  : thinking_tok={report.metrics.thinking_tokens_est} "
                f"answer_tok={report.metrics.answer_tokens_est} "
                f"ratio={report.metrics.thinking_ratio:.1f}x blocks={report.metrics.thought_block_count} "
                f"unbalanced={report.metrics.unbalanced_tags} loop={report.metrics.loop_detected} "
                f"secrets={report.metrics.secrets_found} pii={report.metrics.pii_found}"
            ),
        ]
        if report.findings:
            lines.append("")
            for f in report.findings:
                lines.append(
                    f"  [{f.severity.value.upper():8s}] {f.rule_id} ({f.category.value}) @ {f.location}"
                )
                lines.append(f"             {f.summary}")
                if f.evidence:
                    lines.append(f"             evidence: {f.evidence}")
                if f.remediation:
                    lines.append(f"             fix     : {f.remediation}")
        return "\n".join(lines) + "\n"


class JsonReporter:
    """Machine-readable JSON audit report."""

    def render(self, report: AuditReport) -> str:
        return json.dumps(report.to_dict(), indent=2, ensure_ascii=False) + "\n"


class SarifReporter:
    """SARIF 2.1.0 reporter for GitHub Code Scanning & CI gates."""

    def render(self, report: AuditReport) -> str:
        rules_meta: list[dict[str, Any]] = [
            {
                "id": spec.rule_id,
                "name": spec.name,
                "shortDescription": {"text": spec.short_description},
                "help": {"text": spec.remediation},
                "defaultConfiguration": {"level": _SARIF_LEVEL[spec.default_severity]},
                "properties": {"tags": ["security", "ai-security", "reasoning-models", spec.category.value]},
            }
            for spec in RULE_CATALOG
        ]

        results: list[dict[str, Any]] = []
        for f in report.findings:
            results.append(
                {
                    "ruleId": f.rule_id,
                    "level": _SARIF_LEVEL[f.severity],
                    "message": {
                        "text": f"{f.summary}" + (f" (evidence: {f.evidence})" if f.evidence else ""),
                    },
                    "locations": [
                        {
                            "physicalLocation": {"artifactLocation": {"uri": report.source_name}},
                            "logicalLocations": [{"fullyQualifiedName": f.location, "kind": report.input_kind}],
                        }
                    ],
                    "properties": {
                        "category": f.category.value,
                        "severity": f.severity.value,
                        "remediation": f.remediation,
                    },
                }
            )

        sarif = {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "thinkshield",
                            "version": "0.1.0",
                            "informationUri": "https://github.com/naufalandya/thinkshield",
                            "rules": rules_meta,
                        }
                    },
                    "results": results,
                }
            ],
        }
        return json.dumps(sarif, indent=2, ensure_ascii=False) + "\n"

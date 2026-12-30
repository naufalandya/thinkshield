from __future__ import annotations

from typing import Protocol

from thinkshield.domain.models import AuditReport


class Reporter(Protocol):
    def render(self, report: AuditReport) -> str: ...

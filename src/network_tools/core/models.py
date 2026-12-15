#   File:       models.py
#   Created by: jocker2410
#   Created:    2026/12/15 09:25:17 by jocker2410
#   Updated:    2026/12/15 09:25:17 by jocker2410

"""Result models shared by every diagnostic module.

All modules return the same envelope (:class:`ToolResult`) so that the
reporting layer can serialise heterogeneous diagnostics into one consistent
format without knowing the concrete module.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum
from typing import Any

from network_tools.core.redaction import redact_mapping, redact_text
from network_tools.core.utils import json_safe, utc_now

__all__ = [
    "CheckResult",
    "Confidence",
    "Severity",
    "Status",
    "TargetSpec",
    "ToolResult",
]


class Severity(StrEnum):
    """How severe a finding is."""

    OK = "ok"
    INFO = "info"
    WARNING = "warning"
    ERROR = "error"
    CRITICAL = "critical"

    @property
    def label(self) -> str:
        """Human readable label used in terminal and HTML output."""
        return {
            Severity.OK: "OK",
            Severity.INFO: "INFO",
            Severity.WARNING: "WARN",
            Severity.ERROR: "ERROR",
            Severity.CRITICAL: "CRITICAL",
        }[self]


class Status(StrEnum):
    """Outcome of a single check."""

    OK = "ok"
    WARNING = "warning"
    ERROR = "error"
    UNKNOWN = "unknown"
    SKIPPED = "skipped"


class Confidence(StrEnum):
    """Separates a confirmed finding from a mere possible cause.

    A TCP timeout is a *confirmed* observation, but the firewall blocking the
    connection is only a *possible cause*. Reporting both levels keeps the tool
    technically honest and prevents false certainty in a report.
    """

    CONFIRMED = "confirmed"
    LIKELY = "likely"
    INDICATIVE = "indicative"


@dataclass(slots=True)
class TargetSpec:
    """A single authorised measurement point."""

    host: str
    port: int | None = None
    name: str | None = None
    protocol: str = "tcp"
    expected: str | None = None
    sni: str | None = None
    source: str | None = None

    @property
    def label(self) -> str:
        """Return the display name of the target."""
        return self.name or self.host

    @property
    def endpoint(self) -> str:
        """Return ``host:port`` for terminal output."""
        if self.port is None:
            return self.host
        if ":" in self.host and not self.host.startswith("["):
            return f"[{self.host}]:{self.port}"
        return f"{self.host}:{self.port}"

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON serialisable representation."""
        return {
            "host": self.host,
            "port": self.port,
            "name": self.name,
            "protocol": self.protocol,
            "expected": self.expected,
            "sni": self.sni,
        }


@dataclass(slots=True)
class CheckResult:
    """A single observation with its interpretation."""

    name: str
    status: Status = Status.OK
    severity: Severity = Severity.INFO
    message: str = ""
    confidence: Confidence = Confidence.CONFIRMED
    details: dict[str, Any] = field(default_factory=dict)
    recommendation: str | None = None
    duration_ms: float | None = None

    @property
    def failed(self) -> bool:
        """Return ``True`` when the check did not pass."""
        return self.status in (Status.ERROR, Status.WARNING)

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON serialisable representation.

        The message and the details are redacted, so that a credential can
        never end up in an exported report.
        """
        return {
            "name": redact_text(self.name),
            "status": self.status.value,
            "severity": self.severity.value,
            "confidence": self.confidence.value,
            "message": redact_text(self.message),
            "details": redact_mapping(json_safe(self.details)),
            "recommendation": redact_text(self.recommendation),
            "duration_ms": self.duration_ms,
        }


@dataclass(slots=True)
class ToolResult:
    """Common envelope returned by every diagnostic module."""

    tool: str
    target: str = ""
    generated_at: datetime = field(default_factory=utc_now)
    checks: list[CheckResult] = field(default_factory=list)
    data: dict[str, Any] = field(default_factory=dict)
    summary: dict[str, Any] = field(default_factory=dict)
    error: str | None = None

    def add(self, check: CheckResult) -> CheckResult:
        """Append a check result and return it."""
        self.checks.append(check)
        return check

    @property
    def failed_checks(self) -> list[CheckResult]:
        """Return all checks that did not pass."""
        return [check for check in self.checks if check.failed]

    @property
    def ok(self) -> bool:
        """Return ``True`` when no check reported a warning or an error."""
        return not self.failed_checks

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON serialisable representation of the whole result.

        Every value that leaves the process is redacted here. The live objects
        keep the original values so that the tool can still work with them.
        """
        return {
            "tool": self.tool,
            "target": redact_text(self.target),
            "generated_at": json_safe(self.generated_at),
            "ok": self.ok,
            "error": redact_text(self.error),
            "summary": redact_mapping(json_safe(self.summary)),
            "data": redact_mapping(json_safe(self.data)),
            "checks": [check.to_dict() for check in self.checks],
        }

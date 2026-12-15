#   File:       firewall.py
#   Created by: jocker2410
#   Created:    2026/12/15 09:25:17 by jocker2410
#   Updated:    2026/12/15 09:25:17 by jocker2410

"""Firewall connectivity tester.

After a firewall change an administrator needs to know whether the approved
services are still reachable and whether the blocked services are still
blocked. This module verifies a release matrix against the real network.

The result distinguishes three outcomes:

``PASS``
    The measured behaviour matches the expectation.
``FAIL``
    The measured behaviour clearly contradicts the expectation.
``UNKNOWN``
    The measurement is not conclusive - a timeout alone does not prove that a
    firewall dropped the packet, it could also be a dead service or an
    overloaded host. Such a case has to be confirmed with a second
    measurement point or with the firewall logs.
"""

from __future__ import annotations

import asyncio
import socket
import time
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

from network_tools.core.config import FirewallMatrix, FirewallRule
from network_tools.core.logging import get_logger
from network_tools.core.models import CheckResult, Confidence, Severity, Status, ToolResult

__all__ = [
    "Expectation",
    "FirewallOutcome",
    "FirewallReport",
    "run_firewall_matrix",
]

LOGGER = get_logger(__name__)


class Expectation(StrEnum):
    """Outcome of comparing the measurement with the expectation."""

    PASS = "pass"
    FAIL = "fail"
    UNKNOWN = "unknown"

    @property
    def label(self) -> str:
        """Return the upper case label used in reports."""
        return self.value.upper()


@dataclass(slots=True)
class FirewallOutcome:
    """Result of one single matrix check."""

    name: str
    host: str
    port: int
    protocol: str
    expected: str
    actual: str
    result: Expectation = Expectation.UNKNOWN
    latency_ms: float | None = None
    message: str = ""
    confidence: Confidence = Confidence.CONFIRMED
    recommendation: str | None = None
    confirmed: bool = False

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON serialisable representation."""
        return {
            "name": self.name,
            "host": self.host,
            "port": self.port,
            "protocol": self.protocol,
            "expected": self.expected,
            "actual": self.actual,
            "result": self.result.value,
            "latency_ms": None if self.latency_ms is None else round(self.latency_ms, 3),
            "message": self.message,
            "confidence": self.confidence.value,
            "recommendation": self.recommendation,
            "confirmed": self.confirmed,
        }


@dataclass(slots=True)
class FirewallReport:
    """Result of a complete firewall verification run."""

    project: str = ""
    outcomes: list[FirewallOutcome] = field(default_factory=list)
    source: str | None = None

    @property
    def passed(self) -> list[FirewallOutcome]:
        """Return all checks that matched the expectation."""
        return [outcome for outcome in self.outcomes if outcome.result is Expectation.PASS]

    @property
    def failed(self) -> list[FirewallOutcome]:
        """Return all checks that contradicted the expectation."""
        return [outcome for outcome in self.outcomes if outcome.result is Expectation.FAIL]

    @property
    def unknown(self) -> list[FirewallOutcome]:
        """Return all checks that could not be decided."""
        return [outcome for outcome in self.outcomes if outcome.result is Expectation.UNKNOWN]

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON serialisable representation."""
        return {
            "project": self.project,
            "source": self.source,
            "summary": {
                "total": len(self.outcomes),
                "passed": len(self.passed),
                "failed": len(self.failed),
                "unknown": len(self.unknown),
            },
            "outcomes": [outcome.to_dict() for outcome in self.outcomes],
        }


# ----------------------------------------------------------------------
# measurement
# ----------------------------------------------------------------------
def _measure_tcp(host: str, port: int, timeout: float) -> tuple[str, float | None, str]:
    """Measure a TCP service and return state, latency and a message."""
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        return "DNS_ERROR", None, f"Name resolution failed: {exc.strerror or exc}"
    family = infos[0][0]
    connection = socket.socket(family, socket.SOCK_STREAM)
    connection.settimeout(timeout)
    started = time.perf_counter()
    try:
        connection.connect((host, port))
        latency = (time.perf_counter() - started) * 1000
        return "OPEN", latency, "The connection was accepted."
    except TimeoutError:
        return "TIMEOUT", None, f"No answer within {timeout:g}s."
    except ConnectionRefusedError:
        return "REFUSED", None, "The host answered and refused the connection."
    except ConnectionResetError:
        return "RESET", None, "The connection was reset by the peer."
    except OSError as exc:
        return "ERROR", None, f"Connection failed: {exc}"
    finally:
        try:
            connection.close()
        except OSError:  # pragma: no cover - defensive
            pass


def _measure_udp(host: str, port: int, timeout: float) -> tuple[str, float | None, str]:
    """Measure a UDP service.

    A UDP service that answers nothing is not necessarily unreachable, the
    result therefore stays inconclusive unless an ICMP port unreachable is
    received or the service answers.
    """
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_DGRAM)
    except socket.gaierror as exc:
        return "DNS_ERROR", None, f"Name resolution failed: {exc.strerror or exc}"
    family = infos[0][0]
    connection = socket.socket(family, socket.SOCK_DGRAM)
    connection.settimeout(timeout)
    try:
        connection.connect((host, port))
        connection.send(b"\x00")
        data = connection.recv(2048)
        return "OPEN", None, f"The service answered with {len(data)} byte(s)."
    except TimeoutError:
        return (
            "FILTERED",
            None,
            (
                "No answer within the timeout. UDP cannot distinguish a filtered port "
                "from a silent service."
            ),
        )
    except ConnectionResetError:
        return "REFUSED", None, "An ICMP port unreachable was received (service closed)."
    except OSError as exc:
        return "ERROR", None, f"UDP probe failed: {exc}"
    finally:
        try:
            connection.close()
        except OSError:  # pragma: no cover - defensive
            pass


async def _measure_async(rule: FirewallRule, timeout: float) -> tuple[str, float | None, str]:
    """Measure one rule asynchronously so that all rules run in parallel."""
    return (
        await asyncio.to_thread(_measure_tcp, rule.host, rule.port, timeout)
        if rule.protocol == "tcp"
        else await asyncio.to_thread(_measure_udp, rule.host, rule.port, timeout)
    )


# ----------------------------------------------------------------------
# evaluation
# ----------------------------------------------------------------------
def _evaluate(rule: FirewallRule, actual: str, message: str) -> tuple[Expectation, str, str | None]:
    """Compare a measurement with the expectation of the rule."""
    if rule.expected == "allow":
        if actual == "OPEN":
            return Expectation.PASS, "Expected allow, the service is reachable.", None
        if actual in ("REFUSED", "RESET"):
            return (
                Expectation.FAIL,
                f"Expected allow, but the connection was {actual.lower()}.",
                "Check the firewall rule and the state of the service on the target.",
            )
        if actual == "TIMEOUT":
            return (
                Expectation.FAIL,
                "Expected allow, but the connection timed out.",
                "A filtering firewall rule on the path is the most likely cause. "
                "Confirm with the firewall logs or a second measurement point.",
            )
        if actual == "DNS_ERROR":
            return (
                Expectation.UNKNOWN,
                "Expected allow, but the name could not be resolved.",
                "Check the DNS configuration before evaluating the firewall rule.",
            )
        if actual == "FILTERED":
            return (
                Expectation.UNKNOWN,
                "Expected allow, but the UDP probe received no answer.",
                "UDP probes are inconclusive without a protocol specific test.",
            )
        return Expectation.FAIL, f"Expected allow, but the measurement returned {actual}.", None

    # expected == deny
    if actual == "OPEN":
        return (
            Expectation.FAIL,
            "Expected deny, but the service is reachable.",
            "Remove or correct the firewall rule that should block this service.",
        )
    if actual in ("REFUSED", "TIMEOUT", "FILTERED"):
        if rule.confirmed:
            return (
                Expectation.PASS,
                f"Expected deny, the block is enforced ({actual.lower()}) and was "
                "confirmed by an authoritative source.",
                None,
            )
        return (
            Expectation.UNKNOWN,
            f"Expected deny, the port is {actual.lower()}. A closed or filtered port "
            "proves that the service is not reachable, but it does not prove that the "
            "firewall is the cause. The service may simply not be running.",
            "Confirm the block with the firewall logs or with a measurement from a "
            "second network zone. Set 'confirmed: true' in the matrix once the block "
            "is confirmed.",
        )
    if actual == "DNS_ERROR":
        return (
            Expectation.UNKNOWN,
            "Expected deny, but the name could not be resolved.",
            "Resolve the name first, otherwise the reachability is not testable.",
        )
    return Expectation.UNKNOWN, f"Expected deny, the measurement returned {actual}.", None


def run_firewall_matrix(
    matrix: FirewallMatrix,
    timeout: float = 5.0,
    concurrency: int = 25,
) -> tuple[FirewallReport, ToolResult]:
    """Verify a firewall matrix against the real network."""
    report = FirewallReport(project=matrix.project, source=matrix.source)

    async def _run() -> list[tuple[str, float | None, str]]:
        semaphore = asyncio.Semaphore(max(1, concurrency))

        async def _guarded(rule: FirewallRule) -> tuple[str, float | None, str]:
            async with semaphore:
                return await _measure_async(rule, timeout)

        return list(await asyncio.gather(*(_guarded(rule) for rule in matrix.rules)))

    measurements = asyncio.run(_run())

    for rule, (actual, latency, raw_message) in zip(matrix.rules, measurements, strict=True):
        expectation, message, recommendation = _evaluate(rule, actual, raw_message)
        report.outcomes.append(
            FirewallOutcome(
                name=rule.name,
                host=rule.host,
                port=rule.port,
                protocol=rule.protocol,
                expected=rule.expected,
                actual=actual,
                result=expectation,
                latency_ms=latency,
                message=message,
                confidence=(
                    Confidence.CONFIRMED
                    if expectation is not Expectation.UNKNOWN
                    else Confidence.INDICATIVE
                ),
                recommendation=recommendation,
                confirmed=rule.confirmed,
            )
        )

    result = ToolResult(tool="firewall", target=matrix.project)
    result.data = report.to_dict()

    for outcome in report.outcomes:
        if outcome.result is Expectation.PASS:
            status, severity = Status.OK, Severity.OK
        elif outcome.result is Expectation.FAIL:
            status, severity = Status.ERROR, Severity.ERROR
        else:
            status, severity = Status.UNKNOWN, Severity.WARNING
        result.add(
            CheckResult(
                name=f"{outcome.name} ({outcome.protocol.upper()}/{outcome.port})",
                status=status,
                severity=severity,
                message=outcome.message,
                confidence=outcome.confidence,
                details={
                    "expected": outcome.expected,
                    "actual": outcome.actual,
                    "result": outcome.result.value,
                    "host": outcome.host,
                    "port": outcome.port,
                    "confirmed": outcome.confirmed,
                },
                recommendation=outcome.recommendation,
            )
        )

    result.summary = {
        "project": matrix.project,
        "total": len(report.outcomes),
        "passed": len(report.passed),
        "failed": len(report.failed),
        "unknown": len(report.unknown),
    }
    return report, result

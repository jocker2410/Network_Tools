#   File:       health_check.py
#   Created by: jocker2410
#   Created:    2026/12/15 09:25:17 by jocker2410
#   Updated:    2026/12/15 09:25:17 by jocker2410

"""Automated troubleshooting workflow.

The health check runs the layered diagnostic steps of the OSI model one after
another and stops - or continues, depending on the configuration - as soon as
a layer fails. Every step separates the *confirmed observation* from the
*possible cause*, because a failed TCP handshake alone does not prove that a
firewall is responsible.
"""

from __future__ import annotations

import socket
import time
from dataclasses import dataclass, field
from typing import Any

from network_tools.core.logging import get_logger
from network_tools.core.models import CheckResult, Confidence, Severity, Status, ToolResult
from network_tools.core.utils import utc_now
from network_tools.core.validation import validate_host, validate_port, validate_timeout

__all__ = ["HealthCheckStep", "HealthReport", "run_health_check"]

LOGGER = get_logger(__name__)


@dataclass(slots=True)
class HealthCheckStep:
    """One layer of the troubleshooting workflow."""

    name: str
    status: Status = Status.OK
    duration_ms: float | None = None
    detail: str = ""
    error: str | None = None
    cause: str | None = None
    recommendation: str | None = None
    confidence: Confidence = Confidence.CONFIRMED

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON serialisable representation."""
        return {
            "name": self.name,
            "status": self.status.value,
            "duration_ms": None if self.duration_ms is None else round(self.duration_ms, 3),
            "detail": self.detail,
            "error": self.error,
            "cause": self.cause,
            "recommendation": self.recommendation,
            "confidence": self.confidence.value,
        }


@dataclass(slots=True)
class HealthReport:
    """Result of a complete health check."""

    target: str = ""
    host: str = ""
    port: int = 443
    steps: list[HealthCheckStep] = field(default_factory=list)
    generated_at: str = field(default_factory=lambda: utc_now().isoformat())
    summary: dict[str, Any] = field(default_factory=dict)

    @property
    def failed_step(self) -> HealthCheckStep | None:
        """Return the first step that failed."""
        for step in self.steps:
            if step.status is Status.ERROR:
                return step
        return None

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON serialisable representation."""
        return {
            "target": self.target,
            "host": self.host,
            "port": self.port,
            "generated_at": self.generated_at,
            "failed_step": self.failed_step.name if self.failed_step else None,
            "summary": self.summary,
            "steps": [step.to_dict() for step in self.steps],
        }


# ----------------------------------------------------------------------
# individual layers
# ----------------------------------------------------------------------
def _step_local_configuration(report: HealthReport) -> bool:
    """Collect the local network configuration of the diagnosing host."""
    step = HealthCheckStep(name="Local network configuration")
    started = time.perf_counter()
    details: dict[str, Any] = {}
    try:
        import psutil

        interfaces = psutil.net_if_addrs()
        stats = psutil.net_if_stats()
        up = []
        for name in interfaces:
            if stats.get(name) and stats[name].isup:
                up.append(name)
        details["interfaces_up"] = up
        details["interface_count"] = len(interfaces)
    except Exception as exc:
        details["interfaces_error"] = str(exc)

    try:
        routes = psutil.net_if_stats()
        details["interface_stats"] = len(routes)
    except Exception:
        details["interface_stats"] = 0

    step.duration_ms = (time.perf_counter() - started) * 1000
    step.detail = (
        f"{details.get('interface_count', 0)} interface(s), "
        f"{len(details.get('interfaces_up', []))} up"
    )
    if details.get("interface_count") == 0:
        step.status = Status.ERROR
        step.error = "No network interface could be read."
        step.cause = "The diagnosing host has no usable network configuration."
        step.recommendation = "Check the network configuration of the diagnosing host."
    report.steps.append(step)
    return step.status is not Status.OK


def _step_dns(host: str, report: HealthReport, timeout: float) -> bool:
    """Resolve the target name."""
    step = HealthCheckStep(name="DNS resolution")
    started = time.perf_counter()
    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
        addresses = sorted({str(info[4][0]) for info in infos})
        step.duration_ms = (time.perf_counter() - started) * 1000
        step.detail = f"{host} -> {', '.join(addresses)}"
    except socket.gaierror as exc:
        step.duration_ms = (time.perf_counter() - started) * 1000
        step.status = Status.ERROR
        step.error = f"'{host}' could not be resolved: {exc.strerror or exc}"
        step.cause = (
            "The name is not known to the configured resolver. Possible causes: a wrong "
            "hostname, a missing DNS record, split DNS without a matching rule, or a "
            "resolver that only answers from a specific network zone."
        )
        step.recommendation = (
            "Test the name against the authoritative server and check the DNS "
            "configuration of the diagnosing host."
        )
    report.steps.append(step)
    return step.status is Status.ERROR


def _step_routing(host: str, port: int, report: HealthReport) -> bool:
    """Determine the source IP and the next hop that would be used."""
    step = HealthCheckStep(name="Routing and source IP")
    started = time.perf_counter()
    probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        probe.settimeout(2.0)
        probe.connect((host, port))
        source_ip = probe.getsockname()[0]
        step.duration_ms = (time.perf_counter() - started) * 1000
        step.detail = f"The connection to {host}:{port} would use the source IP {source_ip}."
    except OSError as exc:
        step.duration_ms = (time.perf_counter() - started) * 1000
        step.status = Status.ERROR
        step.error = f"No route to {host}: {exc}"
        step.cause = (
            "The local routing table has no usable path to the target network. Possible "
            "causes: a missing route, an incorrect default gateway, or a source address "
            "selection problem with multiple interfaces."
        )
        step.recommendation = "Check the local routing table and the default gateway."
    finally:
        probe.close()
    report.steps.append(step)
    return step.status is Status.ERROR


def _step_gateway(report: HealthReport) -> bool:
    """Check whether the default gateway answers at all."""
    step = HealthCheckStep(name="Gateway reachability")
    gateway = _default_gateway()
    if gateway is None:
        step.status = Status.UNKNOWN
        step.detail = "No default gateway could be determined."
        step.cause = "The gateway state is unknown, the routing layer can not be verified."
        report.steps.append(step)
        return False

    started = time.perf_counter()
    reachable = False
    for port in (443, 80, 22):
        try:
            with socket.create_connection((gateway, port), timeout=1.5):
                reachable = True
                break
        except OSError:
            continue
    step.duration_ms = (time.perf_counter() - started) * 1000
    if reachable:
        step.detail = f"The gateway {gateway} answered on a management port."
    else:
        step.status = Status.WARNING
        step.detail = f"The gateway {gateway} did not answer on ports 443, 80 or 22."
        step.cause = (
            "No answer does not mean the gateway is down, many gateways only answer on "
            "their own management interface. This is an indication, not a confirmed fault."
        )
        step.confidence = Confidence.INDICATIVE
        step.recommendation = "Check the gateway state and the L2/L3 path to the target."
    report.steps.append(step)
    return False


def _default_gateway() -> str | None:
    """Return the default gateway of the host, if one can be determined."""
    try:
        import subprocess

        if _is_linux():
            command = ["ip", "route", "show", "default"]
        else:
            command = [
                "powershell",
                "-NoProfile",
                "-Command",
                "(Get-NetRoute -DestinationPrefix '0.0.0.0/0' | "
                "Sort-Object RouteMetric | Select-Object -First 1).NextHop",
            ]
        completed = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        for line in completed.stdout.splitlines():
            token = line.split()[2] if _is_linux() and len(line.split()) > 2 else line.strip()
            if token and token[0].isdigit():
                return token
    except Exception:
        return None
    return None


def _is_linux() -> bool:
    """Return ``True`` on Linux."""
    import sys

    return sys.platform.startswith("linux")


def _step_tcp(host: str, port: int, report: HealthReport, timeout: float) -> bool:
    """Establish the TCP connection to the target."""
    from network_tools.modules.tcp import ConnectionStatus, check_tcp

    step = HealthCheckStep(name="TCP connection")
    started = time.perf_counter()
    outcome = check_tcp(host, port, timeout=timeout)
    step.duration_ms = (time.perf_counter() - started) * 1000
    if outcome.status is ConnectionStatus.OPEN:
        step.detail = f"Connection to {host}:{port} established."
    else:
        step.status = Status.ERROR
        step.error = outcome.error or "The connection failed."
        step.cause = _tcp_cause(outcome.status.value, outcome.error_type)
        step.recommendation = (
            "Compare the result with the firewall logs and with a measurement from a "
            "second network zone."
        )
        step.confidence = Confidence.LIKELY
    report.steps.append(step)
    return step.status is Status.ERROR


def _tcp_cause(status: str, error_type: str | None) -> str:
    """Return the possible causes for a failed TCP connection."""
    causes = {
        "timeout": (
            "The packet was most likely dropped silently. Possible causes: a filtering "
            "firewall rule, a wrong routing decision, a dead service behind a load "
            "balancer or a saturated host. A timeout alone does not prove that the "
            "firewall is responsible."
        ),
        "connection_refused": (
            "The host answered with a RST. The service is not listening on this port or "
            "a local policy rejected the connection."
        ),
        "dns_error": (
            "The name could not be resolved, therefore the reachability of the service "
            "could not be tested at all."
        ),
        "host_unreachable": (
            "The router reported that the host is unreachable. The problem is on the "
            "routing level, not on the service."
        ),
        "network_unreachable": (
            "The network is unreachable, there is no route to the target segment."
        ),
        "connection_reset": (
            "The peer reset the connection. Possible causes: an intrusion prevention "
            "system, a TLS inspection device or a service that aborts the handshake."
        ),
    }
    return causes.get(error_type or status, "The connection failed for an unknown reason.")


def _step_tls(host: str, port: int, report: HealthReport, timeout: float) -> bool:
    """Validate the TLS configuration of the target."""
    from network_tools.modules.tls import analyze_tls

    step = HealthCheckStep(name="TLS validation")
    started = time.perf_counter()
    try:
        tls_report, tls_result = analyze_tls(
            host,
            port=port,
            timeout=timeout,
            probe_versions=False,
            diagnose_invalid=True,
        )
    except Exception as exc:
        step.status = Status.ERROR
        step.error = f"The TLS analysis failed: {exc}"
        step.cause = "The TLS layer could not be evaluated."
        report.steps.append(step)
        return True

    step.duration_ms = (time.perf_counter() - started) * 1000
    if not tls_report.handshake_ok:
        step.status = Status.ERROR
        step.error = tls_report.error or "The TLS handshake failed."
        step.cause = (
            "The TLS negotiation failed. Possible causes: incompatible protocol versions, "
            "a cipher mismatch, a missing intermediate certificate or a TLS inspection "
            "device that breaks the handshake."
        )
        step.recommendation = "Check the certificate chain and the TLS configuration."
        report.steps.append(step)
        return True

    problems = list(tls_result.failed_checks)
    if problems:
        step.status = Status.WARNING
        step.detail = (
            f"Handshake successful ({tls_report.protocol}, {tls_report.cipher}), "
            f"{len(problems)} issue(s) found."
        )
        step.cause = "; ".join(problem.message for problem in problems)
        step.recommendation = "; ".join(
            problem.recommendation for problem in problems if problem.recommendation
        )
        step.confidence = Confidence.CONFIRMED
    else:
        step.detail = f"Handshake successful ({tls_report.protocol}, {tls_report.cipher})."
    report.steps.append(step)
    return False


def _step_http(url: str, report: HealthReport, timeout: float) -> bool:
    """Send the actual HTTP request and analyse the response."""
    from network_tools.modules.http import HttpOptions, analyze_http

    step = HealthCheckStep(name="HTTP application check")
    started = time.perf_counter()
    try:
        http_report, _http_result = analyze_http(HttpOptions(url=url, timeout=timeout))
    except Exception as exc:
        step.status = Status.ERROR
        step.error = f"The HTTP check failed: {exc}"
        step.cause = "The application layer could not be evaluated."
        report.steps.append(step)
        return True

    step.duration_ms = (time.perf_counter() - started) * 1000
    if http_report.status_code and 200 <= http_report.status_code < 400:
        step.detail = (
            f"The application answered with {http_report.status_code} "
            f"({http_report.server or 'no server header'})."
        )
    else:
        step.status = Status.ERROR
        step.error = http_report.error or (
            f"The application answered with {http_report.status_code}."
        )
        step.cause = (
            "The transport works, but the application does not answer as expected. "
            "Possible causes: the web server has no virtual host for this name, a WAF "
            "or a reverse proxy rejects the request, the backend pool is empty or the "
            "application itself returns an error."
        )
        step.recommendation = (
            "Compare the response headers with the expected application and check the "
            "backend health."
        )
    report.steps.append(step)
    return step.status is Status.ERROR


# ----------------------------------------------------------------------
# orchestration
# ----------------------------------------------------------------------
def run_health_check(
    host: str,
    port: int = 443,
    timeout: float = 10.0,
    url: str | None = None,
    stop_on_error: bool = True,
    check_tls: bool = True,
    check_http: bool = True,
) -> tuple[HealthReport, ToolResult]:
    """Run the complete troubleshooting workflow against a target.

    Parameters
    ----------
    host:
        The host name or IP address to diagnose.
    port:
        The TCP port that is inspected.
    timeout:
        Timeout for a single measurement in seconds.
    url:
        Optional URL for the application check. It defaults to
        ``https://<host>:<port>/``.
    stop_on_error:
        Stop the workflow after the first failing layer.
    check_tls:
        Run the TLS validation layer.
    check_http:
        Run the HTTP application layer.
    """
    host = validate_host(host)
    port = validate_port(port)
    timeout = validate_timeout(timeout)
    target_url = url or f"https://{host}:{port}/"

    report = HealthReport(target=f"{host}:{port}", host=host, port=port)

    if _step_local_configuration(report):
        return _build_result(report)
    if _step_dns(host, report, timeout):
        return _build_result(report)
    if _step_routing(host, port, report):
        return _build_result(report)
    _step_gateway(report)
    if _step_tcp(host, port, report, timeout):
        return _build_result(report)
    if check_tls and port in (443, 8443, 9443, 4443):
        tls_failed = _step_tls(host, port, report, timeout)
        if tls_failed and stop_on_error:
            return _build_result(report)
    if check_http:
        http_failed = _step_http(target_url, report, timeout)
        if http_failed and stop_on_error:
            return _build_result(report)

    return _build_result(report)


def _build_result(report: HealthReport) -> tuple[HealthReport, ToolResult]:
    """Convert the health report into the common result envelope."""
    result = ToolResult(tool="diagnose", target=report.target)
    result.data = report.to_dict()

    for step in report.steps:
        if step.status is Status.OK:
            severity = Severity.OK
        elif step.status is Status.WARNING:
            severity = Severity.WARNING
        elif step.status is Status.UNKNOWN:
            severity = Severity.INFO
        else:
            severity = Severity.ERROR
        message = step.detail or step.error or step.name
        result.add(
            CheckResult(
                name=step.name,
                status=step.status,
                severity=severity,
                message=message,
                confidence=step.confidence,
                details={
                    "error": step.error,
                    "possible_cause": step.cause,
                    "duration_ms": None if step.duration_ms is None else round(step.duration_ms, 3),
                },
                recommendation=step.recommendation,
            )
        )

    failed = report.failed_step
    result.summary = {
        "steps": len(report.steps),
        "failed_step": failed.name if failed else None,
        "verdict": (
            f"The first failing layer is {failed.name.lower()}. {failed.cause or ''}".strip()
            if failed
            else "All inspected layers answered as expected."
        ),
    }
    return report, result

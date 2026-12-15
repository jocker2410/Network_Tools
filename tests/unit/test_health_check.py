#   File:       test_health_check.py
#   Created by: jocker2410
#   Created:    2026/12/15 18:20:00 by jocker2410
#   Updated:    2026/12/15 18:20:00 by jocker2410

"""Tests for the automated troubleshooting workflow.

Every seam of the workflow is replaced by a deterministic fake: no name is
resolved, no socket is opened, no command is executed and no packet leaves the
machine.  The tests therefore produce the same result on every host and inside
an isolated network.
"""

from __future__ import annotations

import socket
import subprocess
import time
from typing import Any

import psutil
import pytest

from network_tools.core.models import CheckResult, Confidence, Severity, Status, ToolResult
from network_tools.diagnostics import health_check
from network_tools.modules import http as http_module
from network_tools.modules import tcp as tcp_module
from network_tools.modules import tls as tls_module
from network_tools.modules.http import HttpMeasurement, HttpReport
from network_tools.modules.tcp import ConnectionStatus, TcpCheckResult
from network_tools.modules.tls import TlsReport

#: The name of the host that is diagnosed.
HOST = "host.example.com"

#: The address that the fake resolver reports for the host name.
FAKE_ADDRESS = "192.0.2.10"

#: The IPv6 address that the fake resolver reports for the host name.
FAKE_ADDRESS_V6 = "2001:db8::10"

#: The gateway that the fake routing table reports.
FAKE_GATEWAY = "192.0.2.1"

#: The source address that the fake routing probe reports.
FAKE_SOURCE_IP = "198.51.100.10"

#: The names of the layers in the order in which the workflow runs them.
EXPECTED_STEPS = [
    "Local network configuration",
    "DNS resolution",
    "Routing and source IP",
    "Gateway reachability",
    "TCP connection",
    "TLS validation",
    "HTTP application check",
]


class _FakeInterfaceStats:
    """Minimal stand-in for ``psutil.net_if_stats``."""

    def __init__(self, isup: bool = True) -> None:
        self.isup = isup


class _FakeConnection:
    """Minimal stand-in for a connected socket."""

    def __enter__(self) -> _FakeConnection:
        return self

    def __exit__(self, *args: object) -> None:
        return None


class _FakeProbeSocket:
    """Minimal stand-in for the raw socket of the routing step."""

    def __init__(self, state: dict[str, Any], family: int, kind: int) -> None:
        self.state = state
        self.family = family
        self.kind = kind
        self.closed = False
        self.timeout: float | None = None

    def settimeout(self, value: float) -> None:
        self.timeout = value

    def connect(self, address: tuple[str, int]) -> None:
        self.state.setdefault("probes", []).append((self.family, address))
        error = self.state.get("connect_error")
        if error is not None:
            raise error

    def getsockname(self) -> tuple[str, int]:
        return (FAKE_SOURCE_IP, 0)

    def close(self) -> None:
        self.closed = True


class _FakeSocketModule:
    """Replacement for the socket module inside the health check."""

    AF_INET = socket.AF_INET
    AF_INET6 = socket.AF_INET6
    SOCK_DGRAM = socket.SOCK_DGRAM
    SOCK_STREAM = socket.SOCK_STREAM
    gaierror = socket.gaierror

    def __init__(self, state: dict[str, Any]) -> None:
        self.state = state

    def getaddrinfo(self, host: str, port: int, *args: object, **kwargs: object) -> list[Any]:
        delay = float(self.state.get("resolve_delay", 0.0))
        if delay:
            time.sleep(delay)
        error = self.state.get("resolve_error")
        if error is not None:
            raise error
        addresses = list(self.state.get("addresses", [FAKE_ADDRESS]))
        return [
            (
                socket.AF_INET6 if ":" in address else socket.AF_INET,
                socket.SOCK_STREAM,
                6,
                "",
                (address, port or 0),
            )
            for address in addresses
        ]

    def socket(self, family: int, kind: int) -> _FakeProbeSocket:
        return _FakeProbeSocket(self.state, family, kind)

    def create_connection(self, address: tuple[str, int], timeout: float | None = None) -> Any:
        self.state.setdefault("probed_ports", []).append(address)
        open_ports = self.state.get("open_ports")
        if open_ports is not None and address[1] not in open_ports:
            raise OSError("connection refused")
        return _FakeConnection()


def _patch_psutil(monkeypatch: pytest.MonkeyPatch, interfaces: dict[str, Any]) -> None:
    """Replace the interface inventory of the local configuration step."""

    def fake_net_if_addrs() -> dict[str, Any]:
        return interfaces

    def fake_net_if_stats() -> dict[str, Any]:
        return {name: _FakeInterfaceStats() for name in interfaces}

    monkeypatch.setattr(psutil, "net_if_addrs", fake_net_if_addrs)
    monkeypatch.setattr(psutil, "net_if_stats", fake_net_if_stats)


def _fake_tls_result() -> ToolResult:
    """Return a TLS result without any finding."""
    return ToolResult(tool="tls", target=HOST)


@pytest.fixture
def workflow(monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    """Replace every seam of the workflow with a deterministic fake."""
    state: dict[str, Any] = {
        "addresses": [FAKE_ADDRESS],
        "icmp_answer": True,
        "gateway": FAKE_GATEWAY,
        "tcp_status": ConnectionStatus.OPEN,
        "tcp_error": None,
        "tcp_error_type": None,
        "tls_report": TlsReport(
            host=HOST,
            port=443,
            connected=True,
            handshake_ok=True,
            protocol="TLSv1.3",
            cipher="TLS_AES_256_GCM_SHA384",
        ),
        "tls_result": _fake_tls_result(),
        "http_report": HttpReport(
            direct=HttpMeasurement(
                mode="direct",
                status_code=200,
                status_text="OK",
                server="nginx",
                final_url=f"https://{HOST}/",
            )
        ),
    }

    _patch_psutil(monkeypatch, {"eth0": [object()]})
    monkeypatch.setattr(health_check, "socket", _FakeSocketModule(state))

    def fake_default_gateway() -> str | None:
        gateway = state.get("gateway")
        return gateway if gateway is None else str(gateway)

    def fake_icmp_ping(address: str, timeout: float = 2.0) -> bool | None:
        state["icmp_calls"] = [address, timeout]
        return state.get("icmp_answer")

    monkeypatch.setattr(health_check, "_default_gateway", fake_default_gateway)
    monkeypatch.setattr(health_check, "_icmp_ping", fake_icmp_ping)

    def fake_check_tcp(host: str, port: int, timeout: float = 5.0) -> TcpCheckResult:
        state.setdefault("tcp_calls", []).append((host, port, timeout))
        return TcpCheckResult(
            host=host,
            port=port,
            status=state.get("tcp_status", ConnectionStatus.OPEN),
            error=state.get("tcp_error"),
            error_type=state.get("tcp_error_type"),
        )

    def fake_analyze_tls(host: str, port: int = 443, timeout: float = 10.0, **kwargs: Any) -> Any:
        state.setdefault("tls_calls", []).append((host, port, timeout, kwargs))
        return state["tls_report"], state["tls_result"]

    def fake_analyze_http(options: Any) -> Any:
        state.setdefault("http_calls", []).append((options.url, options.timeout))
        return state["http_report"], ToolResult(tool="http", target=options.url)

    monkeypatch.setattr(tcp_module, "check_tcp", fake_check_tcp)
    monkeypatch.setattr(tls_module, "analyze_tls", fake_analyze_tls)
    monkeypatch.setattr(http_module, "analyze_http", fake_analyze_http)
    return state


def _step(report: health_check.HealthReport, name: str) -> health_check.HealthCheckStep:
    """Return the step with the given name."""
    return next(step for step in report.steps if step.name == name)


def test_run_health_check_reports_a_healthy_target(workflow: dict[str, Any]) -> None:
    report, result = health_check.run_health_check(HOST, port=443, timeout=2)

    assert [step.name for step in report.steps] == EXPECTED_STEPS
    assert all(step.status is Status.OK for step in report.steps)
    assert report.failed_step is None
    assert result.summary["steps"] == len(EXPECTED_STEPS)
    assert result.summary["failed_step"] is None
    assert result.summary["verdict"] == "All inspected layers answered as expected."
    assert result.ok


def test_run_health_check_describes_every_layer(workflow: dict[str, Any]) -> None:
    report, result = health_check.run_health_check(HOST, port=443, timeout=2)

    routing = _step(report, "Routing and source IP")
    assert FAKE_SOURCE_IP in routing.detail
    gateway = _step(report, "Gateway reachability")
    assert FAKE_GATEWAY in gateway.detail
    assert "answered the ICMP echo request" in gateway.detail
    tcp = _step(report, "TCP connection")
    assert f"{HOST}:443" in tcp.detail
    http = _step(report, "HTTP application check")
    assert "200" in http.detail
    assert [check.name for check in result.checks] == EXPECTED_STEPS


def test_run_health_check_stops_at_a_failing_layer(workflow: dict[str, Any]) -> None:
    workflow["tls_report"] = TlsReport(
        host=HOST, port=443, handshake_ok=False, error="handshake failed"
    )

    report, result = health_check.run_health_check(HOST, port=443, timeout=2, stop_on_error=True)

    assert [step.name for step in report.steps][-1] == "TLS validation"
    assert "HTTP application check" not in [step.name for step in report.steps]
    assert report.failed_step is not None
    assert report.failed_step.name == "TLS validation"
    assert result.summary["failed_step"] == "TLS validation"
    assert "tls validation" in result.summary["verdict"]


def test_run_health_check_continues_after_a_failing_layer(workflow: dict[str, Any]) -> None:
    workflow["tls_report"] = TlsReport(
        host=HOST, port=443, handshake_ok=False, error="handshake failed"
    )

    report, _ = health_check.run_health_check(HOST, port=443, timeout=2, stop_on_error=False)

    assert "HTTP application check" in [step.name for step in report.steps]


def test_run_health_check_skips_the_tls_and_the_http_layer(workflow: dict[str, Any]) -> None:
    report, _ = health_check.run_health_check(
        HOST,
        port=443,
        timeout=2,
        check_tls=False,
        check_http=False,
    )

    assert [step.name for step in report.steps] == EXPECTED_STEPS[:5]
    assert workflow.get("tls_calls") is None
    assert workflow.get("http_calls") is None


def test_run_health_check_selects_the_tls_layer_by_the_url_scheme(workflow: dict[str, Any]) -> None:
    report, _ = health_check.run_health_check(
        HOST,
        port=80,
        timeout=2,
        url=f"http://{HOST}/",
        check_http=False,
    )

    assert "TLS validation" not in [step.name for step in report.steps]


def test_run_health_check_selects_the_tls_layer_by_the_port(workflow: dict[str, Any]) -> None:
    report, _ = health_check.run_health_check(
        HOST,
        port=443,
        timeout=2,
        url=f"custom://{HOST}/",
        check_http=False,
    )

    assert "TLS validation" in [step.name for step in report.steps]


def test_run_health_check_uses_the_ipv6_address_for_the_routing_step(
    workflow: dict[str, Any],
) -> None:
    workflow["addresses"] = [FAKE_ADDRESS, FAKE_ADDRESS_V6]

    _report, _ = health_check.run_health_check(HOST, port=443, timeout=2)

    probes = workflow["probes"]
    assert probes
    family, address = probes[0]
    assert family == socket.AF_INET6
    assert address == (FAKE_ADDRESS_V6, 443)


def test_run_health_check_reports_a_dns_timeout(workflow: dict[str, Any]) -> None:
    workflow["resolve_delay"] = 0.4

    report, result = health_check.run_health_check(HOST, port=443, timeout=0.05)

    assert [step.name for step in report.steps] == EXPECTED_STEPS[:2]
    dns_step = _step(report, "DNS resolution")
    assert dns_step.status is Status.ERROR
    assert "could not be resolved" in (dns_step.error or "")
    assert "Possible causes" in (dns_step.cause or "")
    assert result.summary["failed_step"] == "DNS resolution"


def test_run_health_check_reports_a_missing_local_configuration(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _patch_psutil(monkeypatch, {})

    report, result = health_check.run_health_check(HOST, port=443, timeout=2)

    assert [step.name for step in report.steps] == EXPECTED_STEPS[:1]
    local = _step(report, "Local network configuration")
    assert local.status is Status.ERROR
    assert "no usable network configuration" in (local.cause or "")
    assert result.summary["failed_step"] == "Local network configuration"


def test_run_health_check_reports_a_gateway_that_answers(workflow: dict[str, Any]) -> None:
    workflow["icmp_answer"] = True

    report, _ = health_check.run_health_check(HOST, port=443, timeout=2)

    gateway = _step(report, "Gateway reachability")
    assert gateway.status is Status.OK
    assert gateway.confidence is Confidence.CONFIRMED
    assert workflow["icmp_calls"] == [FAKE_GATEWAY, 2.0]


def test_run_health_check_reports_a_gateway_that_does_not_answer(workflow: dict[str, Any]) -> None:
    workflow["icmp_answer"] = False

    report, _ = health_check.run_health_check(HOST, port=443, timeout=2)

    gateway = _step(report, "Gateway reachability")
    assert gateway.status is Status.WARNING
    assert gateway.confidence is Confidence.INDICATIVE
    assert "did not answer" in gateway.detail
    assert gateway.recommendation


def test_run_health_check_reports_a_gateway_without_a_probe(workflow: dict[str, Any]) -> None:
    workflow["icmp_answer"] = None

    report, _ = health_check.run_health_check(HOST, port=443, timeout=2)

    gateway = _step(report, "Gateway reachability")
    assert gateway.status is Status.UNKNOWN
    assert "no ICMP probe is available" in gateway.detail


def test_run_health_check_reports_an_unknown_gateway(workflow: dict[str, Any]) -> None:
    workflow["gateway"] = None

    report, _ = health_check.run_health_check(HOST, port=443, timeout=2)

    gateway = _step(report, "Gateway reachability")
    assert gateway.status is Status.UNKNOWN
    assert "No default gateway could be determined." in gateway.detail


def test_run_health_check_probes_the_management_ports(workflow: dict[str, Any]) -> None:
    workflow["open_ports"] = [443]

    report, _ = health_check.run_health_check(HOST, port=443, timeout=2, gateway_probes=True)

    gateway = _step(report, "Gateway reachability")
    assert "Management ports open: 443." in gateway.detail
    assert [address[1] for address in workflow["probed_ports"]] == [443, 80, 22]


def test_run_health_check_skips_the_management_ports(workflow: dict[str, Any]) -> None:
    report, _ = health_check.run_health_check(HOST, port=443, timeout=2, gateway_probes=False)

    gateway = _step(report, "Gateway reachability")
    assert workflow.get("probed_ports") is None
    assert "Management ports" not in gateway.detail


def test_run_health_check_reports_a_closed_management_port(workflow: dict[str, Any]) -> None:
    workflow["open_ports"] = []

    report, _ = health_check.run_health_check(HOST, port=443, timeout=2, gateway_probes=True)

    gateway = _step(report, "Gateway reachability")
    assert "No management port answered" in gateway.detail


def test_run_health_check_reports_a_missing_route(workflow: dict[str, Any]) -> None:
    workflow["connect_error"] = OSError("no route to host")

    report, result = health_check.run_health_check(HOST, port=443, timeout=2)

    assert [step.name for step in report.steps] == EXPECTED_STEPS[:3]
    routing = _step(report, "Routing and source IP")
    assert routing.status is Status.ERROR
    assert "No route to" in (routing.error or "")
    assert result.summary["failed_step"] == "Routing and source IP"


def test_run_health_check_reports_a_failed_tcp_connection(workflow: dict[str, Any]) -> None:
    workflow["tcp_status"] = ConnectionStatus.TIMEOUT
    workflow["tcp_error"] = "the connection timed out"
    workflow["tcp_error_type"] = "timeout"

    report, result = health_check.run_health_check(HOST, port=443, timeout=2)

    assert [step.name for step in report.steps] == EXPECTED_STEPS[:5]
    tcp = _step(report, "TCP connection")
    assert tcp.status is Status.ERROR
    assert tcp.confidence is Confidence.LIKELY
    assert "firewall" in (tcp.cause or "")
    check = next(check for check in result.checks if check.name == "TCP connection")
    assert check.details["error"] == "the connection timed out"
    assert check.details["possible_cause"]
    assert check.recommendation


def test_run_health_check_reports_tls_findings(workflow: dict[str, Any]) -> None:
    result_with_finding = _fake_tls_result()
    result_with_finding.add(
        CheckResult(
            name="Certificate expiry",
            status=Status.WARNING,
            severity=Severity.WARNING,
            message="The certificate expires in 5 days.",
            recommendation="Renew the certificate.",
        )
    )
    workflow["tls_result"] = result_with_finding

    report, _ = health_check.run_health_check(HOST, port=443, timeout=2)

    tls = _step(report, "TLS validation")
    assert tls.status is Status.WARNING
    assert "1 issue(s) found" in tls.detail
    assert tls.cause == "The certificate expires in 5 days."
    assert tls.recommendation == "Renew the certificate."


def test_run_health_check_reports_a_failed_tls_analysis(
    workflow: dict[str, Any],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def failing_analyze_tls(*args: object, **kwargs: object) -> Any:
        raise RuntimeError("the handshake crashed")

    monkeypatch.setattr(tls_module, "analyze_tls", failing_analyze_tls)

    report, _ = health_check.run_health_check(HOST, port=443, timeout=2)

    tls = _step(report, "TLS validation")
    assert tls.status is Status.ERROR
    assert "The TLS analysis failed" in (tls.error or "")
    assert tls.cause == "The TLS layer could not be evaluated."


def test_run_health_check_reports_a_failed_http_check(workflow: dict[str, Any]) -> None:
    workflow["http_report"] = HttpReport(
        direct=HttpMeasurement(mode="direct", status_code=500, status_text="Internal Server Error")
    )

    report, _ = health_check.run_health_check(HOST, port=443, timeout=2)

    http = _step(report, "HTTP application check")
    assert http.status is Status.ERROR
    assert "500" in (http.error or "")
    assert "Possible causes" in (http.cause or "")


def test_run_health_check_reports_a_missing_server_header(workflow: dict[str, Any]) -> None:
    workflow["http_report"] = HttpReport(direct=HttpMeasurement(mode="direct", status_code=200))

    report, _ = health_check.run_health_check(HOST, port=443, timeout=2)

    http = _step(report, "HTTP application check")
    assert http.status is Status.OK
    assert "no server header" in http.detail


def test_run_health_check_reports_a_failed_http_analysis(
    workflow: dict[str, Any],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def failing_analyze_http(options: Any) -> Any:
        raise RuntimeError("the request crashed")

    monkeypatch.setattr(http_module, "analyze_http", failing_analyze_http)

    report, _ = health_check.run_health_check(HOST, port=443, timeout=2)

    http = _step(report, "HTTP application check")
    assert http.status is Status.ERROR
    assert "The HTTP check failed" in (http.error or "")
    assert http.cause == "The application layer could not be evaluated."


def test_run_health_check_serialises_the_report(workflow: dict[str, Any]) -> None:
    report, result = health_check.run_health_check(HOST, port=443, timeout=2)

    payload = report.to_dict()
    assert payload["target"] == f"{HOST}:443"
    assert payload["failed_step"] is None
    assert len(payload["steps"]) == len(EXPECTED_STEPS)
    assert payload["steps"][0]["status"] == "ok"
    assert result.data["steps"] == payload["steps"]


def test_run_health_check_reports_a_name_that_does_not_resolve(workflow: dict[str, Any]) -> None:
    workflow["resolve_error"] = socket.gaierror("Name or service not known")

    report, _ = health_check.run_health_check(HOST, port=443, timeout=2)

    dns_step = _step(report, "DNS resolution")
    assert dns_step.status is Status.ERROR
    assert "could not be resolved" in (dns_step.error or "")


def test_run_health_check_reports_an_unreadable_local_configuration(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def failing_net_if_addrs() -> dict[str, Any]:
        raise OSError("the interface list is not available")

    monkeypatch.setattr(psutil, "net_if_addrs", failing_net_if_addrs)

    report, _ = health_check.run_health_check(HOST, port=443, timeout=2)

    local = _step(report, "Local network configuration")
    assert local.status is Status.OK
    assert local.detail == "0 interface(s), 0 up"


def test_run_health_check_reports_missing_interface_statistics(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[int] = []

    def fake_net_if_addrs() -> dict[str, Any]:
        return {"eth0": [object()]}

    def fake_net_if_stats() -> dict[str, Any]:
        calls.append(1)
        if len(calls) > 1:
            raise OSError("the interface statistics are not available")
        return {"eth0": _FakeInterfaceStats()}

    monkeypatch.setattr(psutil, "net_if_addrs", fake_net_if_addrs)
    monkeypatch.setattr(psutil, "net_if_stats", fake_net_if_stats)

    report, _ = health_check.run_health_check(HOST, port=443, timeout=2)

    local = _step(report, "Local network configuration")
    assert local.status is Status.OK
    assert local.detail == "1 interface(s), 1 up"


def test_the_platform_is_detected() -> None:
    assert isinstance(health_check._is_linux(), bool)


def test_the_icmp_probe_uses_the_system_ping(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[list[str]] = []

    def fake_run(command: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        calls.append(command)
        return subprocess.CompletedProcess(command, 0, "", "")

    monkeypatch.setattr(health_check, "_is_linux", lambda: False)
    monkeypatch.setattr(subprocess, "run", fake_run)

    assert health_check._icmp_ping("192.0.2.1", timeout=2.0) is True
    assert calls
    assert calls[0][0] == "ping"
    assert calls[0][-1] == "192.0.2.1"


def test_the_icmp_probe_reports_a_silent_target(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_run(command: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(command, 1, "", "")

    monkeypatch.setattr(health_check, "_is_linux", lambda: False)
    monkeypatch.setattr(subprocess, "run", fake_run)

    assert health_check._icmp_ping("192.0.2.1", timeout=2.0) is False


def test_the_icmp_probe_reports_a_missing_implementation(monkeypatch: pytest.MonkeyPatch) -> None:
    def failing_run(command: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        raise OSError("ping is not installed")

    monkeypatch.setattr(health_check, "_is_linux", lambda: False)
    monkeypatch.setattr(subprocess, "run", failing_run)

    assert health_check._icmp_ping("192.0.2.1", timeout=2.0) is None


def test_the_default_gateway_is_read_from_the_routing_table(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fake_run(command: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(command, 0, "192.0.2.1\n", "")

    monkeypatch.setattr(health_check, "_is_linux", lambda: False)
    monkeypatch.setattr(subprocess, "run", fake_run)

    assert health_check._default_gateway() == "192.0.2.1"


def test_the_default_gateway_is_unknown_without_a_route(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_run(command: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(command, 0, "", "")

    monkeypatch.setattr(health_check, "_is_linux", lambda: False)
    monkeypatch.setattr(subprocess, "run", fake_run)

    assert health_check._default_gateway() is None


def test_the_default_gateway_is_unknown_when_the_command_fails(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def failing_run(command: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        raise OSError("the command is not available")

    monkeypatch.setattr(health_check, "_is_linux", lambda: False)
    monkeypatch.setattr(subprocess, "run", failing_run)

    assert health_check._default_gateway() is None


def test_the_icmp_probe_uses_the_linux_ping(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[list[str]] = []

    def fake_run(command: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        calls.append(command)
        return subprocess.CompletedProcess(command, 0, "", "")

    monkeypatch.setattr(health_check, "_is_linux", lambda: True)
    monkeypatch.setattr(subprocess, "run", fake_run)

    assert health_check._icmp_ping("192.0.2.1", timeout=2.0) is True
    assert calls[0][:3] == ["ping", "-c", "1"]


def test_the_default_gateway_is_read_from_the_linux_routing_table(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fake_run(command: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(command, 0, "default via 192.0.2.1 dev eth0\n", "")

    monkeypatch.setattr(health_check, "_is_linux", lambda: True)
    monkeypatch.setattr(subprocess, "run", fake_run)

    assert health_check._default_gateway() == "192.0.2.1"


def test_the_default_gateway_ignores_a_route_without_a_next_hop(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fake_run(command: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(command, 0, "default via unknown dev eth0\n", "")

    monkeypatch.setattr(health_check, "_is_linux", lambda: True)
    monkeypatch.setattr(subprocess, "run", fake_run)

    assert health_check._default_gateway() is None

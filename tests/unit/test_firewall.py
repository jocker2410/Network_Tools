#   File:       test_firewall.py
#   Created by: jocker2410
#   Created:    2026/12/15 09:25:17 by jocker2410
#   Updated:    2026/12/15 18:20:00 by jocker2410

"""Tests for the firewall connectivity tester."""

from __future__ import annotations

import socket

import pytest

from network_tools.core.config import FirewallMatrix, FirewallRule
from network_tools.core.models import Confidence
from network_tools.modules import firewall as firewall_module
from network_tools.modules.firewall import (
    Expectation,
    _evaluate,
    _measure_tcp,
    _measure_udp,
    run_firewall_matrix,
)


class _FakeSocketModule:
    """A stand-in for the socket module used by the firewall probes."""

    AF_INET = socket.AF_INET
    AF_INET6 = socket.AF_INET6
    SOCK_STREAM = socket.SOCK_STREAM
    SOCK_DGRAM = socket.SOCK_DGRAM
    gaierror = socket.gaierror
    timeout = socket.timeout

    def __init__(
        self,
        *,
        connect_error: Exception | None = None,
        recv_error: Exception | None = None,
        recv_data: bytes = b"",
        dns_error: Exception | None = None,
    ) -> None:
        """Store the behaviour of the fake sockets."""
        self.connect_error = connect_error
        self.recv_error = recv_error
        self.recv_data = recv_data
        self.dns_error = dns_error
        self.closed = 0

    def getaddrinfo(self, host: str, port: int, **kwargs: object) -> list[tuple]:
        """Return a single loopback address."""
        if self.dns_error is not None:
            raise self.dns_error
        socktype = kwargs.get("type", socket.SOCK_STREAM)
        return [(socket.AF_INET, socktype, 6, "", (host, port))]

    def socket(
        self,
        family: int = socket.AF_INET,
        socktype: int = socket.SOCK_STREAM,
        proto: int = 0,
    ) -> object:
        """Return a fake socket with the configured behaviour."""
        module = self

        class FakeSocket:
            """A socket that never touches the network."""

            def settimeout(self, timeout: float) -> None:
                self.timeout = timeout

            def connect(self, sockaddr: tuple) -> None:
                if module.connect_error is not None:
                    raise module.connect_error

            def send(self, payload: bytes) -> None:
                return None

            def recv(self, size: int) -> bytes:
                if module.recv_error is not None:
                    raise module.recv_error
                return module.recv_data

            def close(self) -> None:
                module.closed += 1

        return FakeSocket()


def _install_socket(
    monkeypatch: pytest.MonkeyPatch,
    *,
    connect_error: Exception | None = None,
    recv_error: Exception | None = None,
    recv_data: bytes = b"",
    dns_error: Exception | None = None,
) -> _FakeSocketModule:
    """Replace the socket module of the firewall module with a fake one."""
    fake = _FakeSocketModule(
        connect_error=connect_error,
        recv_error=recv_error,
        recv_data=recv_data,
        dns_error=dns_error,
    )
    monkeypatch.setattr(firewall_module, "socket", fake)
    return fake


def _rule(expected: str, protocol: str = "tcp", confirmed: bool = False) -> FirewallRule:
    return FirewallRule(
        name="Test",
        host="192.0.2.1",
        port=443,
        protocol=protocol,
        expected=expected,
        confirmed=confirmed,
    )


def test_allow_expectation_with_open_service_passes() -> None:
    result, _, _ = _evaluate(_rule("allow"), "OPEN", "")
    assert result is Expectation.PASS


def test_allow_expectation_with_timeout_fails() -> None:
    result, _, recommendation = _evaluate(_rule("allow"), "TIMEOUT", "")
    assert result is Expectation.FAIL
    assert recommendation


def test_allow_expectation_with_dns_error_is_inconclusive() -> None:
    result, _, _ = _evaluate(_rule("allow"), "DNS_ERROR", "")
    assert result is Expectation.UNKNOWN


def test_deny_expectation_with_open_service_fails() -> None:
    result, _, recommendation = _evaluate(_rule("deny"), "OPEN", "")
    assert result is Expectation.FAIL
    assert recommendation


def test_deny_expectation_with_timeout_is_inconclusive() -> None:
    result, message, _ = _evaluate(_rule("deny"), "TIMEOUT", "")
    assert result is Expectation.UNKNOWN
    assert "does not prove" in message


def test_deny_expectation_with_refused_service_is_inconclusive() -> None:
    """A refused connection does not prove that the firewall caused it."""
    result, message, recommendation = _evaluate(_rule("deny"), "REFUSED", "")
    assert result is Expectation.UNKNOWN
    assert "does not prove" in message
    assert recommendation and "confirmed" in recommendation


def test_deny_expectation_with_refused_service_passes_when_confirmed() -> None:
    """A confirmed block is a pass, even when the service is refused."""
    result, message, _ = _evaluate(_rule("deny", confirmed=True), "REFUSED", "")
    assert result is Expectation.PASS
    assert "confirmed" in message


def test_udp_probes_stay_inconclusive() -> None:
    result, _, _ = _evaluate(_rule("allow", protocol="udp"), "FILTERED", "")
    assert result is Expectation.UNKNOWN


def test_run_firewall_matrix_against_a_closed_port() -> None:
    """Without a confirmation the closed port stays inconclusive."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        port = int(probe.getsockname()[1])

    matrix = FirewallMatrix(
        project="Test",
        rules=[FirewallRule(name="Closed", host="127.0.0.1", port=port, expected="deny")],
    )
    report, result = run_firewall_matrix(matrix, timeout=3)
    assert report.outcomes[0].result is Expectation.UNKNOWN
    assert result.summary["unknown"] == 1
    assert result.summary["passed"] == 0
    assert result.summary["failed"] == 0


def test_run_firewall_matrix_with_a_confirmed_block_passes() -> None:
    """A confirmed block is reported as a pass."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        port = int(probe.getsockname()[1])

    matrix = FirewallMatrix(
        project="Test",
        rules=[
            FirewallRule(
                name="Closed",
                host="127.0.0.1",
                port=port,
                expected="deny",
                confirmed=True,
            )
        ],
    )
    report, result = run_firewall_matrix(matrix, timeout=3)
    assert report.outcomes[0].result is Expectation.PASS
    assert result.summary["passed"] == 1
    assert result.ok


def test_run_firewall_matrix_reports_a_failure() -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        port = int(probe.getsockname()[1])

    matrix = FirewallMatrix(
        project="Test",
        rules=[FirewallRule(name="Closed", host="127.0.0.1", port=port, expected="allow")],
    )
    report, result = run_firewall_matrix(matrix, timeout=3)
    assert report.outcomes[0].result is Expectation.FAIL
    assert not result.ok


def test_the_tcp_probe_reports_an_open_service(monkeypatch: pytest.MonkeyPatch) -> None:
    fake = _install_socket(monkeypatch)
    state, latency, message = _measure_tcp("127.0.0.1", 443, 1)
    assert state == "OPEN"
    assert latency is not None
    assert latency >= 0
    assert "accepted" in message
    assert fake.closed == 1


def test_the_tcp_probe_reports_a_refused_service(monkeypatch: pytest.MonkeyPatch) -> None:
    _install_socket(monkeypatch, connect_error=ConnectionRefusedError())
    state, latency, message = _measure_tcp("127.0.0.1", 443, 1)
    assert state == "REFUSED"
    assert latency is None
    assert "refused" in message


def test_the_tcp_probe_reports_a_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    _install_socket(monkeypatch, connect_error=TimeoutError())
    state, latency, message = _measure_tcp("127.0.0.1", 443, 2)
    assert state == "TIMEOUT"
    assert latency is None
    assert "No answer" in message


def test_the_tcp_probe_reports_a_reset(monkeypatch: pytest.MonkeyPatch) -> None:
    _install_socket(monkeypatch, connect_error=ConnectionResetError())
    state, latency, message = _measure_tcp("127.0.0.1", 443, 1)
    assert state == "RESET"
    assert latency is None
    assert "reset" in message


def test_the_tcp_probe_reports_a_socket_error(monkeypatch: pytest.MonkeyPatch) -> None:
    _install_socket(monkeypatch, connect_error=OSError("the network is down"))
    state, latency, message = _measure_tcp("127.0.0.1", 443, 1)
    assert state == "ERROR"
    assert latency is None
    assert "Connection failed" in message


def test_the_tcp_probe_reports_a_dns_error(monkeypatch: pytest.MonkeyPatch) -> None:
    _install_socket(
        monkeypatch,
        dns_error=socket.gaierror(socket.EAI_NONAME, "Name or service not known"),
    )
    state, latency, message = _measure_tcp("host.invalid", 443, 1)
    assert state == "DNS_ERROR"
    assert latency is None
    assert "Name resolution failed" in message


def test_the_udp_probe_reports_an_answering_service(monkeypatch: pytest.MonkeyPatch) -> None:
    _install_socket(monkeypatch, recv_data=b"pong")
    state, latency, message = _measure_udp("127.0.0.1", 53, 1)
    assert state == "OPEN"
    assert latency is None
    assert "4 byte" in message


def test_the_udp_probe_reports_a_filtered_service(monkeypatch: pytest.MonkeyPatch) -> None:
    _install_socket(monkeypatch, recv_error=TimeoutError())
    state, latency, message = _measure_udp("127.0.0.1", 53, 2)
    assert state == "FILTERED"
    assert latency is None
    assert "cannot distinguish" in message


def test_the_udp_probe_reports_an_icmp_port_unreachable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _install_socket(monkeypatch, recv_error=ConnectionResetError())
    state, latency, message = _measure_udp("127.0.0.1", 53, 1)
    assert state == "REFUSED"
    assert latency is None
    assert "ICMP" in message


def test_the_udp_probe_reports_an_error(monkeypatch: pytest.MonkeyPatch) -> None:
    _install_socket(monkeypatch, recv_error=OSError("no route to host"))
    state, latency, message = _measure_udp("127.0.0.1", 53, 1)
    assert state == "ERROR"
    assert latency is None
    assert "UDP probe failed" in message


def test_the_udp_probe_reports_a_dns_error(monkeypatch: pytest.MonkeyPatch) -> None:
    _install_socket(
        monkeypatch,
        dns_error=socket.gaierror(socket.EAI_NONAME, "Name or service not known"),
    )
    state, latency, message = _measure_udp("host.invalid", 53, 1)
    assert state == "DNS_ERROR"
    assert latency is None
    assert "Name resolution failed" in message


@pytest.mark.parametrize(
    ("expected", "actual", "result"),
    [
        ("allow", "OPEN", Expectation.PASS),
        ("allow", "REFUSED", Expectation.FAIL),
        ("allow", "RESET", Expectation.FAIL),
        ("allow", "TIMEOUT", Expectation.FAIL),
        ("allow", "DNS_ERROR", Expectation.UNKNOWN),
        ("allow", "FILTERED", Expectation.UNKNOWN),
        ("allow", "ERROR", Expectation.FAIL),
        ("deny", "OPEN", Expectation.FAIL),
        ("deny", "REFUSED", Expectation.UNKNOWN),
        ("deny", "TIMEOUT", Expectation.UNKNOWN),
        ("deny", "FILTERED", Expectation.UNKNOWN),
        ("deny", "DNS_ERROR", Expectation.UNKNOWN),
        ("deny", "ERROR", Expectation.UNKNOWN),
    ],
)
def test_every_expectation_is_evaluated(
    expected: str,
    actual: str,
    result: Expectation,
) -> None:
    outcome, message, _ = _evaluate(_rule(expected), actual, "")
    assert outcome is result
    assert message


@pytest.mark.parametrize("actual", ["REFUSED", "TIMEOUT", "FILTERED"])
def test_a_confirmed_block_is_a_pass(actual: str) -> None:
    outcome, message, _ = _evaluate(_rule("deny", confirmed=True), actual, "")
    assert outcome is Expectation.PASS
    assert "confirmed" in message


def test_the_expectation_label_is_upper_case() -> None:
    assert Expectation.PASS.label == "PASS"
    assert Expectation.FAIL.label == "FAIL"
    assert Expectation.UNKNOWN.label == "UNKNOWN"


def test_run_firewall_matrix_measures_tcp_and_udp_rules(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        firewall_module,
        "_measure_tcp",
        lambda host, port, timeout: ("OPEN", 1.5, "The connection was accepted."),
    )
    monkeypatch.setattr(
        firewall_module,
        "_measure_udp",
        lambda host, port, timeout: ("FILTERED", None, "No answer within the timeout."),
    )
    matrix = FirewallMatrix(
        project="Test",
        rules=[
            FirewallRule(name="HTTPS", host="127.0.0.1", port=443, expected="allow"),
            FirewallRule(
                name="DNS",
                host="127.0.0.1",
                port=53,
                protocol="udp",
                expected="allow",
            ),
        ],
    )
    report, result = run_firewall_matrix(matrix, timeout=1)
    assert report.outcomes[0].result is Expectation.PASS
    assert report.outcomes[0].latency_ms == 1.5
    assert report.outcomes[0].confidence is Confidence.CONFIRMED
    assert report.outcomes[1].result is Expectation.UNKNOWN
    assert report.outcomes[1].confidence is Confidence.INDICATIVE
    assert report.outcomes[1].protocol == "udp"
    assert report.passed and not report.failed and report.unknown
    payload = report.to_dict()
    assert payload["summary"] == {"total": 2, "passed": 1, "failed": 0, "unknown": 1}
    assert result.summary["passed"] == 1
    assert result.summary["unknown"] == 1
    assert result.summary["project"] == "Test"

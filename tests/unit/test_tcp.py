#   File:       test_tcp.py
#   Created by: jocker2410
#   Created:    2026/12/15 09:25:17 by jocker2410
#   Updated:    2026/12/15 09:25:17 by jocker2410

"""Tests for the TCP module."""

from __future__ import annotations

import socket

import pytest

from network_tools.modules.tcp import (
    ConnectionStatus,
    ServiceMonitor,
    build_tcp_result,
    check_tcp,
    check_tcp_many,
)


def test_check_tcp_detects_an_open_port(http_server: str) -> None:
    port = int(http_server.rsplit(":", 1)[1])
    outcome = check_tcp("127.0.0.1", port, timeout=5)
    assert outcome.status is ConnectionStatus.OPEN
    assert outcome.latency_ms is not None
    assert outcome.latency_ms >= 0


def test_check_tcp_detects_a_refused_port() -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        port = int(probe.getsockname()[1])
    outcome = check_tcp("127.0.0.1", port, timeout=5)
    assert outcome.status is ConnectionStatus.REFUSED
    assert outcome.error_type == "connection_refused"


def test_check_tcp_reports_dns_errors() -> None:
    outcome = check_tcp("host.invalid.", 443, timeout=3)
    assert outcome.status is ConnectionStatus.DNS_ERROR
    assert outcome.error_type == "dns_error"


def test_check_tcp_many_returns_one_result_per_target(http_server: str) -> None:
    port = int(http_server.rsplit(":", 1)[1])
    results = check_tcp_many([("127.0.0.1", port), ("127.0.0.1", 1)], timeout=3)
    assert len(results) == 2
    assert any(result.status is ConnectionStatus.OPEN for result in results)
    assert any(result.status is ConnectionStatus.REFUSED for result in results)


def test_build_tcp_result_marks_failures() -> None:
    outcome = check_tcp("host.invalid.", 443, timeout=3)
    result = build_tcp_result(outcome)
    assert not result.ok
    assert result.summary["reachable"] is False
    assert result.checks[0].recommendation


def test_service_monitor_tracks_state_changes(tmp_path) -> None:
    state_file = tmp_path / "state.json"
    monitor = ServiceMonitor(
        targets=[("127.0.0.1", 1, "closed")],
        interval=1,
        timeout=5,
        state_file=state_file,
    )
    monitor.check_once()
    assert state_file.is_file()
    assert monitor.states[("127.0.0.1", 1)].status == "refused"
    assert monitor.events, "a state change must be recorded on the first cycle"

    second = ServiceMonitor(
        targets=[("127.0.0.1", 1, "closed")],
        interval=1,
        timeout=2,
        state_file=state_file,
    )
    assert second.states[("127.0.0.1", 1)].total_checks == 1


def test_service_monitor_persists_the_uptime(tmp_path) -> None:
    state_file = tmp_path / "state.json"
    monitor = ServiceMonitor(
        targets=[("127.0.0.1", 1, "closed")],
        interval=1,
        timeout=5,
        state_file=state_file,
    )
    monitor.check_once()
    monitor.check_once()
    state = monitor.states[("127.0.0.1", 1)]
    assert state.total_checks == 2
    assert state.uptime_percent == 0.0
    assert state.downtime_since is not None


@pytest.mark.parametrize("port", [1])
def test_service_monitor_result_reports_failures(tmp_path, port: int) -> None:
    monitor = ServiceMonitor(
        targets=[("127.0.0.1", port, "closed")],
        timeout=5,
        state_file=tmp_path / "state.json",
    )
    result = monitor.build_result(monitor.check_once())
    assert not result.ok
    assert result.summary["failures"] == 1

#   File:       test_tcp.py
#   Created by: jocker2410
#   Created:    2026/12/15 09:25:17 by jocker2410
#   Updated:    2026/12/15 18:20:00 by jocker2410

"""Tests for the TCP module."""

from __future__ import annotations

import asyncio
import datetime
import errno
import json
import socket

import pytest

from network_tools.core.models import Confidence, Status
from network_tools.modules import tcp as tcp_module
from network_tools.modules.tcp import (
    ConnectionStatus,
    MonitorTargetState,
    ServiceMonitor,
    TcpCheckResult,
    _check_tcp_async,
    _classify_os_error,
    _recommendation,
    build_tcp_result,
    check_tcp,
    check_tcp_many,
)


class _FakeSocketModule:
    """A stand-in for the socket module used by the TCP checks."""

    AF_INET = socket.AF_INET
    AF_INET6 = socket.AF_INET6
    SOCK_STREAM = socket.SOCK_STREAM
    gaierror = socket.gaierror
    timeout = socket.timeout

    def __init__(
        self,
        *,
        connect_error: Exception | None = None,
        dns_error: Exception | None = None,
        address: str = "127.0.0.1",
    ) -> None:
        """Store the behaviour of the fake sockets."""
        self.connect_error = connect_error
        self.dns_error = dns_error
        self.address = address
        self.closed = 0

    def getaddrinfo(self, host: str, port: int, **kwargs: object) -> list[tuple]:
        """Return a single loopback address."""
        if self.dns_error is not None:
            raise self.dns_error
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (self.address, port))]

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

            def close(self) -> None:
                module.closed += 1

        return FakeSocket()


def _install_socket(
    monkeypatch: pytest.MonkeyPatch,
    *,
    connect_error: Exception | None = None,
    dns_error: Exception | None = None,
) -> _FakeSocketModule:
    """Replace the socket module of the TCP module with a fake one."""
    fake = _FakeSocketModule(connect_error=connect_error, dns_error=dns_error)
    monkeypatch.setattr(tcp_module, "socket", fake)
    return fake


def _async_raiser(error: Exception):
    """Return an ``asyncio.open_connection`` replacement that always fails."""

    async def _open(*args: object, **kwargs: object) -> None:
        raise error

    return _open


def _patch_check_tcp_many(
    monkeypatch: pytest.MonkeyPatch,
    statuses: list[ConnectionStatus],
    latency: float | None = 1.5,
) -> None:
    """Replace the measurement of the monitor with a fixed sequence."""
    calls = {"count": 0}

    def _fake(targets, timeout=5.0, **kwargs):
        results = []
        for host, port in targets:
            index = min(calls["count"], len(statuses) - 1)
            calls["count"] += 1
            status = statuses[index]
            results.append(
                TcpCheckResult(
                    host=host,
                    port=port,
                    status=status,
                    latency_ms=latency if status is ConnectionStatus.OPEN else None,
                    error=None if status is ConnectionStatus.OPEN else "connection refused",
                )
            )
        return results

    monkeypatch.setattr(tcp_module, "check_tcp_many", _fake)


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


def test_check_tcp_reports_an_open_service(monkeypatch: pytest.MonkeyPatch) -> None:
    """The successful path records the latency and the resolved address."""
    _install_socket(monkeypatch)
    outcome = check_tcp("127.0.0.1", 443, timeout=1)
    assert outcome.status is ConnectionStatus.OPEN
    assert outcome.error is None
    assert outcome.resolved_ip == "127.0.0.1"
    assert outcome.latency_ms is not None
    assert outcome.latency_ms >= 0
    assert outcome.endpoint == "127.0.0.1:443"


def test_check_tcp_reports_a_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    _install_socket(monkeypatch, connect_error=TimeoutError())
    outcome = check_tcp("127.0.0.1", 443, timeout=2)
    assert outcome.status is ConnectionStatus.TIMEOUT
    assert outcome.error_type == "timeout"
    assert "No answer" in outcome.error


def test_check_tcp_reports_a_reset(monkeypatch: pytest.MonkeyPatch) -> None:
    _install_socket(monkeypatch, connect_error=ConnectionResetError())
    outcome = check_tcp("127.0.0.1", 443, timeout=1)
    assert outcome.status is ConnectionStatus.RESET
    assert outcome.error_type == "connection_reset"
    assert "reset" in outcome.error


def test_check_tcp_reports_an_unreachable_host(monkeypatch: pytest.MonkeyPatch) -> None:
    _install_socket(monkeypatch, connect_error=OSError(errno.EHOSTUNREACH, "No route to host"))
    outcome = check_tcp("127.0.0.1", 443, timeout=1)
    assert outcome.status is ConnectionStatus.UNREACHABLE
    assert outcome.error_type == "host_unreachable"
    assert "EHOSTUNREACH" in outcome.error


def test_check_tcp_reports_an_unreachable_network(monkeypatch: pytest.MonkeyPatch) -> None:
    _install_socket(
        monkeypatch,
        connect_error=OSError(errno.ENETUNREACH, "Network is unreachable"),
    )
    outcome = check_tcp("127.0.0.1", 443, timeout=1)
    assert outcome.status is ConnectionStatus.UNREACHABLE
    assert outcome.error_type == "network_unreachable"
    assert "ENETUNREACH" in outcome.error


def test_check_tcp_reports_a_socket_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    _install_socket(monkeypatch, connect_error=OSError(errno.ETIMEDOUT, "Connection timed out"))
    outcome = check_tcp("127.0.0.1", 443, timeout=1)
    assert outcome.status is ConnectionStatus.TIMEOUT
    assert outcome.error_type == "timeout"
    assert outcome.error


def test_the_classification_maps_the_errno_of_a_timeout() -> None:
    """The errno of a timeout is mapped even when the error is a timeout."""
    status, error_type, message = _classify_os_error(
        OSError(errno.ETIMEDOUT, "Connection timed out")
    )
    assert status is ConnectionStatus.TIMEOUT
    assert error_type == "timeout"
    assert "timed out" in message


def test_check_tcp_reports_a_blocked_attempt(monkeypatch: pytest.MonkeyPatch) -> None:
    _install_socket(monkeypatch, connect_error=OSError(errno.EACCES, "Permission denied"))
    outcome = check_tcp("127.0.0.1", 443, timeout=1)
    assert outcome.status is ConnectionStatus.ERROR
    assert outcome.error_type == "access_denied"
    assert "EACCES" in outcome.error


def test_check_tcp_reports_an_unknown_socket_error(monkeypatch: pytest.MonkeyPatch) -> None:
    _install_socket(monkeypatch, connect_error=OSError("something went wrong"))
    outcome = check_tcp("127.0.0.1", 443, timeout=1)
    assert outcome.status is ConnectionStatus.ERROR
    assert outcome.error_type == "socket_error"
    assert "Connection failed" in outcome.error


def test_check_tcp_classifies_a_resolver_error_of_the_socket(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A resolver error that is raised later is classified as a DNS error as well."""
    _install_socket(
        monkeypatch,
        connect_error=socket.gaierror(socket.EAI_NONAME, "Name or service not known"),
    )
    outcome = check_tcp("127.0.0.1", 443, timeout=1)
    assert outcome.status is ConnectionStatus.DNS_ERROR
    assert outcome.error_type == "dns_error"
    assert "Name resolution failed" in outcome.error


def test_check_tcp_reports_a_refused_connection(monkeypatch: pytest.MonkeyPatch) -> None:
    _install_socket(monkeypatch, connect_error=ConnectionRefusedError())
    outcome = check_tcp("127.0.0.1", 443, timeout=1)
    assert outcome.status is ConnectionStatus.REFUSED
    assert outcome.error_type == "connection_refused"
    assert "refused" in outcome.error


def test_the_connection_status_labels_are_stable() -> None:
    assert ConnectionStatus.OPEN.label == "OPEN"
    assert ConnectionStatus.REFUSED.label == "REFUSED"
    assert ConnectionStatus.TIMEOUT.label == "TIMEOUT"
    assert ConnectionStatus.DNS_ERROR.label == "DNS ERROR"
    assert ConnectionStatus.UNREACHABLE.label == "UNREACHABLE"
    assert ConnectionStatus.RESET.label == "RESET"
    assert ConnectionStatus.ERROR.label == "ERROR"
    assert ConnectionStatus.OPEN.reachable is True
    assert ConnectionStatus.REFUSED.reachable is False


def test_check_tcp_many_without_targets_returns_nothing() -> None:
    assert check_tcp_many([]) == []


def test_check_tcp_many_works_inside_a_running_loop() -> None:
    """The concurrent check falls back to a worker thread inside a loop."""

    async def _inner() -> list:
        return check_tcp_many([("127.0.0.1", 1)], timeout=10)

    results = asyncio.run(_inner())
    assert len(results) == 1
    assert results[0].status is ConnectionStatus.REFUSED


def test_the_asynchronous_check_reports_a_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(tcp_module.asyncio, "open_connection", _async_raiser(TimeoutError()))
    result = asyncio.run(_check_tcp_async("127.0.0.1", 443, 1))
    assert result.status is ConnectionStatus.TIMEOUT
    assert result.error_type == "timeout"
    assert "No answer" in result.error


def test_the_asynchronous_check_reports_a_dns_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    error = socket.gaierror(socket.EAI_NONAME, "Name or service not known")
    monkeypatch.setattr(tcp_module.asyncio, "open_connection", _async_raiser(error))
    result = asyncio.run(_check_tcp_async("host.invalid", 443, 1))
    assert result.status is ConnectionStatus.DNS_ERROR
    assert result.error_type == "dns_error"
    assert "Name resolution failed" in result.error


def test_the_asynchronous_check_reports_a_refused_connection(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        tcp_module.asyncio,
        "open_connection",
        _async_raiser(ConnectionRefusedError()),
    )
    result = asyncio.run(_check_tcp_async("127.0.0.1", 443, 1))
    assert result.status is ConnectionStatus.REFUSED
    assert result.error_type == "connection_refused"


def test_the_asynchronous_check_measures_an_open_service(http_server: str) -> None:
    port = int(http_server.rsplit(":", 1)[1])
    result = asyncio.run(_check_tcp_async("127.0.0.1", port, 5))
    assert result.status is ConnectionStatus.OPEN
    assert result.latency_ms is not None
    assert result.resolved_ip == "127.0.0.1"


def test_the_target_state_reports_an_empty_history() -> None:
    state = MonitorTargetState(name="svc", host="127.0.0.1", port=443)
    assert state.uptime_percent == 0.0
    assert state.latency_avg is None
    assert state.endpoint == "svc"
    assert state.to_dict()["status"] == "unknown"


def test_the_target_state_uses_the_endpoint_without_a_name() -> None:
    state = MonitorTargetState(name="", host="127.0.0.1", port=443)
    assert state.endpoint == "127.0.0.1:443"


def test_the_monitor_records_the_first_run_as_a_state_change(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path,
) -> None:
    _patch_check_tcp_many(monkeypatch, [ConnectionStatus.REFUSED])
    monitor = ServiceMonitor(
        targets=[("127.0.0.1", 443, "svc")],
        state_file=tmp_path / "state.json",
    )
    states = monitor.check_once()
    assert states[0].status == "refused"
    assert states[0].previous_status is None
    assert states[0].total_checks == 1
    assert states[0].downtime_since is not None
    assert len(monitor.events) == 1
    assert monitor.events[0]["from"] is None
    assert monitor.events[0]["to"] == "refused"


def test_the_monitor_records_a_state_change(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    _patch_check_tcp_many(monkeypatch, [ConnectionStatus.OPEN, ConnectionStatus.REFUSED])
    monitor = ServiceMonitor(
        targets=[("127.0.0.1", 443, "svc")],
        state_file=tmp_path / "state.json",
    )
    monitor.check_once()
    monitor.check_once()
    state = monitor.states[("127.0.0.1", 443)]
    assert state.previous_status == "open"
    assert state.status == "refused"
    assert state.total_checks == 2
    assert state.successful_checks == 1
    assert state.uptime_percent == 50.0
    assert state.latencies == [1.5]
    assert state.latency_avg == 1.5
    assert len(monitor.events) == 2
    assert monitor.events[1]["from"] == "open"
    assert monitor.events[1]["to"] == "refused"


def test_the_monitor_records_a_recovered_service(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path,
) -> None:
    _patch_check_tcp_many(monkeypatch, [ConnectionStatus.REFUSED, ConnectionStatus.OPEN])
    monitor = ServiceMonitor(
        targets=[("127.0.0.1", 443, "svc")],
        state_file=tmp_path / "state.json",
    )
    monitor.check_once()
    monitor.check_once()
    state = monitor.states[("127.0.0.1", 443)]
    assert state.status == "open"
    assert state.previous_status == "refused"
    assert state.downtime_since is None
    assert state.last_seen is not None
    assert state.successful_checks == 1


def test_the_monitor_compares_against_the_persisted_baseline(tmp_path) -> None:
    """The state file holds the baseline of the next run."""
    state_file = tmp_path / "state.json"
    state_file.write_text(
        json.dumps(
            {
                "updated_at": "2026-12-15T10:00:00+00:00",
                "targets": {
                    "127.0.0.1:443": {
                        "name": "svc",
                        "host": "127.0.0.1",
                        "port": 443,
                        "status": "open",
                        "previous_status": "refused",
                        "last_change": "2026-12-15T09:00:00+00:00",
                        "last_seen": "2026-12-15T09:30:00+00:00",
                        "downtime_since": None,
                        "total_checks": 10,
                        "successful_checks": 9,
                        "last_error": None,
                    }
                },
            }
        ),
        encoding="utf-8",
    )
    monitor = ServiceMonitor(
        targets=[("127.0.0.1", 443, "svc")],
        state_file=state_file,
    )
    state = monitor.states[("127.0.0.1", 443)]
    assert state.status == "open"
    assert state.previous_status == "refused"
    assert state.total_checks == 10
    assert state.successful_checks == 9
    assert state.uptime_percent == 90.0
    assert state.last_change == datetime.datetime.fromisoformat("2026-12-15T09:00:00+00:00")
    assert state.last_seen == datetime.datetime.fromisoformat("2026-12-15T09:30:00+00:00")
    assert state.downtime_since is None
    assert state.last_error is None


def test_the_monitor_ignores_a_broken_state_file(tmp_path) -> None:
    state_file = tmp_path / "state.json"
    state_file.write_text("{not json", encoding="utf-8")
    monitor = ServiceMonitor(targets=[("127.0.0.1", 443, "svc")], state_file=state_file)
    assert monitor.states == {}


def test_the_monitor_loads_a_state_entry_without_timestamps(tmp_path) -> None:
    """A state entry without a timestamp keeps the default of the state."""
    state_file = tmp_path / "state.json"
    state_file.write_text(
        json.dumps({"targets": {"127.0.0.1:443": {"status": "open", "total_checks": 3}}}),
        encoding="utf-8",
    )
    monitor = ServiceMonitor(targets=[("127.0.0.1", 443, "svc")], state_file=state_file)
    state = monitor.states[("127.0.0.1", 443)]
    assert state.status == "open"
    assert state.total_checks == 3
    assert state.last_change is not None
    assert state.last_seen is None
    assert state.downtime_since is None


def test_the_monitor_ignores_a_state_file_without_targets(tmp_path) -> None:
    state_file = tmp_path / "state.json"
    state_file.write_text(json.dumps({"targets": []}), encoding="utf-8")
    monitor = ServiceMonitor(targets=[("127.0.0.1", 443, "svc")], state_file=state_file)
    assert monitor.states == {}


def test_the_monitor_skips_a_malformed_state_entry(tmp_path) -> None:
    state_file = tmp_path / "state.json"
    state_file.write_text(
        json.dumps({"targets": {"127.0.0.1:not-a-port": {"status": "open"}}}),
        encoding="utf-8",
    )
    monitor = ServiceMonitor(targets=[("127.0.0.1", 443, "svc")], state_file=state_file)
    assert monitor.states == {}


def test_the_monitor_works_without_a_state_file(monkeypatch: pytest.MonkeyPatch) -> None:
    _patch_check_tcp_many(monkeypatch, [ConnectionStatus.REFUSED])
    monitor = ServiceMonitor(targets=[("127.0.0.1", 443, "svc")])
    states = monitor.check_once()
    assert states[0].status == "refused"
    assert monitor.state_file is None


def test_the_monitor_notifies_the_webhook(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    import httpx

    calls: list[tuple] = []
    monkeypatch.setattr(
        httpx,
        "post",
        lambda url, json=None, timeout=None: calls.append((url, json)),
    )
    _patch_check_tcp_many(monkeypatch, [ConnectionStatus.REFUSED])
    monitor = ServiceMonitor(
        targets=[("127.0.0.1", 443, "svc")],
        state_file=tmp_path / "state.json",
        webhook="http://127.0.0.1:9/hook",
    )
    monitor.check_once()
    assert calls
    assert calls[0][0] == "http://127.0.0.1:9/hook"
    assert calls[0][1]["to"] == "refused"


def test_a_failing_webhook_does_not_break_the_monitor(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path,
) -> None:
    import httpx

    def _boom(*args: object, **kwargs: object) -> None:
        raise RuntimeError("the webhook is down")

    monkeypatch.setattr(httpx, "post", _boom)
    _patch_check_tcp_many(monkeypatch, [ConnectionStatus.REFUSED])
    monitor = ServiceMonitor(
        targets=[("127.0.0.1", 443, "svc")],
        state_file=tmp_path / "state.json",
        webhook="http://127.0.0.1:9/hook",
    )
    monitor.check_once()
    assert monitor.events


def test_the_monitor_result_reports_a_recommendation(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path,
) -> None:
    _patch_check_tcp_many(monkeypatch, [ConnectionStatus.REFUSED])
    monitor = ServiceMonitor(
        targets=[("127.0.0.1", 443, "svc")],
        state_file=tmp_path / "state.json",
    )
    result = monitor.build_result(monitor.check_once())
    check = result.checks[0]
    assert check.status is Status.ERROR
    assert check.confidence is Confidence.LIKELY
    assert check.recommendation
    assert result.summary["reachable"] == 0
    assert result.summary["uptime_percent"] == 0.0


def test_the_monitor_result_reports_a_reachable_service(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path,
) -> None:
    _patch_check_tcp_many(monkeypatch, [ConnectionStatus.OPEN])
    monitor = ServiceMonitor(
        targets=[("127.0.0.1", 443, "svc")],
        state_file=tmp_path / "state.json",
    )
    result = monitor.build_result(monitor.check_once())
    check = result.checks[0]
    assert check.status is Status.OK
    assert check.confidence is Confidence.CONFIRMED
    assert check.recommendation is None
    assert result.summary["reachable"] == 1
    assert result.summary["uptime_percent"] == 100.0


def test_the_monitor_keeps_a_service_without_a_latency(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path,
) -> None:
    """A service that answers without a measured latency stays usable."""
    _patch_check_tcp_many(monkeypatch, [ConnectionStatus.OPEN], latency=None)
    monitor = ServiceMonitor(
        targets=[("127.0.0.1", 443, "svc")],
        state_file=tmp_path / "state.json",
    )
    states = monitor.check_once()
    assert states[0].status == "open"
    assert states[0].latencies == []
    assert states[0].latency_avg is None
    assert states[0].successful_checks == 1


@pytest.mark.parametrize(
    "status",
    ["refused", "timeout", "dns_error", "unreachable", "reset", "something-else"],
)
def test_every_failure_gets_a_recommendation(status: str) -> None:
    assert _recommendation(status)


def test_the_tcp_result_serialises_the_measurement(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _install_socket(monkeypatch)
    outcome = check_tcp("127.0.0.1", 443, timeout=1)
    payload = outcome.to_dict()
    assert payload["host"] == "127.0.0.1"
    assert payload["port"] == 443
    assert payload["status"] == "open"
    result = build_tcp_result(outcome)
    assert result.ok
    assert result.summary["status"] == "open"

#   File:       test_cli.py
#   Created by: jocker2410
#   Created:    2026/12/15 18:20:00 by jocker2410
#   Updated:    2026/12/15 18:20:00 by jocker2410

"""Tests for the command line interface.

Every test is completely offline: the diagnostic modules are replaced by
stubs, so no host is ever contacted and no name is ever resolved.
"""

from __future__ import annotations

import csv
import json
import logging
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from rich.console import Console as RealConsole
from typer.testing import CliRunner

from network_tools import __version__
from network_tools.cli import app, main
from network_tools.core.config import FirewallMatrix, FirewallRule, MonitorConfig, MonitorTarget
from network_tools.core.exceptions import ValidationError
from network_tools.core.models import CheckResult, Confidence, Severity, Status, ToolResult
from network_tools.core.validation import TargetSpec
from network_tools.diagnostics.health_check import HealthCheckStep, HealthReport
from network_tools.modules.arp import NeighborEntry, NeighborsReport
from network_tools.modules.discovery import HostRecord, InventoryReport
from network_tools.modules.dns import DnsReport
from network_tools.modules.firewall import Expectation, FirewallOutcome, FirewallReport
from network_tools.modules.http import HttpMeasurement, HttpOptions, HttpPhase, HttpReport
from network_tools.modules.interfaces import InterfaceInfo, InterfacesReport
from network_tools.modules.proxy import ProxyObservation, ProxyReport
from network_tools.modules.subnet import SubnetReport
from network_tools.modules.tcp import ConnectionStatus, MonitorTargetState, TcpCheckResult
from network_tools.modules.tls import TlsReport

COMMANDS = [
    "tls",
    "http",
    "tcp",
    "monitor",
    "dns",
    "proxy",
    "interfaces",
    "arp",
    "discovery",
    "firewall",
    "subnet",
    "diagnose",
    "version",
]


@pytest.fixture
def runner() -> CliRunner:
    """Return a click test runner for the command line application."""
    return CliRunner()


@pytest.fixture(autouse=True)
def _restore_logging() -> Iterator[None]:
    """Restore the toolkit logger after every test."""
    logger = logging.getLogger("network_tools")
    handlers = list(logger.handlers)
    level = logger.level
    propagate = logger.propagate
    yield
    for handler in list(logger.handlers):
        if handler not in handlers:
            handler.close()
    logger.handlers = handlers
    logger.setLevel(level)
    logger.propagate = propagate


def _force_terminal(monkeypatch: pytest.MonkeyPatch) -> None:
    """Make rich emit ANSI sequences even when the output is not a terminal."""

    def factory(*args: Any, **kwargs: Any) -> RealConsole:
        kwargs["force_terminal"] = True
        return RealConsole(*args, **kwargs)

    monkeypatch.setattr("network_tools.core.output.Console", factory)


# ----------------------------------------------------------------------
# result helpers
# ----------------------------------------------------------------------
def _ok_result(tool: str, target: str) -> ToolResult:
    """Return a result whose only check passed."""
    result = ToolResult(tool=tool, target=target)
    result.add(
        CheckResult(
            name="Overall",
            status=Status.OK,
            severity=Severity.OK,
            message="everything is fine",
            confidence=Confidence.CONFIRMED,
        )
    )
    return result


def _warn_result(tool: str, target: str) -> ToolResult:
    """Return a result whose only check reported a warning."""
    result = ToolResult(tool=tool, target=target)
    result.add(
        CheckResult(
            name="Expiry",
            status=Status.WARNING,
            severity=Severity.WARNING,
            message="the certificate expires soon",
            confidence=Confidence.LIKELY,
            recommendation="renew the certificate",
        )
    )
    return result


def _assert_json_export(path: Path, tool: str) -> None:
    """Assert that the JSON export contains the expected keys."""
    document = json.loads(path.read_text(encoding="utf-8"))
    assert document["tool"] == tool
    assert document["checks"]


def _assert_json_list_export(path: Path, tool: str) -> None:
    """Assert that the JSON export of several results contains the expected keys."""
    document = json.loads(path.read_text(encoding="utf-8"))
    assert document["tool"] == "nettools"
    assert document["results"][0]["tool"] == tool
    assert document["results"][0]["checks"]


def _assert_csv_export(path: Path, tool: str) -> None:
    """Assert that the CSV export contains the expected columns."""
    with path.open("r", encoding="utf-8-sig", newline="") as handle:
        rows = list(csv.DictReader(handle))
    assert rows
    assert rows[0]["tool"] == tool
    assert "status" in rows[0]


def _assert_html_export(path: Path, title: str) -> None:
    """Assert that the HTML export contains the expected structure."""
    content = path.read_text(encoding="utf-8")
    assert "<html" in content
    assert title in content


# ----------------------------------------------------------------------
# help pages
# ----------------------------------------------------------------------
def test_the_app_shows_a_help_page(runner: CliRunner) -> None:
    result = runner.invoke(app, ["--help"])
    assert result.exit_code == 0
    assert "nettools" in result.output


def test_the_app_help_lists_every_command(runner: CliRunner) -> None:
    result = runner.invoke(app, ["--help"])
    for command in COMMANDS:
        assert command in result.output


@pytest.mark.parametrize("command", COMMANDS)
def test_every_subcommand_shows_a_help_page(runner: CliRunner, command: str) -> None:
    result = runner.invoke(app, [command, "--help"])
    assert result.exit_code == 0
    assert command in result.output


def test_the_app_without_arguments_shows_the_help(runner: CliRunner) -> None:
    result = runner.invoke(app, [])
    assert result.exit_code != 0
    assert "Usage" in result.output


# ----------------------------------------------------------------------
# version
# ----------------------------------------------------------------------
def test_version_prints_the_version(runner: CliRunner) -> None:
    result = runner.invoke(app, ["version"])
    assert result.exit_code == 0
    assert f"nettools {__version__}" in result.output


def test_version_writes_a_json_export(runner: CliRunner, tmp_path: Path) -> None:
    target = tmp_path / "version.json"
    result = runner.invoke(app, ["version", "--json", str(target)])
    assert result.exit_code == 0
    document = json.loads(target.read_text(encoding="utf-8"))
    assert document["tool"] == "version"
    assert document["data"]["version"] == __version__


def test_version_writes_a_csv_export(runner: CliRunner, tmp_path: Path) -> None:
    target = tmp_path / "version.csv"
    result = runner.invoke(app, ["version", "--csv", str(target)])
    assert result.exit_code == 0
    _assert_csv_export(target, "version")


def test_version_writes_an_html_export(runner: CliRunner, tmp_path: Path) -> None:
    target = tmp_path / "version.html"
    result = runner.invoke(app, ["version", "--html", str(target)])
    assert result.exit_code == 0
    _assert_html_export(target, "Network Tools Report")


# ----------------------------------------------------------------------
# tls
# ----------------------------------------------------------------------
def _tls_report(**overrides: Any) -> TlsReport:
    """Return a realistic TLS report."""
    payload: dict[str, Any] = {
        "target": "example.com:443",
        "host": "example.com",
        "port": 443,
        "connected": True,
        "handshake_ok": True,
        "protocol": "TLSv1.3",
        "cipher": "TLS_AES_256_GCM_SHA384",
        "issuer": "CN=Example CA",
        "subject": "CN=example.com",
        "not_after": datetime(2027, 1, 1, tzinfo=UTC),
        "remaining_days": 42.0,
        "fingerprint_sha256": "AA:BB:CC",
        "san": ["example.com", "www.example.com"],
        "supported_versions": ["TLSv1.3"],
        "unsupported_versions": ["TLSv1.1"],
        "hostname_match": True,
        "chain_ok": True,
    }
    payload.update(overrides)
    return TlsReport(**payload)


def _install_tls(monkeypatch: pytest.MonkeyPatch, report: TlsReport, result: ToolResult) -> None:
    """Replace the TLS analysis with a stub."""

    def fake_analyze_tls(*args: Any, **kwargs: Any) -> tuple[TlsReport, ToolResult]:
        return report, result

    monkeypatch.setattr("network_tools.modules.tls.analyze_tls", fake_analyze_tls)


def test_tls_reports_the_certificate(monkeypatch: pytest.MonkeyPatch, runner: CliRunner) -> None:
    _install_tls(monkeypatch, _tls_report(), _ok_result("tls", "example.com:443"))
    result = runner.invoke(app, ["tls", "example.com"])
    assert result.exit_code == 0
    assert "TLS Certificate Analyzer" in result.output
    assert "TLSv1.3" in result.output
    assert "PASS" in result.output


def test_tls_reports_an_unknown_hostname_match(
    monkeypatch: pytest.MonkeyPatch, runner: CliRunner
) -> None:
    _install_tls(
        monkeypatch,
        _tls_report(hostname_match=None, chain_ok=None),
        _ok_result("tls", "example.com:443"),
    )
    result = runner.invoke(app, ["tls", "example.com"])
    assert result.exit_code == 0
    assert "not checked" in result.output


def test_tls_reports_an_expired_certificate(
    monkeypatch: pytest.MonkeyPatch, runner: CliRunner
) -> None:
    _install_tls(
        monkeypatch,
        _tls_report(remaining_days=-3.0, not_after=None),
        _warn_result("tls", "example.com:443"),
    )
    result = runner.invoke(app, ["tls", "example.com"])
    assert result.exit_code == 1
    assert "expired" in result.output


def test_tls_reports_an_unknown_remaining_validity(
    monkeypatch: pytest.MonkeyPatch, runner: CliRunner
) -> None:
    _install_tls(
        monkeypatch,
        _tls_report(remaining_days=None, not_after=None),
        _ok_result("tls", "example.com:443"),
    )
    result = runner.invoke(app, ["tls", "example.com"])
    assert result.exit_code == 0
    assert "Remaining validity" in result.output


def test_tls_omits_the_optional_lists(monkeypatch: pytest.MonkeyPatch, runner: CliRunner) -> None:
    _install_tls(
        monkeypatch,
        _tls_report(san=[], supported_versions=[], unsupported_versions=[]),
        _ok_result("tls", "example.com:443"),
    )
    result = runner.invoke(app, ["tls", "example.com"])
    assert result.exit_code == 0
    assert "Subject alternative names" not in result.output
    assert "Accepted TLS versions" not in result.output
    assert "Rejected TLS versions" not in result.output


def test_tls_writes_all_exports(
    monkeypatch: pytest.MonkeyPatch, runner: CliRunner, tmp_path: Path
) -> None:
    _install_tls(monkeypatch, _tls_report(), _ok_result("tls", "example.com:443"))
    json_path = tmp_path / "tls.json"
    csv_path = tmp_path / "tls.csv"
    html_path = tmp_path / "tls.html"
    result = runner.invoke(
        app,
        [
            "tls",
            "example.com",
            "--json",
            str(json_path),
            "--csv",
            str(csv_path),
            "--html",
            str(html_path),
        ],
    )
    assert result.exit_code == 0
    _assert_json_list_export(json_path, "tls")
    _assert_csv_export(csv_path, "tls")
    _assert_html_export(html_path, "Network Tools Report")


def test_tls_reads_a_targets_file(monkeypatch: pytest.MonkeyPatch, runner: CliRunner) -> None:
    _install_tls(monkeypatch, _tls_report(), _ok_result("tls", "example.com:443"))
    monkeypatch.setattr(
        "network_tools.core.validation.parse_targets_csv",
        lambda path: [TargetSpec(host="example.com", port=8443, sni="example.com")],
    )
    result = runner.invoke(app, ["tls", "ignored", "--targets-file", "targets.csv"])
    assert result.exit_code == 0


# ----------------------------------------------------------------------
# http
# ----------------------------------------------------------------------
def _http_report() -> HttpReport:
    """Return a realistic HTTP report with a direct and a proxied path."""
    direct = HttpMeasurement(
        mode="direct",
        phases=[
            HttpPhase("DNS resolution", Status.OK, 1.5, "resolved"),
            HttpPhase("TLS handshake", Status.OK, 8.0, "TLS 1.3"),
        ],
        status_code=200,
        status_text="OK",
        final_url="https://example.com/",
        redirect_chain=[
            {"status": 301, "from": "https://example.com", "to": "https://www.example.com"}
        ],
        server="nginx",
    )
    proxied = HttpMeasurement(
        mode="proxied",
        phases=[HttpPhase("Proxy connection", Status.WARNING, 120.0, "slow")],
        status_code=200,
        status_text="OK",
        final_url="https://example.com/",
    )
    return HttpReport(
        url="https://example.com",
        direct=direct,
        proxied=proxied,
        comparison={"extra_latency_ms": 118.5},
    )


def test_http_reports_the_request(monkeypatch: pytest.MonkeyPatch, runner: CliRunner) -> None:
    captured: list[HttpOptions] = []

    def fake_analyze_http(options: HttpOptions) -> tuple[HttpReport, ToolResult]:
        captured.append(options)
        return _http_report(), _ok_result("http", options.url)

    monkeypatch.setattr("network_tools.modules.http.analyze_http", fake_analyze_http)
    result = runner.invoke(app, ["http", "https://example.com", "--header", "X-Test: 1"])
    assert result.exit_code == 0
    assert "HTTP connection diagnosis" in result.output
    assert "Redirect chain" in result.output
    assert "Request path: proxied" in result.output
    assert captured[0].headers == ["X-Test: 1"]


def test_http_reports_only_the_direct_path(
    monkeypatch: pytest.MonkeyPatch, runner: CliRunner
) -> None:
    report = _http_report()
    report.proxied = None
    monkeypatch.setattr(
        "network_tools.modules.http.analyze_http",
        lambda options: (report, _ok_result("http", options.url)),
    )
    result = runner.invoke(app, ["http", "https://example.com"])
    assert result.exit_code == 0
    assert "HTTP connection diagnosis" in result.output


def test_http_writes_the_exports(
    monkeypatch: pytest.MonkeyPatch, runner: CliRunner, tmp_path: Path
) -> None:
    monkeypatch.setattr(
        "network_tools.modules.http.analyze_http",
        lambda options: (_http_report(), _ok_result("http", options.url)),
    )
    json_path = tmp_path / "http.json"
    csv_path = tmp_path / "http.csv"
    html_path = tmp_path / "http.html"
    result = runner.invoke(
        app,
        [
            "http",
            "https://example.com",
            "--json",
            str(json_path),
            "--csv",
            str(csv_path),
            "--html",
            str(html_path),
        ],
    )
    assert result.exit_code == 0
    _assert_json_export(json_path, "http")
    _assert_csv_export(csv_path, "http")
    _assert_html_export(html_path, "Network Tools Report")


def test_http_rejects_an_invalid_url(runner: CliRunner) -> None:
    result = runner.invoke(app, ["http", "ftp://example.com"])
    assert isinstance(result.exception, ValidationError)
    assert result.exception.exit_code == 2


# ----------------------------------------------------------------------
# tcp
# ----------------------------------------------------------------------
def test_tcp_reports_the_connection(monkeypatch: pytest.MonkeyPatch, runner: CliRunner) -> None:
    outcome = TcpCheckResult(
        host="example.com",
        port=443,
        status=ConnectionStatus.OPEN,
        latency_ms=12.5,
        resolved_ip="192.0.2.1",
    )
    monkeypatch.setattr("network_tools.modules.tcp.check_tcp", lambda *args, **kwargs: outcome)
    result = runner.invoke(app, ["tcp", "example.com", "--port", "443"])
    assert result.exit_code == 0
    assert "TCP connection check" in result.output
    assert "OPEN" in result.output


def test_tcp_reports_a_refused_connection(
    monkeypatch: pytest.MonkeyPatch, runner: CliRunner
) -> None:
    outcome = TcpCheckResult(
        host="example.com",
        port=443,
        status=ConnectionStatus.REFUSED,
        error="connection refused",
    )
    monkeypatch.setattr("network_tools.modules.tcp.check_tcp", lambda *args, **kwargs: outcome)
    result = runner.invoke(app, ["tcp", "example.com", "--port", "443"])
    assert result.exit_code == 1
    assert "REFUSED" in result.output


def test_tcp_writes_the_exports(
    monkeypatch: pytest.MonkeyPatch, runner: CliRunner, tmp_path: Path
) -> None:
    outcome = TcpCheckResult(
        host="example.com",
        port=443,
        status=ConnectionStatus.OPEN,
        latency_ms=12.5,
    )
    monkeypatch.setattr("network_tools.modules.tcp.check_tcp", lambda *args, **kwargs: outcome)
    json_path = tmp_path / "tcp.json"
    csv_path = tmp_path / "tcp.csv"
    result = runner.invoke(
        app,
        ["tcp", "example.com", "--port", "443", "--json", str(json_path), "--csv", str(csv_path)],
    )
    assert result.exit_code == 0
    _assert_json_export(json_path, "tcp")
    _assert_csv_export(csv_path, "tcp")


# ----------------------------------------------------------------------
# monitor
# ----------------------------------------------------------------------
def _monitor_state(target: tuple[str, int, str | None]) -> MonitorTargetState:
    """Return a monitor state for a target tuple."""
    host, port, name = target
    return MonitorTargetState(
        name=name or "",
        host=host,
        port=port,
        status="open",
        total_checks=1,
        successful_checks=1,
        latencies=[12.5],
    )


def _install_monitor(
    monkeypatch: pytest.MonkeyPatch,
    *,
    interrupt_after_first_cycle: bool = False,
) -> dict[str, Any]:
    """Replace the service monitor with an offline stub."""
    created: dict[str, Any] = {}

    class FakeServiceMonitor:
        def __init__(
            self,
            targets: list[tuple[str, int, str | None]],
            interval: float = 60.0,
            timeout: float = 5.0,
            state_file: str | Path | None = None,
            webhook: str | None = None,
        ) -> None:
            self.targets = targets
            self.interval = interval
            self.timeout = timeout
            self.state_file = state_file
            self.webhook = webhook
            self.calls = 0
            self.states = {target[:2]: _monitor_state(target) for target in targets}
            created["monitor"] = self

        def check_once(self) -> list[MonitorTargetState]:
            self.calls += 1
            if interrupt_after_first_cycle and self.calls > 1:
                raise KeyboardInterrupt
            return list(self.states.values())

        def build_result(self, states: list[MonitorTargetState]) -> ToolResult:
            result = ToolResult(tool="monitor", target="monitor")
            for state in states:
                result.add(
                    CheckResult(
                        name=state.endpoint,
                        status=Status.OK,
                        severity=Severity.OK,
                        message="the service is reachable",
                        confidence=Confidence.CONFIRMED,
                    )
                )
            return result

    monkeypatch.setattr("network_tools.modules.tcp.ServiceMonitor", FakeServiceMonitor)
    return created


def test_monitor_checks_the_configured_targets(
    monkeypatch: pytest.MonkeyPatch, runner: CliRunner
) -> None:
    created = _install_monitor(monkeypatch)
    result = runner.invoke(app, ["monitor", "--host", "127.0.0.1:443", "--once"])
    assert result.exit_code == 0
    assert "127.0.0.1" in result.output
    assert created["monitor"].targets == [("127.0.0.1", 443, None)]


def test_monitor_reads_a_configuration_file(
    monkeypatch: pytest.MonkeyPatch, runner: CliRunner
) -> None:
    created = _install_monitor(monkeypatch)
    monkeypatch.setattr(
        "network_tools.core.config.load_monitor_config",
        lambda path: MonitorConfig(
            targets=[MonitorTarget(name="FW-01", host="fw-01.example.com", port=443)],
            interval=30.0,
            timeout=3.0,
        ),
    )
    result = runner.invoke(app, ["monitor", "--config", "targets.yaml", "--once"])
    assert result.exit_code == 0
    assert created["monitor"].targets == [("fw-01.example.com", 443, "FW-01")]
    assert created["monitor"].interval == 30.0


def test_monitor_runs_several_cycles(monkeypatch: pytest.MonkeyPatch, runner: CliRunner) -> None:
    created = _install_monitor(monkeypatch)
    result = runner.invoke(
        app,
        ["monitor", "--host", "127.0.0.1:443", "--iterations", "2", "--interval", "0"],
    )
    assert result.exit_code == 0
    assert created["monitor"].calls == 3


def test_monitor_stops_on_an_interrupt(monkeypatch: pytest.MonkeyPatch, runner: CliRunner) -> None:
    _install_monitor(monkeypatch, interrupt_after_first_cycle=True)
    result = runner.invoke(
        app,
        ["monitor", "--host", "127.0.0.1:443", "--iterations", "2", "--interval", "0"],
    )
    assert result.exit_code == 0
    assert "Monitor stopped." in result.output


def test_monitor_without_targets_fails(runner: CliRunner) -> None:
    result = runner.invoke(app, ["monitor"])
    assert result.exit_code == 2
    assert "No targets specified" in result.output


def test_monitor_with_an_invalid_target_fails(runner: CliRunner) -> None:
    result = runner.invoke(app, ["monitor", "--host", "missing-port", "--once"])
    assert result.exit_code == 2
    assert "not a valid target" in result.output


def test_monitor_reports_a_missing_baseline(
    monkeypatch: pytest.MonkeyPatch, runner: CliRunner, tmp_path: Path
) -> None:
    _install_monitor(monkeypatch)
    result = runner.invoke(
        app,
        [
            "monitor",
            "--host",
            "127.0.0.1:443",
            "--once",
            "--baseline",
            str(tmp_path / "missing.json"),
        ],
    )
    assert result.exit_code == 0
    assert "does not exist" in result.output


def test_monitor_reports_an_unreadable_baseline(
    monkeypatch: pytest.MonkeyPatch, runner: CliRunner, tmp_path: Path
) -> None:
    _install_monitor(monkeypatch)
    baseline = tmp_path / "broken.json"
    baseline.write_text("{not json", encoding="utf-8")
    result = runner.invoke(
        app,
        ["monitor", "--host", "127.0.0.1:443", "--once", "--baseline", str(baseline)],
    )
    assert result.exit_code == 0
    assert "could not be read" in result.output


def test_monitor_reports_baseline_differences(
    monkeypatch: pytest.MonkeyPatch, runner: CliRunner, tmp_path: Path
) -> None:
    _install_monitor(monkeypatch)
    baseline = tmp_path / "baseline.json"
    baseline.write_text(
        json.dumps({"targets": {"127.0.0.1:443": {"status": "closed"}}}),
        encoding="utf-8",
    )
    result = runner.invoke(
        app,
        ["monitor", "--host", "127.0.0.1:443", "--once", "--baseline", str(baseline)],
    )
    assert result.exit_code == 0
    assert "Differences against the baseline" in result.output
    assert "baseline closed -> current open" in result.output


def test_monitor_reports_an_identical_baseline(
    monkeypatch: pytest.MonkeyPatch, runner: CliRunner, tmp_path: Path
) -> None:
    _install_monitor(monkeypatch)
    baseline = tmp_path / "baseline.json"
    baseline.write_text(json.dumps({"127.0.0.1:443": "open"}), encoding="utf-8")
    result = runner.invoke(
        app,
        ["monitor", "--host", "127.0.0.1:443", "--once", "--baseline", str(baseline)],
    )
    assert result.exit_code == 0
    assert "No differences against the baseline" in result.output


def test_monitor_reports_a_target_that_is_missing_in_the_baseline(
    monkeypatch: pytest.MonkeyPatch, runner: CliRunner, tmp_path: Path
) -> None:
    _install_monitor(monkeypatch)
    baseline = tmp_path / "baseline.json"
    baseline.write_text(json.dumps({"targets": {}}), encoding="utf-8")
    result = runner.invoke(
        app,
        ["monitor", "--host", "127.0.0.1:443", "--once", "--baseline", str(baseline)],
    )
    assert result.exit_code == 0
    assert "not present in the baseline" in result.output


def test_monitor_reports_a_changed_status_in_the_baseline(
    monkeypatch: pytest.MonkeyPatch, runner: CliRunner, tmp_path: Path
) -> None:
    _install_monitor(monkeypatch)
    baseline = tmp_path / "baseline.json"
    baseline.write_text(json.dumps({"targets": {"127.0.0.1:443": "closed"}}), encoding="utf-8")
    result = runner.invoke(
        app,
        ["monitor", "--host", "127.0.0.1:443", "--once", "--baseline", str(baseline)],
    )
    assert result.exit_code == 0
    assert "baseline closed -> current open" in result.output


def test_monitor_writes_the_exports(
    monkeypatch: pytest.MonkeyPatch, runner: CliRunner, tmp_path: Path
) -> None:
    _install_monitor(monkeypatch)
    json_path = tmp_path / "monitor.json"
    csv_path = tmp_path / "monitor.csv"
    html_path = tmp_path / "monitor.html"
    result = runner.invoke(
        app,
        [
            "monitor",
            "--host",
            "127.0.0.1:443",
            "--once",
            "--json",
            str(json_path),
            "--csv",
            str(csv_path),
            "--html",
            str(html_path),
        ],
    )
    assert result.exit_code == 0
    _assert_json_export(json_path, "monitor")
    _assert_csv_export(csv_path, "monitor")
    _assert_html_export(html_path, "Network Tools Report")


# ----------------------------------------------------------------------
# dns
# ----------------------------------------------------------------------
def _dns_report() -> DnsReport:
    """Return a realistic DNS report."""
    return DnsReport(
        hostname="example.com",
        servers=["192.0.2.53"],
        resolved_addresses=["192.0.2.1"],
        address_families=["IPv4"],
        cname_chain=["www.example.com"],
        ttl=300,
    )


def test_dns_reports_the_answer(monkeypatch: pytest.MonkeyPatch, runner: CliRunner) -> None:
    monkeypatch.setattr(
        "network_tools.modules.dns.analyze_dns",
        lambda *args, **kwargs: (_dns_report(), _ok_result("dns", "example.com")),
    )
    result = runner.invoke(app, ["dns", "example.com"])
    assert result.exit_code == 0
    assert "DNS diagnostics" in result.output
    assert "192.0.2.1" in result.output


def test_dns_reports_a_warning(monkeypatch: pytest.MonkeyPatch, runner: CliRunner) -> None:
    monkeypatch.setattr(
        "network_tools.modules.dns.analyze_dns",
        lambda *args, **kwargs: (_dns_report(), _warn_result("dns", "example.com")),
    )
    result = runner.invoke(app, ["dns", "example.com"])
    assert result.exit_code == 1


def test_dns_writes_the_exports(
    monkeypatch: pytest.MonkeyPatch, runner: CliRunner, tmp_path: Path
) -> None:
    monkeypatch.setattr(
        "network_tools.modules.dns.analyze_dns",
        lambda *args, **kwargs: (_dns_report(), _ok_result("dns", "example.com")),
    )
    json_path = tmp_path / "dns.json"
    csv_path = tmp_path / "dns.csv"
    html_path = tmp_path / "dns.html"
    result = runner.invoke(
        app,
        [
            "dns",
            "example.com",
            "--json",
            str(json_path),
            "--csv",
            str(csv_path),
            "--html",
            str(html_path),
        ],
    )
    assert result.exit_code == 0
    _assert_json_export(json_path, "dns")
    _assert_csv_export(csv_path, "dns")
    _assert_html_export(html_path, "Network Tools Report")


# ----------------------------------------------------------------------
# subnet
# ----------------------------------------------------------------------
def _subnet_report() -> SubnetReport:
    """Return a realistic subnet report."""
    return SubnetReport(
        cidr="192.0.2.0/24",
        network="192.0.2.0",
        broadcast="192.0.2.255",
        netmask="255.255.255.0",
        wildcard_mask="0.0.0.255",
        prefix_length=24,
        total_addresses=256,
        usable_hosts=254,
        first_host="192.0.2.1",
        last_host="192.0.2.254",
        subnets=[
            {
                "cidr": "192.0.2.0/25",
                "network": "192.0.2.0",
                "broadcast": "192.0.2.127",
                "usable_hosts": 126,
            }
        ],
    )


def test_subnet_reports_the_network(monkeypatch: pytest.MonkeyPatch, runner: CliRunner) -> None:
    monkeypatch.setattr(
        "network_tools.modules.subnet.analyze_subnet",
        lambda *args, **kwargs: (_subnet_report(), _ok_result("subnet", "192.0.2.0/24")),
    )
    result = runner.invoke(app, ["subnet", "192.0.2.0/24"])
    assert result.exit_code == 0
    assert "Subnet calculator" in result.output
    assert "192.0.2.255" in result.output


def test_subnet_writes_the_json_export(
    monkeypatch: pytest.MonkeyPatch, runner: CliRunner, tmp_path: Path
) -> None:
    monkeypatch.setattr(
        "network_tools.modules.subnet.analyze_subnet",
        lambda *args, **kwargs: (_subnet_report(), _ok_result("subnet", "192.0.2.0/24")),
    )
    json_path = tmp_path / "subnet.json"
    result = runner.invoke(app, ["subnet", "192.0.2.0/24", "--json", str(json_path)])
    assert result.exit_code == 0
    _assert_json_export(json_path, "subnet")


def test_subnet_without_a_split_has_no_subnet_table(
    monkeypatch: pytest.MonkeyPatch, runner: CliRunner
) -> None:
    report = _subnet_report()
    report.subnets = []
    monkeypatch.setattr(
        "network_tools.modules.subnet.analyze_subnet",
        lambda *args, **kwargs: (report, _ok_result("subnet", "192.0.2.0/24")),
    )
    result = runner.invoke(app, ["subnet", "192.0.2.0/24"])
    assert result.exit_code == 0
    assert "Subnet calculator" in result.output


# ----------------------------------------------------------------------
# interfaces
# ----------------------------------------------------------------------
def _interfaces_report() -> InterfacesReport:
    """Return a realistic interface report."""
    return InterfacesReport(
        hostname="host-a",
        platform="Linux",
        interfaces=[
            InterfaceInfo(
                name="eth0",
                description="primary",
                mac="00:11:22:33:44:55",
                addresses=[{"address": "192.0.2.10"}],
                mtu=1500,
                speed_mbps=1000,
                is_up=True,
            )
        ],
        routes=[{"destination": "0.0.0.0/0"}],
        dns_servers=["192.0.2.53"],
        default_gateway="192.0.2.1",
    )


def test_interfaces_lists_the_interfaces(
    monkeypatch: pytest.MonkeyPatch, runner: CliRunner
) -> None:
    monkeypatch.setattr(
        "network_tools.modules.interfaces.analyze_interfaces",
        lambda *args, **kwargs: (_interfaces_report(), _ok_result("interfaces", "host-a")),
    )
    result = runner.invoke(app, ["interfaces"])
    assert result.exit_code == 0
    assert "Network interface analyzer" in result.output
    assert "eth0" in result.output


def test_interfaces_writes_the_exports(
    monkeypatch: pytest.MonkeyPatch, runner: CliRunner, tmp_path: Path
) -> None:
    monkeypatch.setattr(
        "network_tools.modules.interfaces.analyze_interfaces",
        lambda *args, **kwargs: (_interfaces_report(), _ok_result("interfaces", "host-a")),
    )
    json_path = tmp_path / "interfaces.json"
    csv_path = tmp_path / "interfaces.csv"
    html_path = tmp_path / "interfaces.html"
    result = runner.invoke(
        app,
        [
            "interfaces",
            "--json",
            str(json_path),
            "--csv",
            str(csv_path),
            "--html",
            str(html_path),
        ],
    )
    assert result.exit_code == 0
    _assert_json_export(json_path, "interfaces")
    _assert_csv_export(csv_path, "interfaces")
    _assert_html_export(html_path, "Network Tools Report")


# ----------------------------------------------------------------------
# arp
# ----------------------------------------------------------------------
def _arp_report() -> NeighborsReport:
    """Return a realistic neighbour report."""
    return NeighborsReport(
        entries=[
            NeighborEntry(
                ip="192.0.2.10",
                mac="00:11:22:33:44:55",
                interface="eth0",
                state="REACHABLE",
                hostname="host-a",
            )
        ]
    )


def test_arp_lists_the_neighbours(monkeypatch: pytest.MonkeyPatch, runner: CliRunner) -> None:
    monkeypatch.setattr(
        "network_tools.modules.arp.analyze_neighbors",
        lambda *args, **kwargs: (_arp_report(), _ok_result("arp", "local")),
    )
    result = runner.invoke(app, ["arp"])
    assert result.exit_code == 0
    assert "ARP / neighbour monitor" in result.output
    assert "192.0.2.10" in result.output


def test_arp_writes_the_exports(
    monkeypatch: pytest.MonkeyPatch, runner: CliRunner, tmp_path: Path
) -> None:
    monkeypatch.setattr(
        "network_tools.modules.arp.analyze_neighbors",
        lambda *args, **kwargs: (_arp_report(), _ok_result("arp", "local")),
    )
    json_path = tmp_path / "arp.json"
    csv_path = tmp_path / "arp.csv"
    result = runner.invoke(app, ["arp", "--json", str(json_path), "--csv", str(csv_path)])
    assert result.exit_code == 0
    _assert_json_export(json_path, "arp")
    _assert_csv_export(csv_path, "arp")


# ----------------------------------------------------------------------
# discovery
# ----------------------------------------------------------------------
def _discovery_report() -> InventoryReport:
    """Return a realistic inventory report."""
    return InventoryReport(
        targets=["192.0.2.0/24"],
        hosts=[
            HostRecord(
                ip="192.0.2.10",
                mac="00:11:22:33:44:55",
                hostname="host-a",
                vendor="Acme",
                services=[{"port": 22}],
            )
        ],
        errors=["one host did not answer"],
    )


def test_discovery_lists_the_inventory(monkeypatch: pytest.MonkeyPatch, runner: CliRunner) -> None:
    monkeypatch.setattr(
        "network_tools.modules.discovery.analyze_discovery",
        lambda *args, **kwargs: (_discovery_report(), _ok_result("discovery", "192.0.2.0/24")),
    )
    result = runner.invoke(app, ["discovery", "--target", "192.0.2.0/24"])
    assert result.exit_code == 0
    assert "Network discovery" in result.output
    assert "192.0.2.10" in result.output
    assert "one host did not answer" in result.output


def test_discovery_writes_the_exports(
    monkeypatch: pytest.MonkeyPatch, runner: CliRunner, tmp_path: Path
) -> None:
    monkeypatch.setattr(
        "network_tools.modules.discovery.analyze_discovery",
        lambda *args, **kwargs: (_discovery_report(), _ok_result("discovery", "192.0.2.0/24")),
    )
    json_path = tmp_path / "discovery.json"
    csv_path = tmp_path / "discovery.csv"
    html_path = tmp_path / "discovery.html"
    result = runner.invoke(
        app,
        [
            "discovery",
            "--target",
            "192.0.2.0/24",
            "--json",
            str(json_path),
            "--csv",
            str(csv_path),
            "--html",
            str(html_path),
        ],
    )
    assert result.exit_code == 0
    _assert_json_export(json_path, "discovery")
    _assert_csv_export(csv_path, "discovery")
    _assert_html_export(html_path, "Network Tools Report")


def test_discovery_without_a_target_fails(runner: CliRunner) -> None:
    result = runner.invoke(app, ["discovery"])
    assert result.exit_code == 2
    assert "No target specified" in result.output


# ----------------------------------------------------------------------
# firewall
# ----------------------------------------------------------------------
def _firewall_report() -> FirewallReport:
    """Return a realistic firewall report."""
    return FirewallReport(
        project="demo",
        outcomes=[
            FirewallOutcome(
                name="HTTPS",
                host="a.example.com",
                port=443,
                protocol="tcp",
                expected="allow",
                actual="open",
                result=Expectation.PASS,
            ),
            FirewallOutcome(
                name="SSH",
                host="a.example.com",
                port=22,
                protocol="tcp",
                expected="allow",
                actual="closed",
                result=Expectation.FAIL,
                recommendation="open port 22",
            ),
            FirewallOutcome(
                name="SMTP",
                host="a.example.com",
                port=25,
                protocol="tcp",
                expected="allow",
                actual="unknown",
                result=Expectation.UNKNOWN,
            ),
            FirewallOutcome(
                name="IMAP",
                host="a.example.com",
                port=143,
                protocol="tcp",
                expected="allow",
                actual="refused",
                result=Expectation.FAIL,
            ),
        ],
    )


def _install_firewall(monkeypatch: pytest.MonkeyPatch, result: ToolResult) -> None:
    """Replace the firewall matrix run with an offline stub."""
    matrix = FirewallMatrix(
        project="demo",
        rules=[FirewallRule(name="HTTPS", host="a.example.com", port=443)],
    )
    monkeypatch.setattr("network_tools.core.config.load_firewall_matrix", lambda path: matrix)
    monkeypatch.setattr(
        "network_tools.modules.firewall.run_firewall_matrix",
        lambda loaded, timeout=5.0: (_firewall_report(), result),
    )


def test_firewall_reports_the_matrix(monkeypatch: pytest.MonkeyPatch, runner: CliRunner) -> None:
    _install_firewall(monkeypatch, _ok_result("firewall", "demo"))
    result = runner.invoke(app, ["firewall", "--config", "matrix.yaml"])
    assert result.exit_code == 0
    assert "Firewall change verification" in result.output
    assert "HTTPS" in result.output
    assert "open port 22" in result.output


def test_firewall_reports_a_failed_check(
    monkeypatch: pytest.MonkeyPatch, runner: CliRunner
) -> None:
    _install_firewall(monkeypatch, _warn_result("firewall", "demo"))
    result = runner.invoke(app, ["firewall", "--config", "matrix.yaml"])
    assert result.exit_code == 1


def test_firewall_colours_the_rows(monkeypatch: pytest.MonkeyPatch, runner: CliRunner) -> None:
    _force_terminal(monkeypatch)
    _install_firewall(monkeypatch, _ok_result("firewall", "demo"))
    result = runner.invoke(app, ["firewall", "--config", "matrix.yaml"])
    assert "32m" in result.output


def test_firewall_writes_the_exports(
    monkeypatch: pytest.MonkeyPatch, runner: CliRunner, tmp_path: Path
) -> None:
    _install_firewall(monkeypatch, _ok_result("firewall", "demo"))
    json_path = tmp_path / "firewall.json"
    csv_path = tmp_path / "firewall.csv"
    html_path = tmp_path / "firewall.html"
    result = runner.invoke(
        app,
        [
            "firewall",
            "--config",
            "matrix.yaml",
            "--json",
            str(json_path),
            "--csv",
            str(csv_path),
            "--html",
            str(html_path),
        ],
    )
    assert result.exit_code == 0
    _assert_json_export(json_path, "firewall")
    _assert_csv_export(csv_path, "firewall")
    _assert_html_export(html_path, "Network Tools Report")


# ----------------------------------------------------------------------
# proxy
# ----------------------------------------------------------------------
def _proxy_report() -> ProxyReport:
    """Return a realistic proxy report."""
    return ProxyReport(
        url="https://example.com",
        proxy="http://proxy.example.com:3128",
        direct=ProxyObservation(
            mode="direct",
            status_code=200,
            server="nginx",
            tls_version="TLSv1.3",
            issuer="CN=Example CA",
            elapsed_ms=120.5,
        ),
        proxied=ProxyObservation(
            mode="proxied",
            status_code=200,
            elapsed_ms=200.0,
        ),
        comparison={"extra_latency_ms": 79.5},
    )


def test_proxy_reports_both_paths(monkeypatch: pytest.MonkeyPatch, runner: CliRunner) -> None:
    monkeypatch.setattr(
        "network_tools.modules.proxy.analyze_proxy",
        lambda *args, **kwargs: (_proxy_report(), _ok_result("proxy", "https://example.com")),
    )
    result = runner.invoke(app, ["proxy", "https://example.com", "--proxy", "http://proxy:3128"])
    assert result.exit_code == 0
    assert "Proxy diagnostics" in result.output
    assert "proxied" in result.output


def test_proxy_reports_only_the_direct_path(
    monkeypatch: pytest.MonkeyPatch, runner: CliRunner
) -> None:
    report = _proxy_report()
    report.proxied = None
    monkeypatch.setattr(
        "network_tools.modules.proxy.analyze_proxy",
        lambda *args, **kwargs: (report, _ok_result("proxy", "https://example.com")),
    )
    result = runner.invoke(app, ["proxy", "https://example.com"])
    assert result.exit_code == 0
    assert "Proxy diagnostics" in result.output


def test_proxy_without_a_comparison(monkeypatch: pytest.MonkeyPatch, runner: CliRunner) -> None:
    report = _proxy_report()
    report.comparison = {}
    monkeypatch.setattr(
        "network_tools.modules.proxy.analyze_proxy",
        lambda *args, **kwargs: (report, _ok_result("proxy", "https://example.com")),
    )
    result = runner.invoke(app, ["proxy", "https://example.com"])
    assert result.exit_code == 0
    assert "Proxy diagnostics" in result.output


def test_proxy_writes_the_exports(
    monkeypatch: pytest.MonkeyPatch, runner: CliRunner, tmp_path: Path
) -> None:
    monkeypatch.setattr(
        "network_tools.modules.proxy.analyze_proxy",
        lambda *args, **kwargs: (_proxy_report(), _ok_result("proxy", "https://example.com")),
    )
    json_path = tmp_path / "proxy.json"
    csv_path = tmp_path / "proxy.csv"
    html_path = tmp_path / "proxy.html"
    result = runner.invoke(
        app,
        [
            "proxy",
            "https://example.com",
            "--json",
            str(json_path),
            "--csv",
            str(csv_path),
            "--html",
            str(html_path),
        ],
    )
    assert result.exit_code == 0
    _assert_json_export(json_path, "proxy")
    _assert_csv_export(csv_path, "proxy")
    _assert_html_export(html_path, "Network Tools Report")


# ----------------------------------------------------------------------
# diagnose
# ----------------------------------------------------------------------
def _health_report() -> HealthReport:
    """Return a realistic health check report."""
    return HealthReport(
        target="example.com:443",
        host="example.com",
        port=443,
        steps=[
            HealthCheckStep(
                name="Local network configuration", status=Status.OK, detail="2 interfaces"
            ),
            HealthCheckStep(
                name="TCP connection",
                status=Status.ERROR,
                error="connection refused",
                cause="the service is not running",
            ),
        ],
    )


def test_diagnose_reports_the_layers(monkeypatch: pytest.MonkeyPatch, runner: CliRunner) -> None:
    monkeypatch.setattr(
        "network_tools.diagnostics.health_check.run_health_check",
        lambda *args, **kwargs: (_health_report(), _ok_result("diagnose", "example.com:443")),
    )
    result = runner.invoke(app, ["diagnose", "example.com"])
    assert result.exit_code == 0
    assert "Network health check" in result.output
    assert "First failing layer" in result.output
    assert "the service is not running" in result.output


def test_diagnose_reports_a_healthy_target(
    monkeypatch: pytest.MonkeyPatch, runner: CliRunner
) -> None:
    report = HealthReport(
        target="example.com:443",
        host="example.com",
        port=443,
        steps=[HealthCheckStep(name="TCP connection", status=Status.OK, detail="12 ms")],
    )
    monkeypatch.setattr(
        "network_tools.diagnostics.health_check.run_health_check",
        lambda *args, **kwargs: (report, _ok_result("diagnose", "example.com:443")),
    )
    result = runner.invoke(app, ["diagnose", "example.com"])
    assert result.exit_code == 0
    assert "All inspected layers answered as expected." in result.output


def test_diagnose_writes_the_exports(
    monkeypatch: pytest.MonkeyPatch, runner: CliRunner, tmp_path: Path
) -> None:
    monkeypatch.setattr(
        "network_tools.diagnostics.health_check.run_health_check",
        lambda *args, **kwargs: (_health_report(), _ok_result("diagnose", "example.com:443")),
    )
    json_path = tmp_path / "diagnose.json"
    csv_path = tmp_path / "diagnose.csv"
    html_path = tmp_path / "diagnose.html"
    result = runner.invoke(
        app,
        [
            "diagnose",
            "example.com",
            "--json",
            str(json_path),
            "--csv",
            str(csv_path),
            "--html",
            str(html_path),
        ],
    )
    assert result.exit_code == 0
    _assert_json_export(json_path, "diagnose")
    _assert_csv_export(csv_path, "diagnose")
    _assert_html_export(html_path, "Network Tools Report")


# ----------------------------------------------------------------------
# argument validation
# ----------------------------------------------------------------------
@pytest.mark.parametrize(
    "arguments",
    [
        ["tls"],
        ["http"],
        ["tcp", "example.com"],
        ["dns"],
        ["firewall"],
        ["subnet"],
        ["proxy"],
        ["diagnose"],
    ],
)
def test_a_missing_argument_exits_with_code_two(runner: CliRunner, arguments: list[str]) -> None:
    result = runner.invoke(app, arguments)
    assert result.exit_code == 2


def test_an_invalid_port_value_exits_with_code_two(runner: CliRunner) -> None:
    result = runner.invoke(app, ["tcp", "example.com", "--port", "not-a-number"])
    assert result.exit_code == 2


# ----------------------------------------------------------------------
# global options
# ----------------------------------------------------------------------
def test_quiet_suppresses_the_banner(monkeypatch: pytest.MonkeyPatch, runner: CliRunner) -> None:
    monkeypatch.setattr(
        "network_tools.modules.dns.analyze_dns",
        lambda *args, **kwargs: (_dns_report(), _ok_result("dns", "example.com")),
    )
    result = runner.invoke(app, ["--quiet", "dns", "example.com"])
    assert result.exit_code == 0
    assert "DNS diagnostics" not in result.output


def test_the_banner_is_shown_without_the_quiet_option(
    monkeypatch: pytest.MonkeyPatch, runner: CliRunner
) -> None:
    monkeypatch.setattr(
        "network_tools.modules.dns.analyze_dns",
        lambda *args, **kwargs: (_dns_report(), _ok_result("dns", "example.com")),
    )
    result = runner.invoke(app, ["dns", "example.com"])
    assert "DNS diagnostics" in result.output


def test_the_output_is_coloured_by_default(
    monkeypatch: pytest.MonkeyPatch, runner: CliRunner
) -> None:
    _force_terminal(monkeypatch)
    monkeypatch.setattr(
        "network_tools.modules.dns.analyze_dns",
        lambda *args, **kwargs: (_dns_report(), _ok_result("dns", "example.com")),
    )
    result = runner.invoke(app, ["dns", "example.com"])
    assert "32m" in result.output


def test_no_color_removes_the_colour(monkeypatch: pytest.MonkeyPatch, runner: CliRunner) -> None:
    _force_terminal(monkeypatch)
    monkeypatch.setattr(
        "network_tools.modules.dns.analyze_dns",
        lambda *args, **kwargs: (_dns_report(), _ok_result("dns", "example.com")),
    )
    result = runner.invoke(app, ["--no-color", "dns", "example.com"])
    assert "32m" not in result.output


def test_verbose_enables_the_debug_level(runner: CliRunner) -> None:
    result = runner.invoke(app, ["--verbose", "version"])
    assert result.exit_code == 0
    handlers = logging.getLogger("network_tools").handlers
    assert handlers[0].level == logging.DEBUG


def test_the_log_file_option_creates_the_file(runner: CliRunner, tmp_path: Path) -> None:
    log_file = tmp_path / "nettools.log"
    result = runner.invoke(app, ["--log-file", str(log_file), "version"])
    assert result.exit_code == 0
    assert log_file.is_file()


# ----------------------------------------------------------------------
# main
# ----------------------------------------------------------------------
def test_main_runs_the_application(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("network_tools.cli.app", lambda: None)
    assert main() is None


def test_main_translates_a_validation_error_into_exit_code_two(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def broken_app() -> None:
        raise ValidationError("'ftp://example.com' is not a valid URL")

    monkeypatch.setattr("network_tools.cli.app", broken_app)
    with pytest.raises(SystemExit) as excinfo:
        main()
    assert excinfo.value.code == 2
    assert "is not a valid URL" in capsys.readouterr().err


def test_main_translates_a_keyboard_interrupt(monkeypatch: pytest.MonkeyPatch) -> None:
    def interrupted_app() -> None:
        raise KeyboardInterrupt

    monkeypatch.setattr("network_tools.cli.app", interrupted_app)
    with pytest.raises(SystemExit) as excinfo:
        main()
    assert excinfo.value.code == 130

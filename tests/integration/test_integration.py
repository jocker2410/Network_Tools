#   File:       test_integration.py
#   Created by: jocker2410
#   Created:    2026/12/15 09:25:17 by jocker2410
#   Updated:    2026/12/15 09:25:17 by jocker2410

"""Integration tests against local test services.

These tests bind local sockets, they never contact an external system.
"""

from __future__ import annotations

import pytest

from network_tools.diagnostics.health_check import run_health_check
from network_tools.modules.tls import analyze_tls


@pytest.mark.integration
def test_tls_analyzer_against_a_local_tls_server(tls_server: str) -> None:
    host, _, port = tls_server.replace("https://", "").partition(":")
    report, _result = analyze_tls(
        host,
        port=int(port),
        timeout=5,
        probe_versions=False,
        diagnose_invalid=False,
    )
    assert report.connected
    assert report.handshake_ok
    assert report.protocol and report.protocol.startswith("TLS")
    assert report.fingerprint_sha256
    assert report.subject
    assert report.hostname_match is False, "the certificate does not contain the IP address"


@pytest.mark.integration
def test_tls_analyzer_reports_an_unreachable_target() -> None:
    report, result = analyze_tls("127.0.0.1", port=1, timeout=2, diagnose_invalid=False)
    assert not report.connected
    assert report.error
    assert not result.ok


@pytest.mark.integration
def test_health_check_against_a_local_http_server(http_server: str) -> None:
    host, _, port = http_server.replace("http://", "").partition(":")
    report, result = run_health_check(
        host,
        port=int(port),
        timeout=5,
        url=http_server,
        check_tls=False,
    )
    names = [step.name for step in report.steps]
    assert "Local network configuration" in names
    assert "DNS resolution" in names
    assert "TCP connection" in names
    assert result.summary["failed_step"] is None


@pytest.mark.integration
def test_health_check_stops_at_the_dns_layer() -> None:
    report, result = run_health_check("host.invalid.", port=443, timeout=3)
    assert report.failed_step is not None
    assert report.failed_step.name == "DNS resolution"
    assert result.summary["failed_step"] == "DNS resolution"

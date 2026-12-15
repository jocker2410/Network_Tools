#   File:       test_firewall.py
#   Created by: jocker2410
#   Created:    2026/12/15 09:25:17 by jocker2410
#   Updated:    2026/12/15 09:25:17 by jocker2410

"""Tests for the firewall connectivity tester."""

from __future__ import annotations

import socket

from network_tools.core.config import FirewallMatrix, FirewallRule
from network_tools.modules.firewall import Expectation, _evaluate, run_firewall_matrix


def _rule(expected: str, protocol: str = "tcp") -> FirewallRule:
    return FirewallRule(
        name="Test", host="192.0.2.1", port=443, protocol=protocol, expected=expected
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


def test_deny_expectation_with_refused_service_passes() -> None:
    result, _, _ = _evaluate(_rule("deny"), "REFUSED", "")
    assert result is Expectation.PASS


def test_udp_probes_stay_inconclusive() -> None:
    result, _, _ = _evaluate(_rule("allow", protocol="udp"), "FILTERED", "")
    assert result is Expectation.UNKNOWN


def test_run_firewall_matrix_against_a_closed_port() -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        port = int(probe.getsockname()[1])

    matrix = FirewallMatrix(
        project="Test",
        rules=[FirewallRule(name="Closed", host="127.0.0.1", port=port, expected="deny")],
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

#   File:       test_dns.py
#   Created by: jocker2410
#   Created:    2026/12/15 09:25:17 by jocker2410
#   Updated:    2026/12/15 09:25:17 by jocker2410

"""Tests for the DNS diagnostics.

The tests do not require a working internet connection. If no resolver is
reachable, the module has to return a classified error instead of raising, and
the test verifies exactly that behaviour.
"""

from __future__ import annotations

import pytest

from network_tools.core.exceptions import ValidationError
from network_tools.modules.dns import analyze_dns


def test_analyze_dns_resolves_a_name_or_classifies_the_failure() -> None:
    report, result = analyze_dns("example.com", timeout=4)
    assert report.hostname == "example.com"
    if report.error:
        assert report.error_type in {
            "nxdomain",
            "servfail",
            "timeout",
            "no_answer",
            "network_error",
            "resolver_error",
        }
        assert not result.ok
    else:
        assert report.resolved_addresses
        assert result.summary["resolved"] is True
        assert result.summary["address_count"] >= 1


def test_analyze_dns_reports_nxdomain_or_a_resolver_error() -> None:
    report, _ = analyze_dns("this-name-does-not-exist.invalid", timeout=4)
    assert report.error is not None
    assert report.error_type in {"nxdomain", "servfail", "timeout", "network_error"}


def test_analyze_dns_compares_the_system_resolver() -> None:
    report, _ = analyze_dns("example.com", timeout=4)
    assert "system" in report.response_times or report.error_type


def test_analyze_dns_queries_the_requested_record_types() -> None:
    report, _ = analyze_dns("example.com", record_types=["A", "TXT"], timeout=4)
    if not report.error:
        assert "A" in report.records


def test_analyze_dns_rejects_an_empty_hostname() -> None:
    with pytest.raises(ValidationError):
        analyze_dns("")

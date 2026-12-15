#   File:       test_subnet.py
#   Created by: jocker2410
#   Created:    2026/12/15 09:25:17 by jocker2410
#   Updated:    2026/12/15 09:25:17 by jocker2410

"""Tests for the subnet calculator."""

from __future__ import annotations

import pytest

from network_tools.core.exceptions import ValidationError
from network_tools.modules.subnet import analyze_subnet


def test_analyze_subnet_reports_the_network_parameters() -> None:
    report, result = analyze_subnet("192.0.2.0/24")
    assert report.network == "192.0.2.0"
    assert report.broadcast == "192.0.2.255"
    assert report.netmask == "255.255.255.0"
    assert report.wildcard_mask == "0.0.0.255"
    assert report.prefix_length == 24
    assert report.usable_hosts == 254
    assert report.first_host == "192.0.2.1"
    assert report.last_host == "192.0.2.254"
    assert result.summary["cidr"] == "192.0.2.0/24"
    assert result.summary["usable_hosts"] == 254


def test_analyze_subnet_accepts_a_bare_address() -> None:
    report, _ = analyze_subnet("192.0.2.10")
    assert report.prefix_length == 32
    assert report.network == "192.0.2.10"


def test_analyze_subnet_supports_ipv6() -> None:
    report, _ = analyze_subnet("2001:db8::/126")
    assert report.network == "2001:db8::"
    assert report.prefix_length == 126
    # IPv6 has no broadcast address, only the subnet router anycast address is
    # reserved, therefore four addresses yield three usable hosts.
    assert report.total_addresses == 4
    assert report.usable_hosts == 3


def test_analyze_subnet_splits_the_network() -> None:
    report, result = analyze_subnet("192.0.2.0/24", split_into=4)
    assert len(report.subnets) == 4
    assert report.subnets[0]["network"] == "192.0.2.0"
    assert report.subnets[0]["cidr"] == "192.0.2.0/26"
    assert report.subnets[3]["broadcast"] == "192.0.2.255"
    assert result.summary["subnet_count"] == 4


def test_analyze_subnet_analyses_a_host() -> None:
    report, _ = analyze_subnet("192.0.2.0/24", host="192.0.2.55")
    assert report.host_info
    assert report.host_info["address"] == "192.0.2.55"
    assert report.host_info["is_usable"] is True


def test_analyze_subnet_rejects_an_invalid_network() -> None:
    with pytest.raises(ValidationError):
        analyze_subnet("not-a-network")


def test_analyze_subnet_rejects_a_host_outside_the_network() -> None:
    with pytest.raises(ValidationError):
        analyze_subnet("192.0.2.0/24", host="198.51.100.5")

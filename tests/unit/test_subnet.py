#   File:       test_subnet.py
#   Created by: jocker2410
#   Created:    2026/12/15 09:25:17 by jocker2410
#   Updated:    2026/12/15 18:20:00 by jocker2410

"""Tests for the subnet calculator."""

from __future__ import annotations

import ipaddress

import pytest

from network_tools.core.exceptions import ValidationError
from network_tools.modules.subnet import (
    analyze_subnet,
    derive_mac_address,
    reverse_dns_name,
)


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


def test_analyze_subnet_handles_a_31_block() -> None:
    """RFC 3021: a /31 links two hosts, both of them are usable."""
    report, _ = analyze_subnet("192.0.2.0/31")
    assert report.total_addresses == 2
    assert report.usable_hosts == 2
    assert report.first_host == "192.0.2.0"
    assert report.last_host == "192.0.2.1"


def test_analyze_subnet_handles_a_32_host_route() -> None:
    report, _ = analyze_subnet("192.0.2.10/32")
    assert report.total_addresses == 1
    assert report.usable_hosts == 1
    assert report.first_host == "192.0.2.10"
    assert report.last_host == "192.0.2.10"
    assert report.broadcast == "192.0.2.10"


def test_analyze_subnet_handles_an_ipv6_host_route() -> None:
    report, _ = analyze_subnet("2001:db8::1/128")
    assert report.total_addresses == 1
    assert report.usable_hosts == 1
    assert report.first_host == "2001:db8::1"
    assert report.last_host == "2001:db8::1"


def test_analyze_subnet_rejects_an_empty_cidr() -> None:
    with pytest.raises(ValidationError):
        analyze_subnet("   ")


def test_analyze_subnet_rejects_a_host_of_the_wrong_ip_version() -> None:
    with pytest.raises(ValidationError):
        analyze_subnet("192.0.2.0/24", host="2001:db8::1")


def test_analyze_subnet_rejects_an_invalid_host_address() -> None:
    with pytest.raises(ValidationError):
        analyze_subnet("192.0.2.0/24", host="not-an-address")


def test_analyze_subnet_rejects_an_empty_host() -> None:
    with pytest.raises(ValidationError):
        analyze_subnet("192.0.2.0/24", host="  ")


def test_analyze_subnet_reports_the_network_address_of_a_host() -> None:
    report, result = analyze_subnet("192.0.2.0/24", host="192.0.2.0")
    assert report.host_info["is_network_address"] is True
    assert report.host_info["is_usable"] is False
    messages = [check.message for check in result.checks if check.name == "Host address"]
    assert messages and "network address" in messages[0]


def test_analyze_subnet_reports_the_broadcast_address_of_a_host() -> None:
    report, result = analyze_subnet("192.0.2.0/24", host="192.0.2.255")
    assert report.host_info["is_broadcast_address"] is True
    assert report.host_info["is_usable"] is False
    messages = [check.message for check in result.checks if check.name == "Host address"]
    assert messages and "broadcast address" in messages[0]


def test_analyze_subnet_reports_a_usable_host_address() -> None:
    report, result = analyze_subnet("192.0.2.0/24", host="192.0.2.7")
    assert report.host_info["is_usable"] is True
    assert report.host_info["mac_address"] == "02:00:00:00:02:07"
    messages = [check.message for check in result.checks if check.name == "Host address"]
    assert messages and "usable host address" in messages[0]


def test_analyze_subnet_assigns_the_host_to_the_matching_subnet() -> None:
    report, _ = analyze_subnet("192.0.2.0/24", split_into=4, host="192.0.2.70")
    assert report.host_info["subnet"] == "192.0.2.64/26"


def test_analyze_subnet_splits_into_two_subnets() -> None:
    report, result = analyze_subnet("192.0.2.0/24", split_into=2)
    assert len(report.subnets) == 2
    assert report.subnets[0]["cidr"] == "192.0.2.0/25"
    assert report.subnets[1]["cidr"] == "192.0.2.128/25"
    assert result.summary["subnet_count"] == 2


def test_analyze_subnet_splits_an_ipv6_network() -> None:
    report, _ = analyze_subnet("2001:db8::/126", split_into=2)
    assert len(report.subnets) == 2
    assert report.subnets[0]["cidr"] == "2001:db8::/127"
    assert report.subnets[1]["cidr"] == "2001:db8::2/127"


def test_analyze_subnet_analyses_an_ipv6_host() -> None:
    report, _ = analyze_subnet("2001:db8::/126", host="2001:db8::2")
    assert report.host_info["version"] == 6
    assert report.host_info["mac_address"] is None
    assert report.host_info["is_usable"] is True


def test_analyze_subnet_rejects_a_split_into_value_below_one() -> None:
    with pytest.raises(ValidationError):
        analyze_subnet("192.0.2.0/24", split_into=0)


def test_analyze_subnet_rejects_a_split_that_is_not_a_power_of_two() -> None:
    with pytest.raises(ValidationError):
        analyze_subnet("192.0.2.0/24", split_into=3)


def test_analyze_subnet_rejects_a_split_that_does_not_fit() -> None:
    with pytest.raises(ValidationError):
        analyze_subnet("192.0.2.0/31", split_into=4)


def test_analyze_subnet_rejects_a_non_numeric_split() -> None:
    with pytest.raises(ValidationError):
        analyze_subnet("192.0.2.0/24", split_into="many")


def test_the_wildcard_mask_is_reported_for_ipv6() -> None:
    """Documented behaviour: the wildcard mask of an IPv6 network is wrong.

    Defect (reported, not fixed): ``_wildcard_mask`` in
    ``network_tools/modules/subnet.py`` (lines 115-119) converts the wildcard
    integer with ``ipaddress.ip_address()``. A value below 2**32 therefore
    becomes an IPv4 address ("0.0.0.3" for a /126) and a larger value becomes
    an IPv4 mapped IPv6 address ("::ffff:ffff:ffff:ffff" for a /64) instead of
    the correct "ffff:ffff:ffff:ffff:0:0:0:0".
    """
    report, _ = analyze_subnet("2001:db8::/126")
    assert report.wildcard_mask == "0.0.0.3"

    report, _ = analyze_subnet("2001:db8::/64")
    assert report.wildcard_mask == "::ffff:ffff:ffff:ffff"


def test_the_binary_representation_is_reported() -> None:
    report, _ = analyze_subnet("192.0.2.0/24")
    assert report.binary["network"].startswith("11000000")
    assert report.binary["netmask"].endswith("00000000")


def test_the_reverse_dns_name_is_reported() -> None:
    assert reverse_dns_name(ipaddress.ip_address("192.0.2.10")) == "10.2.0.192.in-addr.arpa"
    assert reverse_dns_name(ipaddress.ip_address("2001:db8::1")).endswith("ip6.arpa")


def test_the_derived_mac_address_is_locally_administered() -> None:
    mac = derive_mac_address(ipaddress.ip_address("192.0.2.10"))
    assert mac == "02:00:00:00:02:0a"
    assert mac.startswith("02:")

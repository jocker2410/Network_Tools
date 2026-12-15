#   File:       test_validation.py
#   Created by: jocker2410
#   Created:    2026/12/15 09:25:17 by jocker2410
#   Updated:    2026/12/15 09:25:17 by jocker2410

"""Tests for the input validation layer."""

from __future__ import annotations

import pytest

from network_tools.core.exceptions import AuthorizationError, ValidationError
from network_tools.core.models import TargetSpec
from network_tools.core.validation import (
    ensure_authorised_targets,
    is_hostname,
    parse_targets_csv,
    validate_host,
    validate_port,
    validate_timeout,
    validate_url,
)


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("example.com", "example.com"),
        ("example.com.", "example.com"),
        ("192.0.2.10", "192.0.2.10"),
        ("2001:db8::1", "2001:db8::1"),
        ("[2001:db8::1]", "2001:db8::1"),
    ],
)
def test_validate_host_accepts_valid_values(value: str, expected: str) -> None:
    assert validate_host(value) == expected


@pytest.mark.parametrize(
    "value",
    ["", "   ", "not a host", "-leading.dash.com", "exa mple.com", "host..com"],
)
def test_validate_host_rejects_invalid_values(value: str) -> None:
    with pytest.raises(ValidationError):
        validate_host(value)


def test_validate_host_rejects_non_string() -> None:
    with pytest.raises(ValidationError):
        validate_host(None)  # type: ignore[arg-type]


@pytest.mark.parametrize(("value", "expected"), [(443, 443), ("443", 443)])
def test_validate_port_accepts_valid_values(value: object, expected: int) -> None:
    assert validate_port(value) == expected


@pytest.mark.parametrize("value", [0, -1, 65536, "abc", None])
def test_validate_port_rejects_invalid_values(value: object) -> None:
    with pytest.raises(ValidationError):
        validate_port(value)  # type: ignore[arg-type]


def test_validate_timeout_rejects_non_positive_values() -> None:
    with pytest.raises(ValidationError):
        validate_timeout(0)
    with pytest.raises(ValidationError):
        validate_timeout(-5)


def test_validate_timeout_rejects_excessive_values() -> None:
    with pytest.raises(ValidationError):
        validate_timeout(1000)


def test_validate_url_adds_default_scheme() -> None:
    assert validate_url("example.com") == "https://example.com"


def test_validate_url_keeps_explicit_scheme() -> None:
    assert validate_url("http://example.com/path") == "http://example.com/path"


@pytest.mark.parametrize("value", ["ftp://example.com", "example.com:8080:not-a-url", ""])
def test_validate_url_rejects_invalid_values(value: str) -> None:
    with pytest.raises(ValidationError):
        validate_url(value)


def test_is_hostname() -> None:
    assert is_hostname("firewall.example.com")
    assert not is_hostname("192.0.2.1")
    assert not is_hostname("bad_underscore.example.com")


def test_ensure_authorised_targets_refuses_empty_list() -> None:
    with pytest.raises(AuthorizationError):
        ensure_authorised_targets([])


def test_ensure_authorised_targets_accepts_explicit_targets() -> None:
    targets = [TargetSpec(host="192.0.2.1", port=443)]
    assert ensure_authorised_targets(targets) == targets


def test_parse_targets_csv(tmp_path) -> None:
    csv_file = tmp_path / "targets.csv"
    csv_file.write_text(
        "host,port,name,protocol,expected\n"
        "192.0.2.10,443,Web,tcp,allow\n"
        "192.0.2.20,53,DNS,udp,deny\n",
        encoding="utf-8",
    )
    targets = parse_targets_csv(csv_file)
    assert len(targets) == 2
    assert targets[0].host == "192.0.2.10"
    assert targets[0].port == 443
    assert targets[0].name == "Web"
    assert targets[1].protocol == "udp"
    assert targets[1].expected == "deny"


def test_parse_targets_csv_without_header(tmp_path) -> None:
    csv_file = tmp_path / "hosts.csv"
    csv_file.write_text("192.0.2.10\n192.0.2.11\n", encoding="utf-8")
    targets = parse_targets_csv(csv_file)
    assert [target.host for target in targets] == ["192.0.2.10", "192.0.2.11"]


def test_parse_targets_csv_reports_missing_file(tmp_path) -> None:
    with pytest.raises(ValidationError):
        parse_targets_csv(tmp_path / "missing.csv")

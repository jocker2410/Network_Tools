#   File:       test_models.py
#   Created by: jocker2410
#   Created:    2026/12/15 09:25:17 by jocker2410
#   Updated:    2026/12/15 09:25:17 by jocker2410

"""Tests for the shared result models."""

from __future__ import annotations

from network_tools.core.models import (
    CheckResult,
    Confidence,
    Severity,
    Status,
    TargetSpec,
    ToolResult,
)


def test_check_result_failed_only_for_problems() -> None:
    assert not CheckResult(name="a", status=Status.OK).failed
    assert not CheckResult(name="a", status=Status.UNKNOWN).failed
    assert CheckResult(name="a", status=Status.ERROR).failed
    assert CheckResult(name="a", status=Status.WARNING).failed


def test_tool_result_ok_reflects_all_checks() -> None:
    result = ToolResult(tool="demo")
    assert result.ok
    result.add(CheckResult(name="a", status=Status.OK))
    assert result.ok
    result.add(CheckResult(name="b", status=Status.ERROR))
    assert not result.ok
    assert len(result.failed_checks) == 1


def test_tool_result_serialisation_is_json_safe() -> None:
    result = ToolResult(tool="demo", target="192.0.2.1:443")
    result.add(
        CheckResult(
            name="check",
            status=Status.WARNING,
            severity=Severity.WARNING,
            message="text",
            confidence=Confidence.LIKELY,
            details={"values": [1, 2, 3]},
        )
    )
    payload = result.to_dict()
    assert payload["tool"] == "demo"
    assert payload["ok"] is False
    assert payload["checks"][0]["status"] == "warning"
    assert payload["checks"][0]["confidence"] == "likely"
    assert payload["checks"][0]["details"]["values"] == [1, 2, 3]


def test_target_spec_endpoint_formats_ipv6() -> None:
    assert TargetSpec(host="192.0.2.1", port=443).endpoint == "192.0.2.1:443"
    assert TargetSpec(host="2001:db8::1", port=443).endpoint == "[2001:db8::1]:443"
    assert TargetSpec(host="192.0.2.1").endpoint == "192.0.2.1"


def test_target_spec_label_prefers_the_name() -> None:
    assert TargetSpec(host="192.0.2.1", name="Web").label == "Web"
    assert TargetSpec(host="192.0.2.1").label == "192.0.2.1"

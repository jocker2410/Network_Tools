#   File:       test_reporting.py
#   Created by: jocker2410
#   Created:    2026/12/15 09:25:17 by jocker2410
#   Updated:    2026/12/15 09:25:17 by jocker2410

"""Tests for the export layer."""

from __future__ import annotations

import csv
import json

from network_tools.core.models import CheckResult, Severity, Status, ToolResult
from network_tools.reporting import (
    flatten_results,
    render_html,
    results_to_dict,
    to_json,
    write_csv,
    write_html,
    write_json,
)


def _sample_result() -> ToolResult:
    result = ToolResult(tool="tls", target="example.com:443")
    result.add(
        CheckResult(
            name="Certificate validity",
            status=Status.WARNING,
            severity=Severity.WARNING,
            message="expires soon",
            details={"remaining_days": 12},
        )
    )
    return result


def test_results_to_dict_for_a_single_result() -> None:
    payload = results_to_dict(_sample_result())
    assert payload["tool"] == "tls"
    assert payload["target"] == "example.com:443"
    assert len(payload["checks"]) == 1


def test_results_to_dict_for_multiple_results() -> None:
    payload = results_to_dict([_sample_result(), _sample_result()])
    assert payload["summary"]["tools"] == 2
    assert len(payload["results"]) == 2


def test_to_json_is_valid_json() -> None:
    document = json.loads(to_json(_sample_result()))
    assert document["checks"][0]["status"] == "warning"


def test_write_json_creates_the_file(tmp_path) -> None:
    target = tmp_path / "report.json"
    write_json(_sample_result(), target)
    assert target.is_file()
    assert json.loads(target.read_text(encoding="utf-8"))["tool"] == "tls"


def test_flatten_results_adds_detail_columns() -> None:
    columns, rows = flatten_results(_sample_result())
    assert "detail_remaining_days" in columns
    assert rows[0]["detail_remaining_days"] == "12"


def test_write_csv_creates_a_valid_file(tmp_path) -> None:
    target = tmp_path / "report.csv"
    write_csv(_sample_result(), target)
    with target.open("r", encoding="utf-8-sig", newline="") as handle:
        rows = list(csv.DictReader(handle))
    assert rows[0]["check"] == "Certificate validity"
    assert rows[0]["status"] == "warning"


def test_render_html_contains_the_findings() -> None:
    document = render_html(_sample_result(), title="Test report")
    assert "Test report" in document
    assert "Certificate validity" in document
    assert "<html" in document


def test_write_html_creates_the_file(tmp_path) -> None:
    target = tmp_path / "report.html"
    write_html(_sample_result(), target)
    assert target.is_file()
    assert target.read_text(encoding="utf-8").startswith("<!DOCTYPE html>")

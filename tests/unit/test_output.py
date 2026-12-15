#   File:       test_output.py
#   Created by: jocker2410
#   Created:    2026/12/15 18:20:00 by jocker2410
#   Updated:    2026/12/15 18:20:00 by jocker2410

"""Tests for the terminal renderer."""

from __future__ import annotations

from typing import Any

import pytest
from rich.console import Console as RealConsole

from network_tools.core import output
from network_tools.core.models import CheckResult, Confidence, Severity, Status, ToolResult
from network_tools.core.output import Renderer


@pytest.fixture
def forced_colour(monkeypatch: pytest.MonkeyPatch) -> None:
    """Make rich emit ANSI sequences even when the output is not a terminal."""

    def factory(*args: Any, **kwargs: Any) -> RealConsole:
        kwargs["force_terminal"] = True
        return RealConsole(*args, **kwargs)

    monkeypatch.setattr(output, "Console", factory)


def _check(**overrides: Any) -> CheckResult:
    """Return a check result with sensible defaults."""
    payload: dict[str, Any] = {
        "name": "Certificate validity",
        "status": Status.OK,
        "severity": Severity.OK,
        "message": "the certificate is valid",
        "confidence": Confidence.CONFIRMED,
    }
    payload.update(overrides)
    return CheckResult(**payload)


def _result(*checks: CheckResult) -> ToolResult:
    """Return a tool result that carries the given checks."""
    result = ToolResult(tool="tls", target="example.com:443")
    for check in checks:
        result.add(check)
    return result


# ----------------------------------------------------------------------
# banner
# ----------------------------------------------------------------------
def test_banner_prints_the_title(capsys: pytest.CaptureFixture[str]) -> None:
    Renderer().banner("TLS Certificate Analyzer")
    assert "TLS Certificate Analyzer" in capsys.readouterr().out


def test_banner_prints_the_subtitle(capsys: pytest.CaptureFixture[str]) -> None:
    Renderer().banner("Title", "subtitle line")
    assert "subtitle line" in capsys.readouterr().out


def test_banner_is_suppressed_in_quiet_mode(capsys: pytest.CaptureFixture[str]) -> None:
    Renderer(quiet=True).banner("Title", "subtitle line")
    assert capsys.readouterr().out == ""


# ----------------------------------------------------------------------
# simple messages
# ----------------------------------------------------------------------
def test_info_prints_the_message(capsys: pytest.CaptureFixture[str]) -> None:
    Renderer().info("an informational message")
    assert "an informational message" in capsys.readouterr().out


def test_note_prints_the_message(capsys: pytest.CaptureFixture[str]) -> None:
    Renderer().note("a muted hint")
    assert "a muted hint" in capsys.readouterr().out


def test_warn_prints_the_message(capsys: pytest.CaptureFixture[str]) -> None:
    Renderer().warn("a warning")
    assert "a warning" in capsys.readouterr().out


def test_error_prints_the_message(capsys: pytest.CaptureFixture[str]) -> None:
    Renderer().error("an error")
    assert "an error" in capsys.readouterr().out


def test_success_prints_the_message(capsys: pytest.CaptureFixture[str]) -> None:
    Renderer().success("everything is fine")
    assert "everything is fine" in capsys.readouterr().out


def test_action_prints_the_action_marker(capsys: pytest.CaptureFixture[str]) -> None:
    Renderer().action("restart the service")
    output_text = capsys.readouterr().out
    assert "[ACTION]" in output_text
    assert "restart the service" in output_text


def test_rule_prints_a_separator(capsys: pytest.CaptureFixture[str]) -> None:
    Renderer().rule("section")
    assert capsys.readouterr().out.strip() != ""


def test_rule_without_a_title_still_prints(capsys: pytest.CaptureFixture[str]) -> None:
    Renderer().rule()
    assert capsys.readouterr().out.strip() != ""


def test_credentials_are_removed_from_the_output(capsys: pytest.CaptureFixture[str]) -> None:
    Renderer().info("Authorization: Bearer super-secret-token-value")
    output_text = capsys.readouterr().out
    assert "super-secret-token-value" not in output_text
    assert "***" in output_text


# ----------------------------------------------------------------------
# fields
# ----------------------------------------------------------------------
def test_fields_render_label_and_value(capsys: pytest.CaptureFixture[str]) -> None:
    Renderer().fields([("Target", "example.com:443"), ("Protocol", "TLS 1.3")])
    output_text = capsys.readouterr().out
    assert "Target" in output_text
    assert "example.com:443" in output_text
    assert "Protocol" in output_text
    assert "TLS 1.3" in output_text


def test_fields_with_a_title_render_the_title(capsys: pytest.CaptureFixture[str]) -> None:
    Renderer().fields([("Target", "example.com")], title="Connection details")
    assert "Connection details" in capsys.readouterr().out


def test_fields_without_rows_print_nothing(capsys: pytest.CaptureFixture[str]) -> None:
    Renderer().fields([])
    assert capsys.readouterr().out == ""


# ----------------------------------------------------------------------
# table
# ----------------------------------------------------------------------
def test_table_renders_the_columns_and_the_rows(capsys: pytest.CaptureFixture[str]) -> None:
    Renderer().table(["Target", "Status"], [["example.com", "open"], ["other.net", "closed"]])
    output_text = capsys.readouterr().out
    assert "Target" in output_text
    assert "Status" in output_text
    assert "example.com" in output_text
    assert "closed" in output_text


def test_table_with_a_title_renders_the_title(capsys: pytest.CaptureFixture[str]) -> None:
    Renderer().table(["Target"], [["example.com"]], title="Reachability")
    assert "Reachability" in capsys.readouterr().out


def test_table_without_rows_prints_a_placeholder(capsys: pytest.CaptureFixture[str]) -> None:
    Renderer().table(["Target"], [])
    assert "(no rows)" in capsys.readouterr().out


def test_table_applies_the_row_styles(
    forced_colour: None, capsys: pytest.CaptureFixture[str]
) -> None:
    Renderer().table(
        ["Target", "Status"],
        [["a", "open"], ["b", "closed"], ["c", "unknown"]],
        row_styles=["green", "red", "yellow"],
    )
    output_text = capsys.readouterr().out
    assert "\x1b[32m" in output_text
    assert "\x1b[31m" in output_text
    assert "\x1b[33m" in output_text


def test_table_without_row_styles_uses_no_colour(
    forced_colour: None, capsys: pytest.CaptureFixture[str]
) -> None:
    Renderer().table(["Target"], [["a"]])
    assert "\x1b[32m" not in capsys.readouterr().out


# ----------------------------------------------------------------------
# check
# ----------------------------------------------------------------------
def test_check_renders_the_severity_tag_and_the_message(
    capsys: pytest.CaptureFixture[str],
) -> None:
    Renderer().check(_check())
    output_text = capsys.readouterr().out
    assert "[OK]" in output_text
    assert "Certificate validity" in output_text
    assert "the certificate is valid" in output_text


@pytest.mark.parametrize(
    ("severity", "tag"),
    [
        (Severity.INFO, "[..]"),
        (Severity.WARNING, "[WARN]"),
        (Severity.ERROR, "[FAIL]"),
        (Severity.CRITICAL, "[CRIT]"),
    ],
)
def test_check_renders_every_severity_tag(
    severity: Severity, tag: str, capsys: pytest.CaptureFixture[str]
) -> None:
    Renderer().check(_check(severity=severity))
    assert tag in capsys.readouterr().out


def test_check_with_a_likely_confidence_adds_a_hint(capsys: pytest.CaptureFixture[str]) -> None:
    Renderer().check(_check(confidence=Confidence.LIKELY))
    output_text = capsys.readouterr().out
    assert "confirmed observation" in output_text
    assert "verify with an additional measurement point" in output_text


def test_check_with_an_indicative_confidence_adds_a_hint(
    capsys: pytest.CaptureFixture[str],
) -> None:
    Renderer().check(_check(confidence=Confidence.INDICATIVE))
    assert "indication only" in capsys.readouterr().out


def test_check_with_a_likely_confidence_uses_the_fallback_hint(
    capsys: pytest.CaptureFixture[str],
) -> None:
    Renderer().check(_check(confidence=Confidence.LIKELY))
    assert "verify with an additional measurement point" in capsys.readouterr().out


def test_confirmed_check_with_a_recommendation_prints_an_action(
    capsys: pytest.CaptureFixture[str],
) -> None:
    Renderer().check(_check(recommendation="renew the certificate"))
    output_text = capsys.readouterr().out
    assert "[ACTION]" in output_text
    assert "renew the certificate" in output_text


def test_confirmed_check_without_a_recommendation_prints_no_action(
    capsys: pytest.CaptureFixture[str],
) -> None:
    Renderer().check(_check())
    assert "[ACTION]" not in capsys.readouterr().out


# ----------------------------------------------------------------------
# phase
# ----------------------------------------------------------------------
def test_phase_renders_the_status_and_the_detail(capsys: pytest.CaptureFixture[str]) -> None:
    Renderer().phase("TLS handshake", Status.OK, "1.2.3.4")
    output_text = capsys.readouterr().out
    assert "TLS handshake" in output_text
    assert "1.2.3.4" in output_text


def test_phase_without_a_detail_omits_it(capsys: pytest.CaptureFixture[str]) -> None:
    Renderer().phase("DNS resolution", Status.OK)
    assert "DNS resolution" in capsys.readouterr().out


@pytest.mark.parametrize(
    ("status", "marker"),
    [
        (Status.OK, "OK"),
        (Status.WARNING, "WARN"),
        (Status.ERROR, "FAIL"),
        (Status.UNKNOWN, "----"),
    ],
)
def test_phase_renders_every_status(
    status: Status, marker: str, capsys: pytest.CaptureFixture[str]
) -> None:
    Renderer().phase("layer", status)
    assert marker in capsys.readouterr().out


# ----------------------------------------------------------------------
# summary
# ----------------------------------------------------------------------
def test_summary_counts_the_checks_by_status(capsys: pytest.CaptureFixture[str]) -> None:
    result = _result(
        _check(name="a", status=Status.OK),
        _check(name="b", status=Status.WARNING),
        _check(name="c", status=Status.WARNING),
    )
    Renderer().summary(result)
    output_text = capsys.readouterr().out
    assert "1 ok" in output_text
    assert "2 warning" in output_text


def test_summary_without_checks_reports_that_nothing_was_executed(
    capsys: pytest.CaptureFixture[str],
) -> None:
    Renderer().summary(_result())
    assert "no checks executed" in capsys.readouterr().out


def test_summary_appends_the_extra_information(capsys: pytest.CaptureFixture[str]) -> None:
    Renderer().summary(_result(_check()), extra="42 ms")
    assert "42 ms" in capsys.readouterr().out


# ----------------------------------------------------------------------
# colour handling
# ----------------------------------------------------------------------
def test_coloured_output_contains_ansi_sequences(
    forced_colour: None, capsys: pytest.CaptureFixture[str]
) -> None:
    Renderer(color=True).success("all good")
    assert "\x1b[1;32m" in capsys.readouterr().out


def test_output_without_colour_contains_no_colour_sequences(
    forced_colour: None, capsys: pytest.CaptureFixture[str]
) -> None:
    Renderer(color=False).success("all good")
    assert "\x1b[1;32m" not in capsys.readouterr().out


# ----------------------------------------------------------------------
# plain text fallback
# ----------------------------------------------------------------------
@pytest.fixture
def without_rich(monkeypatch: pytest.MonkeyPatch) -> None:
    """Pretend that rich is not installed."""
    monkeypatch.setattr(output, "RICH_AVAILABLE", False)
    monkeypatch.setattr(output, "Console", None)
    monkeypatch.setattr(output, "Table", None)


def test_fallback_banner_prints_the_title(
    without_rich: None, capsys: pytest.CaptureFixture[str]
) -> None:
    Renderer().banner("Title", "subtitle")
    output_text = capsys.readouterr().out
    assert "Title" in output_text
    assert "subtitle" in output_text


def test_fallback_banner_without_a_subtitle(
    without_rich: None, capsys: pytest.CaptureFixture[str]
) -> None:
    Renderer().banner("Title")
    assert "Title" in capsys.readouterr().out


def test_fallback_info_prints_the_plain_message(
    without_rich: None, capsys: pytest.CaptureFixture[str]
) -> None:
    Renderer().info("plain message")
    assert "plain message" in capsys.readouterr().out


def test_fallback_fields_render_label_and_value(
    without_rich: None, capsys: pytest.CaptureFixture[str]
) -> None:
    Renderer().fields([("Target", "example.com")])
    output_text = capsys.readouterr().out
    assert "Target" in output_text
    assert "example.com" in output_text


def test_fallback_fields_with_a_title_print_the_title(
    without_rich: None, capsys: pytest.CaptureFixture[str]
) -> None:
    Renderer().fields([("Target", "example.com")], title="Details")
    assert "Details" in capsys.readouterr().out


def test_fallback_table_renders_the_columns_and_the_rows(
    without_rich: None, capsys: pytest.CaptureFixture[str]
) -> None:
    Renderer().table(["Target", "Status"], [["example.com", "open"]], title="Reachability")
    output_text = capsys.readouterr().out
    assert "Reachability" in output_text
    assert "Target" in output_text
    assert "example.com" in output_text


def test_fallback_table_without_a_title(
    without_rich: None, capsys: pytest.CaptureFixture[str]
) -> None:
    Renderer().table(["Target"], [["example.com"]])
    output_text = capsys.readouterr().out
    assert "Target" in output_text
    assert "example.com" in output_text


def test_fallback_check_prints_the_message(
    without_rich: None, capsys: pytest.CaptureFixture[str]
) -> None:
    Renderer().check(_check())
    output_text = capsys.readouterr().out
    assert "[OK]" in output_text
    assert "Certificate validity" in output_text


def test_fallback_rule_prints_a_separator(
    without_rich: None, capsys: pytest.CaptureFixture[str]
) -> None:
    Renderer().rule("section")
    assert "section" in capsys.readouterr().out


def test_fallback_phase_prints_the_name(
    without_rich: None, capsys: pytest.CaptureFixture[str]
) -> None:
    Renderer().phase("DNS resolution", Status.OK, "resolved")
    output_text = capsys.readouterr().out
    assert "DNS resolution" in output_text
    assert "resolved" in output_text

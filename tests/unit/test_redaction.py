#   File:       test_redaction.py
#   Created by: jocker2410
#   Created:    2026/12/15 12:20:00 by jocker2410
#   Updated:    2026/12/15 12:20:00 by jocker2410

"""Tests for the central redaction component."""

from __future__ import annotations

import logging

from network_tools.core.logging import RedactingFilter
from network_tools.core.models import CheckResult, Severity, Status, ToolResult
from network_tools.core.redaction import (
    REDACTED,
    mask,
    redact_headers,
    redact_mapping,
    redact_text,
    redact_url,
)

SECRET = "s3cr3t-token-value-9876"


def test_mask_replaces_the_complete_value() -> None:
    assert mask(SECRET) == REDACTED
    assert mask("") == ""
    assert mask(None) == ""


def test_mask_can_keep_the_last_characters() -> None:
    assert mask(SECRET, keep=4).endswith("9876")
    assert SECRET not in mask(SECRET, keep=4)


def test_redact_headers_masks_the_sensitive_headers() -> None:
    headers = {
        "Authorization": f"Bearer {SECRET}",
        "Cookie": f"session={SECRET}",
        "Set-Cookie": f"session={SECRET}",
        "X-Api-Key": SECRET,
        "User-Agent": "nettools/0.2",
    }
    redacted = redact_headers(headers)
    assert redacted["Authorization"] == REDACTED
    assert redacted["Cookie"] == REDACTED
    assert redacted["Set-Cookie"] == REDACTED
    assert redacted["X-Api-Key"] == REDACTED
    assert redacted["User-Agent"] == "nettools/0.2"


def test_redact_url_removes_the_password() -> None:
    redacted = redact_url("http://user:secret@proxy.example.com:3128/path")
    assert "secret" not in redacted
    assert "user" in redacted


def test_redact_url_masks_the_sensitive_parameters() -> None:
    redacted = redact_url("https://host.example.com/api?token=abc123&page=2")
    assert "abc123" not in redacted
    assert "page=2" in redacted


def test_redact_text_masks_a_bearer_token() -> None:
    assert SECRET not in redact_text(f"Authorization: Bearer {SECRET}")


def test_redact_text_masks_an_authorization_header() -> None:
    assert SECRET not in redact_text(f"authorization={SECRET}")


def test_redact_text_masks_a_cookie() -> None:
    assert SECRET not in redact_text(f"Cookie: session={SECRET}")


def test_redact_text_masks_a_token_assignment() -> None:
    assert SECRET not in redact_text(f"api_key={SECRET}")
    assert SECRET not in redact_text(f'password="{SECRET}"')


def test_redact_text_masks_credentials_inside_a_url() -> None:
    assert "hunter2" not in redact_text("connecting to http://admin:hunter2@192.0.2.1/")


def test_redact_text_keeps_harmless_text() -> None:
    text = "The connection to 192.0.2.10:443 was established."
    assert redact_text(text) == text


def test_redact_mapping_masks_nested_values() -> None:
    payload = {
        "url": f"https://host.example.com/?token={SECRET}",
        "headers": {"Authorization": f"Bearer {SECRET}"},
        "items": [f"password={SECRET}"],
        "count": 3,
    }
    redacted = redact_mapping(payload)
    assert SECRET not in str(redacted)
    assert redacted["count"] == 3


def test_tool_result_export_is_redacted() -> None:
    result = ToolResult(tool="http", target=f"https://host.example.com/?token={SECRET}")
    result.add(
        CheckResult(
            name="Request",
            status=Status.OK,
            severity=Severity.INFO,
            message=f"sent Authorization: Bearer {SECRET}",
            details={"cookie": f"session={SECRET}"},
        )
    )
    payload = result.to_dict()
    assert SECRET not in str(payload)


def test_redacting_filter_cleans_the_log_record() -> None:
    record = logging.LogRecord(
        name="network_tools.test",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg=f"using token={SECRET}",
        args=None,
        exc_info=None,
    )
    RedactingFilter().filter(record)
    assert SECRET not in str(record.msg)


def test_redacting_filter_cleans_the_log_arguments() -> None:
    record = logging.LogRecord(
        name="network_tools.test",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg="proxy %s",
        args=(f"http://user:{SECRET}@proxy.example.com",),
        exc_info=None,
    )
    RedactingFilter().filter(record)
    assert SECRET not in str(record.args)

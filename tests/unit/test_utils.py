#   File:       test_utils.py
#   Created by: jocker2410
#   Created:    2026/12/15 18:20:00 by jocker2410
#   Updated:    2026/12/15 18:20:00 by jocker2410

"""Tests for the shared helper functions."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta, timezone

import pytest

from network_tools.core.utils import (
    ensure_utc,
    format_bytes,
    format_duration,
    humanize_ttl,
    json_safe,
    percentile,
    utc_now,
)


# ----------------------------------------------------------------------
# utc_now / ensure_utc
# ----------------------------------------------------------------------
def test_utc_now_returns_a_timezone_aware_utc_datetime() -> None:
    now = utc_now()
    assert now.tzinfo is not None
    assert now.utcoffset() == timedelta(0)


def test_utc_now_is_close_to_the_current_time() -> None:
    before = datetime.now(UTC)
    now = utc_now()
    after = datetime.now(UTC)
    assert before <= now <= after


def test_ensure_utc_treats_a_naive_datetime_as_utc() -> None:
    naive = datetime(2026, 12, 15, 18, 20, 0)
    normalised = ensure_utc(naive)
    assert normalised.tzinfo is UTC
    assert normalised.hour == 18


def test_ensure_utc_converts_an_aware_datetime_to_utc() -> None:
    aware = datetime(2026, 12, 15, 20, 20, 0, tzinfo=timezone(timedelta(hours=2)))
    normalised = ensure_utc(aware)
    assert normalised.tzinfo is UTC
    assert normalised.hour == 18


def test_ensure_utc_keeps_a_utc_datetime_unchanged() -> None:
    aware = datetime(2026, 12, 15, 18, 20, 0, tzinfo=UTC)
    assert ensure_utc(aware) == aware


# ----------------------------------------------------------------------
# format_duration
# ----------------------------------------------------------------------
def test_format_duration_renders_milliseconds() -> None:
    assert format_duration(0.5) == "500 ms"
    assert format_duration(0.25) == "250 ms"


def test_format_duration_renders_zero_as_milliseconds() -> None:
    assert format_duration(0) == "0 ms"


def test_format_duration_clamps_negative_values_to_zero() -> None:
    assert format_duration(-12.5) == "0 ms"


def test_format_duration_renders_seconds() -> None:
    assert format_duration(1.5) == "1.50 s"
    assert format_duration(59.99) == "59.99 s"


def test_format_duration_renders_minutes_and_seconds() -> None:
    assert format_duration(60) == "1 min 0 s"
    assert format_duration(65.4) == "1 min 5 s"


def test_format_duration_renders_hours_and_minutes() -> None:
    assert format_duration(3600) == "1 h 0 min"
    assert format_duration(3660) == "1 h 1 min"


def test_format_duration_renders_days_and_hours() -> None:
    assert format_duration(90000) == "1 d 1 h"
    assert format_duration(176400) == "2 d 1 h"


# ----------------------------------------------------------------------
# format_bytes
# ----------------------------------------------------------------------
def test_format_bytes_renders_plain_bytes() -> None:
    assert format_bytes(0) == "0 B"
    assert format_bytes(512) == "512 B"


def test_format_bytes_truncates_a_fractional_byte_count() -> None:
    assert format_bytes(1023.9) == "1023 B"


def test_format_bytes_renders_binary_units() -> None:
    assert format_bytes(1024) == "1.0 KiB"
    assert format_bytes(1536) == "1.5 KiB"
    assert format_bytes(1024**2) == "1.0 MiB"
    assert format_bytes(1024**3) == "1.0 GiB"
    assert format_bytes(1024**4) == "1.0 TiB"


def test_format_bytes_stops_at_the_largest_unit() -> None:
    assert format_bytes(1024**5) == "1024.0 TiB"


def test_format_bytes_keeps_the_sign_of_a_negative_value() -> None:
    assert format_bytes(-1024) == "-1.0 KiB"
    assert format_bytes(-10) == "-10 B"


def test_format_bytes_rejects_none() -> None:
    with pytest.raises(TypeError):
        format_bytes(None)  # type: ignore[arg-type]


# ----------------------------------------------------------------------
# humanize_ttl
# ----------------------------------------------------------------------
def test_humanize_ttl_renders_minutes() -> None:
    assert humanize_ttl(0) == "0 minutes"
    assert humanize_ttl(60) == "1 minutes"
    assert humanize_ttl(3599) == "59 minutes"


def test_humanize_ttl_renders_hours() -> None:
    assert humanize_ttl(3600) == "1 hours"
    assert humanize_ttl(7200) == "2 hours"


def test_humanize_ttl_renders_days() -> None:
    assert humanize_ttl(86400) == "1 days"


def test_humanize_ttl_renders_days_and_hours() -> None:
    assert humanize_ttl(90000) == "1 days, 1 hours"


def test_humanize_ttl_clamps_negative_values_to_zero() -> None:
    assert humanize_ttl(-5000) == "0 minutes"


# ----------------------------------------------------------------------
# percentile
# ----------------------------------------------------------------------
def test_percentile_returns_zero_for_an_empty_list() -> None:
    assert percentile([], 50) == 0.0
    assert percentile([], 95) == 0.0


def test_percentile_returns_the_only_value_for_a_single_entry() -> None:
    assert percentile([4.5], 99) == 4.5


def test_percentile_interpolates_linearly() -> None:
    assert percentile([1.0, 2.0, 3.0, 4.0], 50) == 2.5


def test_percentile_returns_the_minimum_and_the_maximum() -> None:
    assert percentile([1.0, 2.0, 3.0, 4.0], 0) == 1.0
    assert percentile([1.0, 2.0, 3.0, 4.0], 100) == 4.0


def test_percentile_returns_the_exact_middle_value() -> None:
    assert percentile([1.0, 2.0, 3.0], 50) == 2.0


# ----------------------------------------------------------------------
# json_safe
# ----------------------------------------------------------------------
def test_json_safe_keeps_primitive_values() -> None:
    assert json_safe("text") == "text"
    assert json_safe(42) == 42
    assert json_safe(4.5) == 4.5
    assert json_safe(True) is True
    assert json_safe(None) is None


def test_json_safe_converts_a_datetime_to_an_iso_string() -> None:
    value = datetime(2026, 12, 15, 18, 20, 0, tzinfo=UTC)
    assert json_safe(value) == value.isoformat()


def test_json_safe_converts_a_naive_datetime_to_utc() -> None:
    assert json_safe(datetime(2026, 12, 15, 18, 20, 0)).endswith("+00:00")


def test_json_safe_converts_the_keys_of_a_mapping_to_strings() -> None:
    assert json_safe({1: "a", "b": 2}) == {"1": "a", "b": 2}


def test_json_safe_converts_sequences_to_lists() -> None:
    assert json_safe((1, 2)) == [1, 2]
    assert json_safe([1, 2]) == [1, 2]
    assert json_safe({"only"}) == ["only"]


def test_json_safe_converts_unknown_objects_to_strings() -> None:
    class Opaque:
        def __str__(self) -> str:
            return "opaque"

    assert json_safe(Opaque()) == "opaque"


def test_json_safe_recurses_into_nested_structures() -> None:
    payload = {"outer": [{"inner": datetime(2026, 12, 15, tzinfo=UTC)}]}
    converted = json_safe(payload)
    assert isinstance(converted["outer"][0]["inner"], str)

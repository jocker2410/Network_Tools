#   File:       utils.py
#   Created by: jocker2410
#   Created:    2026/12/15 09:25:17 by jocker2410
#   Updated:    2026/12/15 09:25:17 by jocker2410

"""Small, dependency free helpers shared by the modules."""

from __future__ import annotations

import math
from datetime import UTC, datetime
from typing import Any

__all__ = [
    "ensure_utc",
    "format_bytes",
    "format_duration",
    "humanize_ttl",
    "percentile",
    "utc_now",
]


def utc_now() -> datetime:
    """Return the current time as a timezone-aware UTC datetime.

    All expiry and latency calculations inside the toolkit are based on this
    function so that local clock skew or DST changes can never influence the
    result.
    """
    return datetime.now(UTC)


def ensure_utc(value: datetime) -> datetime:
    """Normalise a naive datetime to UTC, treating it as already being UTC."""
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def format_duration(seconds: float) -> str:
    """Render a duration in a compact human readable form."""
    seconds = max(0.0, float(seconds))
    if seconds < 1:
        return f"{seconds * 1000:.0f} ms"
    if seconds < 60:
        return f"{seconds:.2f} s"
    minutes, rest = divmod(seconds, 60)
    if minutes < 60:
        return f"{int(minutes)} min {rest:.0f} s"
    hours, minutes = divmod(int(minutes), 60)
    if hours < 24:
        return f"{hours} h {minutes} min"
    days, hours = divmod(hours, 24)
    return f"{days} d {hours} h"


def format_bytes(size: float) -> str:
    """Render a byte count with a binary unit suffix."""
    units = ("B", "KiB", "MiB", "GiB", "TiB")
    value = float(size)
    for unit in units:
        if abs(value) < 1024.0 or unit == units[-1]:
            return f"{value:.1f} {unit}" if unit != "B" else f"{int(value)} B"
        value /= 1024.0
    return f"{value:.1f} TiB"


def humanize_ttl(seconds: float) -> str:
    """Render a remaining validity in days and hours."""
    seconds = max(0.0, float(seconds))
    days, rest = divmod(int(seconds), 86400)
    hours = rest // 3600
    if days and hours:
        return f"{days} days, {hours} hours"
    if days:
        return f"{days} days"
    if hours:
        return f"{hours} hours"
    return f"{int(rest // 60)} minutes"


def percentile(values: list[float], percent: float) -> float:
    """Return the linear interpolated percentile of ``values``."""
    if not values:
        return 0.0
    ordered = sorted(values)
    if len(ordered) == 1:
        return float(ordered[0])
    rank = (percent / 100.0) * (len(ordered) - 1)
    low = math.floor(rank)
    high = math.ceil(rank)
    if low == high:
        return float(ordered[int(rank)])
    weight = rank - low
    return float(ordered[low] * (1 - weight) + ordered[high] * weight)


def json_safe(value: Any) -> Any:
    """Convert ``value`` into something that is safe to serialise to JSON."""
    if isinstance(value, datetime):
        return ensure_utc(value).isoformat()
    if isinstance(value, dict):
        return {str(k): json_safe(v) for k, v in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [json_safe(v) for v in value]
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return str(value)

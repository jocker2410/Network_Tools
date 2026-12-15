#   File:       csv_export.py
#   Created by: jocker2410
#   Created:    2026/12/15 09:25:17 by jocker2410
#   Updated:    2026/12/15 09:25:17 by jocker2410

"""CSV export.

Every check of a result becomes one row. Module specific payloads are added as
additional columns so that the export stays useful for further processing in a
spreadsheet or in a monitoring system.
"""

from __future__ import annotations

import csv
from pathlib import Path
from typing import Any

from network_tools.core.models import ToolResult

__all__ = ["flatten_results", "write_csv"]


def _stringify(value: Any) -> str:
    if isinstance(value, (list, tuple, set)):
        return ", ".join(str(item) for item in value)
    if isinstance(value, dict):
        return ", ".join(f"{key}={item}" for key, item in value.items())
    return "" if value is None else str(value)


def flatten_results(
    results: ToolResult | list[ToolResult],
) -> tuple[list[str], list[dict[str, str]]]:
    """Flatten results into CSV columns and rows."""
    items = [results] if isinstance(results, ToolResult) else list(results)
    extra_columns: list[str] = []
    rows: list[dict[str, str]] = []
    for result in items:
        for check in result.checks:
            row: dict[str, str] = {
                "tool": result.tool,
                "target": result.target,
                "check": check.name,
                "status": check.status.value,
                "severity": check.severity.value,
                "confidence": check.confidence.value,
                "message": check.message,
                "recommendation": check.recommendation or "",
                "duration_ms": "" if check.duration_ms is None else f"{check.duration_ms:.2f}",
            }
            for key, value in check.details.items():
                column = f"detail_{key}"
                if column not in extra_columns:
                    extra_columns.append(column)
                row[column] = _stringify(value)
            rows.append(row)
    columns = [
        "tool",
        "target",
        "check",
        "status",
        "severity",
        "confidence",
        "message",
        "recommendation",
        "duration_ms",
        *extra_columns,
    ]
    return columns, rows


def write_csv(results: ToolResult | list[ToolResult], path: str | Path) -> Path:
    """Write results to a CSV file and return the written path."""
    target = Path(path)
    if target.parent and not target.parent.exists():
        target.parent.mkdir(parents=True, exist_ok=True)
    columns, rows = flatten_results(results)
    with target.open("w", encoding="utf-8-sig", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=columns, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)
    return target

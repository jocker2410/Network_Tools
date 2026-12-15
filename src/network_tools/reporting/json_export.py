#   File:       json_export.py
#   Created by: jocker2410
#   Created:    2026/12/15 09:25:17 by jocker2410
#   Updated:    2026/12/15 09:25:17 by jocker2410

"""JSON export."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from network_tools.core.models import ToolResult

__all__ = ["results_to_dict", "to_json", "write_json"]


def results_to_dict(results: ToolResult | list[ToolResult]) -> dict[str, Any]:
    """Return a JSON serialisable document for one or many results."""
    if isinstance(results, ToolResult):
        payload: dict[str, Any] = results.to_dict()
    else:
        payload = {
            "tool": "nettools",
            "generated_at": results[0].to_dict()["generated_at"] if results else None,
            "ok": all(result.ok for result in results),
            "summary": {
                "tools": len(results),
                "checks": sum(len(result.checks) for result in results),
                "failed": sum(len(result.failed_checks) for result in results),
            },
            "results": [result.to_dict() for result in results],
        }
    return payload


def to_json(results: ToolResult | list[ToolResult], indent: int = 2) -> str:
    """Serialise results into a JSON string."""
    return json.dumps(results_to_dict(results), indent=indent, ensure_ascii=False, default=str)


def write_json(results: ToolResult | list[ToolResult], path: str | Path, indent: int = 2) -> Path:
    """Write results to a JSON file and return the written path."""
    target = Path(path)
    if target.parent and not target.parent.exists():
        target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(to_json(results, indent=indent) + "\n", encoding="utf-8")
    return target

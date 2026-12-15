#   File:       html_export.py
#   Created by: jocker2410
#   Created:    2026/12/15 09:25:17 by jocker2410
#   Updated:    2026/12/15 09:25:17 by jocker2410

"""HTML report export.

The report is a self contained file that renders without any external assets,
so it can be attached to a change ticket or archived as evidence.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from network_tools.core.models import ToolResult

__all__ = ["render_html", "write_html"]

_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{ title }}</title>
<style>
  :root {
    --bg: #0f1115; --panel: #171a21; --border: #262b36; --text: #e6e9ef;
    --muted: #8b93a7; --ok: #3fb950; --info: #58a6ff; --warn: #d29922;
    --error: #f85149; --critical: #ff7b72;
  }
  * { box-sizing: border-box; }
  body { margin: 0; padding: 32px; background: var(--bg); color: var(--text);
         font-family: "Segoe UI", Roboto, Helvetica, Arial, sans-serif; font-size: 14px; }
  h1 { font-size: 20px; margin: 0 0 4px; }
  .meta { color: var(--muted); margin-bottom: 24px; font-size: 12px; }
  .panel { background: var(--panel); border: 1px solid var(--border); border-radius: 8px;
           padding: 18px 20px; margin-bottom: 18px; }
  .panel h2 { font-size: 13px; text-transform: uppercase; letter-spacing: .08em;
              color: var(--muted); margin: 0 0 14px; font-weight: 600; }
  table { width: 100%; border-collapse: collapse; }
  th { text-align: left; font-weight: 600; color: var(--muted); font-size: 12px;
       border-bottom: 1px solid var(--border); padding: 8px 10px; }
  td { padding: 8px 10px; border-bottom: 1px solid var(--border); vertical-align: top; }
  tr:last-child td { border-bottom: none; }
  code { background: #0b0d11; padding: 2px 6px; border-radius: 4px; font-size: 12px; }
  .tag { display: inline-block; padding: 2px 8px; border-radius: 10px; font-size: 11px;
         font-weight: 700; letter-spacing: .04em; }
  .ok { background: rgba(63,185,80,.15); color: var(--ok); }
  .info { background: rgba(88,166,255,.15); color: var(--info); }
  .warning { background: rgba(210,153,34,.15); color: var(--warn); }
  .error { background: rgba(248,81,73,.15); color: var(--error); }
  .critical { background: rgba(255,123,114,.18); color: var(--critical); }
  .unknown, .skipped { background: rgba(139,147,167,.15); color: var(--muted); }
  .muted { color: var(--muted); }
  .action { margin-top: 6px; color: #d2a8ff; font-size: 12px; }
  ul.kv { list-style: none; margin: 0; padding: 0; }
  ul.kv li { display: flex; gap: 12px; padding: 5px 0; border-bottom: 1px solid var(--border); }
  ul.kv li:last-child { border-bottom: none; }
  ul.kv .k { color: var(--muted); min-width: 220px; }
  footer { color: var(--muted); font-size: 11px; margin-top: 8px; }
</style>
</head>
<body>
<h1>{{ title }}</h1>
<div class="meta">Generated {{ generated_at }} by nettools {{ version }} &middot; {{ tool }}</div>
{% for result in results %}
<div class="panel">
  <h2>{{ result.tool }} &mdash; {{ result.target or "report" }}</h2>
  {% if result.error %}
  <p class="tag error">ERROR</p><p>{{ result.error }}</p>
  {% endif %}
  {% if result.checks %}
  <table>
    <tr><th>Check</th><th>Status</th><th>Severity</th><th>Finding</th><th>Confidence</th></tr>
    {% for check in result.checks %}
    <tr>
      <td>{{ check.name }}</td>
      <td><span class="tag {{ check.status }}">{{ check.status }}</span></td>
      <td><span class="tag {{ check.severity }}">{{ check.severity }}</span></td>
      <td>
        {{ check.message }}
        {% if check.recommendation %}
        <div class="action">[ACTION] {{ check.recommendation }}</div>
        {% endif %}
      </td>
      <td class="muted">{{ check.confidence }}</td>
    </tr>
    {% endfor %}
  </table>
  {% else %}
  <p class="muted">No checks were executed.</p>
  {% endif %}
</div>
{% if result.data %}
<div class="panel">
  <h2>Details</h2>
  <ul class="kv">
  {% for key, value in result.data.items() %}
    <li><span class="k">{{ key }}</span><span>{{ value }}</span></li>
  {% endfor %}
  </ul>
</div>
{% endif %}
{% endfor %}
<footer>nettools &mdash; Network Tools Professional Troubleshooting Toolkit</footer>
</body>
</html>
"""


def _flatten(data: dict[str, Any]) -> dict[str, Any]:
    flat: dict[str, Any] = {}
    for key, value in data.items():
        if isinstance(value, (list, tuple, set)):
            flat[key] = ", ".join(str(item) for item in value)
        elif isinstance(value, dict):
            flat[key] = ", ".join(f"{k}={v}" for k, v in value.items())
        else:
            flat[key] = value
    return flat


def render_html(results: ToolResult | list[ToolResult], title: str | None = None) -> str:
    """Render results into a standalone HTML document."""
    items = [results] if isinstance(results, ToolResult) else list(results)
    from network_tools import __version__

    prepared = []
    for result in items:
        payload = result.to_dict()
        payload["data"] = _flatten(payload.get("data", {}))
        prepared.append(payload)
    context = {
        "title": title or "Network Tools Report",
        "version": __version__,
        "tool": ", ".join(sorted({result.tool for result in items})),
        "generated_at": items[0].to_dict()["generated_at"] if items else "",
        "results": prepared,
    }
    try:
        from jinja2 import Template

        return Template(_TEMPLATE).render(**context)
    except ImportError:  # pragma: no cover - Jinja2 is a hard dependency
        return _fallback_render(context)


def _fallback_render(context: dict[str, Any]) -> str:  # pragma: no cover - safety net
    """Minimal renderer used when Jinja2 is unavailable."""
    lines = [f"<h1>{context['title']}</h1>", f"<p>{context['generated_at']}</p>"]
    for result in context["results"]:
        lines.append(f"<h2>{result['tool']} - {result['target']}</h2><ul>")
        for check in result["checks"]:
            lines.append(f"<li>[{check['severity']}] {check['name']}: {check['message']}</li>")
        lines.append("</ul>")
    return "\n".join(lines)


def write_html(
    results: ToolResult | list[ToolResult],
    path: str | Path,
    title: str | None = None,
) -> Path:
    """Write an HTML report and return the written path."""
    target = Path(path)
    if target.parent and not target.parent.exists():
        target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(render_html(results, title=title), encoding="utf-8")
    return target

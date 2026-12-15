#   File:       output.py
#   Created by: jocker2410
#   Created:    2026/12/15 09:25:17 by jocker2410
#   Updated:    2026/12/15 09:25:17 by jocker2410

"""Terminal rendering.

Rich is used when it is available. Every renderer degrades gracefully to plain
text so that the tools also work on minimal or head-less installations.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from typing import Any

from network_tools.core.models import CheckResult, Confidence, Severity, Status, ToolResult
from network_tools.core.redaction import redact_text

try:  # pragma: no cover - import guard
    from rich.console import Console
    from rich.markup import escape
    from rich.table import Table

    RICH_AVAILABLE = True
except ImportError:  # pragma: no cover - fallback path
    Console = None  # type: ignore[assignment,misc]
    Table = None  # type: ignore[assignment,misc]
    RICH_AVAILABLE = False

    def escape(text: Any) -> str:  # type: ignore[misc]
        """Return ``text`` unchanged when rich is not installed."""
        return str(text)


__all__ = ["RICH_AVAILABLE", "Renderer"]

_SEVERITY_STYLE = {
    Severity.OK: "bold green",
    Severity.INFO: "cyan",
    Severity.WARNING: "bold yellow",
    Severity.ERROR: "bold red",
    Severity.CRITICAL: "bold white on red",
}

_SEVERITY_TAG = {
    Severity.OK: "[OK]",
    Severity.INFO: "[..]",
    Severity.WARNING: "[WARN]",
    Severity.ERROR: "[FAIL]",
    Severity.CRITICAL: "[CRIT]",
}

_STATUS_ICON = {
    Status.OK: "PASS",
    Status.WARNING: "WARN",
    Status.ERROR: "FAIL",
    Status.UNKNOWN: "UNKNOWN",
    Status.SKIPPED: "SKIP",
}


class Renderer:
    """Render diagnostics to the terminal."""

    def __init__(self, color: bool = True, quiet: bool = False) -> None:
        """Create a renderer.

        Parameters
        ----------
        color:
            Enable coloured output.
        quiet:
            Suppress informational output.
        """
        self.quiet = quiet
        self._console: Any = None
        if RICH_AVAILABLE and Console is not None:
            self._console = Console(no_color=not color, highlight=False, soft_wrap=False)

    # ------------------------------------------------------------------
    # primitives
    # ------------------------------------------------------------------
    def _print(self, text: str = "") -> None:
        """Print a line after removing any credential it contains."""
        safe = redact_text(text)
        if self._console is not None:
            self._console.print(safe)
        else:
            print(safe)

    def rule(self, title: str = "") -> None:
        """Draw a horizontal rule, optionally with a title."""
        if self._console is not None:
            self._console.rule(title)
        else:
            print(f"-- {title} " + "-" * max(0, 60 - len(title)))

    def banner(self, title: str, subtitle: str | None = None) -> None:
        """Print the header of a report."""
        if self.quiet:
            return
        if self._console is not None:
            self._console.print(f"[bold]{escape(title)}[/bold]")
            if subtitle:
                self._console.print(f"[dim]{escape(subtitle)}[/dim]")
        else:
            print(title)
            if subtitle:
                print(subtitle)

    def info(self, message: str) -> None:
        """Print an informational line."""
        self._print(f"[cyan]{escape(message)}[/cyan]" if RICH_AVAILABLE else message)

    def success(self, message: str) -> None:
        """Print a success line."""
        self._print(f"[bold green]{escape(message)}[/bold green]" if RICH_AVAILABLE else message)

    def warn(self, message: str) -> None:
        """Print a warning line."""
        self._print(f"[bold yellow]{escape(message)}[/bold yellow]" if RICH_AVAILABLE else message)

    def error(self, message: str) -> None:
        """Print an error line."""
        self._print(f"[bold red]{escape(message)}[/bold red]" if RICH_AVAILABLE else message)

    def action(self, message: str) -> None:
        """Print a recommended action."""
        self._print(
            f"[bold magenta][ACTION] {escape(message)}[/bold magenta]"
            if RICH_AVAILABLE
            else f"[ACTION] {message}"
        )

    def note(self, message: str) -> None:
        """Print a muted hint."""
        self._print(f"[dim]{escape(message)}[/dim]" if RICH_AVAILABLE else message)

    # ------------------------------------------------------------------
    # structured output
    # ------------------------------------------------------------------
    def fields(self, rows: Sequence[tuple[str, Any]], title: str | None = None) -> None:
        """Render a two column label/value table."""
        if not rows:
            return
        if self._console is not None and Table is not None:
            table = Table(
                show_header=False,
                box=None,
                pad_edge=False,
                show_edge=False,
                title=title,
                title_style="bold",
                title_justify="left",
            )
            table.add_column(style="dim", no_wrap=True, min_width=18)
            table.add_column(overflow="fold")
            for label, value in rows:
                table.add_row(escape(str(label)), escape(str(value)))
            self._console.print(table)
            return
        if title:
            print(title)
        width = max(len(str(label)) for label, _ in rows)
        for label, value in rows:
            print(f"{str(label).ljust(width)} : {value}")

    def table(
        self,
        columns: Sequence[str],
        rows: Iterable[Sequence[Any]],
        title: str | None = None,
        row_styles: Iterable[str | None] | None = None,
    ) -> None:
        """Render a generic table."""
        materialised = [list(row) for row in rows]
        if not materialised:
            self.note("(no rows)")
            return
        styles = list(row_styles) if row_styles is not None else [None] * len(materialised)
        if self._console is not None and Table is not None:
            table = Table(
                title=title, title_style="bold", title_justify="left", header_style="bold"
            )
            for column in columns:
                table.add_column(column, overflow="fold")
            for row, style in zip(materialised, styles, strict=False):
                table.add_row(*[escape(str(cell)) for cell in row], style=style)
            self._console.print(table)
            return
        if title:
            print(title)
        widths = [
            max(len(str(column)), *(len(str(row[index])) for row in materialised))
            for index, column in enumerate(columns)
        ]
        print("  ".join(str(column).ljust(widths[index]) for index, column in enumerate(columns)))
        for row in materialised:
            print("  ".join(str(cell).ljust(widths[index]) for index, cell in enumerate(row)))

    def check(self, check: CheckResult) -> None:
        """Render a single check result."""
        tag = _SEVERITY_TAG.get(check.severity, "[..]")
        style = _SEVERITY_STYLE.get(check.severity, "white")
        text = f"{tag} {check.name}: {check.message}"
        if RICH_AVAILABLE:
            self._print(f"[{style}]{escape(text)}[/{style}]")
        else:
            self._print(text)
        if check.confidence is not Confidence.CONFIRMED:
            hint = (
                "confirmed observation"
                if check.confidence is Confidence.LIKELY
                else "indication only"
            )
            fallback = "verify with an additional measurement point"
            self.note(f"     -> {hint}: {check.recommendation or fallback}")
        elif check.recommendation:
            self.action(check.recommendation)

    def phase(self, name: str, status: Status, detail: str = "") -> None:
        """Render one phase of a multi step diagnostic workflow."""
        if status is Status.OK:
            icon, style = "OK", "bold green"
        elif status is Status.WARNING:
            icon, style = "WARN", "bold yellow"
        elif status is Status.ERROR:
            icon, style = "FAIL", "bold red"
        else:
            icon, style = "----", "dim"
        text = f"{icon:>4}  {name}"
        if detail:
            text = f"{text}  {detail}"
        if RICH_AVAILABLE:
            self._print(f"[{style}]{escape(text)}[/{style}]")
        else:
            self._print(text)

    def summary(self, result: ToolResult, extra: str | None = None) -> None:
        """Print the closing summary of a result."""
        counts: dict[str, int] = {}
        for check in result.checks:
            counts[check.status.value] = counts.get(check.status.value, 0) + 1
        parts = [f"{count} {name}" for name, count in sorted(counts.items())]
        line = " | ".join(parts) if parts else "no checks executed"
        if extra:
            line = f"{line} | {extra}"
        self.rule("")
        self.note(line)

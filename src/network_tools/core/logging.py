#   File:       logging.py
#   Created by: jocker2410
#   Created:    2026/12/15 09:25:17 by jocker2410
#   Updated:    2026/12/15 09:25:17 by jocker2410

"""Central logging configuration for all tools."""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

from network_tools.core.redaction import redact_text

__all__ = ["RedactingFilter", "get_logger", "setup_logging"]

LOG_FORMAT = "%(asctime)s | %(levelname)-8s | %(name)s | %(message)s"
DATE_FORMAT = "%Y-%m-%d %H:%M:%S"


class RedactingFilter(logging.Filter):
    """Remove credentials from every log record.

    The filter is installed on all handlers, so that neither the console nor
    a log file can contain an authorization header, a session cookie or a
    proxy password.
    """

    def filter(self, record: logging.LogRecord) -> bool:
        """Redact the message and the arguments of the record."""
        if isinstance(record.msg, str):
            record.msg = redact_text(record.msg)
        if record.args:
            if isinstance(record.args, dict):
                record.args = {
                    key: redact_text(value) if isinstance(value, str) else value
                    for key, value in record.args.items()
                }
            elif isinstance(record.args, tuple):
                record.args = tuple(
                    redact_text(value) if isinstance(value, str) else value for value in record.args
                )
        return True


def setup_logging(
    verbose: bool = False,
    quiet: bool = False,
    log_file: str | Path | None = None,
) -> logging.Logger:
    """Configure the root logger and return the toolkit logger.

    Parameters
    ----------
    verbose:
        Enable ``DEBUG`` level output on the console.
    quiet:
        Suppress console output below ``ERROR``.
    log_file:
        Optional path of a log file that receives every record.
    """
    root = logging.getLogger("network_tools")
    root.handlers.clear()
    root.propagate = False

    console = logging.StreamHandler()
    if verbose:
        console.setLevel(logging.DEBUG)
    elif quiet:
        console.setLevel(logging.ERROR)
    else:
        # The command line output carries the findings, the library log stays
        # out of the way unless it is explicitly requested.
        console.setLevel(logging.WARNING)
    console.setFormatter(logging.Formatter(LOG_FORMAT, datefmt=DATE_FORMAT))
    console.addFilter(RedactingFilter())
    root.addHandler(console)

    if log_file:
        path = Path(log_file)
        if path.parent and not path.parent.exists():
            path.parent.mkdir(parents=True, exist_ok=True)
        file_handler = logging.FileHandler(path, encoding="utf-8")
        file_handler.setLevel(logging.DEBUG)
        file_handler.setFormatter(logging.Formatter(LOG_FORMAT, datefmt=DATE_FORMAT))
        file_handler.addFilter(RedactingFilter())
        root.addHandler(file_handler)

    root.setLevel(logging.DEBUG)
    return root


def get_logger(name: str) -> logging.Logger:
    """Return a child logger of the toolkit root logger."""
    if name.startswith("network_tools"):
        return logging.getLogger(name)
    return logging.getLogger(f"network_tools.{name}")


def log_record_values(record: Any) -> dict[str, Any]:
    """Return the redacted values of a log record, used by the tests."""
    return {"message": redact_text(str(record.msg)), "args": record.args}
